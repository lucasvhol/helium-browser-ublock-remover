<div align="center">

<img src="assets/icon.svg" alt="Helium Browser uBlock Remover" width="112" height="112">

# Helium Browser uBlock Remover

**Remove the pre-installed uBlock Origin from Helium Browser on Windows.**

A lightweight, zero-dependency PowerShell patcher that skips Helium's built-in uBlock Origin component without rebuilding Chromium or installing Python.

[![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-0078D4)](#get-started)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B%20%2F%207%2B-5391FE)](#get-started)
[![Tested on](https://img.shields.io/badge/Helium-0.23.4.1%20x64-6c5ce7)](#compatibility)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Get started](#get-started) · [Features](#features) · [Usage](#usage) · [How it works](#how-it-works) · [Compatibility](#compatibility) · [FAQ](#faq)

</div>

## Overview

[Helium](https://github.com/imputnet/helium) bundles a custom fork of uBlock Origin (Manifest V2) directly into `chrome.dll` as a built-in component extension. You can disable it in `helium://extensions`, but you cannot uninstall or remove it through the UI.

Because of how this built-in integration is implemented, it can occasionally cause friction with ads on certain websites or get in the way if you prefer to run a different ad blocker (or even your own separate installation of uBlock Origin). This patcher was created as an option for anyone who wants a clean slate without rebuilding Chromium from source.

This patcher locates the exact uBlock Origin registration block inside Helium's `chrome.dll` and skips it with a safe 11-byte patch leaving the rest of the browser (`extstore_fixups`, `Chromium PDF Viewer`, and all other features) untouched.

> [!NOTE]
> This is **completely optional** and is not meant as any disrespect toward the Helium developers or their initiative to ship built-in ad blocking for most users, the default setup works great out of the box. You also do **not** need Python, Node.js, or any third-party tools; everything runs using built-in Windows PowerShell 5.1 (or PowerShell 7+).

## Features

- **Zero dependencies:** pure PowerShell with a small inline C# helper (`Add-Type`) that scans `chrome.dll` in ~1–2 seconds.
- **One-click launcher:** double-click `Helium-Remove-uBlock.bat` to patch without worrying about PowerShell execution policies.
- **Update-resilient matching:** locates the exact `u"ublock"` load site dynamically across shifted offsets and stack displacements (`[rsp + disp8/disp32]`).
- **Safety checks first:** verifies exactly **one** matching site exists, checks the jump destination (`extstore_fixups` or `pdf`), and refuses to modify `chrome.dll` if unexpected incoming jumps are found.
- **Process-aware:** detects running **Helium** processes by executable path (`\imput\Helium\`) so it never confuses Helium with Google Chrome, and offers to close them before patching.
- **Verified backup & rollback:** saves a SHA-256-verified `chrome.dll.bak` (never overwriting an existing backup), writes atomically via a temporary file, and supports instant restoration with `-Restore`.
- **Idempotent:** recognizes an already-patched `chrome.dll` even without a backup file.

## Get started

| Method | Recommended for | Steps |
| :--- | :--- | :--- |
| **One-liner (`irm \| iex`)** | Fastest way (no download needed) | Paste the command below into PowerShell |
| **Double-click launcher** | Offline / reusable local copy | Download ZIP, extract, and run **`Helium-Remove-uBlock.bat`** |
| **PowerShell CLI** | Power users / automation | Run **`.\Helium-Remove-uBlock.ps1`** in PowerShell |

### One-liner (recommended)

Open PowerShell and run:

```powershell
irm https://raw.githubusercontent.com/lucasvhol/helium-browser-ublock-remover/main/Helium-Remove-uBlock.ps1 | iex
```

You can also pass switches directly with the one-liner:

```powershell
# Check status without modifying anything
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/lucasvhol/helium-browser-ublock-remover/main/Helium-Remove-uBlock.ps1))) -Status

# Dry run
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/lucasvhol/helium-browser-ublock-remover/main/Helium-Remove-uBlock.ps1))) -DryRun

# Auto-close Helium and patch
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/lucasvhol/helium-browser-ublock-remover/main/Helium-Remove-uBlock.ps1))) -Kill

# Restore original chrome.dll from backup
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/lucasvhol/helium-browser-ublock-remover/main/Helium-Remove-uBlock.ps1))) -Restore
```

### Offline / local download

1. Download this repository (Code → Download ZIP) and extract it to a folder.
2. Double-click **`Helium-Remove-uBlock.bat`**.
3. If Helium is running, confirm when prompted to close it.
4. Reopen Helium the pre-installed uBlock Origin component will no longer be loaded.

> [!IMPORTANT]
> Helium updates overwrite `chrome.dll`, so the built-in uBlock Origin will return after updating. Just re-run the one-liner (or `Helium-Remove-uBlock.bat`) to apply the patch again.

## Usage

You can run `Helium-Remove-uBlock.ps1` directly with the following switches:

```powershell
# Patch the latest Helium installation (default)
.\Helium-Remove-uBlock.ps1

# Check whether chrome.dll is patched without modifying anything
.\Helium-Remove-uBlock.ps1 -Status

# Locate and verify the patch site without making changes
.\Helium-Remove-uBlock.ps1 -DryRun

# Automatically close running Helium processes and patch
.\Helium-Remove-uBlock.ps1 -Kill

# Restore the original chrome.dll from chrome.dll.bak
.\Helium-Remove-uBlock.ps1 -Restore

# Target a specific Helium version directory
.\Helium-Remove-uBlock.ps1 -Dir "C:\Path\To\Helium\Application\0.23.4.1"
```

When using the `.bat` launcher, any extra arguments are forwarded to the script (for example, `Helium-Remove-uBlock.bat -Status` or `Helium-Remove-uBlock.bat -Restore`).

## How it works

1. Auto-detects the latest versioned folder under `%LOCALAPPDATA%\imput\Helium\Application\<version>\chrome.dll`.
2. Parses the PE sections (`.text` and `.rdata`) of `chrome.dll`.
3. Finds the UTF-16 string literal `u"ublock"` inside `ComponentLoader::AddDefaultComponentExtensions`.
4. Preserves the preceding `lea rbx, [rsp + ...]` instruction (reused later by `Chromium PDF Viewer`).
5. Replaces the 11-byte uBlock setup stub (`mov [rbx], rax; mov qword ptr [rbx+8], 6`) with a direct `jmp` + `nop` padding to the next built-in component (`extstore_fixups`, or `pdf` as fallback), skipping uBlock loading and localization completely.
6. Verifies no unexpected external jumps target the skipped block (ignoring the cold-path `"Failed to localize uBlock"` error handler).
7. Writes the patched file atomically via a temporary file after saving a verified `chrome.dll.bak`.

## Compatibility

| Environment | Status |
| :--- | :--- |
| Windows 10 / 11 (x64) | Supported |
| Windows PowerShell 5.1 | Tested |
| PowerShell 7+ | Tested |
| Helium `0.23.4.1` (Windows x64) | Tested |
| macOS / Linux | Not supported |

> [!WARNING]
> Modifying `chrome.dll` invalidates its Authenticode signature. If a future Chromium/Helium update changes the compiler layout inside `ComponentLoader::AddDefaultComponentExtensions`, the script will safely abort without modifying `chrome.dll`.

## FAQ

<details>
<summary><strong>Does this increase Manifest V3 ad-blocker rule limits (e.g., AdGuard MV3)?</strong></summary>

No. Helium's pre-installed uBlock Origin runs on Manifest V2 (`webRequestBlocking`) and does **not** consume Chromium's Manifest V3 `declarativeNetRequest` static rule pool. If you're hitting rule limits in an MV3 extension, either trim its active filter lists or sideload an MV2 build (Helium keeps Manifest V2 enabled independently of uBlock Origin).
</details>

<details>
<summary><strong>How do I undo the patch?</strong></summary>

Run `.\Helium-Remove-uBlock.ps1 -Restore`, `Helium-Remove-uBlock.bat -Restore`, or:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/lucasvhol/helium-browser-ublock-remover/main/Helium-Remove-uBlock.ps1))) -Restore
```

This restores the original `chrome.dll` from the `chrome.dll.bak` backup saved in the same version folder.
</details>

<details>
<summary><strong>What happens to the old uBlock Origin entry in my profile?</strong></summary>

The extension will stop being loaded on startup. In a fresh profile, `blockjmkbacgjkknlgpkjjiijinjdanf` is never registered at all, while `extstore-fixups` and `Chromium PDF Viewer` continue to load normally.
</details>

<details>
<summary><strong>Is it safe to run twice?</strong></summary>

Yes. If `chrome.dll` is already patched, the script reports `ALREADY PATCHED` and exits without modifying anything. It also never overwrites an existing `chrome.dll.bak`.
</details>

## License

[MIT](LICENSE)
