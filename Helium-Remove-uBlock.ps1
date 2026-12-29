<#
.SYNOPSIS
    Patches Helium browser's chrome.dll to skip loading the pre-installed uBlock Origin component.

.DESCRIPTION
    Zero-dependency PowerShell patcher (works on built-in Windows PowerShell 5.1 and PowerShell 7+).
    - Auto-detects the latest Helium version under %LOCALAPPDATA%\imput\Helium\Application
    - Detects running Helium processes specifically (without confusing them with Google Chrome)
    - Uses update-resilient signature matching (handles shifted offsets and stack displacements)
    - Verifies exact uniqueness, jump target, and no unexpected incoming jumps into the skipped block
    - Recognizes an already-patched chrome.dll even without a backup file
    - Saves a SHA-256-verified chrome.dll.bak backup and writes atomically

.EXAMPLE
    .\Helium-Remove-uBlock.ps1
    .\Helium-Remove-uBlock.ps1 -Status
    .\Helium-Remove-uBlock.ps1 -DryRun
    .\Helium-Remove-uBlock.ps1 -Kill
    .\Helium-Remove-uBlock.ps1 -Restore
#>

[CmdletBinding()]
param(
    [string]$Dir,
    [switch]$Status,
    [switch]$DryRun,
    [switch]$Restore,
    [switch]$Kill
)

$ErrorActionPreference = 'Stop'

$csharp = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public sealed class HeliumPatchInfo
{
    public string State;
    public int PatchRaw;
    public int PatchRva;
    public int DstRva;
    public string DstName;
    public int Rel;
    public byte[] OrigBytes;
    public byte[] PatchBytes;
}

public static class HeliumUBlockPatcher
{
    private sealed class Section
    {
        public string Name;
        public uint VirtualSize;
        public uint VirtualAddress;
        public uint RawSize;
        public uint RawAddress;
    }

    private static readonly byte[] OrigStub = new byte[] {
        0x48, 0x89, 0x03,                               // mov qword ptr [rbx], rax
        0x48, 0xC7, 0x43, 0x08, 0x06, 0x00, 0x00, 0x00  // mov qword ptr [rbx+8], 6
    };

    private static List<Section> ParseSections(byte[] data)
    {
        uint eLfanew = BitConverter.ToUInt32(data, 0x3C);
        if (data[eLfanew] != (byte)'P' || data[eLfanew + 1] != (byte)'E' ||
            data[eLfanew + 2] != 0 || data[eLfanew + 3] != 0)
        {
            throw new InvalidOperationException("Invalid PE header in chrome.dll.");
        }
        ushort numSec = BitConverter.ToUInt16(data, (int)eLfanew + 6);
        ushort optSize = BitConverter.ToUInt16(data, (int)eLfanew + 20);
        int off = (int)eLfanew + 24 + optSize;
        var list = new List<Section>(numSec);
        for (int i = 0; i < numSec; i++)
        {
            int s = off + i * 40;
            int nameEnd = s;
            while (nameEnd < s + 8 && data[nameEnd] != 0) nameEnd++;
            string name = Encoding.ASCII.GetString(data, s, nameEnd - s);
            list.Add(new Section
            {
                Name = name,
                VirtualSize = BitConverter.ToUInt32(data, s + 8),
                VirtualAddress = BitConverter.ToUInt32(data, s + 12),
                RawSize = BitConverter.ToUInt32(data, s + 16),
                RawAddress = BitConverter.ToUInt32(data, s + 20)
            });
        }
        return list;
    }

    private static int IndexOfBytes(byte[] hay, int start, int end, byte[] needle)
    {
        int nlen = needle.Length;
        int limit = end - nlen;
        byte first = needle[0];
        for (int i = start; i <= limit; i++)
        {
            if (hay[i] != first) continue;
            bool ok = true;
            for (int j = 1; j < nlen; j++)
            {
                if (hay[i + j] != needle[j]) { ok = false; break; }
            }
            if (ok) return i;
        }
        return -1;
    }

    private static bool BytesEqual(byte[] buf, int offset, byte[] target)
    {
        if (offset < 0 || offset + target.Length > buf.Length) return false;
        for (int i = 0; i < target.Length; i++)
        {
            if (buf[offset + i] != target[i]) return false;
        }
        return true;
    }

    private static HashSet<uint> FindUtf16Rvas(byte[] data, List<Section> sections, string text)
    {
        byte[] needle = Encoding.Unicode.GetBytes(text + "\0");
        var rvas = new HashSet<uint>();
        foreach (var sec in sections)
        {
            if (sec.Name != ".rdata") continue;
            int start = (int)sec.RawAddress;
            int end = start + (int)sec.RawSize;
            int pos = start;
            while (pos < end)
            {
                int idx = IndexOfBytes(data, pos, end, needle);
                if (idx == -1) break;
                pos = idx + 2;
                int rel = idx - start;
                if ((rel & 1) != 0) continue;
                rvas.Add(sec.VirtualAddress + (uint)rel);
            }
        }
        return rvas;
    }

    private static bool HasUnexpectedIncomingJumps(
        byte[] data,
        List<Section> sections,
        int tRaw,
        int tLen,
        uint tVa,
        uint skipStartRva,
        uint skipEndRva)
    {
        uint winStartRva = skipStartRva > tVa + 0x600 ? skipStartRva - 0x600 : tVa;
        uint winEndRva = Math.Min(tVa + (uint)tLen, skipEndRva + 0x600);
        int wStart = tRaw + (int)(winStartRva - tVa);
        int wEnd = tRaw + (int)(winEndRva - tVa);

        // Locate cold-path error handler for "Failed to localize uBlock"
        var coldRanges = new List<Tuple<uint, uint>>();
        byte[] marker = Encoding.ASCII.GetBytes("Failed to localize uBlock");
        foreach (var sec in sections)
        {
            if (sec.Name != ".rdata") continue;
            int sStart = (int)sec.RawAddress;
            int sEnd = sStart + (int)sec.RawSize;
            int mpos = IndexOfBytes(data, sStart, sEnd, marker);
            if (mpos == -1) continue;
            uint mrva = sec.VirtualAddress + (uint)(mpos - sStart);
            for (int i = wStart; i <= wEnd - 7; i++)
            {
                if (data[i] == 0x48 && data[i + 1] == 0x8D && (data[i + 2] & 0xC7) == 0x05)
                {
                    int disp = BitConverter.ToInt32(data, i + 3);
                    uint lrva = tVa + (uint)(i - tRaw);
                    uint target = (uint)((long)lrva + 7 + disp);
                    if (target == mrva)
                    {
                        coldRanges.Add(Tuple.Create(lrva - 0x60, lrva + 0x80));
                    }
                }
            }
        }

        // Check E9 rel32
        for (int i = wStart; i <= wEnd - 5; i++)
        {
            if (data[i] != 0xE9) continue;
            uint src = tVa + (uint)(i - tRaw);
            if (src >= skipStartRva && src < skipEndRva) continue;
            bool inCold = false;
            foreach (var r in coldRanges) { if (src >= r.Item1 && src <= r.Item2) { inCold = true; break; } }
            if (inCold) continue;
            int rel = BitConverter.ToInt32(data, i + 1);
            long dst = (long)src + 5 + rel;
            if (dst > skipStartRva && dst < skipEndRva) return true;
        }

        // Check 0F 8x rel32
        for (int i = wStart; i <= wEnd - 6; i++)
        {
            if (data[i] != 0x0F || data[i + 1] < 0x80 || data[i + 1] > 0x8F) continue;
            uint src = tVa + (uint)(i - tRaw);
            if (src >= skipStartRva && src < skipEndRva) continue;
            bool inCold = false;
            foreach (var r in coldRanges) { if (src >= r.Item1 && src <= r.Item2) { inCold = true; break; } }
            if (inCold) continue;
            int rel = BitConverter.ToInt32(data, i + 2);
            long dst = (long)src + 6 + rel;
            if (dst > skipStartRva && dst < skipEndRva) return true;
        }

        return false;
    }

    public static HeliumPatchInfo Analyze(byte[] data)
    {
        var sections = ParseSections(data);
        Section textSec = sections.Find(s => s.Name == ".text");
        if (textSec == null) throw new InvalidOperationException(".text section not found in chrome.dll.");

        var ublockRvas = FindUtf16Rvas(data, sections, "ublock");
        if (ublockRvas.Count == 0)
            throw new InvalidOperationException("UTF-16 string \"ublock\" not found in .rdata — Helium may have already removed it.");

        var targets = new[]
        {
            Tuple.Create("extstore_fixups", FindUtf16Rvas(data, sections, "extstore_fixups")),
            Tuple.Create("pdf", FindUtf16Rvas(data, sections, "pdf"))
        };

        int tRaw = (int)textSec.RawAddress;
        int tLen = (int)textSec.RawSize;
        int tEnd = tRaw + tLen;
        uint tVa = textSec.VirtualAddress;

        var candidates = new List<HeliumPatchInfo>();

        for (int i = tRaw; i <= tEnd - 25; i++)
        {
            if (data[i] != 0x48 || data[i + 1] != 0x8D || data[i + 2] != 0x05) continue;
            int disp = BitConverter.ToInt32(data, i + 3);
            uint leaRva = tVa + (uint)(i - tRaw);
            uint strRva = (uint)((long)leaRva + 7 + disp);
            if (!ublockRvas.Contains(strRva)) continue;

            int after = i + 7;
            int leaRbxLen;
            if (data[after] == 0x48 && data[after + 1] == 0x8D && data[after + 2] == 0x5C && data[after + 3] == 0x24)
                leaRbxLen = 5; // lea rbx, [rsp + disp8]
            else if (data[after] == 0x48 && data[after + 1] == 0x8D && data[after + 2] == 0x9C && data[after + 3] == 0x24)
                leaRbxLen = 8; // lea rbx, [rsp + disp32]
            else
                continue;

            int patchRaw = after + leaRbxLen;
            uint patchRva = tVa + (uint)(patchRaw - tRaw);

            uint dstRva = 0;
            string dstName = null;
            int scanStart = patchRaw + OrigStub.Length;
            int scanEnd = Math.Min(tEnd, scanStart + 0x260);
            foreach (var tgt in targets)
            {
                if (tgt.Item2.Count == 0) continue;
                for (int j = scanStart; j <= scanEnd - 7; j++)
                {
                    if (data[j] != 0x48 || data[j + 1] != 0x8D || data[j + 2] != 0x05) continue;
                    int ldisp = BitConverter.ToInt32(data, j + 3);
                    uint lrva = tVa + (uint)(j - tRaw);
                    uint ltarget = (uint)((long)lrva + 7 + ldisp);
                    if (tgt.Item2.Contains(ltarget))
                    {
                        dstRva = lrva;
                        dstName = tgt.Item1;
                        break;
                    }
                }
                if (dstName != null) break;
            }
            if (dstName == null) continue;

            int rel = (int)((long)dstRva - ((long)patchRva + 5));
            var patchBytes = new byte[OrigStub.Length];
            patchBytes[0] = 0xE9;
            byte[] relBytes = BitConverter.GetBytes(rel);
            Array.Copy(relBytes, 0, patchBytes, 1, 4);
            for (int k = 5; k < patchBytes.Length; k++) patchBytes[k] = 0x90;

            string state;
            if (BytesEqual(data, patchRaw, OrigStub))
                state = "unpatched";
            else if (BytesEqual(data, patchRaw, patchBytes))
                state = "patched";
            else
                continue;

            if (HasUnexpectedIncomingJumps(data, sections, tRaw, tLen, tVa, patchRva, dstRva))
                continue;

            candidates.Add(new HeliumPatchInfo
            {
                State = state,
                PatchRaw = patchRaw,
                PatchRva = (int)patchRva,
                DstRva = (int)dstRva,
                DstName = dstName,
                Rel = rel,
                OrigBytes = (byte[])OrigStub.Clone(),
                PatchBytes = patchBytes
            });
        }

        if (candidates.Count != 1)
        {
            throw new InvalidOperationException(
                "Expected exactly 1 verified uBlock load site, found " + candidates.Count +
                ". Helium's build layout may have changed — refusing to modify chrome.dll.");
        }
        return candidates[0];
    }

    public static string Sha256File(string path)
    {
        using (var sha = SHA256.Create())
        using (var fs = File.OpenRead(path))
        {
            byte[] hash = sha.ComputeHash(fs);
            var sb = new StringBuilder(hash.Length * 2);
            foreach (byte b in hash) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }
    }

    public static string Sha256Bytes(byte[] data)
    {
        using (var sha = SHA256.Create())
        {
            byte[] hash = sha.ComputeHash(data);
            var sb = new StringBuilder(hash.Length * 2);
            foreach (byte b in hash) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }
    }
}
'@

if (-not ('HeliumUBlockPatcher' -as [type])) {
    Add-Type -TypeDefinition $csharp -Language CSharp
}

$RepoRawUrl = 'https://raw.githubusercontent.com/lucasvhol/helium-browser-ublock-remover/main/Helium-Remove-uBlock.ps1'

function Get-UndoCommand {
    if ($PSCommandPath) {
        return "powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Restore"
    }
    return "& ([scriptblock]::Create((irm $RepoRawUrl))) -Restore"
}

function Get-LatestHeliumDir {
    $base = Join-Path $env:LOCALAPPDATA 'imput\Helium\Application'
    if (-not (Test-Path -LiteralPath $base -PathType Container)) {
        throw "Helium Application folder not found: $base"
    }
    $found = @()
    foreach ($item in Get-ChildItem -LiteralPath $base -Directory) {
        $dll = Join-Path $item.FullName 'chrome.dll'
        if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { continue }
        $parsed = $null
        if ([version]::TryParse($item.Name, [ref]$parsed)) {
            $found += [PSCustomObject]@{ Version = $parsed; Path = $item.FullName }
        }
    }
    if ($found.Count -eq 0) {
        throw "No versioned Helium directory with chrome.dll found in $base"
    }
    return ($found | Sort-Object Version | Select-Object -Last 1).Path
}

function Get-RunningHeliumPids {
    try {
        $procs = Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" -ErrorAction Stop |
            Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -like '*\imput\Helium\*') }
        return @($procs | ForEach-Object { [int]$_.ProcessId })
    } catch {
        return @()
    }
}

function Stop-HeliumProcesses {
    param([int[]]$ProcessIds)
    foreach ($procId in $ProcessIds) {
        & taskkill /PID $procId /T /F *> $null
    }
    for ($i = 0; $i -lt 10; $i++) {
        Start-Sleep -Milliseconds 300
        if ((Get-RunningHeliumPids).Count -eq 0) { return $true }
    }
    return ((Get-RunningHeliumPids).Count -eq 0)
}

function Confirm-HeliumClosed {
    $runningPids = Get-RunningHeliumPids
    if ($runningPids.Count -eq 0) { return }
    if ($Kill) {
        Write-Host ("Closing {0} running Helium process(es)..." -f $runningPids.Count)
        if (-not (Stop-HeliumProcesses -ProcessIds $runningPids)) {
            throw 'Could not close Helium. Close it manually and retry.'
        }
        return
    }
    if ([Environment]::UserInteractive) {
        $ans = Read-Host ("Helium is currently running ({0} process(es)). Close it now? [Y/n]" -f $runningPids.Count)
        if ([string]::IsNullOrWhiteSpace($ans) -or $ans.Trim().ToLower() -in @('y', 'yes')) {
            if (-not (Stop-HeliumProcesses -ProcessIds $runningPids)) {
                throw 'Could not close Helium. Close it manually and retry.'
            }
            return
        }
    }
    throw 'Helium is currently running. Close it first (or run with -Kill).'
}

function Format-HexBytes {
    param([byte[]]$Bytes)
    return (($Bytes | ForEach-Object { $_.ToString('x2') }) -join '')
}

$heliumDir = if ($Dir) { $Dir } else { Get-LatestHeliumDir }
$version = Split-Path -Leaf $heliumDir
$dllPath = Join-Path $heliumDir 'chrome.dll'
$bakPath = "$dllPath.bak"

if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
    throw "chrome.dll not found: $dllPath"
}

Write-Host "Helium version:   $version"
Write-Host "Target DLL:       $dllPath"

if ($Restore) {
    if (-not (Test-Path -LiteralPath $bakPath -PathType Leaf)) {
        throw "Backup not found: $bakPath"
    }
    Confirm-HeliumClosed
    $tmp = "$dllPath.restore.tmp"
    Copy-Item -LiteralPath $bakPath -Destination $tmp -Force
    [System.IO.File]::Replace($tmp, $dllPath, $null)
    Write-Host 'Status:           RESTORED original chrome.dll from backup.' -ForegroundColor Green
    return
}

$data = [System.IO.File]::ReadAllBytes($dllPath)
$info = [HeliumUBlockPatcher]::Analyze($data)

Write-Host ("Patch site:       raw=0x{0:x} rva=0x{1:x} -> skip to {2} (rva=0x{3:x})" -f $info.PatchRaw, $info.PatchRva, $info.DstName, $info.DstRva)

if ($info.State -eq 'patched') {
    Write-Host 'Status:           ALREADY PATCHED (pre-installed uBlock Origin is skipped).' -ForegroundColor Green
    if (Test-Path -LiteralPath $bakPath -PathType Leaf) {
        Write-Host "Backup available: $bakPath"
    }
    return
}

Write-Host 'Status:           UNPATCHED (pre-installed uBlock Origin is active in chrome.dll).' -ForegroundColor Yellow
Write-Host ("Original bytes:   {0}" -f (Format-HexBytes $info.OrigBytes))
Write-Host ("Patch bytes:      {0}" -f (Format-HexBytes $info.PatchBytes))

if ($Status -or $DryRun) {
    Write-Host 'No files modified.'
    return
}

Confirm-HeliumClosed

if (-not (Test-Path -LiteralPath $bakPath -PathType Leaf)) {
    Write-Host "Creating backup:  $bakPath"
    Copy-Item -LiteralPath $dllPath -Destination $bakPath -Force
    if ((Get-Item -LiteralPath $bakPath).Length -ne $data.Length) {
        Remove-Item -LiteralPath $bakPath -Force
        throw 'Backup size mismatch — aborting!'
    }
    $bakHash = [HeliumUBlockPatcher]::Sha256File($bakPath)
    $srcHash = [HeliumUBlockPatcher]::Sha256Bytes($data)
    if ($bakHash -ne $srcHash) {
        Remove-Item -LiteralPath $bakPath -Force
        throw 'Backup SHA-256 mismatch — aborting!'
    }
} else {
    Write-Host "Backup exists:    $bakPath (kept untouched)"
}

[System.Array]::Copy($info.PatchBytes, 0, $data, $info.PatchRaw, $info.PatchBytes.Length)
$tmpPath = "$dllPath.patched.tmp"
try {
    [System.IO.File]::WriteAllBytes($tmpPath, $data)
    [System.IO.File]::Replace($tmpPath, $dllPath, $null)
} catch {
    if (Test-Path -LiteralPath $tmpPath) { Remove-Item -LiteralPath $tmpPath -Force }
    throw
}

Write-Host "Result:           SUCCESS — patched Helium $version!" -ForegroundColor Green
Write-Host ("Note:             To undo anytime, run: {0}" -f (Get-UndoCommand))
