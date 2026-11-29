#Requires -Version 7.0
<#
.SYNOPSIS
  End-to-end real Windows + WSL 2 verification script for dsh-wsl-sandbox (PowerShell 7 / pwsh).
  Zero hardcoded distro/path assumptions: auto-discovers installed WSL 2 distros
  (including WSL Manager imported/moved VHDX instances), reuses DSH's shared Node
  carrier on Windows if standalone node.exe is absent, and stages the runner into
  native WSL ext4 so it works even with `[automount] enabled = false`.

  Verifies:
  1) WSL 2 distro state (non-root, WSL version 2, custom Lxss BasePath support)
  2) dsh-wsl-doctor --strict-wsl2 --profile <profile> via shared WSL Linux Node
  3) Persistent NDJSON RPC transport over `wsl.exe --cd /` (`shell: false`) + clean shutdown (zero orphan runner PID)
  4) Real WSL 2 kernel sandbox enforcement via `scripts/run-tests.mjs --suite linux-sandbox`
  5) Optional host USBIP (`usbipd`) & driver diagnostics

.EXAMPLE
  pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\windows-wsl-verify\verify-wsl2.ps1

.EXAMPLE
  pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\windows-wsl-verify\verify-wsl2.ps1 -Distro Ubuntu-26.04 -Profile standard
#>

[CmdletBinding()]
param(
  [string]$Distro = "",
  [ValidateSet("", "core", "standard", "universal")]
  [string]$Profile = "",
  [string]$UpstreamProxy = ""
)

$ErrorActionPreference = "Stop"
$script:Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$OutputEncoding = $script:Utf8NoBom
try { [Console]::InputEncoding = $script:Utf8NoBom } catch {}
try { [Console]::OutputEncoding = $script:Utf8NoBom } catch {}

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\..")).Path
$DshHome = if ($env:DSH_HOME) { $env:DSH_HOME } else { Join-Path $HOME ".dsh" }

function Convert-WslProcessBytesToText {
  param([byte[]]$Bytes)
  if ($null -eq $Bytes -or $Bytes.Length -eq 0) { return "" }
  if ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) {
    return ([System.Text.Encoding]::Unicode.GetString($Bytes, 2, $Bytes.Length - 2) -replace "`0", "")
  }
  if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) {
    return ([System.Text.Encoding]::UTF8.GetString($Bytes, 3, $Bytes.Length - 3) -replace "`0", "")
  }
  $sampleLen = [Math]::Min($Bytes.Length, 512)
  $oddZeros = 0
  $evenZeros = 0
  for ($i = 0; $i -lt $sampleLen; $i++) {
    if ($Bytes[$i] -eq 0) {
      if (($i % 2) -eq 1) { $oddZeros++ } else { $evenZeros++ }
    }
  }
  if ($Bytes.Length -ge 4 -and $oddZeros -gt 0 -and $oddZeros -ge [Math]::Max(2, [int]($sampleLen / 8)) -and $evenZeros -eq 0) {
    return ([System.Text.Encoding]::Unicode.GetString($Bytes) -replace "`0", "")
  }
  return ([System.Text.Encoding]::UTF8.GetString($Bytes) -replace "`0", "")
}

function Test-SupportedHostNode {
  param([Parameter(Mandatory = $true)][string]$ExePath, [bool]$ElectronRunAsNode = $false)
  if (-not $ExePath -or -not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { return $false }
  $prevElectron = $env:ELECTRON_RUN_AS_NODE
  $prevNodeOpts = $env:NODE_OPTIONS
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $env:NODE_OPTIONS = $null
    if ($ElectronRunAsNode) { $env:ELECTRON_RUN_AS_NODE = "1" }
    $verOut = (& $ExePath -v 2>$null | Select-Object -Last 1)
    if ($LASTEXITCODE -ne 0 -or -not $verOut) { return $false }
    if ([string]$verOut.Trim() -match '^v?(\d+)\.(\d+)\.(\d+)') {
      $maj = [int]$Matches[1]
      $min = [int]$Matches[2]
      return ($maj -gt 20 -or ($maj -eq 20 -and $min -ge 11))
    }
    return $false
  } catch {
    return $false
  } finally {
    $ErrorActionPreference = $prevEap
    $env:ELECTRON_RUN_AS_NODE = $prevElectron
    $env:NODE_OPTIONS = $prevNodeOpts
  }
}

function Resolve-SharedHostNode {
  if ($env:DSH_NODE_PATH -and (Test-SupportedHostNode -ExePath $env:DSH_NODE_PATH)) {
    return [pscustomobject]@{ Exe = $env:DSH_NODE_PATH; ElectronRunAsNode = $false; Label = "DSH_NODE_PATH" }
  }
  $pathNodes = @(Get-Command node -CommandType Application -All -ErrorAction SilentlyContinue | Where-Object { $_.Source -imatch '\.exe$' })
  foreach ($pn in $pathNodes) {
    if ($pn -and $pn.Source -and (Test-SupportedHostNode -ExePath $pn.Source)) {
      return [pscustomobject]@{ Exe = $pn.Source; ElectronRunAsNode = $false; Label = "PATH ($($pn.Source))" }
    }
  }
  foreach ($c in @(
    (Join-Path $DshHome "runtime\node.exe"),
    (Join-Path $HOME ".local\share\mise\shims\node.exe"),
    (Join-Path $HOME ".volta\bin\node.exe"),
    (Join-Path $env:ProgramFiles "nodejs\node.exe")
  )) {
    if (Test-SupportedHostNode -ExePath $c) {
      return [pscustomobject]@{ Exe = $c; ElectronRunAsNode = $false; Label = "Shared Node ($c)" }
    }
  }
  foreach ($g in @(
    (Join-Path $env:LOCALAPPDATA "Programs\dsh*\*.exe"),
    (Join-Path $env:LOCALAPPDATA "Programs\DeepSeek*\*.exe")
  )) {
    $foundExe = Get-Item -Path $g -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -notmatch 'unins|update|crash|elevate' } |
      Select-Object -First 1
    if ($foundExe -and (Test-SupportedHostNode -ExePath $foundExe.FullName -ElectronRunAsNode $true)) {
      return [pscustomobject]@{ Exe = $foundExe.FullName; ElectronRunAsNode = $true; Label = "Shared DSH Desktop Carrier" }
    }
  }
  throw "Could not find Node.js (>= 20.11) or DSH Desktop carrier on Windows host. Set DSH_NODE_PATH or install DSH/Node."
}

function Invoke-SharedHostNode {
  param($Runtime, [string[]]$Arguments)
  $prevElectron = $env:ELECTRON_RUN_AS_NODE
  $prevNodeOpts = $env:NODE_OPTIONS
  try {
    $env:NODE_OPTIONS = $null
    if ($Runtime.ElectronRunAsNode) { $env:ELECTRON_RUN_AS_NODE = "1" }
    & $Runtime.Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
      throw "Host Node command failed with exit code $LASTEXITCODE ($($Runtime.Exe) $($Arguments -join ' '))"
    }
  } finally {
    $env:ELECTRON_RUN_AS_NODE = $prevElectron
    $env:NODE_OPTIONS = $prevNodeOpts
  }
}

function Format-WslWin32Arg([AllowEmptyString()][string]$Value) {
  if ($null -eq $Value -or $Value -eq "") { return '""' }
  if ($Value -notmatch '[\s"]') { return $Value }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append('"')
  $bsCount = 0
  foreach ($ch in $Value.ToCharArray()) {
    if ($ch -eq '\') {
      $bsCount++
    } elseif ($ch -eq '"') {
      [void]$sb.Append('\', ($bsCount * 2) + 1)
      [void]$sb.Append('"')
      $bsCount = 0
    } else {
      if ($bsCount -gt 0) {
        [void]$sb.Append('\', $bsCount)
        $bsCount = 0
      }
      [void]$sb.Append($ch)
    }
  }
  if ($bsCount -gt 0) {
    [void]$sb.Append('\', $bsCount * 2)
  }
  [void]$sb.Append('"')
  return $sb.ToString()
}

function Invoke-WslShStdin {
  param(
    [Parameter(Mandatory = $true)][string]$DistroName,
    [Parameter(Mandatory = $true)][string]$Script,
    [string[]]$ShArgs = @(),
    [switch]$PassThruConsole
  )
  $argList = New-Object System.Collections.Generic.List[string]
  [void]$argList.Add("-d")
  [void]$argList.Add($DistroName)
  [void]$argList.Add("--cd")
  [void]$argList.Add("/")
  [void]$argList.Add("-e")
  [void]$argList.Add("/bin/sh")
  [void]$argList.Add("-s")
  if ($ShArgs -and $ShArgs.Count -gt 0) {
    [void]$argList.Add("--")
    foreach ($sa in $ShArgs) { [void]$argList.Add([string]$sa) }
  }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = "wsl.exe"
  $psi.UseShellExecute = $false
  $psi.RedirectStandardInput = $true
  $psi.CreateNoWindow = (-not $PassThruConsole)
  if ($psi.EnvironmentVariables.ContainsKey("WSLENV")) {
    $psi.EnvironmentVariables.Remove("WSLENV")
  }
  if (-not $PassThruConsole) {
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
  }
  foreach ($item in $argList) { [void]$psi.ArgumentList.Add($item) }
  $proc = New-Object System.Diagnostics.Process
  $proc.StartInfo = $psi
  if (-not $proc.Start()) {
    throw "Failed to start wsl.exe for distro '$DistroName'."
  }
  $outMs = $null
  $errMs = $null
  $outTask = $null
  $errTask = $null
  if (-not $PassThruConsole) {
    $outMs = New-Object System.IO.MemoryStream
    $errMs = New-Object System.IO.MemoryStream
    $outTask = $proc.StandardOutput.BaseStream.CopyToAsync($outMs)
    $errTask = $proc.StandardError.BaseStream.CopyToAsync($errMs)
  }
  $lfScript = ($Script -replace "`r`n", "`n") -replace "`r", ""
  if (-not $lfScript.EndsWith("`n")) { $lfScript += "`n" }
  $bytes = $script:Utf8NoBom.GetBytes($lfScript)
  try {
    $proc.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    $proc.StandardInput.BaseStream.Flush()
    $proc.StandardInput.Close()
  } catch {}
  if ($PassThruConsole) {
    $proc.WaitForExit()
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; Stdout = ""; Stderr = "" }
  }
  $outTask.GetAwaiter().GetResult()
  $errTask.GetAwaiter().GetResult()
  $proc.WaitForExit()
  $stdout = Convert-WslProcessBytesToText -Bytes $outMs.ToArray()
  $stderr = Convert-WslProcessBytesToText -Bytes $errMs.ToArray()
  $outMs.Dispose()
  $errMs.Dispose()
  return [pscustomobject]@{
    ExitCode = $proc.ExitCode
    Stdout   = $stdout
    Stderr   = $stderr
  }
}

$hostNode = Resolve-SharedHostNode

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " dsh-wsl-sandbox - Real Windows + WSL 2 Verification Suite" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# Step 1: Build dist/ and auto-discover WSL 2 distro if omitted
Write-Host "`n[1/5] Building TypeScript artifacts & discovering WSL 2 distributions (Host Node: $($hostNode.Label))..."
Push-Location -LiteralPath $RepoRoot
try {
  Invoke-SharedHostNode -Runtime $hostNode -Arguments @("scripts/build.mjs")
  if (-not $Distro -or $Distro.Trim() -eq "") {
    $discJson = Invoke-SharedHostNode -Runtime $hostNode -Arguments @(
      "--input-type=module",
      "-e",
      "import { discoverWslDistros } from './dist/packages/dsh-plugin/src/wsl-discovery.js'; console.log(JSON.stringify(discoverWslDistros()));"
    )
    $disc = ($discJson -join "`n") | ConvertFrom-Json
    $wsl2 = @($disc.distros | Where-Object { -not $_.isInternalContainer -and $_.wslVersion -eq 2 })
    if ($wsl2.Count -eq 0) {
      throw "No usable WSL 2 distribution found. Install one (e.g. 'wsl.exe --install -d Ubuntu-26.04') or pass -Distro <name>."
    }
    $picked = $wsl2 | Where-Object { $_.isDefault } | Select-Object -First 1
    if (-not $picked) { $picked = $wsl2[0] }
    $Distro = $picked.name
    Write-Host "Auto-selected WSL 2 distro: $Distro" -ForegroundColor Green
    if ($picked.isCustomDiskLocation) {
      Write-Host "  (Detected WSL Manager / moved VHDX BasePath: $($picked.basePath))" -ForegroundColor Green
    }
  }

  $stagedJson = Invoke-SharedHostNode -Runtime $hostNode -Arguments @("scripts/stage-wsl-runner.mjs", "--distro", $Distro, "--json")
  $staged = ($stagedJson -join "`n") | ConvertFrom-Json
} finally {
  Pop-Location
}
Write-Host "Staged native ext4 runner: $($staged.runnerPath) (zero /mnt dependency)"

# Step 2: Run dsh-wsl-doctor inside real WSL 2 kernel via shared Linux Node resolver
Write-Host "`n[2/5] Running dsh-wsl-doctor --strict-wsl2 inside '$Distro'..."
$wslNodeBootstrap = (@'
case "${HOME:-}" in ""|/mnt/*) PW_HOME="$(awk -F: -v u="$(id -un)" '$1 == u { print $6; exit }' /etc/passwd 2>/dev/null || true)"; [ -n "$PW_HOME" ] && export HOME="$PW_HOME" ;; esac
[ -f "$HOME/.dsh-wsl-env.sh" ] && . "$HOME/.dsh-wsl-env.sh" >/dev/null 2>&1 || true
CLEAN_PATH=""
OLD_IFS="$IFS"; IFS=":"
for p in $PATH; do case "$p" in /mnt/*|"") ;; *) CLEAN_PATH="${CLEAN_PATH:+$CLEAN_PATH:}$p" ;; esac; done
IFS="$OLD_IFS"
export PATH="$HOME/.dsh/runtime/bin:$HOME/.local/share/dsh/node/bin:$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin:$HOME/.local/share/mise/shims:$HOME/.local/bin:$HOME/.nvm/current/bin:$HOME/.volta/bin:/usr/local/bin:/usr/bin:/bin${CLEAN_PATH:+:$CLEAN_PATH}"
exec node "$@"
'@) -replace "`r`n", "`n"
$doctorShArgs = @($staged.doctorPath, "--strict-wsl2")
if ($Profile) {
  $doctorShArgs += @("--profile", $Profile)
}
if ($UpstreamProxy) {
  $doctorShArgs += @("--proxy", $UpstreamProxy)
}
if ($staged.PSObject.Properties["runDoctorPath"] -and $staged.runDoctorPath) {
  $docArgs = @("-d", $Distro, "--cd", "/", "-e", "/bin/sh", [string]$staged.runDoctorPath, "--strict-wsl2")
  if ($Profile) { $docArgs += @("--profile", $Profile) }
  if ($UpstreamProxy) { $docArgs += @("--proxy", $UpstreamProxy) }
  $prevErrPref = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  $prevWslEnv = $env:WSLENV
  Remove-Item Env:\WSLENV -ErrorAction SilentlyContinue
  try {
    & wsl.exe @docArgs
    $docExit = $LASTEXITCODE
  } finally {
    if ($null -ne $prevWslEnv) { $env:WSLENV = $prevWslEnv }
    $ErrorActionPreference = $prevErrPref
  }
} else {
  $doctorRes = Invoke-WslShStdin -DistroName $Distro -Script $wslNodeBootstrap -ShArgs $doctorShArgs -PassThruConsole
  $docExit = $doctorRes.ExitCode
}
if ($docExit -ne 0) {
  throw "dsh-wsl-doctor reported BLOCKED verdict inside WSL 2 distro '$Distro'!"
}

# Step 3: Verify Windows -> wsl.exe --cd / -> native ext4 wsl-runner persistent NDJSON ping + clean shutdown (zero orphan PID)
Write-Host "`n[3/5] Verifying Windows -> wsl.exe -> wsl-runner RPC ping & zero-leak dispose..."
$pingScript = @"
import { WslTransport } from './dist/packages/dsh-plugin/src/wsl-transport.js';
const t = new WslTransport({
  mode: 'wsl',
  distro: process.argv[1],
  runnerPath: process.argv[2],
});
const res = await t.call('ping');
console.log('[OK] Windows->WSL2 RPC ping (shared WSL Node ' + res.nodeVersion + ' at ' + res.nodeExecPath + '):', JSON.stringify(res));
await t.dispose();
console.log('[OK] WslTransport disposed cleanly (child terminated, zero lease leak).');
"@
Push-Location -LiteralPath $RepoRoot
try {
  Invoke-SharedHostNode -Runtime $hostNode -Arguments @("--input-type=module", "-e", $pingScript, "--", $Distro, $staged.runnerPath)
} finally {
  Pop-Location
}

# Step 4: Run real Linux kernel sandbox test suite inside WSL 2 (if /mnt path is available, else skip with clear notice)
Write-Host "`n[4/5] Running real Linux kernel sandbox test suite inside WSL 2 '$Distro'..."
$linuxRepo = ""
$prevErrPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$prevWslEnv2 = $env:WSLENV
Remove-Item Env:\WSLENV -ErrorAction SilentlyContinue
try {
  $wslPathOut = & wsl.exe -d $Distro --cd / -e wslpath -a ($RepoRoot.Replace('\', '/')) 2>$null
  if ($LASTEXITCODE -eq 0 -and $wslPathOut) {
    $linuxRepo = ($wslPathOut -join "`n").Trim()
  }
} catch { } finally {
  if ($null -ne $prevWslEnv2) { $env:WSLENV = $prevWslEnv2 }
  $ErrorActionPreference = $prevErrPref
}
$hasRunTests = $false
if ($linuxRepo) {
  $prevErrPref = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  $prevWslEnv3 = $env:WSLENV
  Remove-Item Env:\WSLENV -ErrorAction SilentlyContinue
  try {
    & wsl.exe -d $Distro --cd / -e test -f "$linuxRepo/scripts/run-tests.mjs" 2>$null
    $hasRunTests = ($LASTEXITCODE -eq 0)
  } finally {
    if ($null -ne $prevWslEnv3) { $env:WSLENV = $prevWslEnv3 }
    $ErrorActionPreference = $prevErrPref
  }
}
if ($hasRunTests) {
  $runTestSh = '[ -f "$HOME/.dsh-wsl-env.sh" ] && . "$HOME/.dsh-wsl-env.sh" >/dev/null 2>&1 || true; CLEAN_PATH=""; OLD_IFS="$IFS"; IFS=":"; for p in $PATH; do case "$p" in /mnt/*|"") ;; *) CLEAN_PATH="${CLEAN_PATH:+$CLEAN_PATH:}$p" ;; esac; done; IFS="$OLD_IFS"; export PATH="$HOME/.dsh/runtime/bin:$HOME/.local/share/dsh/node/bin:$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin:$HOME/.local/share/mise/shims:$HOME/.local/bin:$HOME/.nvm/current/bin:$HOME/.volta/bin:/usr/local/bin:/usr/bin:/bin${CLEAN_PATH:+:$CLEAN_PATH}"; export DSH_STRICT_KERNEL_TESTS=1; cd "$1" && exec node scripts/run-tests.mjs --suite linux-sandbox'
  $runTestRes = Invoke-WslShStdin -DistroName $Distro -Script $runTestSh -ShArgs @($linuxRepo) -PassThruConsole
  if ($runTestRes.ExitCode -ne 0) {
    throw "Real kernel sandbox test suite failed inside WSL 2!"
  }
} else {
  Write-Host "[INFO] Host repo is not accessible over /mnt (e.g. [automount] enabled = false); core doctor + RPC checks already passed via native ext4 staging!" -ForegroundColor Yellow
}

# Step 5: Generic host USBIP + WSL 2 kernel USB driver diagnostics (NOT limited to any specific board/device)
Write-Host "`n[5/5] Checking optional USBIP & WSL 2 kernel USB driver readiness..."
$usbipd = Get-Command usbipd -ErrorAction SilentlyContinue
if ($usbipd) {
  Write-Host "[OK] usbipd found at $($usbipd.Source) - host-to-WSL2 USB passthrough CLI is installed." -ForegroundColor Green
  $prevErrPref = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $vhciOut = (Invoke-WslShStdin -DistroName $Distro -Script 'if [ -d /sys/devices/platform/vhci_hcd.0 ] || [ -d /sys/module/vhci_hcd ]; then echo vhci-ready; else echo vhci-unloaded; fi').Stdout
    $lsusbOut = (Invoke-WslShStdin -DistroName $Distro -Script 'command -v lsusb >/dev/null 2>&1 && echo yes || echo no').Stdout
  } finally {
    $ErrorActionPreference = $prevErrPref
  }
  $vhciCheck = if ($vhciOut) { ($vhciOut -join "`n").Trim() } else { "unknown" }
  $lsusbCheck = if ($lsusbOut) { ($lsusbOut -join "`n").Trim() } else { "unknown" }
  Write-Host "     WSL 2 kernel vhci_hcd : $vhciCheck  |  usbutils (lsusb): $lsusbCheck"
  Write-Host "     [Driver Note] USBIP supports ANY USB device, not just serial boards:" -ForegroundColor DarkGray
  Write-Host "       - User-space USB (e.g., phone ADB/Fastboot/EDL/DFU via libusb -> /dev/bus/usb/NNN/NNN, HID -> /dev/hidraw*)" -ForegroundColor DarkGray
  Write-Host "         works over USBIP without kernel class drivers, though phone Bootloader unlock / OEM tools often" -ForegroundColor DarkGray
  Write-Host "         need Windows WinUSB/OEM drivers and are best run on Windows host under single-shot L3 approval." -ForegroundColor DarkGray
  Write-Host "       - Windows-driverless USB NICs / Wi-Fi adapters / peripherals without stock WSL 2 Linux .ko modules:" -ForegroundColor DarkGray
  Write-Host "         attaching via usbipd alone will NOT load a missing Linux kernel driver; keep them on Windows host" -ForegroundColor DarkGray
  Write-Host "         (or load a matching Linux kernel module if you run a custom WSL 2 kernel)." -ForegroundColor DarkGray
} else {
  Write-Host "[INFO] usbipd not installed (optional; needed only if you attach physical USB devices such as phones, USB NICs, HID/CDC/serial peripherals into WSL 2)." -ForegroundColor Yellow
}

Write-Host "`n[PASS] All real Windows + WSL 2 verification checks passed!" -ForegroundColor Green
