<#
start_soffice.ps1 -- persistent headless LibreOffice service over a UNO named pipe.

Starts (or reuses) a dedicated headless soffice bound to the service profile inside
the S: volume, accepting UNO connections on the named pipe `cipherbox-service`.
Unlike loopback TCP, a Windows named pipe is scoped by the OS to the creating user
(NT DACL), which is exactly the per-user isolation this service wants.

The CipherBoxDataSpace engine (src/cipherbox.py) is deployed into the service
profile's user Scripts/python together with its UNO service registration
(user/cipherbox-registration/components.rdb + unorc, handed to the office with
-env:PKG_SharedUnoFile -- a bare module copy does not register the service), and
TMP/TEMP are pointed at the in-volume service temp dir so the engine's component
log lands on the volume.

Idempotent by design:
  * profile/tmp dirs are created only if missing; the engine is copied only when
    the deployed file differs from src
  * if the pipe already resolves AND the cipherbox engine is registered in that
    instance, prints "already listening" and exits 0
  * if the pipe resolves but the engine is missing, that instance is replaced:
    it cannot store a single encrypted file (live 2026-11-27 -- an instance
    launched before the engine was registered looked healthy and every
    encrypted store failed with impl_store Io/Write/16)
  * if a soffice with our service profile exists but the pipe is not ready yet,
    waits for it (up to -ExistingWaitTimeoutSec) and never starts a second one

Usage:
  powershell -NoProfile -ExecutionPolicy Bypass -File start_soffice.ps1
#>

param(
    [string]$Soffice = "C:\Program Files\LibreOffice\program\soffice.exe",
    [string]$BundledPython = "C:\Program Files\LibreOffice\program\python.exe",
    [string]$Volume = "S:\",
    [int]$LaunchReadinessTimeoutSec = 60,
    [int]$ExistingWaitTimeoutSec = 120
)

$ErrorActionPreference = "Stop"

$PipeName = "cipherbox-service"
$UnoUrl = "uno:pipe,name=$PipeName;urp;StarOffice.ComponentContext"

$vol = $Volume.TrimEnd("\")
$ProfileDir = "$vol\.cipherbox-profile\service"
$TmpDir = "$vol\.cipherbox-tmp\service"
$ProfileUrl = "file:///$vol/.cipherbox-profile/service"
$EngineSrc = Join-Path $PSScriptRoot "src\cipherbox.py"
$CryptoSrc = Join-Path $PSScriptRoot "src\cipherbox_crypto.py"
$EngineDir = Join-Path $ProfileDir "user\Scripts\python"

# -- prerequisites ----------------------------------------------------------

if (-not (Test-Path -LiteralPath "$vol\")) {
    Write-Output "ERROR: volume $vol is not mounted; mount it before starting the service."
    exit 1
}
foreach ($p in @($Soffice, $BundledPython, $EngineSrc, $CryptoSrc)) {
    if (-not (Test-Path -LiteralPath $p)) {
        Write-Output "ERROR: required path not found: $p"
        exit 1
    }
}

# -- idempotent dirs + engine/registration deployment -------------------------
#
# Registration = components.rdb (maps the service name to the Python loader and
# the module URL, vnd.openoffice.pymodule:<profile>/user/Scripts/python/cipherbox)
# plus an unorc pointing UNO_SERVICES at it.  A bare module copy does NOT
# register the service -- the RDB + unorc are required.
#
# Both files live in user/cipherbox-registration, OUTSIDE the extension
# manager's directories, and the launch below hands the unorc to the service
# manager via -env:PKG_SharedUnoFile (LibreOffice's own bootstrap override for
# the name louno.ini uses to locate the shared registry's unorc).
# NOT under extensions/shared/... (the layout until 2026-11-27): LibreOffice
# 26.8 deletes everything there that its extension database does not know
# about while booting, so the hand-written unorc/rdb were wiped before the
# service manager read them and the engine was never registered.
# agent/engine_deploy.py keeps the controlled profile on the same recipe.

$RegistrationDir = Join-Path $ProfileDir "user\cipherbox-registration"
$RegistrationUnorcUrl = "$ProfileUrl/user/cipherbox-registration/unorc"
New-Item -ItemType Directory -Force -Path $ProfileDir, $TmpDir, $EngineDir, $RegistrationDir | Out-Null

# The engine module imports its sibling cipherbox_crypto (todo-10 extraction):
# BOTH files must sit side by side in the profile or the python component
# fails to instantiate (createInstance returns None, encrypted stores abort).
foreach ($pair in @(
        @{ Src = $EngineSrc; Dst = (Join-Path $EngineDir "cipherbox.py") },
        @{ Src = $CryptoSrc; Dst = (Join-Path $EngineDir "cipherbox_crypto.py") }
    )) {
    if ((Test-Path -LiteralPath $pair.Dst) -and
        ((Get-FileHash -LiteralPath $pair.Src).Hash -eq (Get-FileHash -LiteralPath $pair.Dst).Hash)) {
        Write-Output "engine deployment unchanged: $($pair.Dst)"
    }
    else {
        Copy-Item -LiteralPath $pair.Src -Destination $pair.Dst -Force
        Write-Output "engine deployed: $($pair.Src) -> $($pair.Dst)"
    }
}

$ModuleUrl = "$ProfileUrl/user/Scripts/python/cipherbox"
$RdbContent = @"
<?xml version="1.0"?>
<components xmlns="http://openoffice.org/2010/uno-components">
    <component loader="com.sun.star.loader.Python" uri="vnd.openoffice.pymodule:$ModuleUrl">
        <implementation name="com.cipherbox.CipherBoxDataSpace">
            <service name="com.sun.star.comp.oox.crypto.CipherBoxDataSpace"/>
        </implementation>
    </component>
</components>
"@
$UnorcContent = @'
ORIGIN=$ORIGIN
UNO_SERVICES=?$ORIGIN/components.rdb
'@

function Set-ContentIfChanged {
    param([string]$Path, [string]$Value)
    $current = $null
    if (Test-Path -LiteralPath $Path) {
        $current = ((Get-Content -LiteralPath $Path -Raw) -replace "`r`n", "`n").TrimEnd("`n")
    }
    $desired = ($Value -replace "`r`n", "`n").TrimEnd("`n")
    if ($current -eq $desired) {
        Write-Output "registration unchanged: $Path"
    }
    else {
        Set-Content -LiteralPath $Path -Value $Value -Encoding Ascii
        Write-Output "registration written: $Path"
    }
}

Set-ContentIfChanged -Path (Join-Path $RegistrationDir "components.rdb") -Value $RdbContent
Set-ContentIfChanged -Path (Join-Path $RegistrationDir "unorc") -Value $UnorcContent

# -- watchdogged pipe probe (bundled python) ---------------------------------

$ProbeFile = Join-Path ([IO.Path]::GetTempPath()) "cipherbox-$PipeName-probe.py"
$ProbeCode = @"
import sys
import uno
url = "uno:pipe,name=$PipeName;urp;StarOffice.ComponentContext"
local = uno.getComponentContext()
resolver = local.ServiceManager.createInstanceWithContext(
    "com.sun.star.bridge.UnoUrlResolver", local)
try:
    resolver.resolve(url)
    print("RESOLVE: OK " + url)
except Exception as exc:
    print("RESOLVE: FAIL %s: %s" % (type(exc).__name__, exc))
    sys.exit(1)
"@
Set-Content -LiteralPath $ProbeFile -Value $ProbeCode -Encoding Ascii

function Invoke-PipeProbe {
    param([int]$CapSec = 10)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $BundledPython
    $psi.Arguments = '"' + $ProbeFile + '"'
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        if (-not $p.WaitForExit($CapSec * 1000)) {
            $p.Kill()
            $p.WaitForExit(5000) | Out-Null
            Write-Output "WARNING: probe watchdog: resolve probe killed after $CapSec s (hung bridge call)"
            return $false
        }
        return ($p.ExitCode -eq 0)
    }
    finally {
        $p.Dispose()
    }
}

# Same watchdog pattern as the pipe probe, but asks the RUNNING instance for the
# cipherbox engine: a service that answers the pipe without it looks healthy yet
# cannot store a single encrypted file (impl_store Io/Write/16 on every save).
$EngineProbeFile = Join-Path ([IO.Path]::GetTempPath()) "cipherbox-$PipeName-engine-probe.py"
$EngineProbeCode = @"
import sys
import uno
url = "uno:pipe,name=$PipeName;urp;StarOffice.ComponentContext"
local = uno.getComponentContext()
resolver = local.ServiceManager.createInstanceWithContext(
    "com.sun.star.bridge.UnoUrlResolver", local)
try:
    ctx = resolver.resolve(url)
except Exception as exc:
    print("ENGINE: unreachable %s: %s" % (type(exc).__name__, exc))
    sys.exit(2)
obj = ctx.ServiceManager.createInstanceWithContext(
    "com.sun.star.comp.oox.crypto.CipherBoxDataSpace", ctx)
print("ENGINE: " + ("registered" if obj is not None else "missing"))
sys.exit(0 if obj is not None else 1)
"@
Set-Content -LiteralPath $EngineProbeFile -Value $EngineProbeCode -Encoding Ascii

function Get-EngineState {
    # "registered" | "missing" | a description of why it could not be told
    param([int]$CapSec = 30)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $BundledPython
    $psi.Arguments = '"' + $EngineProbeFile + '"'
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        if (-not $p.WaitForExit($CapSec * 1000)) {
            $p.Kill()
            $p.WaitForExit(5000) | Out-Null
            return "engine probe timed out after $CapSec s"
        }
        $out = $p.StandardOutput.ReadToEnd()
        if ($p.ExitCode -eq 0 -and $out -match "ENGINE: registered") { return "registered" }
        if ($p.ExitCode -eq 1 -and $out -match "ENGINE: missing") { return "missing" }
        $err = $p.StandardError.ReadToEnd()
        $detail = "engine probe exit $($p.ExitCode): $out $err"
        return $detail.Trim()
    }
    finally {
        $p.Dispose()
    }
}

function Get-ServiceSoffice {
    Get-CimInstance Win32_Process -Filter "Name='soffice.exe' OR Name='soffice.bin'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match "cipherbox-profile[\\/]service" }
}

# -- already listening? ------------------------------------------------------

if (Invoke-PipeProbe -CapSec 10) {
    $engine = Get-EngineState -CapSec 30
    if ($engine -eq "registered") {
        Write-Output "already listening: $UnoUrl resolves (probe ok); cipherbox engine registered"
        exit 0
    }
    if ($engine -ne "missing") {
        Write-Output "ERROR: service answers on the pipe but the cipherbox engine could not be verified ($engine)."
        Write-Output "  The running instance was left alone. Rerun once it is idle."
        exit 1
    }
    # Reachable but engine-less: every encrypted store would fail. Replace it.
    $stale = @(Get-ServiceSoffice)
    $staleIds = ($stale | ForEach-Object { $_.ProcessId }) -join ", "
    Write-Output "service is listening but has no cipherbox engine; replacing it (PID $staleIds) with a registered launch"
    foreach ($p in $stale) {
        Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    }
    $gone = (Get-Date).AddSeconds(30)
    while (@(Get-ServiceSoffice).Count -gt 0 -and (Get-Date) -lt $gone) {
        Start-Sleep -Milliseconds 500
    }
    if (@(Get-ServiceSoffice).Count -gt 0) {
        Write-Output "ERROR: the engine-less service soffice did not exit within 30 s; nothing was launched."
        exit 1
    }
}

# -- launch (or wait for an existing instance) -------------------------------

$existing = @(Get-ServiceSoffice)
if ($existing.Count -gt 0) {
    $pids = ($existing | ForEach-Object { $_.ProcessId }) -join ", "
    Write-Output "service soffice already running (PID $pids) but pipe not ready; waiting up to $ExistingWaitTimeoutSec s without starting a second instance"
    $BudgetSec = $ExistingWaitTimeoutSec
}
else {
    $env:TMP = $TmpDir
    $env:TEMP = $TmpDir
    $proc = Start-Process -FilePath $Soffice -WindowStyle Hidden -PassThru -ArgumentList @(
        "--headless",
        "--norestore",
        "-env:UserInstallation=$ProfileUrl",
        "-env:PKG_SharedUnoFile=$RegistrationUnorcUrl",
        "--accept=pipe,name=$PipeName;urp;"
    )
    Write-Output "service launched: launcher PID $($proc.Id), profile $ProfileUrl, pipe $PipeName, TMP=TEMP=$TmpDir"
    $BudgetSec = $LaunchReadinessTimeoutSec
}

# -- readiness poll (hard timeout) --------------------------------------------

$deadline = (Get-Date).AddSeconds($BudgetSec)
$ready = $false
while (-not $ready -and (Get-Date) -lt $deadline) {
    $remaining = [int](($deadline - (Get-Date)).TotalSeconds)
    $cap = [Math]::Min(10, [Math]::Max(1, $remaining))
    $ready = Invoke-PipeProbe -CapSec $cap
    if (-not $ready) {
        $sleep = [Math]::Min(2, [int](($deadline - (Get-Date)).TotalSeconds))
        if ($sleep -gt 0) { Start-Sleep -Seconds $sleep }
    }
}

if ($ready) {
    # The pipe resolving says nothing about the engine: refuse to report a
    # service that would fail every encrypted store.
    $engine = Get-EngineState -CapSec 30
    if ($engine -ne "registered") {
        Write-Output "ERROR: $UnoUrl resolves but the cipherbox engine is not usable ($engine)."
        Write-Output "  Every encrypted store would fail with impl_store Io/Write/16."
        exit 1
    }
    Write-Output "service ready: $UnoUrl resolves; cipherbox engine registered"
    exit 0
}

# -- loud failure + process existence diagnostics -----------------------------

Write-Output ""
Write-Output "ERROR: service pipe '$PipeName' did not become resolvable within $BudgetSec s."
Write-Output "Process existence diagnostics:"
$ours = @(Get-ServiceSoffice)
if ($ours.Count -eq 0) {
    Write-Output "  no soffice process with the service profile ($ProfileUrl) is running -- the launch may have failed or exited"
}
foreach ($p in $ours) {
    Write-Output "  PID $($p.ProcessId) $($p.Name): $($p.CommandLine)"
}
$all = @(Get-CimInstance Win32_Process -Filter "Name='soffice.exe' OR Name='soffice.bin'" -ErrorAction SilentlyContinue)
if ($all.Count -eq 0) {
    Write-Output "  no soffice.exe/soffice.bin process exists at all"
}
else {
    $allIds = ($all | ForEach-Object { $_.ProcessId }) -join ", "
    Write-Output "  all soffice processes: $allIds"
}
$pipes = [System.IO.Directory]::GetFiles("\\.\pipe\") | Where-Object { $_ -match $PipeName }
if ($pipes) {
    Write-Output "  pipe exists: $($pipes -join ', ') (created but bridge not accepting yet)"
}
else {
    Write-Output "  no pipe matching '$PipeName' exists"
}
exit 1
