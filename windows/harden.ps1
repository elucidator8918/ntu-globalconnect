#Requires -Version 5.1
<#
  harden.ps1 - the "harden" step of auto-ntu-login on Windows. Needs admin rights;
  ".\ntu-vpn.cmd harden" (and ".\ntu-vpn.cmd setup") start it through a UAC prompt. Re-run it after updating
  OpenConnect if you want the protected copy to use the new version.

  It does what "ntu-vpn.sh harden" does with sudo on macOS:
    1. copies the OpenConnect folder (openconnect.exe, its DLLs, wintun.dll, vpnc-script-win.js) to
       C:\Program Files\auto-ntu-login\openconnect\ (admin-only, so nothing running as you can swap a
       binary or DLL that later runs elevated) and checks that the copy really starts
    2. compiles helper\ntu_vpn_helper.cs there with the .NET Framework's own csc.exe
    3. writes helper.ini: your SID, the SHA-256 pin of openconnect.exe, the portal, allowed hosts
    4. checks that no non-admin account can write anywhere in that folder
    5. registers \auto-ntu-login\Connect and \auto-ntu-login\Disconnect: scheduled tasks that run the
       helper as you, with highest privileges and fixed arguments, and lets your account start them.
       Starting them later needs no admin prompt. Then test-starts Connect once.

  Keep this file pure ASCII: Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page.
#>
param(
    [Parameter(Mandatory = $true)][string]$UserSid,
    [Parameter(Mandatory = $true)][string]$RepoDir,
    [string]$OpenConnectDir = (Join-Path $env:ProgramFiles 'OpenConnect'),
    [string]$LogFile = '',
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$Portal = 'vpngate-student.ntu.edu.sg'
$HostSuffix = '.ntu.edu.sg'
$Adapter = 'ntu-vpn'
$TaskPath = '\auto-ntu-login\'
$PipeName = "auto-ntu-login-$UserSid"
$dest = $null
if ($LogFile) { try { Start-Transcript -Path $LogFile -Force | Out-Null } catch { } }

# Run a program and return its output lines. Windows PowerShell 5.1 turns stderr lines into errors,
# which would stop the script under ErrorActionPreference=Stop, so relax that just for this call.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { return @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" }) }
    finally { $ErrorActionPreference = $saved }
}

function Assert-AdminOnly([string]$Path) {
    # Nothing below $Path may be writable by anyone except SYSTEM, Administrators, TrustedInstaller.
    $trusted = @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    # WriteData, AppendData, WriteEA, DeleteChild, WriteAttributes, Delete, WRITE_DAC, WRITE_OWNER,
    # GENERIC_ALL, GENERIC_WRITE
    $mask = [uint32]0x500D0156
    $items = @(Get-Item -LiteralPath $Path) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)
    foreach ($item in $items) {
        foreach ($ace in (Get-Acl -LiteralPath $item.FullName).Access) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $rights = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$ace.FileSystemRights), 0)
            if (($rights -band $mask) -eq 0) { continue }
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { $sid = $ace.IdentityReference.Value }
            if ($sid -eq 'S-1-3-0') { continue }   # CREATOR OWNER: only for items admins create
            if ($trusted -notcontains $sid) {
                throw "Not admin-only: '$($ace.IdentityReference)' can write to $($item.FullName)"
            }
        }
    }
}

function Register-HelperTasks([string]$Helper, [string]$WorkDir, [string]$Account, [string]$LogonType) {
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Compatibility Win8
    $principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType $LogonType -RunLevel Highest
    foreach ($pair in @(@('Connect', 'connect'), @('Disconnect', 'disconnect'))) {
        $action = New-ScheduledTaskAction -Execute $Helper -Argument $pair[1] -WorkingDirectory $WorkDir
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $pair[0] -Action $action -Principal $principal `
            -Settings $settings -Description 'auto-ntu-login: managed by windows\harden.ps1' -Force | Out-Null
    }
    # Let your (non-elevated) account see and start exactly these two tasks.
    $sddl = "D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;$UserSid)"
    $svc = New-Object -ComObject 'Schedule.Service'
    $svc.Connect()
    $folder = $svc.GetFolder($TaskPath.TrimEnd('\'))
    try { $folder.SetSecurityDescriptor($sddl, 0) } catch { Write-Warning "Could not set the task folder's permissions: $_" }
    foreach ($n in 'Connect', 'Disconnect') { $folder.GetTask($n).SetSecurityDescriptor($sddl, 0) }
}

# Start the Connect task once and wait for the helper's pipe; then close it again (no request sent).
function Test-HelperTask {
    Start-ScheduledTask -TaskPath $TaskPath -TaskName 'Connect' | Out-Null
    $seen = $false
    for ($i = 0; $i -lt 60 -and -not $seen; $i++) {
        Start-Sleep -Milliseconds 250
        $seen = [System.IO.Directory]::GetFiles('\\.\pipe\') -contains "\\.\pipe\$PipeName"
    }
    if ($seen) {
        try {
            $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $PipeName, [System.IO.Pipes.PipeDirection]::InOut)
            $c.Connect(3000)
            $c.Dispose()
        }
        catch { }
    }
    Start-Sleep -Milliseconds 500
    Stop-ScheduledTask -TaskPath $TaskPath -TaskName 'Connect' -ErrorAction SilentlyContinue | Out-Null
    return $seen
}

$exitCode = 1
try {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'harden must run as administrator (".\ntu-vpn.cmd harden" asks Windows for that).'
    }
    if ($UserSid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') { throw "Unexpected user SID: $UserSid" }
    $account = (New-Object Security.Principal.SecurityIdentifier($UserSid)).Translate([Security.Principal.NTAccount]).Value
    Write-Host "==> Setting up for Windows account $account"

    # --- sources
    $ocSrc = Join-Path $OpenConnectDir 'openconnect.exe'
    if (-not (Test-Path -LiteralPath $ocSrc -PathType Leaf)) {
        throw "openconnect.exe not found in '$OpenConnectDir'. Install OpenConnect for Windows first."
    }
    foreach ($f in 'vpnc-script-win.js', 'wintun.dll') {
        if (-not (Test-Path -LiteralPath (Join-Path $OpenConnectDir $f))) { Write-Warning "$f is not next to openconnect.exe" }
    }
    $cs = Join-Path $RepoDir 'helper\ntu_vpn_helper.cs'
    if (-not (Test-Path -LiteralPath $cs -PathType Leaf)) { throw "Missing $cs" }
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
    if (-not (Test-Path -LiteralPath $csc)) { throw 'csc.exe from .NET Framework 4 was not found.' }

    $pf = $env:ProgramW6432
    if (-not $pf) { $pf = $env:ProgramFiles }
    $dest = Join-Path $pf 'auto-ntu-login'
    $new = "$dest.new"
    $old = "$dest.old"

    # --- refuse while our openconnect runs (its files would be in use)
    $running = @(Get-Process -Name openconnect -ErrorAction SilentlyContinue | Where-Object {
            try { $_.Path -like "$dest\*" } catch { $false } })
    if ($running.Count -gt 0) { throw 'The VPN is connected. Run ".\ntu-vpn.cmd off" first, then harden again.' }

    # --- build the new folder (inherits Program Files' ACL: Users may read and run, not write)
    if (Test-Path -LiteralPath $new) { Remove-Item -LiteralPath $new -Recurse -Force }
    New-Item -ItemType Directory -Path $new | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $new 'openconnect') | Out-Null
    Write-Host "==> Copying $OpenConnectDir (openconnect.exe and every DLL it loads)"
    Copy-Item -Path (Join-Path $OpenConnectDir '*') -Destination (Join-Path $new 'openconnect') -Recurse -Force
    Get-ChildItem -LiteralPath (Join-Path $new 'openconnect') -Filter 'uninst*.exe' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Copy-Item -LiteralPath $cs -Destination (Join-Path $new 'ntu_vpn_helper.cs')

    Write-Host '==> Compiling the helper with the .NET Framework compiler'
    $helperNew = Join-Path $new 'ntu-vpn-helper.exe'
    $cscOut = Invoke-Native $csc @('/nologo', '/target:winexe', '/optimize+', '/r:System.Core.dll',
        "/out:$helperNew", (Join-Path $new 'ntu_vpn_helper.cs'))
    if ($LASTEXITCODE -ne 0) { $cscOut | ForEach-Object { Write-Host $_ }; throw 'Compiling the helper failed.' }

    $ocNew = Join-Path $new 'openconnect\openconnect.exe'
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ocNew).Hash.ToLowerInvariant()
    Set-Content -LiteralPath (Join-Path $new 'helper.ini') -Encoding ASCII -Value @(
        '# Written by windows\harden.ps1. Re-run ".\ntu-vpn.cmd harden" instead of editing.',
        "user_sid=$UserSid",
        "openconnect_sha256=$hash",
        "portal=$Portal",
        "host_suffix=$HostSuffix",
        "adapter=$Adapter")
    Write-Host "    openconnect.exe sha256: $hash"

    # --- the copy must really run from its new place (on macOS, copying only the binary did not)
    $ver = (Invoke-Native $ocNew @('--version')) -join "`n"
    if ($ver -notmatch 'OpenConnect version') { throw "The copied openconnect.exe does not start; nothing changed.`n$ver" }
    Write-Host ('    ' + (($ver -split "`n")[0]).Trim())
    $st = Start-Process -FilePath $helperNew -ArgumentList 'selftest' -Wait -PassThru
    if ($st.ExitCode -ne 0) { throw "Helper self-test failed (exit $($st.ExitCode)); nothing changed." }

    # --- swap into place
    foreach ($t in 'Connect', 'Disconnect') {
        Stop-ScheduledTask -TaskPath $TaskPath -TaskName $t -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
    if (Test-Path -LiteralPath $dest) { Rename-Item -LiteralPath $dest -NewName (Split-Path $old -Leaf) }
    Rename-Item -LiteralPath $new -NewName (Split-Path $dest -Leaf)
    if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force -ErrorAction SilentlyContinue }
    Assert-AdminOnly $dest
    Write-Host "==> Installed $dest (admin-only)"

    # --- scheduled tasks. S4U ("run whether you are logged on or not", no stored password) keeps the
    # helper in session 0, so no window ever appears. Some accounts can't use S4U; then use an
    # interactive task (also windowless: the helper is a GUI-subsystem program).
    $helper = Join-Path $dest 'ntu-vpn-helper.exe'
    $ok = $false
    foreach ($logon in 'S4U', 'Interactive') {
        try { Register-HelperTasks $helper $dest $account $logon }
        catch { Write-Warning "Registering $logon tasks failed: $($_.Exception.Message)"; continue }
        if (Test-HelperTask) { $ok = $true; Write-Host "==> Helper tasks registered ($logon) and test-started"; break }
        Write-Warning "The $logon task did not start the helper."
    }
    if (-not $ok) { throw 'Could not get the helper task to start. See Task Scheduler > auto-ntu-login.' }
    Write-Host 'Done. Re-run ".\ntu-vpn.cmd harden" after updating OpenConnect if you want the new version.'
    $exitCode = 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    if ($dest -and (Test-Path -LiteralPath "$dest.new")) {
        Remove-Item -LiteralPath "$dest.new" -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not $NoPause) { Read-Host 'Press Enter to close this window' | Out-Null }
}
finally {
    if ($LogFile) { try { Stop-Transcript | Out-Null } catch { } }
}
exit $exitCode
