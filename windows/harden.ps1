#Requires -Version 5.1
<#
  harden.ps1 - the "harden" step of auto-ntu-login on Windows. Needs admin rights.
  ".\ntu-vpn.cmd harden" (and ".\ntu-vpn.cmd setup") start it through one UAC prompt. The elevated
  side first copies this script and helper\ntu_vpn_helper.cs into the admin-only folder
  C:\Program Files\auto-ntu-login.stage\ and checks them against the SHA-256 that ntu_vpn.py computed
  just before the prompt, then runs that copy with -RepoDir set to the stage folder. So nothing a
  non-admin process swaps while the prompt is open gets run or compiled. It still trusts the
  repository as it was when you started harden: run it only from a copy you trust.

  It does what "ntu-vpn.sh harden" does with sudo on macOS:
    1. copies the files of the official OpenConnect build (openconnect.exe, its DLLs, wintun.dll,
       vpnc-script-win.js) to C:\Program Files\auto-ntu-login\openconnect\ (admin-only, so nothing
       running as you can swap a binary or DLL that later runs elevated), checks every copy against
       the SHA-256 pinned below, and checks that the copy really starts
    2. compiles helper\ntu_vpn_helper.cs there with the .NET Framework's own csc.exe
    3. writes helper.ini: your SID, the SHA-256 pin of openconnect.exe, the portal, the allowed
       gateway hosts
    4. checks that no non-admin account can write anywhere in that folder
    5. registers \auto-ntu-login\Connect and \auto-ntu-login\Disconnect: scheduled tasks that run the
       helper as SYSTEM with fixed arguments, and lets your account start them. Starting them later
       needs no admin prompt. Then test-starts Connect once.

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
# The only gateway hosts the helper will connect to (NTU's gateway is the portal host itself).
$AllowedHosts = @('vpngate-student.ntu.edu.sg')
$Adapter = 'ntu-vpn'
$Layout = '2'   # helper.ini layout; ntu_vpn.py asks for harden again when an install has another
# The official OpenConnect 9.21 Windows build (installer from the MinGW64/GnuTLS job of the v9.21
# GitLab CI artifacts), as it installs to C:\Program Files\OpenConnect. Only these files are copied,
# and every copy must match. Moving to another OpenConnect version means replacing this list
# (windows\DEVELOPING.md says how).
$OpenConnectVersion = '9.21'
$OpenConnectFiles = [ordered]@{
    'iconv.dll' = '3ffa5bc870ddf20abb6fbf6e933f93f42ef30ebc075b1264cd3e01609c831b43'
    'libgcc_s_seh-1.dll' = 'bf204c248ccea9a2ad76d55fc6277b9145fa67cfa0a85e480b8762a3ccf8462e'
    'libgmp-10.dll' = '024193fcb2c773cacbfc93cbfefbdc6b0754643c2af452e5d4c885c1659a148f'
    'libgnutls-30.dll' = '3499422bda726d2d145c7b6bde2445f61291376f0a3b33b4a8936805f220b002'
    'libhogweed-6.dll' = '4a169d2c8c77074a510e1d30d67e232128fa35ca023537db9d48643cd47198ac'
    'libintl-8.dll' = '24b3bf5b2cad29ec390f17277d48e7aa900b84eb903ef9e7a8a204b769256ff6'
    'liblz4.dll' = 'ebabc13985c97860fdc62844e1044e4f4ddc960b474903992c9c54332660b2b5'
    'libnettle-8.dll' = 'f3c613c0c6d464b6889a32ad9b8dbc1c52050a356b84ee6a8ae47f794c72aa68'
    'libopenconnect-5.dll' = '370496877241a35f6883c316203ca8e1f0d02e31994d6315aef8138317e5d6c1'
    'libstoken-1.dll' = '5396e30a262eaa7cc069bcd5cfd36e36d918a2518c65c8a332a9ccb3ac6ad9a3'
    'libtasn1-6.dll' = '1c00d590c8e43fcf7ea858ab404416072c46e3d4bf44fedc9154c84da4038556'
    'libwinpthread-1.dll' = '3e27a182fa8217353f4eec3d9170dfda46361a1c717a449274993934b87ae66c'
    'libxml2-2.dll' = '32f5d36ba7e44c51f6493a68d3638396568c47e26a308465e867bb41d0a6d848'
    'openconnect.exe' = 'cab1d965e403e0b435e90506d358b6345894da0360adcd7e846e27a41f870d96'
    'vpnc-script-win.js' = 'ad0664b41d3e44422f626e68dd5a7dee713823af069ffaf77a554b296aaa26d4'
    'wintun.dll' = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
    'zlib1.dll' = '699d6ac86e72f78070cf4323c13b152a59979512d1ad2acda8494c733e6b5963'
}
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

function Register-HelperTasks([string]$Helper, [string]$WorkDir) {
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Compatibility Win8
    # SYSTEM, not your account: an elevated process running as you gets your environment
    # (HKCU\Environment, e.g. COR_PROFILER) and your HKCU\Software\Classes, which any program running
    # as you can change without admin rights. The account name is localized, so look it up by SID.
    $system = (New-Object Security.Principal.SecurityIdentifier('S-1-5-18')).Translate([Security.Principal.NTAccount]).Value
    $principal = New-ScheduledTaskPrincipal -UserId $system -LogonType ServiceAccount -RunLevel Highest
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
        throw "openconnect.exe not found in '$OpenConnectDir'. Install OpenConnect $OpenConnectVersion for Windows first."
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
    New-Item -ItemType Directory -Path (Join-Path $new 'tmp') | Out-Null   # TEMP for openconnect + its script
    Write-Host "==> Copying OpenConnect $OpenConnectVersion from $OpenConnectDir and checking every file"
    foreach ($name in $OpenConnectFiles.Keys) {
        $from = Join-Path $OpenConnectDir $name
        if (-not (Test-Path -LiteralPath $from -PathType Leaf)) {
            throw "$name is missing from '$OpenConnectDir'. Install the official OpenConnect $OpenConnectVersion build (windows\README.md, step 2); nothing was installed."
        }
        $to = Join-Path (Join-Path $new 'openconnect') $name
        Copy-Item -LiteralPath $from -Destination $to
        $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $to).Hash.ToLowerInvariant()
        if ($got -ne $OpenConnectFiles[$name]) {
            throw "$name in '$OpenConnectDir' is not the official OpenConnect $OpenConnectVersion file (SHA-256 $got). Reinstall it from the link in windows\README.md, step 2; nothing was installed."
        }
    }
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
        "layout=$Layout",
        "user_sid=$UserSid",
        "openconnect_sha256=$hash",
        "portal=$Portal",
        "allowed_hosts=$($AllowedHosts -join ',')",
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

    # --- scheduled tasks, run as SYSTEM in session 0: no window ever appears, and nothing from your
    # environment or registry reaches the elevated helper.
    $helper = Join-Path $dest 'ntu-vpn-helper.exe'
    Register-HelperTasks $helper $dest
    if (-not (Test-HelperTask)) { throw 'The helper task did not start. See Task Scheduler > auto-ntu-login.' }
    Write-Host '==> Helper tasks registered (run as SYSTEM) and test-started'
    Write-Host 'Done.'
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
