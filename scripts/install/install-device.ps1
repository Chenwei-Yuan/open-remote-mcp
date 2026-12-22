#requires -Version 5.1
<#
.SYNOPSIS
  One-time administrator install of the Open Remote MCP Windows device side.
.DESCRIPTION
  Runs elevated (one UAC prompt). It:
    1. creates/uses a restricted (non-admin) local account for the device agent;
    2. copies the verified runtime (device-agent, relay protocol, file executor, runner) into
       <InstallDir>\app and locks directory ACLs (admins/system full control, agent read-only code,
       agent write only to state/logs/history/audit/state\tmp);
    3. generates a device Ed25519 identity encrypted with Windows DPAPI (CurrentUser = agent account)
       and prints the public key (keep it private; register it on the relay with relay-admin.mjs);
    4. writes <InstallDir>\state\runner.config.json (default read-only: WriteRoots empty => all writes refused);
    5. registers the scheduled task (AtStartup +30 s, runs as the restricted account, Limited);
    6. starts the runner and waits for state "running".
  User data directories are NOT modified: ACLs on ReadRoots / WriteRoots are left untouched.
  Re-running the installer rotates the service account password and therefore regenerates the device
  identity (DPAPI cipher becomes unreadable). Re-register the new device public key on the relay.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install\install-device.ps1 `
    -RelayUrl https://open-remote-mcp-relay.example.workers.dev -DeviceId win-demo-01 `
    -ReadRoots "C:\OpenRemoteMCPSandbox" -WriteRoots ""
#>
[CmdletBinding()]
param(
  [string]$SourceDir = '',
  [string]$InstallDir = 'C:\ProgramData\OpenRemoteMCP',
  [string]$RelayUrl = '',
  [string]$DeviceId = '',
  [string]$Account = 'OpenRemoteMCPAgent',
  [string]$ReadRoots = '',
  [string]$WriteRoots = '',
  [string]$Proxy = '',
  [string]$TaskName = 'OpenRemoteMCP-Runner',
  [string]$ProtectedDirs = '',
  [int]$MaxReadBytes = 16384,
  [int]$MaxWriteBytes = 16384,
  [int]$MaxSearchResults = 50,
  [int]$MaxScanBytes = 1048576,
  [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$result = [ordered]@{ started_at_utc = [DateTime]::UtcNow.ToString('o'); ok = $false; dry_run = [bool]$DryRun; steps = @() }
function Add-Step([string]$name, $data) {
  $o = [ordered]@{ at_utc = [DateTime]::UtcNow.ToString('o'); step = $name }
  if ($null -ne $data) { foreach ($k in $data.Keys) { $o[$k] = $data[$k] } }
  $script:result.steps += $o
}
function Finish([int]$code) {
  $script:result.finished_at_utc = [DateTime]::UtcNow.ToString('o')
  Write-Output ($script:result | ConvertTo-Json -Depth 8 -Compress)
  exit $code
}
function Assert-DrivePath([string]$value, [string]$label) {
  if ([string]::IsNullOrWhiteSpace($value)) { throw ($label + '_EMPTY') }
  $p = $value.Trim()
  if ($p -notmatch '^[A-Za-z]:\\') { throw ($label + '_MUST_BE_ABSOLUTE_WINDOWS_DRIVE_PATH: ' + $p) }
  if ($p -match '^[A-Za-z]:\\?$') { throw ($label + '_MUST_NOT_BE_A_DRIVE_ROOT: ' + $p) }
  $full = [IO.Path]::GetFullPath($p).TrimEnd('\')
  $lower = $full.ToLowerInvariant()
  if ($lower -eq 'c:\windows' -or $lower.StartsWith('c:\windows\')) { throw ($label + '_MUST_NOT_TARGET_WINDOWS_DIR: ' + $full) }
  if ($lower -match '^c:\\program files') { throw ($label + '_MUST_NOT_TARGET_PROGRAM_FILES: ' + $full) }
  return $full
}

try {
  # ---------- 0) preflight & input validation ----------
  if ([string]::IsNullOrWhiteSpace($SourceDir)) { $SourceDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
  $SourceDir = [IO.Path]::GetFullPath($SourceDir).TrimEnd('\')
  foreach ($need in @('src\device-agent\agent.mjs','src\device-agent\identity.mjs','src\device-agent\dpapi.ps1','src\relay\protocol.mjs','src\relay\s4_task_schema.mjs','src\file-executor\s4_executor.mjs','src\file-executor\s4_history_cli.mjs','scripts\install\device-runner.ps1','scripts\uninstall\emergency-stop.ps1','scripts\uninstall\resume.ps1','scripts\uninstall\uninstall-device.ps1')) {
    if (-not (Test-Path -LiteralPath (Join-Path $SourceDir $need))) { throw ('source_missing: ' + $need + ' (run from a full copy of the open-remote-mcp repository)') }
  }
  if ([string]::IsNullOrWhiteSpace($RelayUrl)) { throw 'RELAY_URL_REQUIRED' }
  $RelayUrl = $RelayUrl.Trim().TrimEnd('/')
  if ($RelayUrl -notmatch '^https://[A-Za-z0-9.-]+(:\d+)?$') { throw 'RELAY_URL_MUST_BE_A_BARE_HTTPS_ORIGIN' }
  if ($DeviceId -notmatch '^[a-z0-9][a-z0-9-]{2,39}$') { throw 'DEVICE_ID_INVALID (expected ^[a-z0-9][a-z0-9-]{2,39}$, e.g. win-demo-01)' }
  if ($Account -notmatch '^[A-Za-z][A-Za-z0-9_.-]{0,19}$') { throw 'ACCOUNT_NAME_INVALID' }
  if ($TaskName -notmatch '^[A-Za-z0-9][A-Za-z0-9_-]{2,60}$') { throw 'TASK_NAME_INVALID' }
  $InstallDir = [IO.Path]::GetFullPath($InstallDir).TrimEnd('\')
  if ($InstallDir -notmatch '^[A-Za-z]:\\') { throw 'INSTALL_DIR_MUST_BE_ABSOLUTE' }
  if ($InstallDir -match '^[A-Za-z]:\\?$') { throw 'INSTALL_DIR_MUST_NOT_BE_A_DRIVE_ROOT' }
  if ($Proxy -and $Proxy -notmatch '^https?://') { throw 'PROXY_MUST_BE_http(s)://host:port' }

  $readList = @($ReadRoots -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { Assert-DrivePath $_ 'READ_ROOT' })
  $writeList = @($WriteRoots -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { Assert-DrivePath $_ 'WRITE_ROOT' })
  if ($readList.Count -eq 0) { throw 'READ_ROOTS_REQUIRED (at least one explicitly chosen folder)' }
  foreach ($r in @($readList + $writeList)) {
    if (-not (Test-Path -LiteralPath $r -PathType Container)) { throw ('AUTHORIZED_ROOT_NOT_FOUND: ' + $r) }
    if ($r.ToLowerInvariant() -eq $InstallDir.ToLowerInvariant() -or $r.ToLowerInvariant().StartsWith($InstallDir.ToLowerInvariant() + '\')) { throw ('AUTHORIZED_ROOT_INSIDE_INSTALL_DIR: ' + $r) }
  }
  if ($writeList.Count -gt 0) {
    $notRead = @($writeList | Where-Object { $readList -notcontains $_ })
    if ($notRead.Count -gt 0) { Add-Step 'notice_write_roots_not_in_read_roots' @{ write_only = ($notRead -join ';') } }
  }
  if ($readList.Count -eq 0 -and $writeList.Count -eq 0) { throw 'NO_ROOTS' }

  $ident = [Security.Principal.WindowsIdentity]::GetCurrent()
  $isAdmin = ([Security.Principal.WindowsPrincipal]::new($ident)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $isAdmin -and -not $DryRun) { throw 'ADMIN_REQUIRED (run PowerShell as Administrator; or add -DryRun to only validate inputs)' }

  $nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
  if (-not $nodeCmd) { throw 'NODE_NOT_FOUND (install Node.js 20+ and make sure node.exe is on PATH)' }
  $nodeSrc = $nodeCmd.Source
  $nodeVer = (& $nodeSrc --version | Out-String).Trim()
  if ($nodeVer -notmatch '^v(\d+)\.') { throw ('NODE_VERSION_UNREADABLE: ' + $nodeVer) }
  if ([int]$Matches[1] -lt 20) { throw ('NODE_TOO_OLD: ' + $nodeVer + ' (Node.js 20+ required)') }

  $plan = [ordered]@{
    source_dir = $SourceDir; install_dir = $InstallDir; relay_url = $RelayUrl; device_id = $DeviceId; account = $Account
    read_roots = ($readList -join ';'); write_roots = ($writeList -join ';'); proxy = $Proxy; task_name = $TaskName
    node = $nodeSrc; node_version = $nodeVer; mode = $(if ($writeList.Count -gt 0) { 'read-write' } else { 'read-only' })
  }
  Add-Step 'preflight' $plan
  if ($DryRun) {
    $result.ok = $true; $result.dry_run = $true; $result.plan = $plan
    Finish 0
  }

  # ---------- 1) directories ----------
  $AppDir = Join-Path $InstallDir 'app'
  $KeysDir = Join-Path $InstallDir 'keys'
  $StateDir = Join-Path $InstallDir 'state'
  $LogDir = Join-Path $InstallDir 'logs'
  $HistoryDir = Join-Path $InstallDir 'history'
  $AuditDir = Join-Path $InstallDir 'audit'
  $TmpDir = Join-Path $StateDir 'tmp'
  $DevDir = Join-Path $AppDir 'device-agent'
  $RelayDir = Join-Path $AppDir 'relay'
  $ExecDir = Join-Path $AppDir 'file-executor'
  $RunnerDir = Join-Path $AppDir 'runner'
  foreach ($d in @($InstallDir, $AppDir, $KeysDir, $StateDir, $LogDir, $HistoryDir, $AuditDir, $TmpDir, $DevDir, $RelayDir, $ExecDir, $RunnerDir)) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
  }

  # ---------- 2) copy verified code (read-only source; never modified) ----------
  function Copy-Repo([string]$rel, [string]$dstDir) {
    Copy-Item -LiteralPath (Join-Path $SourceDir $rel) -Destination (Join-Path $dstDir (Split-Path -Leaf $rel)) -Force
  }
  Copy-Repo 'src\device-agent\agent.mjs' $DevDir
  Copy-Repo 'src\device-agent\identity.mjs' $DevDir
  Copy-Repo 'src\device-agent\dpapi.ps1' $DevDir
  Copy-Repo 'src\relay\protocol.mjs' $RelayDir
  Copy-Repo 'src\relay\s4_task_schema.mjs' $RelayDir
  Copy-Repo 'src\file-executor\s4_executor.mjs' $ExecDir
  Copy-Repo 'src\file-executor\s4_history_cli.mjs' $ExecDir
  Copy-Repo 'scripts\install\device-runner.ps1' $RunnerDir
  Copy-Repo 'scripts\uninstall\emergency-stop.ps1' $RunnerDir
  Copy-Repo 'scripts\uninstall\resume.ps1' $RunnerDir
  Copy-Repo 'scripts\uninstall\uninstall-device.ps1' $RunnerDir
  Copy-Item -LiteralPath $nodeSrc -Destination (Join-Path $AppDir 'node.exe') -Force

  # ---------- 3) least-privilege ACLs for the install directory only ----------
  $admins = '*S-1-5-32-544'; $system = '*S-1-5-18'
  $operatorSid = '*' + $ident.User.Value
  $userObj = Get-LocalUser -Name $Account -ErrorAction SilentlyContinue
  $createdAccount = $false
  $plainPw = ''
  if (-not $userObj) {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $bytes = New-Object byte[] 24; $rng.GetBytes($bytes); $rng.Dispose()
    $plainPw = 'Orm1!' + [Convert]::ToBase64String($bytes).Replace('+','A').Replace('/','B').Replace('=','C') + 'aA1!'
    $secPw = ConvertTo-SecureString $plainPw -AsPlainText -Force
    New-LocalUser -Name $Account -Password $secPw -FullName 'Open Remote MCP device agent' -Description 'Restricted local account for the Open Remote MCP device agent' -AccountNeverExpires -PasswordNeverExpires | Out-Null
    $createdAccount = $true
    $userObj = Get-LocalUser -Name $Account -ErrorAction Stop
  } else {
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $bytes = New-Object byte[] 24; $rng.GetBytes($bytes); $rng.Dispose()
    $plainPw = 'Orm1!' + [Convert]::ToBase64String($bytes).Replace('+','A').Replace('/','B').Replace('=','C') + 'aA1!'
    $secPw = ConvertTo-SecureString $plainPw -AsPlainText -Force
    Set-LocalUser -Name $Account -Password $secPw -PasswordNeverExpires $true
  }
  Enable-LocalUser -Name $Account
  $sid = $userObj.SID.Value
  $adminMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Where-Object { $_.SID.Value -eq $sid })
  if ($adminMembers.Count -ne 0) { throw 'RESTRICTED_ACCOUNT_IS_ADMIN (choose a non-administrator account name, e.g. OpenRemoteMCPAgent)' }
  $agentSid = '*' + $sid
  Add-Step 'account_ready' @{ account = $Account; created = $createdAccount; is_admin = $false }

  & icacls.exe $InstallDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(RX)" "${operatorSid}:(OI)(CI)(RX)" | Out-Null
  & icacls.exe $AppDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(RX)" "${operatorSid}:(OI)(CI)(RX)" | Out-Null
  & icacls.exe $KeysDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(R)" "${operatorSid}:(OI)(CI)(RX)" | Out-Null
  & icacls.exe $StateDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(M)" "${operatorSid}:(OI)(CI)(M)" | Out-Null
  & icacls.exe $LogDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(M)" "${operatorSid}:(OI)(CI)(RX)" | Out-Null
  & icacls.exe $HistoryDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(M)" "${operatorSid}:(OI)(CI)(RX)" | Out-Null
  & icacls.exe $AuditDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(M)" "${operatorSid}:(OI)(CI)(RX)" | Out-Null
  & icacls.exe $TmpDir /inheritance:r /grant:r "${admins}:(OI)(CI)F" "${system}:(OI)(CI)F" "${agentSid}:(OI)(CI)(M)" "${operatorSid}:(OI)(CI)F" | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'ICACLS_SETUP_FAILED' }
  Add-Step 'acl_applied' @{ install_dir = $InstallDir }

  # ---------- 4) restricted account: DPAPI device identity ----------
  $Cipher = Join-Path $KeysDir 'device-identity.dpapi.json'
  function Invoke-AsAccount([string]$Arguments) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $AppDir 'node.exe'; $psi.Arguments = $Arguments; $psi.WorkingDirectory = $DevDir
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.UserName = $Account; $psi.Domain = $env:COMPUTERNAME; $psi.Password = $secPw; $psi.LoadUserProfile = $true
    $psi.EnvironmentVariables['PATH'] = 'C:\Windows\System32;C:\Windows'
    $psi.EnvironmentVariables['TEMP'] = $TmpDir; $psi.EnvironmentVariables['TMP'] = $TmpDir
    $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
    if (-not $p.Start()) { throw 'PROCESS_START_FAILED' }
    $p.StandardInput.Close(); $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(60000)) { try { & taskkill.exe /PID $p.Id /T /F | Out-Null } catch {}; throw 'PROCESS_TIMEOUT' }
    try { $p.WaitForExit() } catch {}
    $so = $o.GetAwaiter().GetResult(); $se = $e.GetAwaiter().GetResult(); $c = $p.ExitCode; $p.Dispose()
    return @{ exit_code = $c; stdout = $so; stderr = $se }
  }
  $ver = Invoke-AsAccount '--version'
  if ($ver.exit_code -ne 0) { throw 'ACCOUNT_CANNOT_RUN_NODE' }
  $identityJs = Join-Path $DevDir 'identity.mjs'
  $pubHex = $null
  $identityReused = $false
  if (Test-Path -LiteralPath $Cipher) {
    $pub = Invoke-AsAccount ('"' + $identityJs + '" public --file "' + $Cipher + '"')
    if ($pub.exit_code -eq 0) {
      $pj = $pub.stdout.Trim() | ConvertFrom-Json
      if ($pj.device_id -ne $DeviceId) { throw ('EXISTING_IDENTITY_DEVICE_ID_MISMATCH: ' + [string]$pj.device_id) }
      if ($pj.public_key_hex -notmatch '^[a-f0-9]{88}$') { throw 'EXISTING_IDENTITY_BAD_PUBLIC_KEY' }
      $pubHex = [string]$pj.public_key_hex
      $identityReused = $true
      Add-Step 'device_identity_reused' @{ device_id = $DeviceId; public_key_hex = $pubHex }
    } else {
      Remove-Item -LiteralPath $Cipher -Force
      Add-Step 'device_identity_regenerating' @{ reason = 'existing_cipher_unreadable_after_credential_rotation' }
    }
  }
  if (-not $pubHex) {
    $genOut = Join-Path $TmpDir 'device-identity.dpapi.json'
    if (Test-Path -LiteralPath $genOut) { Remove-Item -LiteralPath $genOut -Force }
    $kg = Invoke-AsAccount ('"' + $identityJs + '" generate --device-id ' + $DeviceId + ' --out "' + $genOut + '"')
    if ($kg.exit_code -ne 0) { throw ('DEVICE_KEYGEN_FAILED: ' + (($kg.stderr | Out-String).Trim())) }
    $kj = $kg.stdout.Trim() | ConvertFrom-Json
    if (-not $kj.ok -or $kj.public_key_hex -notmatch '^[a-f0-9]{88}$') { throw 'DEVICE_KEYGEN_BAD_OUTPUT' }
    $raw = [IO.File]::ReadAllText($genOut)
    if ($raw.IndexOf('private_key_hex') -ge 0 -or $raw -notmatch 'S3-DPAPI-v1') { throw 'DEVICE_CIPHER_NOT_DPAPI_WRAPPED' }
    Move-Item -LiteralPath $genOut -Destination $Cipher -Force
    & icacls.exe $Cipher /inheritance:r /grant:r "${admins}:F" "${system}:F" "${agentSid}:R" "${operatorSid}:R" | Out-Null
    $pub = Invoke-AsAccount ('"' + $identityJs + '" public --file "' + $Cipher + '"')
    if ($pub.exit_code -ne 0) { throw ('DEVICE_IDENTITY_LOAD_FAILED: ' + (($pub.stderr | Out-String).Trim())) }
    $pj = $pub.stdout.Trim() | ConvertFrom-Json
    if ($pj.public_key_hex -ne $kj.public_key_hex) { throw 'DEVICE_IDENTITY_LOAD_MISMATCH' }
    $pubHex = [string]$kj.public_key_hex
    Add-Step 'device_identity_generated' @{ device_id = $DeviceId; public_key_hex = $pubHex; cipher_is_dpapi_wrapped = $true }
  }
  $pubFile = Join-Path $KeysDir 'device-public.json'
  [IO.File]::WriteAllText($pubFile, (([ordered]@{
    created_at_utc = [DateTime]::UtcNow.ToString('o'); device_id = $DeviceId; public_key_hex = $pubHex; key_type = 'ed25519'
    protection = 'Windows DPAPI CurrentUser (restricted agent account)'; public_key_only = $true
  } | ConvertTo-Json -Depth 5) + "`n"), $utf8NoBom)
  & icacls.exe $pubFile /inheritance:r /grant:r "${admins}:F" "${system}:F" "${agentSid}:R" "${operatorSid}:R" | Out-Null

  # ---------- 5) runner config (default read-only when WriteRoots is empty) ----------
  $protectedList = @($InstallDir, (Join-Path $SourceDir '.git'), $SourceDir, $KeysDir, $HistoryDir, $AuditDir, $StateDir)
  if ($ProtectedDirs) { foreach ($pd in ($ProtectedDirs -split ';')) { if ($pd.Trim()) { $protectedList += [IO.Path]::GetFullPath($pd.Trim()).TrimEnd('\') } } }
  $runnerCfg = [ordered]@{
    version = '1.0'
    account = $Account
    account_sid = $sid
    device_id = $DeviceId
    relay_url = $RelayUrl
    proxy = $Proxy
    key_version = '1'
    read_roots = ($readList -join ';')
    write_roots = ($writeList -join ';')
    max_read_bytes = [string]$MaxReadBytes
    max_write_bytes = [string]$MaxWriteBytes
    max_search_results = [string]$MaxSearchResults
    max_scan_bytes = [string]$MaxScanBytes
    audit_file = (Join-Path $AuditDir 's4_audit.jsonl')
    history_dir = $HistoryDir
    protected_dirs = ($protectedList -join ';')
  }
  $cfgPath = Join-Path $StateDir 'runner.config.json'
  [IO.File]::WriteAllText($cfgPath, (($runnerCfg | ConvertTo-Json -Depth 6) + "`n"), $utf8NoBom)
  Add-Step 'runner_config_written' @{ path = $cfgPath; mode = $(if ($writeList.Count -gt 0) { 'read-write' } else { 'read-only' }) }

  # ---------- 6) scheduled task (restricted account, Limited, AtStartup + 30 s) ----------
  $runnerPath = Join-Path $RunnerDir 'device-runner.ps1'
  $action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $runnerPath + '" -Action Run')
  $trigger = New-ScheduledTaskTrigger -AtStartup
  $trigger.Delay = 'PT30S'
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -User ($env:COMPUTERNAME + '\' + $Account) -Password $plainPw -RunLevel Limited -Description 'Open Remote MCP restricted-account device runner' | Out-Null
  $plainPw = ''
  $secPw = $null
  Add-Step 'scheduled_task_registered' @{ task = $TaskName; user = ($env:COMPUTERNAME + '\' + $Account); run_level = 'Limited'; trigger = 'AtStartup+30s'; runner = $runnerPath }

  # ---------- 7) start runner and wait for "running" ----------
  $stopFile = Join-Path $StateDir 'STOP'
  if (Test-Path -LiteralPath $stopFile) { Remove-Item -LiteralPath $stopFile -Force }
  Start-ScheduledTask -TaskName $TaskName
  $ready = $false; $statusText = ''
  for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    try { $statusText = [IO.File]::ReadAllText((Join-Path $StateDir 'runner.status.json')) } catch { $statusText = '' }
    if ($statusText -match '"state"\s*:\s*"running"') { $ready = $true; break }
  }
  $ul = @(Get-LocalUser -Name $Account -ErrorAction SilentlyContinue)
  $result.ok = $ready
  $result.install_dir = $InstallDir
  $result.device_id = $DeviceId
  $result.device_public_key_hex = $pubHex
  $result.device_public_file = $pubFile
  $result.identity_reused = $identityReused
  $result.requires_device_registration = -not $identityReused
  $result.account = $Account
  $result.account_enabled = [bool]($ul | Select-Object -First 1).Enabled
  $result.task_name = $TaskName
  $result.mode = $(if ($writeList.Count -gt 0) { 'read-write' } else { 'read-only' })
  $result.runner_status = $statusText.Trim()
  $result.runner_running = $ready
  Add-Step 'runner_started' @{ running_status_seen = $ready }
  $resultFile = Join-Path $LogDir 'install-result.json'
  try { [IO.File]::WriteAllText($resultFile, (($result | ConvertTo-Json -Depth 8) + "`n"), $utf8NoBom) } catch {}
  if ($ready) { Finish 0 } else { $result.error = 'RUNNER_NOT_RUNNING (check ' + (Join-Path $LogDir 'runner.log') + ' and ' + (Join-Path $LogDir 'device_agent.log') + ')'; Finish 1 }
} catch {
  $result.ok = $false
  $result.error = $_.Exception.Message
  try { Add-Step 'install_error' @{ message = $_.Exception.Message } } catch {}
  Finish 1
}