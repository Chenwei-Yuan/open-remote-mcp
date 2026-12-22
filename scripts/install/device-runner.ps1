#requires -Version 5.1
# Open Remote MCP - device runner (runs as the restricted local account via the scheduled task).
# Responsibilities:
#   - Start the device agent (device-agent\agent.mjs) with only the configured read/write roots.
#   - Restart the agent if it exits unexpectedly (with a 5 s pause).
#   - Watch state\STOP: kill the agent and exit when an emergency stop is requested.
# Installed layout: <InstallDir>\app\runner\device-runner.ps1
# The account never needs admin rights; this script does not modify accounts or ACLs.
param([string]$Action = 'Run')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$RunnerDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AppDir = Split-Path -Parent $RunnerDir
$Base = Split-Path -Parent $AppDir
$StateDir = Join-Path $Base 'state'
$LogDir = Join-Path $Base 'logs'
$CfgPath = Join-Path $StateDir 'runner.config.json'
if (-not (Test-Path -LiteralPath $CfgPath)) { exit 3 }
$Cfg = [IO.File]::ReadAllText($CfgPath) | ConvertFrom-Json
$Account = [string]$Cfg.account
$DeviceId = [string]$Cfg.device_id
$RelayUrl = [string]$Cfg.relay_url
$ProxyUrl = ''
if ($Cfg.PSObject.Properties.Name -contains 'proxy') { $ProxyUrl = [string]$Cfg.proxy }
$NodeExe = Join-Path $AppDir 'node.exe'
$DeviceDir = Join-Path $AppDir 'device-agent'
$AgentJs = Join-Path $DeviceDir 'agent.mjs'
$IdentityJs = Join-Path $DeviceDir 'identity.mjs'
$Cipher = Join-Path $Base 'keys\device-identity.dpapi.json'
$Pending = Join-Path $StateDir 'pending-receipt.json'
$AuditFile = [string]$Cfg.audit_file
$HistoryDir = [string]$Cfg.history_dir
$StopFile = Join-Path $StateDir 'STOP'
$StatusFile = Join-Path $StateDir 'runner.status.json'
$RunnerLog = Join-Path $LogDir 'runner.log'
$AgentLog = Join-Path $LogDir 'device_agent.log'
$TmpDir = Join-Path $StateDir 'tmp'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function CfgValue([string]$name, [string]$default) {
  if ($Cfg.PSObject.Properties.Name -contains $name) { return [string]$Cfg.$name }
  return $default
}

function Log-Event([string]$step, $data) {
  try {
    if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Force -Path $LogDir | Out-Null }
    $obj = [ordered]@{ at_utc = [DateTime]::UtcNow.ToString('o'); step = $step; pid = $PID }
    if ($null -ne $data) { foreach ($k in $data.Keys) { $obj[$k] = $data[$k] } }
    [IO.File]::AppendAllText($RunnerLog, (($obj | ConvertTo-Json -Depth 6 -Compress) + "`n"), $utf8NoBom)
    if ((Get-Item -LiteralPath $RunnerLog).Length -gt 5MB) { Move-Item -LiteralPath $RunnerLog -Destination ($RunnerLog + '.1') -Force }
  } catch {}
  try {
    if ((Test-Path -LiteralPath $AgentLog) -and ((Get-Item -LiteralPath $AgentLog).Length -gt 10MB)) {
      Move-Item -LiteralPath $AgentLog -Destination ($AgentLog + '.1') -Force
    }
  } catch {}
}

function Save-Status([string]$state, [hashtable]$extra) {
  try {
    if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Force -Path $StateDir | Out-Null }
    $o = [ordered]@{ state = $state; at_utc = [DateTime]::UtcNow.ToString('o'); runner_pid = $PID; device_id = $DeviceId; account = $Account }
    if ($extra) { foreach ($k in $extra.Keys) { $o[$k] = $extra[$k] } }
    [IO.File]::WriteAllText($StatusFile, (($o | ConvertTo-Json -Depth 6) + "`n"), $utf8NoBom)
  } catch {}
}

function New-ProcessInfo([string]$Arguments, [string]$WorkingDirectory, [hashtable]$ExtraEnv) {
  if (-not (Test-Path -LiteralPath $TmpDir)) { New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $NodeExe
  $psi.Arguments = $Arguments
  $psi.WorkingDirectory = $WorkingDirectory
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardInput = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
  $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
  $psi.EnvironmentVariables['PATH'] = 'C:\Windows\System32;C:\Windows;C:\Windows\System32\WindowsPowerShell\v1.0'
  $psi.EnvironmentVariables['TEMP'] = $TmpDir
  $psi.EnvironmentVariables['TMP'] = $TmpDir
  if ($ProxyUrl -and $ProxyUrl.Trim().Length -gt 0) {
    $psi.EnvironmentVariables['NODE_USE_ENV_PROXY'] = '1'
    $psi.EnvironmentVariables['HTTPS_PROXY'] = $ProxyUrl
    $psi.EnvironmentVariables['HTTP_PROXY'] = $ProxyUrl
    $psi.EnvironmentVariables['ALL_PROXY'] = $ProxyUrl
    $psi.EnvironmentVariables['NO_PROXY'] = 'localhost,127.0.0.1,::1'
  }
  if ($ExtraEnv) { foreach ($k in $ExtraEnv.Keys) { $psi.EnvironmentVariables[$k] = [string]$ExtraEnv[$k] } }
  if ($psi.EnvironmentVariables.ContainsKey('NODE_OPTIONS')) { $psi.EnvironmentVariables.Remove('NODE_OPTIONS') }
  return $psi
}

function Invoke-AgentOnce([string]$Arguments, [int]$TimeoutMs = 60000) {
  $psi = New-ProcessInfo $Arguments $DeviceDir @{}
  $p = New-Object System.Diagnostics.Process
  $p.StartInfo = $psi
  if (-not $p.Start()) { throw 'process_start_failed' }
  $p.StandardInput.Close()
  $outTask = $p.StandardOutput.ReadToEndAsync(); $errTask = $p.StandardError.ReadToEndAsync()
  if (-not $p.WaitForExit($TimeoutMs)) { try { & taskkill.exe /PID $p.Id /T /F | Out-Null } catch {}; throw 'process_timeout' }
  try { $p.WaitForExit() } catch {}
  $stdout = ''; $stderr = ''
  try { $stdout = $outTask.GetAwaiter().GetResult() } catch {}
  try { $stderr = $errTask.GetAwaiter().GetResult() } catch {}
  $code = $null; try { $code = $p.ExitCode } catch {}; try { $p.Dispose() } catch {}
  return @{ exit_code = $code; stdout = $stdout; stderr = $stderr }
}

Log-Event 'runner_start' @{ action = $Action; relay_url = $RelayUrl; device_id = $DeviceId; stop_file_present = (Test-Path -LiteralPath $StopFile); user = ($env:USERDOMAIN + '\' + $env:USERNAME) }
if ($Action -ne 'Run') { Log-Event 'runner_bad_action' @{ action = $Action }; exit 2 }
if (Test-Path -LiteralPath $StopFile) {
  Save-Status 'stopped_stop_file' @{ reason = 'STOP file present at runner start' }
  Log-Event 'runner_exit_stop_file_at_start' @{}
  exit 0
}

$exitCode = 1
try {
  $verified = Invoke-AgentOnce ('"' + $IdentityJs + '" public --file "' + $Cipher + '"') 90000
  if ($verified.exit_code -ne 0) {
    $detail = ('device_identity_unavailable: exit=' + [string]$verified.exit_code + ' stderr=' + (($verified.stderr | Out-String).Trim()) + ' stdout=' + (($verified.stdout | Out-String).Trim()))
    throw $detail.Substring(0, [Math]::Min(400, $detail.Length))
  }
  $vj = $verified.stdout.Trim() | ConvertFrom-Json
  if (-not $vj.ok -or $vj.device_id -ne $DeviceId -or $vj.public_key_hex -notmatch '^[a-f0-9]{88}$') { throw 'device_identity_mismatch' }
  Log-Event 'device_identity_loaded' @{ device_id = $vj.device_id; key_version = $vj.key_version }

  $agentEnv = @{
    S3_RELAY_URL = $RelayUrl
    S3_DEVICE_ID = $DeviceId
    S3_PRIVATE_KEY_FILE = $Cipher
    S3_KEY_VERSION = (CfgValue 'key_version' '1')
    S3_WINDOW_DEADLINE_MS = '0'
    S3_PENDING_RECEIPT_FILE = $Pending
    S4_FILE_OPS_ENABLED = 'yes'
    S4_READ_ROOTS = [string]$Cfg.read_roots
    S4_WRITE_ROOTS = [string]$Cfg.write_roots
    S4_MAX_READ_BYTES = (CfgValue 'max_read_bytes' '16384')
    S4_MAX_WRITE_BYTES = (CfgValue 'max_write_bytes' '16384')
    S4_MAX_SEARCH_RESULTS = (CfgValue 'max_search_results' '50')
    S4_MAX_SCAN_BYTES = (CfgValue 'max_scan_bytes' '1048576')
    S4_AUDIT_FILE = $AuditFile
    S4_HISTORY_DIR = $HistoryDir
    S4_PROTECTED_DIRS = [string]$Cfg.protected_dirs
  }
  $restarts = 0
  Save-Status 'starting' @{ restarts = 0 }
  while ($true) {
    if (Test-Path -LiteralPath $StopFile) { break }
    $psi = New-ProcessInfo ('"' + $AgentJs + '"') $DeviceDir $agentEnv
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    if (-not $p.Start()) { throw 'agent_start_failed' }
    $p.StandardInput.Close()
    # Continuously drain stdout/stderr so a long-running child can never block on a full pipe.
    $outTask = $p.StandardOutput.ReadLineAsync()
    $errTask = $p.StandardError.ReadLineAsync()
    Save-Status 'running' @{ agent_pid = $p.Id; agent_started_at_utc = [DateTime]::UtcNow.ToString('o'); restarts = $restarts }
    Log-Event 'agent_started' @{ agent_pid = $p.Id; restarts = $restarts; user = ($env:USERDOMAIN + '\' + $env:USERNAME) }
    $stopReason = ''
    while (-not $p.HasExited) {
      while ($outTask.IsCompleted) {
        $line = $outTask.Result
        if ($null -eq $line) { break }
        try { [IO.File]::AppendAllText($AgentLog, $line + "`n", $utf8NoBom) } catch {}
        $outTask = $p.StandardOutput.ReadLineAsync()
      }
      while ($errTask.IsCompleted) {
        $line = $errTask.Result
        if ($null -eq $line) { break }
        try { [IO.File]::AppendAllText($AgentLog, '[stderr] ' + $line + "`n", $utf8NoBom) } catch {}
        $errTask = $p.StandardError.ReadLineAsync()
      }
      if (Test-Path -LiteralPath $StopFile) { $stopReason = 'stop_file'; break }
      Start-Sleep -Milliseconds 300
    }
    if ($stopReason -eq 'stop_file') {
      try { & taskkill.exe /PID $p.Id /T /F | Out-Null } catch {}
      try { $p.WaitForExit(5000) | Out-Null } catch {}
      Log-Event 'agent_killed_by_stop_file' @{ agent_pid = $p.Id }
    }
    try { $p.WaitForExit(5000) | Out-Null } catch {}
    try { if ($outTask.IsCompleted -and $null -ne $outTask.Result) { [IO.File]::AppendAllText($AgentLog, $outTask.Result + "`n", $utf8NoBom) } } catch {}
    try { if ($errTask.IsCompleted -and $null -ne $errTask.Result) { [IO.File]::AppendAllText($AgentLog, '[stderr] ' + $errTask.Result + "`n", $utf8NoBom) } } catch {}
    $codeNow = $null
    try { $codeNow = $p.ExitCode } catch {}
    try { $p.Dispose() } catch {}
    Log-Event 'agent_exited' @{ agent_pid = $p.Id; exit_code = $codeNow; stop_reason = $stopReason; at_utc = [DateTime]::UtcNow.ToString('o') }
    if ($stopReason -eq 'stop_file' -or (Test-Path -LiteralPath $StopFile)) { break }
    $restarts += 1
    Save-Status 'restarting' @{ restarts = $restarts; last_exit_code = $codeNow; last_exit_at_utc = [DateTime]::UtcNow.ToString('o') }
    Log-Event 'agent_restarting' @{ restarts = $restarts; delay_ms = 5000; reason = 'agent_exited_unexpectedly' }
    $deadline = (Get-Date).AddMilliseconds(5000)
    $sawStop = $false
    while ((Get-Date) -lt $deadline) {
      if (Test-Path -LiteralPath $StopFile) { $sawStop = $true; break }
      Start-Sleep -Milliseconds 400
    }
    if ($sawStop) { break }
  }
  Save-Status 'stopped' @{ reason = 'STOP_FILE'; stopped_at_utc = [DateTime]::UtcNow.ToString('o'); restarts = $restarts }
  Log-Event 'runner_stopped_by_stop_file' @{ restarts = $restarts }
  $exitCode = 0
} catch {
  Save-Status 'error' @{ error = $_.Exception.Message }
  Log-Event 'runner_error' @{ message = $_.Exception.Message }
  $exitCode = 1
}
exit $exitCode