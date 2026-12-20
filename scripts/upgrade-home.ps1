param(
  [string]$Kubeconfig = 'D:\apps\local.yaml',
  [switch]$BackupOnly,
  [switch]$Rollback,
  [switch]$Status
)
$ErrorActionPreference = 'Stop'
if (@($BackupOnly, $Rollback, $Status).Where({ $_ }).Count -gt 1) { throw 'Choose only one of -BackupOnly, -Rollback or -Status.' }
$deploymentAction = if ($BackupOnly) { 'backup' } elseif ($Rollback) { 'rollback' } elseif ($Status) { 'status' } else { 'upgrade' }
$deploymentScript = Join-Path $PSScriptRoot 'deploy-home.mjs'
# Windows PowerShell 5 treats redirected native stderr (including normal Docker
# build progress) as ErrorRecords. Judge the native process by its exit code.
$deploymentErrorPreference = $ErrorActionPreference
try {
  $ErrorActionPreference = 'Continue'
  & node $deploymentScript $deploymentAction --kubeconfig $Kubeconfig
  $deploymentExitCode = $LASTEXITCODE
} finally { $ErrorActionPreference = $deploymentErrorPreference }
if ($deploymentExitCode -ne 0) { throw "Kubernetes $deploymentAction failed (exit $deploymentExitCode). Read the status above; persistent data was not deleted." }
