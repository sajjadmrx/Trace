# Only run in an ephemeral Windows job.
$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'This test requires a disposable GitHub-hosted runner.' }
Set-Location (Join-Path $PSScriptRoot '..')
$exe = Join-Path $env:ProgramFiles 'Trace\Trace.exe'
$link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Trace.lnk'
if ((Test-Path $exe) -or (Test-Path $link)) { throw 'Trace is already installed.' }

function Invoke-TraceMsi([string]$operation) {
    $log = Join-Path $PWD "target\msi-$operation.log"
    $arguments = '/{0} "{1}\dist\Trace.msi" /qn /norestart /L*v "{2}"' -f $operation, $PWD, $log
    $result = Start-Process msiexec.exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -Wait
    if ($result.ExitCode -ne 0) {
        Select-String -Path $log -Pattern 'Return value 3' -Context 12,2
        throw "MSI /$operation returned $($result.ExitCode)"
    }
}

Invoke-TraceMsi i
try {
    if (!(Test-Path $link)) { throw 'Missing Start menu shortcut.' }
    if ((Get-FileHash $exe).Hash -ne (Get-FileHash dist/Trace.exe).Hash) {
        throw 'Unexpected installed executable.'
    }
    Write-Output 'Installed Trace in Program Files and verified its Start menu shortcut.'
} finally {
    Invoke-TraceMsi x
}
if ((Test-Path $exe) -or (Test-Path $link)) { throw 'Uninstall left an executable or shortcut behind.' }
Write-Output 'Uninstall verified.'
