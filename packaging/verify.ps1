$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$destination = Join-Path $PWD "target\verify-$([guid]::NewGuid())"
$argsList = '/a "{0}\dist\Trace.msi" /qn TARGETDIR="{1}" /L*v "{0}\target\verify.log"' -f $PWD, $destination
$process = Start-Process msiexec.exe -ArgumentList $argsList -WindowStyle Hidden -PassThru -Wait
if ($process.ExitCode -ne 0) { throw "MSI extraction failed ($($process.ExitCode)). See target\verify.log" }
$files = @(Get-ChildItem $destination -Recurse -Filter Trace.exe)
if ($files.Count -ne 1 -or (Get-FileHash $files[0].FullName).Hash -ne (Get-FileHash dist/Trace.exe).Hash) {
    throw 'The installed executable does not match the portable executable'
}
Write-Output 'MSI payload verified.'
