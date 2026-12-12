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

$mt = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\mt.exe' |
    Sort-Object { [version]$_.Directory.Parent.Name } -Descending |
    Select-Object -First 1
if (!$mt) { throw 'Install the Windows SDK manifest tool (mt.exe).' }
$manifest = Join-Path $destination 'Trace.manifest'
& $mt.FullName -nologo "-inputresource:$($files[0].FullName);#1" "-out:$manifest"
if ($LASTEXITCODE -ne 0) { throw 'Cannot read Trace.exe application manifest.' }
$xml = [xml](Get-Content $manifest -Raw)
$uac = $xml.assembly.trustInfo.security.requestedPrivileges.requestedExecutionLevel
if ($uac.level -ne 'requireAdministrator' -or $uac.uiAccess -ne 'false') {
    throw 'Expected requireAdministrator with uiAccess disabled.'
}
Write-Output 'Administrator manifest verified.'
