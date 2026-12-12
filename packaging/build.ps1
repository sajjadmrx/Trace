# Run in PowerShell 7 from a Windows x64 checkout.
#Requires -Version 7.3
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location (Join-Path $PSScriptRoot '..')
$version = (Get-Content Cargo.toml | Select-String '^version = "(\d+\.\d+\.\d+)"$').Matches.Groups[1].Value
if (!$version) { throw 'Expected a numeric MSI version in Cargo.toml' }
cargo build --locked --release
New-Item -ItemType Directory -Force dist | Out-Null
Copy-Item target/release/trace-desk.exe dist/Trace.exe -Force
if (!(Test-Path target/wix/wix.exe)) {
    dotnet tool install wix --version 5.0.2 --tool-path target/wix
}
if (!(Test-Path .wix/extensions/WixToolset.UI.wixext/5.0.2)) {
    & ./target/wix/wix.exe extension add WixToolset.UI.wixext/5.0.2
}
& ./target/wix/wix.exe build packaging/Trace.wxs -ext WixToolset.UI.wixext/5.0.2 -arch x64 -d "Version=$version" -pdbtype none -o dist/Trace.msi
$hashes = foreach ($file in 'Trace.exe','Trace.msi') {
    $sha = (Get-FileHash "dist/$file" -Algorithm SHA256).Hash.ToLowerInvariant()
    "$sha  $file"
}
$hashes | Set-Content dist/SHA256SUMS.txt -Encoding ascii
if ($env:GITHUB_OUTPUT) { "version=$version" | Add-Content $env:GITHUB_OUTPUT }
