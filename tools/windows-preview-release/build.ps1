param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$out = [IO.Directory]::CreateDirectory($OutputDirectory).FullName
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$refs = @('/r:System.Web.Extensions.dll','/r:System.IO.Compression.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll')
& $compiler /nologo /utf8output /codepage:65001 /platform:x64 /optimize+ /target:winexe @refs "/out:$out\Kagishiro-Verify.exe" "$PSScriptRoot\ReleaseGate.cs" "$PSScriptRoot\Verifier.cs"
if ($LASTEXITCODE) { throw 'Windows preview verifier compilation failed' }
