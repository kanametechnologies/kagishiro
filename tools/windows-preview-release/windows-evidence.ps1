param([Parameter(Mandatory)][string]$ReleaseDirectory,
      [Parameter(Mandatory)][string]$EvidenceFile)
$ErrorActionPreference = 'Stop'
$artifact = Get-Item -LiteralPath (Join-Path $ReleaseDirectory 'Kagishiro-0.1.0-preview.3-windows-x64-setup.exe')
$signature = Get-AuthenticodeSignature -FilePath $artifact.FullName
$shellApi = New-Object -ComObject Shell.Application
$shellFile = $shellApi.NameSpace($artifact.DirectoryName).ParseName($artifact.Name)
$hostPython = (Get-Command python.exe).Source | Split-Path
$runtime = @()
foreach ($file in (Get-ChildItem -Path $hostPython,(Join-Path $hostPython 'DLLs') -File)) {
    if ($file.Extension -notin @('.pyd','.dll','.exe')) { continue }
    $runtime += [ordered]@{name=$file.Name; productVersion=$file.VersionInfo.ProductVersion; company=$file.VersionInfo.CompanyName;
                          sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
}
$evidence = [ordered]@{
    os=[Environment]::OSVersion.Version.ToString()
    setup=$artifact.Name
    sha256=(Get-FileHash -LiteralPath $artifact.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    authenticode=$signature.Status.ToString()
    signer=$(if ($signature.SignerCertificate) {$signature.SignerCertificate.Subject} else {$null})
    shellCompany=$shellFile.ExtendedProperty('System.Company')
    shellDescription=$shellFile.ExtendedProperty('System.FileDescription')
    hasZoneIdentifier=[bool](Get-Item -LiteralPath $artifact.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue)
    source='local build'
    downloadedFileWarning='Not observed; local file has no web download attribution.'
    prerequisite='.NET Framework 4.8 and Explorer; independent verifier supplied via trusted medium'
    dotNetRelease=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release
    hostPythonComparison=$runtime
}
[IO.File]::WriteAllText([IO.Path]::GetFullPath($EvidenceFile), ($evidence | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
