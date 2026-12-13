param(
    [Parameter(Mandatory=$true)][string]$SetupPath,
    [Parameter(Mandatory=$true)][string]$FixtureDirectory,
    [Parameter(Mandatory=$true)][string]$OwnerPinPath,
    [Parameter(Mandatory=$true)][string]$WorkDirectory,
    [Parameter(Mandatory=$true)][string]$ImagePath
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$assembly = [Reflection.Assembly]::LoadFrom($SetupPath)
$setup = $assembly.GetType('Setup', $true)
$window = $assembly.GetType('Setup+Window', $true)
$setup.GetField('home', 'Static,NonPublic').SetValue($null,$WorkDirectory)
$setup.GetField('customHome','Static,NonPublic').SetValue($null,$true)
$form = [Activator]::CreateInstance($window,$true)
$statusBox = $window.GetField('status','Instance,NonPublic').GetValue($form)
$zipName = [IO.Path]::GetFileName($SetupPath) -replace '-windows-x64-setup\.exe$', '-chrome-offline.zip'
$operations = [string[]]@('prepare-plugin', (Join-Path $FixtureDirectory 'release-manifest.json'),
    (Join-Path $FixtureDirectory $zipName), ([IO.File]::ReadAllText($OwnerPinPath).Trim()))
try {
    $form.Show()
    # Exercise the same action called after the native ZIP picker returns.
    $window.GetMethod('ActionRun',[Reflection.BindingFlags]'Instance,NonPublic').Invoke($form,(,$operations)) | Out-Null
    $deadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        [Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 70
        if ([DateTime]::UtcNow -gt $deadline) {throw 'Timed out waiting for the installed entry'}
    } while (-not $form.Controls[1].Enabled -or -not (Test-Path (Join-Path $WorkDirectory 'last-operation.json')))
    [Windows.Forms.Application]::DoEvents()
    $bitmap = New-Object Drawing.Bitmap($form.Width,$form.Height)
    try {
        $form.DrawToBitmap($bitmap,$form.ClientRectangle)
        $bitmap.Save($ImagePath,[Drawing.Imaging.ImageFormat]::Png)
    } finally {$bitmap.Dispose()}
    [IO.File]::WriteAllText([IO.Path]::ChangeExtension($ImagePath,'txt'),$statusBox.Text)
} finally {$form.Close();$form.Dispose()}
