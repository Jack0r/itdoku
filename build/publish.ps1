#Requires -Version 5.1
<#
.SYNOPSIS
  Baut das portable Paket (self-contained, Ordner statt Single-File) und schreibt Prüfsummen.
.DESCRIPTION
  Single-File wird bewusst nicht verwendet: Es entpackt native Bibliotheken nach %TEMP%
  (Spuren im Profil des Kundenrechners) und verträgt sich schlecht mit dem PowerShell-SDK.
#>
param(
    [string]$Output = (Join-Path $PSScriptRoot '..\publish\ITDoku'),
    [string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')

if (Test-Path $Output) { Remove-Item $Output -Recurse -Force }

$common = @('-c', $Configuration, '-r', 'win-x64', '--self-contained', 'true',
            '-p:PublishSingleFile=false', '-p:PublishReadyToRun=false', '-o', $Output)
dotnet publish (Join-Path $root 'src\ItDoku.App\ItDoku.App.csproj') @common
if ($LASTEXITCODE) { throw "Publish App fehlgeschlagen" }
dotnet publish (Join-Path $root 'src\ItDoku.Cli\ItDoku.Cli.csproj') @common
if ($LASTEXITCODE) { throw "Publish CLI fehlgeschlagen" }

# Prüfsummen aller ausgelieferten Dateien, damit Kunden das Paket verifizieren können.
$files = Get-ChildItem $Output -Recurse -File | Sort-Object FullName
$lines = foreach ($f in $files) {
    $rel = $f.FullName.Substring((Resolve-Path $Output).Path.Length + 1)
    '{0}  {1}' -f (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $rel
}
Set-Content -Path (Join-Path $Output 'SHA256SUMS.txt') -Value $lines -Encoding UTF8
"Paket: $Output ({0:N0} MB, {1} Dateien)" -f (($files | Measure-Object Length -Sum).Sum / 1MB), $files.Count
