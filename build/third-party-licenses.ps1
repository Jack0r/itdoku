#Requires -Version 5.1
<#
.SYNOPSIS
  Writes THIRD-PARTY-LICENSES.txt for a package: every component with version, copyright and license, then the license texts.
.DESCRIPTION
  Used by publish.ps1 -Release. The components come from the .deps.json files of the package, the details from the local
  NuGet folder. A component with an unknown license stops the build.
#>
param([Parameter(Mandatory)][string]$Package)
$ErrorActionPreference = 'Stop'
$nuget = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path $env:USERPROFILE '.nuget\packages' }

# Licenses that allow passing on and whose text is below; everything else has to be looked at first.
$known = 'MIT', 'BSD-2-Clause'
# In the list of the package, but their files are not in it (see publish.ps1).
$left = '^(Microsoft\.Management\.Infrastructure\.Runtime\.Win|runtime\.(native|win-).*sni)$'

$names = @{}
foreach ($deps in Get-ChildItem $Package -Filter '*.deps.json') {
    foreach ($p in (Get-Content $deps.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).libraries.PSObject.Properties) {
        $name, $version = $p.Name -split '/'
        if ($name -like 'ItDoku*' -or $name -match $left) { continue }
        $names[($name -replace '^runtimepack\.', '') + '/' + $version] = $true
    }
}
if ($names.Count -lt 20) { throw "Only $($names.Count) components found" }

$list = New-Object Collections.Generic.List[string]
$texts = [ordered]@{}
foreach ($id in $names.Keys | Sort-Object) {
    $folder = Join-Path $nuget $id.ToLowerInvariant().Replace('/', '\')
    $spec = Get-ChildItem $folder -Filter '*.nuspec' | Select-Object -First 1
    $meta = ([xml](Get-Content $spec.FullName -Raw -Encoding UTF8)).package.metadata
    $license = if ($meta.license.type -eq 'expression') { $meta.license.'#text' } else { "file $($meta.license.'#text')" }
    if ($license -notin $known) { throw "$id has the license '$license': check it and add it here" }
    $owner = if ($meta.copyright) { $meta.copyright } else { "(c) $($meta.authors)" }
    $list.Add("$($id.Replace('/', ' '))  |  $license  |  $owner")
    foreach ($f in Get-ChildItem $folder -File | Where-Object { $_.Name -match '^(LICENSE|THIRD-?PARTY-?NOTICES?)(\.(txt|md))?$' }) {
        $text = (Get-Content $f.FullName -Raw -Encoding UTF8).Trim()
        if (-not $texts.Contains($text)) { $texts[$text] = New-Object Collections.Generic.List[string] }
        $texts[$text].Add("$($id.Replace('/', ' ')): $($f.Name)")
    }
}

$mitText = @'
Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation
files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy,
modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE
WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
'@
$bsdText = @'
Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following
conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
   disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING,
BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
'@
$line = '=' * 100
$out = @('Components in this package', '', 'ITDoku itself is under the GNU General Public License, see LICENSE.txt and NOTICE.md.',
    'Some native files of the .NET Desktop Runtime for Windows come under the .NET Library License, see',
    'https://github.com/dotnet/core/blob/main/license-information-windows.md', '') + $list +
    @('', $line, 'MIT License', $line, $mitText, '', $line, 'BSD 2-Clause License', $line, $bsdText)
foreach ($t in $texts.Keys) { $out += @('', $line) + $texts[$t] + @($line, $t) }
Set-Content (Join-Path $Package 'THIRD-PARTY-LICENSES.txt') -Value $out -Encoding UTF8
"Licenses: $($list.Count) components, $($texts.Count) further texts"
