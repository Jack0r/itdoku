#Requires -Version 5.1
<#
.SYNOPSIS
  Creates the pictures of the README from invented data (docs\images).
.DESCRIPTION
  Writes the demo run (tests\ItDoku.Tests\DemoData.cs), lets itdoku-cli create the documents from it, and captures them: the HTML
  document in Edge without a window, Word and Excel as an exported page (no window, so no account name in a title bar), the program
  via UI Automation. Nothing is retouched, and nothing is read from this computer or its network: the program only opens the saved run.
  Only the picture of draw.io uses the internet: Edge opens app.diagrams.net; the diagram itself is not sent there.
.NOTES
  After a Release build. Needs Microsoft Edge, Word and Excel. Working files are in artifacts\readme-shots (ignored by Git).
#>
param(
    [string]$ImageDir = (Join-Path $PSScriptRoot '..\docs\images'),
    # One or more of Html, DrawIo, Office, App, separated by commas (-File passes them as one text).
    [string]$Only = 'Html,DrawIo,Office,App',
    [string]$Edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    [string]$ExcelSheet = 'Ports',
    [int]$TimeoutSeconds = 60
)
$ErrorActionPreference = 'Stop'
$parts = @($Only -split ',' | ForEach-Object { $_.Trim() })
foreach ($part in $parts) { if ($part -notin 'Html', 'DrawIo', 'Office', 'App') { throw "Unknown part: $part" } }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$work = Join-Path $root 'artifacts\readme-shots'
$ImageDir = (Resolve-Path $ImageDir).Path
$customer = 'Example Manufacturing Ltd'
Add-Type -AssemblyName System.Drawing

function Wait-Until([scriptblock]$Condition, [string]$What) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try { $r = & $Condition; if ($r) { return $r } } catch { }
        Start-Sleep -Milliseconds 150
    }
    throw "Timeout: $What"
}

# ---------- Demo run and documents ----------

if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$output = Join-Path $work 'run'
$env:ITDOKU_SAMPLE_DIR = $output
try {
    dotnet test --solution (Join-Path $root 'ItDoku.slnx') -c Release --no-build -- --filter-method '*DemoDataTests.Write_demo_run' --explicit only | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'The demo run could not be written (Release build missing?)' }
} finally { Remove-Item Env:ITDOKU_SAMPLE_DIR }
$run = (Get-ChildItem (Join-Path $output $customer) -Directory | Select-Object -First 1).FullName
& (Join-Path $root 'src\ItDoku.Cli\bin\Release\net10.0-windows\itdoku-cli.exe') report --run $run --excel yes
if ($LASTEXITCODE -ne 0) { throw 'itdoku-cli report failed' }
function Get-Document([string]$Extension) { (Get-ChildItem $run -Filter "*.$Extension" | Select-Object -First 1).FullName }

# ---------- HTML in Edge (DevTools protocol) ----------

function Send-Edge([string]$Method, [hashtable]$Params = @{}) {
    $script:messageId++
    $json = @{ id = $script:messageId; method = $Method; params = $Params } | ConvertTo-Json -Depth 8 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $none = [Threading.CancellationToken]::None
    $script:socket.SendAsync((New-Object ArraySegment[byte] (, $bytes)), 'Text', $true, $none).Wait()
    $buffer = New-Object byte[] 65536
    while ($true) {
        $all = New-Object IO.MemoryStream
        do {
            $task = $script:socket.ReceiveAsync((New-Object ArraySegment[byte] (, $buffer)), $none)
            if (-not $task.Wait($TimeoutSeconds * 1000)) { throw "Timeout: answer of Edge to $Method" }
            $all.Write($buffer, 0, $task.Result.Count)
        } until ($task.Result.EndOfMessage)
        $answer = [Text.Encoding]::UTF8.GetString($all.ToArray()) | ConvertFrom-Json
        # Events have no id: only the answer to this call counts.
        if ($answer.id -eq $script:messageId) {
            if ($answer.error) { throw "${Method}: $($answer.error.message)" }
            return $answer.result
        }
    }
}
function Get-EdgeValue([string]$Script) {
    $answer = Send-Edge 'Runtime.evaluate' @{ expression = $Script; returnByValue = $true }
    if ($answer.exceptionDetails) { throw "Script in the page: $($answer.exceptionDetails.exception.description)" }
    $answer.result.value
}

# Script: returns [x, y, width, height] of the part of the page.
function Save-Part([string]$Name, [string]$Script, [int]$Scale = 1) {
    $r = Get-EdgeValue "JSON.stringify($Script)" | ConvertFrom-Json
    $clip = @{ x = $r[0]; y = $r[1]; width = $r[2]; height = $r[3]; scale = $Scale }
    $shot = Send-Edge 'Page.captureScreenshot' @{ format = 'png'; clip = $clip; captureBeyondViewport = $true }
    [IO.File]::WriteAllBytes((Join-Path $ImageDir "$Name.png"), [Convert]::FromBase64String($shot.data))
    "  $Name.png"
}

# Opens the address in Edge without a window, runs the script block while it is open and closes Edge again.
function Use-Edge([string]$Url, [int]$Width, [int]$Height, [scriptblock]$Action) {
    $profileDir = Join-Path $work ('edge-' + [guid]::NewGuid().ToString('N'))
    # Port 0: Edge chooses a free one and writes it to a file in its profile folder.
    $process = Start-Process $Edge -PassThru -ArgumentList '--headless', '--disable-gpu', '--no-first-run', '--lang=en', '--remote-debugging-port=0', "--user-data-dir=`"$profileDir`"", 'about:blank'
    try {
        $port = Wait-Until { (Get-Content (Join-Path $profileDir 'DevToolsActivePort') -ErrorAction Stop)[0] } 'Edge started'
        $page = Wait-Until { Invoke-RestMethod "http://127.0.0.1:$port/json" | ForEach-Object { $_ } | Where-Object { $_.type -eq 'page' } | Select-Object -First 1 } 'page of Edge'
        $script:socket = New-Object Net.WebSockets.ClientWebSocket
        $script:socket.ConnectAsync([Uri]$page.webSocketDebuggerUrl, [Threading.CancellationToken]::None).Wait()
        Send-Edge 'Emulation.setDeviceMetricsOverride' @{ width = $Width; height = $Height; deviceScaleFactor = 1; mobile = $false } | Out-Null
        Send-Edge 'Page.navigate' @{ url = $Url } | Out-Null
        Wait-Until { (Get-EdgeValue 'location.href !== "about:blank" && document.readyState') -eq 'complete' } 'page loaded' | Out-Null
        & $Action
        try { Send-Edge 'Browser.close' | Out-Null } catch { }
    } finally {
        if (-not $process.WaitForExit(10000)) { taskkill /PID $process.Id /T /F | Out-Null }
    }
}

if ($parts -contains 'Html') {
    Use-Edge ([Uri](Get-Document 'html')).AbsoluteUri 1280 900 {
        Save-Part 'html-report' '[0, 0, innerWidth, innerHeight]'
        # The second map (logical view): the frame with its tools, twice the size because of the small texts.
        Save-Part 'network-map-logical' '(r => [r.x + scrollX, r.y + scrollY, r.width, r.height])(document.querySelectorAll(".map")[1].getBoundingClientRect())' 2
    }
}

if ($parts -contains 'DrawIo') {
    # "#R": the diagram itself in the address. The part after # stays in the browser and is not sent to the server.
    $diagram = [Uri]::EscapeDataString([IO.File]::ReadAllText((Get-Document 'drawio')))
    Use-Edge "https://app.diagrams.net/?splash=0&lang=en&dark=0#R$diagram" 1500 700 {
        Wait-Until { Get-EdgeValue 'document.body.innerText.includes("sw-core-01")' } 'diagram shown in draw.io' | Out-Null
        # Ctrl+Shift+H: fit the diagram into the window.
        foreach ($type in 'rawKeyDown', 'keyUp') {
            Send-Edge 'Input.dispatchKeyEvent' @{ type = $type; modifiers = 10; key = 'H'; code = 'KeyH'; windowsVirtualKeyCode = 72 } | Out-Null
        }
        # Done when the position of the core switch stays the same.
        $script:last = ''
        Wait-Until {
            $now = Get-EdgeValue '(e => JSON.stringify(e.getBoundingClientRect()))([...document.querySelectorAll("svg *")].filter(e => e.textContent.includes("sw-core-01")).pop())'
            $same = $now -eq $script:last; $script:last = $now; $same
        } 'diagram fitted' | Out-Null
        Save-Part 'network-map-drawio' '[0, 0, innerWidth, innerHeight]'
    }
}

# ---------- Word and Excel: export as PDF, then the pages as pictures (Windows' own PDF renderer) ----------

function Wait-WinRt($Operation, [Type]$ResultType) {
    $methods = [WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 }
    if ($ResultType) {
        $method = ($methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0].MakeGenericMethod($ResultType)
    } else {
        $method = ($methods | Where-Object { $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
    }
    $task = $method.Invoke($null, @($Operation))
    if (-not $task.Wait($TimeoutSeconds * 1000)) { throw 'Timeout: PDF page' }
    if ($ResultType) { $task.Result }
}

# Pages (from 0) of a PDF file as bitmaps with the given height.
function Get-PdfPage([string]$Pdf, [int[]]$Pages, [int]$Height) {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime
    [Windows.Storage.StorageFile, Windows.Storage, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Pdf.PdfDocument, Windows.Data.Pdf, ContentType = WindowsRuntime] | Out-Null
    [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType = WindowsRuntime] | Out-Null
    $file = Wait-WinRt ([Windows.Storage.StorageFile]::GetFileFromPathAsync($Pdf)) ([Windows.Storage.StorageFile])
    $document = Wait-WinRt ([Windows.Data.Pdf.PdfDocument]::LoadFromFileAsync($file)) ([Windows.Data.Pdf.PdfDocument])
    foreach ($n in $Pages) {
        $page = $document.GetPage($n)
        $options = New-Object Windows.Data.Pdf.PdfPageRenderOptions
        $options.DestinationHeight = $Height
        $stream = New-Object Windows.Storage.Streams.InMemoryRandomAccessStream
        Wait-WinRt ($page.RenderToStreamAsync($stream, $options))
        New-Object System.Drawing.Bitmap ([IO.WindowsRuntimeStreamExtensions]::AsStream($stream))
        $page.Dispose()
    }
}

# Pages next to each other on a light gray background.
function Save-Pages([string]$Name, [string]$Pdf, [int[]]$Pages, [int]$Height) {
    $gap = 24
    $bitmaps = @(Get-PdfPage $Pdf $Pages $Height)
    [int]$width = $gap + ($bitmaps | ForEach-Object { $_.Width + $gap } | Measure-Object -Sum).Sum
    $sheet = New-Object System.Drawing.Bitmap $width, ($Height + 2 * $gap)
    $g = [System.Drawing.Graphics]::FromImage($sheet)
    $g.Clear([System.Drawing.Color]::FromArgb(225, 228, 232))
    $x = $gap
    foreach ($b in $bitmaps) { $g.DrawImage($b, $x, $gap, $b.Width, $b.Height); $x += $b.Width + $gap; $b.Dispose() }
    $g.Dispose()
    $sheet.Save((Join-Path $ImageDir "$Name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    $sheet.Dispose()
    "  $Name.png"
}

# Starts an own instance of Word or Excel, so that documents open there are left alone. A call that hangs cannot be interrupted
# from here: a second process ends this instance (and only this one) after the time limit, and the call fails.
function Start-Office([string]$ProgId, [string]$ProcessName) {
    $before = @(Get-Process $ProcessName -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $application = New-Object -ComObject $ProgId
    $new = @(Get-Process $ProcessName | Where-Object { $before -notcontains $_.Id })
    if ($new.Count -ne 1) { try { $application.Quit() } catch { }; throw "${ProcessName}: own process not clearly identified" }
    $limit = 2 * $TimeoutSeconds
    $guard = Start-Process powershell -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', "Start-Sleep $limit; Stop-Process -Id $($new[0].Id) -Force"
    @{ Application = $application; Process = $new[0]; Guard = $guard }
}
function Stop-Office($Office) {
    try { $Office.Application.Quit() } catch { }
    [Runtime.InteropServices.Marshal]::ReleaseComObject($Office.Application) | Out-Null
    # References to documents and sheets keep the process alive until they are collected.
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    if (-not $Office.Process.WaitForExit(10000)) { $Office.Process.Kill() }
    if (-not $Office.Guard.HasExited) { $Office.Guard.Kill() }
}

# Page (from 0) on which a chapter starts.
function Get-ChapterPage($Document, [string]$Title) {
    $range = $Document.Content
    $range.Find.Style = $Document.Styles.Item(-2)   # Heading 1
    if (-not $range.Find.Execute($Title)) { throw "Chapter '$Title' not found in the Word document" }
    $range.Information(3) - 1
}

if ($parts -contains 'Office') {
    $pdf = Join-Path $work 'word.pdf'
    # The document asks Word to update its fields when it is opened. Without a window nobody can answer that question, so a copy
    # without this setting is opened and the table of contents is updated below.
    $copy = Join-Path $work 'word.docx'
    Copy-Item (Get-Document 'docx') $copy
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::Open($copy, 'Update')
    try {
        $reader = New-Object IO.StreamReader($zip.GetEntry('word/settings.xml').Open())
        $settings = $reader.ReadToEnd(); $reader.Dispose()
        $changed = $settings -replace '<w:updateFields[^>]*/>', ''
        if ($changed -eq $settings) { throw 'updateFields not found in word/settings.xml' }
        $zip.GetEntry('word/settings.xml').Delete()
        $writer = New-Object IO.StreamWriter($zip.CreateEntry('word/settings.xml').Open())
        $writer.Write($changed); $writer.Dispose()
    } finally { $zip.Dispose() }
    $office = Start-Office 'Word.Application' 'WINWORD'
    try {
        $word = $office.Application
        $word.DisplayAlerts = 0
        $doc = $word.Documents.Open($copy, $false, $true)
        # The page numbers of the table of contents are only known to Word.
        # By number: a loop over the collection would never end, because the update renews it.
        $doc.TablesOfContents.Item(1).Update()
        $wordPages = @(0, (Get-ChapterPage $doc 'Findings and recommendations'), (Get-ChapterPage $doc 'Network map'))
        # [string] is required: Word hangs forever if it gets the path as Join-Path returns it (wrapped by PowerShell).
        $doc.ExportAsFixedFormat([string]$pdf, 17)
        $doc.Close([ref]0)
    } finally { $doc = $word = $null; Stop-Office $office }
    Save-Pages 'word-document' $pdf $wordPages 1000

    $pdf = Join-Path $work 'excel.pdf'
    $office = Start-Office 'Excel.Application' 'EXCEL'
    try {
        $excel = $office.Application
        $excel.DisplayAlerts = $false
        $book = $excel.Workbooks.Open((Get-Document 'xlsx'), 0, $true)
        $sheet = $book.Worksheets.Item($ExcelSheet)
        # All columns on one page; only in this opened copy, which is not saved.
        $sheet.PageSetup.Orientation = 2
        $sheet.PageSetup.Zoom = $false
        $sheet.PageSetup.FitToPagesWide = 1
        $sheet.PageSetup.FitToPagesTall = $false
        $sheet.ExportAsFixedFormat(0, [string]$pdf)
        $book.Close($false)
    } finally { $sheet = $book = $excel = $null; Stop-Office $office }
    Save-Pages 'excel-workbook' $pdf @(0) 900
}

# ---------- Program (UI Automation, as in ui-shots.ps1) ----------

if ($parts -contains 'App') {
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
    Add-Type @"
using System; using System.Runtime.InteropServices;
public static class ShotNative {
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
  [DllImport("dwmapi.dll")] public static extern int DwmGetWindowAttribute(IntPtr h, int a, out RECT r, int size);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  public struct RECT { public int L, T, R, B; }
}
"@
    [ShotNative]::SetProcessDPIAware() | Out-Null
    $A = [System.Windows.Automation.AutomationElement]
    $Scope = [System.Windows.Automation.TreeScope]
    function Find-By($Property, [string]$Value) {
        $script:win.FindFirst($Scope::Descendants, (New-Object System.Windows.Automation.PropertyCondition($Property, $Value)))
    }
    function Find-ById([string]$Id) { Find-By $A::AutomationIdProperty $Id }
    function Invoke-Button([string]$Name) {
        $b = Wait-Until { $x = Find-By $A::NameProperty $Name; if ($x -and $x.Current.IsEnabled) { $x } } "button '$Name' ready"
        $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    }
    function Set-Field([string]$Id, [string]$Value) {
        $e = Wait-Until { Find-ById $Id } "field $Id"
        $e.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($Value)
    }

    $app = Start-Process (Join-Path $root 'src\ItDoku.App\bin\Release\net10.0-windows\ITDoku.exe') -PassThru
    try {
        $script:win = Wait-Until {
            $mine = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $app.Id)
            $customerField = New-Object System.Windows.Automation.PropertyCondition($A::AutomationIdProperty, 'Customer')
            $A::RootElement.FindAll($Scope::Children, $mine) | Where-Object { $_.FindFirst($Scope::Descendants, $customerField) } | Select-Object -First 1
        } 'main window'
        Set-Field 'OutputDirectory' $output
        Set-Field 'Customer' $customer
        Invoke-Button 'Load profile'
        Wait-Until { Find-ById 'ProfileRunsGrid' } 'saved run' | Out-Null
        Invoke-Button 'Edit document'
        Wait-Until { $x = Find-ById 'RedactionIntroduction'; $x -and -not $x.Current.IsOffscreen } 'Editing step' | Out-Null
        Start-Sleep -Milliseconds 400   # fade-in animation (260 ms at most)

        # PrintWindow draws the invisible frame of the window too: cut to what is visible.
        $h = [IntPtr]$script:win.Current.NativeWindowHandle
        $all = New-Object ShotNative+RECT; [ShotNative]::GetWindowRect($h, [ref]$all) | Out-Null
        $seen = New-Object ShotNative+RECT; [ShotNative]::DwmGetWindowAttribute($h, 9, [ref]$seen, 16) | Out-Null
        $bmp = New-Object System.Drawing.Bitmap ([int]($all.R - $all.L)), ([int]($all.B - $all.T))
        $g = [System.Drawing.Graphics]::FromImage($bmp); $dc = $g.GetHdc()
        [ShotNative]::PrintWindow($h, $dc, 2) | Out-Null
        $g.ReleaseHdc($dc); $g.Dispose()
        $part = New-Object System.Drawing.Rectangle ($seen.L - $all.L), ($seen.T - $all.T), ($seen.R - $seen.L), ($seen.B - $seen.T)
        $visible = $bmp.Clone($part, $bmp.PixelFormat)
        $visible.Save((Join-Path $ImageDir 'app-editing.png'), [System.Drawing.Imaging.ImageFormat]::Png)
        $visible.Dispose(); $bmp.Dispose()
        '  app-editing.png'
    } finally {
        if (-not $app.HasExited) {
            try { $script:win.GetCurrentPattern([System.Windows.Automation.WindowPattern]::Pattern).Close() } catch { }
            if (-not $app.WaitForExit(15000)) { taskkill /PID $app.Id /T /F | Out-Null }
        }
    }
}

"Pictures in $ImageDir"
