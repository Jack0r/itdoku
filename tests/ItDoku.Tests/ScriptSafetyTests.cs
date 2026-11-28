using ItDoku.Collectors;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Tests;

public class ScriptSafetyTests
{
    [Fact]
    public void All_embedded_scripts_are_read_only()
    {
        foreach (var script in RemoteScript.LoadAll(CollectorsAssembly.Assembly).Where(s => s.Name.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase)))
            Assert.True(ScriptSafety.Analyze(script.Text).Count == 0, $"{script.Name}: {string.Join("; ", ScriptSafety.Analyze(script.Text))}");
    }

    [Fact]
    public void Typical_read_script_passes()
    {
        const string ok = """
            $os = Get-CimInstance -ClassName Win32_OperatingSystem
            $svc = Get-Service | Where-Object { $_.Status -eq 'Running' } | Select-Object Name, Status
            $vms = @(Get-VM | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Ram = [math]::Round($_.MemoryAssigned / 1GB, 1) } })
            $list = New-Object System.Collections.Generic.List[string]
            [pscustomobject]@{ os = $os.Caption; services = $svc; vms = $vms; at = [datetime]::Now.ToString('o') } | ConvertTo-Json -Depth 4 -Compress
            """;
        // New-Object ist nicht freigegeben: muss als einziger Befund erscheinen (Gegenprobe der Prüfung selbst)
        var problems = ScriptSafety.Analyze(ok);
        Assert.Single(problems);
        Assert.Contains("New-Object", problems[0], StringComparison.Ordinal);
        Assert.Empty(ScriptSafety.Analyze(ok.Replace("$list = New-Object System.Collections.Generic.List[string]", "")));
    }

    [Theory]
    [InlineData("Set-Item -Path HKLM:\\x -Value 1")]
    [InlineData("Stop-Service Spooler")]
    [InlineData("Invoke-Expression 'Get-Date'")]
    [InlineData("iex 'Get-Date'")]
    [InlineData("$c = 'Stop-Computer'; & $c")]
    [InlineData("Get-Date > C:\\temp\\x.txt")]
    [InlineData("[System.IO.File]::ReadAllText('C:\\x')")]
    [InlineData("(Get-Service Spooler).Stop()")]
    [InlineData("$s = Get-WmiObject Win32_Service; $s.ChangeStartMode('Disabled')")]
    [InlineData("Get-CimInstance -ClassName Win32_Product")]
    [InlineData("Get-WmiObject -Query \"SELECT * FROM Win32_Product\"")]
    [InlineData("Invoke-CimMethod -ClassName Win32_Process -MethodName Create")]
    [InlineData("$m = 'Kill'; (Get-Process x).$m()")]
    // Veeam: Verbinden, Jobs starten, Repositories ändern
    [InlineData("Connect-VBRServer -Server vbr01")]
    [InlineData("Get-VBRJob | Start-VBRJob")]
    [InlineData("(Get-VBRJob)[0].StartJob()")]
    [InlineData("Remove-VBRBackupRepository -Repository $r")]
    // Methodenaufruf per Name, Code aus Text, schreibende oder netzwerkende Befehle mit erlaubtem Verb, Eigenschaften setzen
    [InlineData("Get-Process x | ForEach-Object Kill")]
    [InlineData("Get-Process x | ForEach-Object -MemberName Kill")]
    [InlineData("Get-Process x | ForEach-Object -Mem Kill")]
    [InlineData("Get-Process x | ForEach-Object -Process { $_ } -ArgumentList 1")]
    [InlineData("$sb = [scriptblock]'Stop-Computer'")]
    [InlineData("$sb = 'Stop-Computer' -as [scriptblock]")]
    [InlineData("[scriptblock]$sb = $text")]
    [InlineData("Format-Volume -DriveLetter D")]
    [InlineData("Test-ComputerSecureChannel -Repair")]
    [InlineData("Test-NetConnection example.com -Port 443")]
    [InlineData("Resolve-DnsName example.com")]
    [InlineData("$s = Get-WmiObject Win32_Service -Filter \"Name='x'\"; $s.StartMode = 'Disabled'")]
    [InlineData("(Get-Item C:\\x).Attributes = 'Hidden'")]
    [InlineData("$h = @{}; $h = Get-Item C:\\x; $h.Attributes = 'Hidden'")]
    [InlineData("$h = @{}; $h['k'] = 1")]
    // Security-Review: Laufwerksvariablen, .ForEach per Name, beliebige Typen, $ExecutionContext, Bindungen, Methoden, Netz-Parameter
    [InlineData("${C:\\temp\\x.txt} = 'x'")]
    [InlineData("${function:Get-Y} = $text")]
    [InlineData("$x = ${alias:Get-X}")]
    [InlineData("$env:PATH = 'x'")]
    [InlineData("(Get-Process x).ForEach('Kill')")]
    [InlineData("(Get-Item C:\\x).ForEach('Attributes', 'Hidden')")]
    [InlineData("$w = [System.Net.WebClient]@{}")]
    [InlineData("$c = [System.Net.Sockets.TcpClient]::new()")]
    [InlineData("$h = @{}; [System.IO.FileInfo]$h = 'C:\\x'; $h.IsReadOnly = $true")]
    [InlineData("$w = [System.IO.FileInfo]@{}; $w.IsReadOnly = $true")]
    [InlineData("$d.TryGetValue('k', [ref]$h)")]
    [InlineData("$sb = $ExecutionContext.InvokeCommand.NewScriptBlock('Stop-Computer')")]
    [InlineData("$Host.UI.WriteLine('x')")]
    [InlineData("$h = @{}; foreach ($h in Get-Item C:\\x) { $h.Attributes = 'Hidden' }")]
    [InlineData("$h = @{}; $script:h = Get-Item C:\\x; $h.Attributes = 'Hidden'")]
    [InlineData("Get-Item C:\\x -PipelineVariable h | Out-Null")]
    [InlineData("function Get-Z($h) { $h.Attributes = 'Hidden' }; $h = @{}")]
    [InlineData("$_ = @{}; Get-Item C:\\x | ForEach-Object { $_.Attributes = 'Hidden' }")]
    [InlineData("(Get-WmiObject Win32_OperatingSystem).Reboot()")]
    [InlineData("(Get-WmiObject Win32_Volume).Format()")]
    [InlineData("(Get-EventLog -List)[0].Clear()")]
    [InlineData("$x.Connect('example.com', 80)")]
    [InlineData("Get-WindowsUpdateLog")]
    [InlineData("Test-Cluster")]
    [InlineData("Get-Service -ComputerName zzzqa-srv02")]
    [InlineData("Get-CimInstance Win32_BIOS -Cn zzzqa-srv02")]
    [InlineData("$p = @{ ComputerName = 'x' }; Get-Service @p")]
    [InlineData("Import-Module C:\\temp\\boese.psm1")]
    [InlineData("Import-Module $name")]
    [InlineData("$h = @{ x = 1 }; $h.x++")]
    public void Writing_or_dangerous_constructs_are_rejected(string script) =>
        Assert.NotEmpty(ScriptSafety.Analyze(script));

    // Positivkontrolle zu den neuen Regeln: dieselben Formen in harmloser Gestalt bleiben erlaubt.
    [Theory]
    [InlineData("Get-Process | ForEach-Object { $_.Name }")]
    [InlineData("Get-Process | ForEach-Object -Begin { $n = 0 } -Process { $n = $n + 1 } -End { $n }")]
    [InlineData("$h = [ordered]@{ a = $null }; $h.a = 1")]
    [InlineData("[string]$x = Get-Date")]
    [InlineData("Format-Table Name | Out-String")]
    [InlineData("Test-Path C:\\x")]
    [InlineData("$h = [pscustomobject]@{ a = 1 }; $h.a = 2")]
    [InlineData("$script:h = @{}; $h.a = 1")]
    [InlineData("$n = $env:COMPUTERNAME")]
    [InlineData("(Get-Process).ForEach({ $_.Name }) | Out-Null")]
    [InlineData("$x = [datetime]::Parse('2026-01-01').ToUniversalTime().ToString('o')")]
    [InlineData("if ($v -is [int]) { [long]$v }")]
    [InlineData("Import-Module Veeam.Backup.PowerShell -DisableNameChecking")]
    [InlineData("$i = 0; $i++")]
    public void Harmless_variants_pass(string script) =>
        Assert.Empty(ScriptSafety.Analyze(script));
}
