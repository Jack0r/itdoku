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
    public void Writing_or_dangerous_constructs_are_rejected(string script) =>
        Assert.NotEmpty(ScriptSafety.Analyze(script));
}
