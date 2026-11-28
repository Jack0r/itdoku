using System.Reflection;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Snmp;
using ItDoku.Transports.Ssh;
using ItDoku.Transports.Windows;

namespace ItDoku.Tests;

public class TransportPolicyTests
{
    private static readonly IReadOnlyList<System.Text.RegularExpressions.Regex> CiscoAllow =
        SshCommandPolicy.Compile(["show version", "show running-config", @"show interfaces( \S+)?"]);

    [Theory]
    [InlineData("show version")]
    [InlineData("show interfaces Gi1/0/1")]
    public void Ssh_allowed_commands_pass(string cmd) => SshCommandPolicy.Validate(cmd, CiscoAllow);

    [Theory]
    [InlineData("configure terminal")]
    [InlineData("show version; reload")]
    [InlineData("show version | redirect flash:x")]
    [InlineData("show running-config > tftp://1.2.3.4/x")]
    [InlineData("show version\nreload")]
    [InlineData("show versions")]
    public void Ssh_other_commands_are_blocked(string cmd) =>
        Assert.Throws<ReadOnlyViolationException>(() => SshCommandPolicy.Validate(cmd, CiscoAllow));

    [Theory]
    [InlineData("SELECT * FROM Win32_OperatingSystem")]
    [InlineData("  select Name from Win32_Service where StartMode='Auto'")]
    public void Cim_select_is_allowed(string wql) => SafeCim.ValidateQuery(wql);

    [Theory]
    [InlineData("SELECT * FROM Win32_Product")]
    [InlineData("select Name from win32_product where Vendor like '%'")]
    [InlineData("DELETE FROM Win32_Process")]
    [InlineData("ASSOCIATORS OF {Win32_Service.Name='x'}")]
    public void Cim_other_queries_are_blocked(string wql) =>
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateQuery(wql));

    [Fact]
    public async Task Cim_local_query_works_and_write_method_is_blocked()
    {
        // Echte Abfrage gegen den eigenen Rechner (DCOM, ohne Netzwerk).
        var audit = new MemoryAuditSink();
        var ctx = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit);
        var ct = TestContext.Current.CancellationToken;
        using var cim = await SafeCim.ConnectAsync(ctx, "localhost", CimProtocol.Dcom, null, ct);
        var os = cim.Query(@"root\cimv2", "SELECT Caption, Version FROM Win32_OperatingSystem");
        Assert.Single(os);
        Assert.Contains("Windows", (string?)os[0]["Caption"]);

        // Lesende Registry-Methode geht (Positivkontrolle) …
        var read = cim.InvokeReadMethod(@"root\default", "StdRegProv", "GetStringValue", new Dictionary<string, object>
        {
            ["hDefKey"] = 0x80000002u, // HKLM
            ["sSubKeyName"] = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            ["sValueName"] = "ProductName",
        });
        Assert.Equal(0u, Convert.ToUInt32(read["ReturnValue"]));

        // … schreibende ist gesperrt, und zwar bevor etwas gesendet wird.
        Assert.Throws<ReadOnlyViolationException>(() => cim.InvokeReadMethod(@"root\default", "StdRegProv", "SetStringValue", new Dictionary<string, object>
        {
            ["hDefKey"] = 0x80000001u,
            ["sSubKeyName"] = @"Software\ItDokuTest",
            ["sValueName"] = "x",
            ["sValue"] = "y",
        }));
        Assert.Throws<ReadOnlyViolationException>(() => cim.InvokeReadMethod(@"root\cimv2", "Win32_Process", "Create", new Dictionary<string, object>()));
    }

    [Fact]
    public void Snmp_transport_offers_no_set_operation()
    {
        var methods = typeof(SafeSnmp).GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static)
            .Select(m => m.Name).ToArray();
        Assert.DoesNotContain(methods, n => n.Contains("Set", StringComparison.OrdinalIgnoreCase));
        // Gegenprobe: die Prüfung erkennt Methodennamen überhaupt
        Assert.Contains(methods, n => n.Contains("Walk", StringComparison.Ordinal));
    }
}
