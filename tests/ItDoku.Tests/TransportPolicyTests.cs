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
        // Real query against the local machine (DCOM, no network).
        var audit = new MemoryAuditSink();
        var ctx = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit);
        var ct = TestContext.Current.CancellationToken;
        using var cim = await SafeCim.ConnectAsync(ctx, "localhost", CimProtocol.Dcom, null, ct);
        var os = cim.Query(@"root\cimv2", "SELECT Caption, Version FROM Win32_OperatingSystem");
        Assert.Single(os);
        Assert.Contains("Windows", (string?)os[0]["Caption"]);

        // Read-only registry method works (positive control) …
        var read = cim.InvokeReadMethod(@"root\default", "StdRegProv", "GetStringValue", new Dictionary<string, object>
        {
            ["hDefKey"] = 0x80000002u, // HKLM
            ["sSubKeyName"] = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            ["sValueName"] = "ProductName",
        });
        Assert.Equal(0u, Convert.ToUInt32(read["ReturnValue"]));

        // … writing one is blocked, before anything is sent.
        Assert.Throws<ReadOnlyViolationException>(() => cim.InvokeReadMethod(@"root\default", "StdRegProv", "SetStringValue", new Dictionary<string, object>
        {
            ["hDefKey"] = 0x80000001u,
            ["sSubKeyName"] = @"Software\ItDokuTest",
            ["sValueName"] = "x",
            ["sValue"] = "y",
        }));
        Assert.Throws<ReadOnlyViolationException>(() => cim.InvokeReadMethod(@"root\cimv2", "Win32_Process", "Create", new Dictionary<string, object>()));

        // Blocked queries and registry locations appear as "blocked" in the audit log.
        Assert.Throws<ReadOnlyViolationException>(() => cim.Query(@"root\cimv2", "SELECT * FROM Win32_Product"));
        Assert.Throws<ReadOnlyViolationException>(() => cim.InvokeReadMethod(@"root\default", "StdRegProv", "EnumKey", Reg(@"SAM\SAM\Domains")));
        var blocked = audit.Entries.Where(e => e.Outcome == "blockiert").Select(e => e.Operation).ToArray();
        Assert.Contains(blocked, o => o.Contains("Win32_Product", StringComparison.Ordinal));
        Assert.Contains(blocked, o => o.Contains(@"SAM\SAM\Domains", StringComparison.Ordinal));
        Assert.Contains(blocked, o => o.Contains("SetStringValue", StringComparison.Ordinal));
        // Counter-check: the allowed query is not recorded as blocked
        Assert.DoesNotContain(blocked, o => o.Contains("Win32_OperatingSystem", StringComparison.Ordinal));
    }

    private static Dictionary<string, object> Reg(string key, string? value = null, uint hive = 0x80000002u)
    {
        var args = new Dictionary<string, object> { ["hDefKey"] = hive, ["sSubKeyName"] = key };
        if (value is not null) args["sValueName"] = value;
        return args;
    }

    [Theory]
    [InlineData("GetStringValue", @"SECURITY\Policy\Secrets", null)]
    [InlineData("EnumKey", "SECURITY", null)]
    [InlineData("EnumKey", @"\SAM\", null)]
    [InlineData("EnumKey", @"SAM\\SAM\\\Domains", null)] // double separators
    [InlineData("EnumValues", @"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities", null)]
    [InlineData("EnumValues", @"system\ControlSet001\Services\SNMP\Parameters\ValidCommunities", null)] // different control set
    [InlineData("GetStringValue", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultPassword")]
    [InlineData("GetStringValue", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "altdefaultpassword")]
    [InlineData("SetStringValue", @"SOFTWARE\ZZZ QA", "x")] // writing method
    [InlineData("DeleteKey", @"SOFTWARE\ZZZ QA", null)]
    [InlineData("CheckAccess", @"SOFTWARE\ZZZ QA", null)] // opens with the requested permissions, not needed
    [InlineData("EnumKey", @"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\TrapConfiguration", null)]
    [InlineData("EnumValues", @"SOFTWARE\Policies\SNMP\Parameters\ValidCommunities", null)]
    [InlineData("GetStringValue", @"SOFTWARE\ODBC\ODBC.INI\ZZZQA-DSN", "PWD")]
    [InlineData("GetBinaryValue", @"SOFTWARE\RealVNC\vncserver", "Password")]
    [InlineData("GetBinaryValue", @"SOFTWARE\WOW6432Node\TeamViewer", "OptionsPasswordAES")]
    [InlineData("GetStringValue", "SAM\0x", null)] // control characters
    [InlineData("GetStringValue", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultPassword\0")]
    [InlineData("GetStringValue", "SOFTWARE\tZZZ", null)]
    public void Registry_secrets_and_write_methods_are_blocked(string method, string key, string? value) =>
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", method, Reg(key, value)));

    [Fact]
    public void Registry_is_limited_to_hklm()
    {
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "EnumKey", Reg("Software", hive: 0x80000001u))); // HKCU
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "EnumKey", Reg("Software", hive: 0x80000003u))); // HKU
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "EnumKey", new Dictionary<string, object> { ["sSubKeyName"] = "SOFTWARE" }));
        // int with the same bit pattern stays blocked (deliberately strict: only uint, as CimRegistry passes it)
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "EnumKey",
            new Dictionary<string, object> { ["hDefKey"] = unchecked((int)0x80000002), ["sSubKeyName"] = "SOFTWARE" }));
        SafeCim.ValidateMethod("StdRegProv", "EnumKey", Reg("SOFTWARE")); // Counter-check
    }

    [Fact]
    public void Registry_parameter_names_are_checked_regardless_of_case()
    {
        // WMI ignores case in parameter names; the check must too.
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "EnumKey",
            new Dictionary<string, object> { ["HDEFKEY"] = 0x80000002u, ["SSUBKEYNAME"] = @"SAM\SAM\Domains" }));
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "GetStringValue",
            new Dictionary<string, object> { ["hDefKey"] = 0x80000002u, ["sSubKeyName"] = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", ["SVALUENAME"] = "DefaultPassword" }));
        // duplicate in different casing, foreign parameters, key that is not a string
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "EnumKey",
            new Dictionary<string, object> { ["hDefKey"] = 0x80000002u, ["sSubKeyName"] = "SOFTWARE", ["SSUBKEYNAME"] = "SAM" }));
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "GetStringValue",
            new Dictionary<string, object> { ["hDefKey"] = 0x80000002u, ["sSubKeyName"] = "SOFTWARE", ["sValue"] = "x" }));
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateMethod("StdRegProv", "EnumKey",
            new Dictionary<string, object> { ["hDefKey"] = 0x80000002u, ["sSubKeyName"] = 42 }));
        // Counter-check: different casing in an allowed place works
        SafeCim.ValidateMethod("StdRegProv", "EnumKey", new Dictionary<string, object> { ["HDEFKEY"] = 0x80000002u, ["ssubkeyname"] = "SOFTWARE" });
    }

    [Theory]
    [InlineData("EnumKey", "SAMPLE", null)] // whole key name, not a prefix
    [InlineData("EnumKey", @"SOFTWARE\SAM", null)]
    [InlineData("EnumKey", "SECURITYCENTER", null)]
    [InlineData("EnumValues", @"SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers", null)]
    [InlineData("GetStringValue", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultUserName")]
    [InlineData("GetBinaryValue", @"SOFTWARE\Microsoft\SystemCertificates\MY\Certificates\AAAA", "Blob")]
    [InlineData("GetStringValue", @"SOFTWARE\ODBC\ODBC.INI\ZZZQA-DSN", "Server")] // DSN data without password stays readable
    [InlineData("GetStringValue", @"SOFTWARE\ZZZ QA", "PasswordPolicy")] // whole value name, not a substring
    public void Ordinary_registry_reads_stay_allowed(string method, string key, string? value) =>
        SafeCim.ValidateMethod("StdRegProv", method, Reg(key, value));

    /// <summary>
    /// All classes of the MSI provider (msi.mof, as of Windows 11) must be blocked; new classes in the test machine's msi.mof
    /// are also flagged.
    /// </summary>
    [Fact]
    public void All_msi_provider_classes_are_blocked()
    {
        string[] known =
        [
            "Win32_ActionCheck", "Win32_ApplicationCommandLine", "Win32_ApplicationService", "Win32_Binary", "Win32_BindImageAction",
            "Win32_CheckCheck", "Win32_ClassInfoAction", "Win32_CommandLineAccess", "Win32_Condition", "Win32_CreateFolderAction",
            "Win32_DirectorySpecification", "Win32_DuplicateFileAction", "Win32_EnvironmentSpecification", "Win32_ExtensionInfoAction",
            "Win32_FileSpecification", "Win32_FontInfoAction", "Win32_IniFileSpecification", "Win32_InstalledSoftwareElement",
            "Win32_LaunchCondition", "Win32_MIMEInfoAction", "Win32_MSIResource", "Win32_ManagedSystemElementResource",
            "Win32_MoveFileAction", "Win32_ODBCAttribute", "Win32_ODBCDataSourceAttribute", "Win32_ODBCDataSourceSpecification",
            "Win32_ODBCDriverAttribute", "Win32_ODBCDriverSoftwareElement", "Win32_ODBCDriverSpecification", "Win32_ODBCSourceAttribute",
            "Win32_ODBCTranslatorSpecification", "Win32_Patch", "Win32_PatchFile", "Win32_PatchPackage", "Win32_Product",
            "Win32_ProductCheck", "Win32_ProductResource", "Win32_ProductSoftwareFeatures", "Win32_ProgIDSpecification",
            "Win32_Property", "Win32_PublishComponentAction", "Win32_RegistryAction", "Win32_RemoveFileAction", "Win32_RemoveIniAction",
            "Win32_ReserveCost", "Win32_SelfRegModuleAction", "Win32_ServiceControl", "Win32_ServiceSpecification",
            "Win32_ServiceSpecificationService", "Win32_SettingCheck", "Win32_ShortcutAction", "Win32_ShortcutSAP",
            "Win32_SoftwareElement", "Win32_SoftwareElementAction", "Win32_SoftwareElementCheck", "Win32_SoftwareElementCondition",
            "Win32_SoftwareElementResource", "Win32_SoftwareFeature", "Win32_SoftwareFeatureAction", "Win32_SoftwareFeatureCheck",
            "Win32_SoftwareFeatureParent", "Win32_SoftwareFeatureSoftwareElements", "Win32_TypeLibraryAction",
        ];
        var mof = Path.Combine(Environment.SystemDirectory, "wbem", "msi.mof");
        var fromMof = File.Exists(mof)
            ? System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(mof), @"(?m)^\s*class\s+(\w+)").Select(m => m.Groups[1].Value)
            : [];
        var all = known.Concat(fromMof).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        Assert.True(all.Length >= known.Length);
        Assert.All(all, cls => Assert.NotNull(CimClassPolicy.BlockedClassIn($"SELECT * FROM {cls}")));
        // Counter-check: ordinary classes stay free
        Assert.Null(CimClassPolicy.BlockedClassIn("SELECT * FROM Win32_Service"));
        Assert.Null(CimClassPolicy.BlockedClassIn("SELECT * FROM MSFT_ScheduledTask"));
        // Credentials outside the MSI provider
        Assert.NotNull(CimClassPolicy.BlockedClassIn("SELECT * FROM CCM_NetworkAccessAccount"));
    }

    [Fact]
    public void Snmp_transport_offers_no_set_operation()
    {
        var methods = typeof(SafeSnmp).GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static)
            .Select(m => m.Name).ToArray();
        Assert.DoesNotContain(methods, n => n.Contains("Set", StringComparison.OrdinalIgnoreCase));
        // Counter-check: the check recognizes method names at all
        Assert.Contains(methods, n => n.Contains("Walk", StringComparison.Ordinal));
    }

    [Fact]
    public void Dcom_sessions_are_encrypted()
    {
        using var dcom = (Microsoft.Management.Infrastructure.Options.DComSessionOptions)SafeCim.CreateOptions(CimProtocol.Dcom, TimeSpan.FromSeconds(5));
        Assert.True(dcom.PacketPrivacy);
        Assert.True(dcom.PacketIntegrity);
        // Counter-check: the getter really reads the set value (MI throws "not found" for options that were not set).
        using var plain = new Microsoft.Management.Infrastructure.Options.DComSessionOptions { PacketPrivacy = false };
        Assert.False(plain.PacketPrivacy);
    }
}
