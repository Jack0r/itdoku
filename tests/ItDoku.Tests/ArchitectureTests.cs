using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace ItDoku.Tests;

/// <summary>
/// Collectors may use network, SSH, SNMP, CIM, PowerShell, registry and processes only via
/// ItDoku.Transports. Otherwise a collector could bypass the read-only and target range check.
/// Not statically checkable (residual risk, watch for in review): UNC paths via System.IO.
/// </summary>
public class ArchitectureTests
{
    private static readonly string[] ForbiddenNamespaces =
    [
        "System.Net.Http", "System.Net.Sockets", "System.Net.NetworkInformation", "System.Net.WebSockets",
        "System.Net.Quic", "System.Net.Mail", "System.Net.Security", "System.Net.Mime",
        "Renci.SshNet", "Lextm.SharpSnmpLib", "Microsoft.Management.Infrastructure",
        "System.Management.Automation", "System.Management", "System.DirectoryServices",
        "System.ServiceProcess", "Microsoft.Win32",
    ];

    private static readonly string[] ForbiddenTypes =
    [
        "System.Diagnostics.Process", "System.Diagnostics.ProcessStartInfo", "System.Diagnostics.EventLog",
        "System.Reflection.Assembly.LoadFrom", "System.Runtime.InteropServices.Marshal",
    ];

    // From System.Net only pure data types are allowed (no WebRequest/WebClient/Dns).
    private static readonly string[] AllowedSystemNetTypes = ["IPAddress", "HttpStatusCode", "WebUtility", "IPEndPoint"];

    internal static IReadOnlyList<string> ForbiddenReferences(Assembly assembly)
    {
        using var stream = File.OpenRead(assembly.Location);
        using var pe = new PEReader(stream);
        var md = pe.GetMetadataReader();
        var hits = new List<string>();
        foreach (var handle in md.TypeReferences)
        {
            var tr = md.GetTypeReference(handle);
            var ns = md.GetString(tr.Namespace);
            var name = md.GetString(tr.Name);
            var full = $"{ns}.{name}";
            if (ForbiddenNamespaces.Any(f => ns == f || ns.StartsWith(f + ".", StringComparison.Ordinal))
                || ForbiddenTypes.Contains(full)
                || ns == "System.Net" && !AllowedSystemNetTypes.Contains(name))
                hits.Add(full);
        }
        // P/Invoke is not a type reference in the metadata but an import on the method.
        foreach (var mh in md.MethodDefinitions)
        {
            var m = md.GetMethodDefinition(mh);
            if (!m.GetImport().Module.IsNil)
                hits.Add("P/Invoke " + md.GetString(m.Name));
        }
        return hits.Distinct().ToArray();
    }

    [Fact]
    public void Collectors_use_no_network_libraries_directly()
    {
        var collectors = typeof(ItDoku.Collectors.CollectorsAssembly).Assembly;
        Assert.Empty(ForbiddenReferences(collectors));
    }

    /// <summary>
    /// ICimReader is public so that readers can be tested with sample data. A custom implementation in the
    /// collectors would bypass the checks of SafeCim (SELECT only, blocked classes, registry blocks).
    /// </summary>
    [Fact]
    public void Only_the_transport_implements_cim_reader()
    {
        var reader = typeof(ItDoku.Transports.Windows.ICimReader);
        var implementations = new[] { typeof(ItDoku.Collectors.CollectorsAssembly).Assembly, typeof(ItDoku.ViewModels.WizardViewModel).Assembly, reader.Assembly }
            .SelectMany(a => a.GetTypes())
            .Where(t => t is { IsInterface: false } && reader.IsAssignableFrom(t))
            .ToArray();
        Assert.Equal([typeof(ItDoku.Transports.Windows.SafeCim)], implementations);
    }

    /// <summary>As with CIM: a custom implementation of ILdapReader would bypass the attribute and filter blocks of
    /// SafeLdap.</summary>
    [Fact]
    public void Only_the_transport_implements_ldap_reader()
    {
        var reader = typeof(ItDoku.Transports.Ldap.ILdapReader);
        var implementations = new[] { typeof(ItDoku.Collectors.CollectorsAssembly).Assembly, typeof(ItDoku.ViewModels.WizardViewModel).Assembly, reader.Assembly }
            .SelectMany(a => a.GetTypes())
            .Where(t => t is { IsInterface: false } && reader.IsAssignableFrom(t))
            .ToArray();
        Assert.Equal([typeof(ItDoku.Transports.Ldap.SafeLdap)], implementations);
    }

    [Fact]
    public void ViewModels_use_no_network_libraries_directly()
    {
        // The UI goes only through the engine; process start (Explorer) is deliberately in the app, not here.
        var viewModels = typeof(ItDoku.ViewModels.WizardViewModel).Assembly;
        Assert.Empty(ForbiddenReferences(viewModels));
    }

    [Fact]
    public void Check_detects_direct_usage()
    {
        // Counter-check: in the transport layer these libraries are of course referenced.
        var transports = typeof(ItDoku.Transports.TransportSettings).Assembly;
        var hits = ForbiddenReferences(transports);
        Assert.Contains(hits, h => h.StartsWith("System.Net.Http", StringComparison.Ordinal));
        Assert.Contains(hits, h => h.StartsWith("Renci.SshNet", StringComparison.Ordinal));
        Assert.Contains(hits, h => h.StartsWith("Lextm.SharpSnmpLib", StringComparison.Ordinal));
        Assert.Contains(hits, h => h == "System.Net.Dns");
        Assert.Contains(hits, h => h.StartsWith("Microsoft.Win32", StringComparison.Ordinal));
        Assert.Contains(hits, h => h.StartsWith("System.DirectoryServices.Protocols", StringComparison.Ordinal));
    }
}
