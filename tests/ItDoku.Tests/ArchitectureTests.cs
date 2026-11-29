using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

namespace ItDoku.Tests;

/// <summary>
/// Collectors dürfen Netzwerk, SSH, SNMP, CIM, PowerShell, Registry und Prozesse nur über
/// ItDoku.Transports nutzen. Sonst könnte ein Collector die Read-only- und Zielbereich-Prüfung umgehen.
/// Nicht statisch prüfbar (Restrisiko, im Review beachten): UNC-Pfade über System.IO.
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

    // Aus System.Net sind nur reine Datentypen erlaubt (keine WebRequest/WebClient/Dns).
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
        // P/Invoke steht nicht als Typverweis in den Metadaten, sondern als Import an der Methode.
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
    /// ICimReader ist öffentlich, damit Leser mit Beispieldaten testbar sind. Eine eigene Umsetzung in den
    /// Collectors würde die Prüfungen von SafeCim (nur SELECT, gesperrte Klassen, Registry-Sperren) umgehen.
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

    /// <summary>Wie bei CIM: Eine eigene Umsetzung von ILdapReader würde Attribut- und Filtersperren von SafeLdap umgehen.</summary>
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
        // Die Oberfläche geht nur über die Engine; Prozessstart (Explorer) liegt bewusst in der App, nicht hier.
        var viewModels = typeof(ItDoku.ViewModels.WizardViewModel).Assembly;
        Assert.Empty(ForbiddenReferences(viewModels));
    }

    [Fact]
    public void Check_detects_direct_usage()
    {
        // Gegenprobe: In der Transport-Schicht sind diese Bibliotheken natürlich referenziert.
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
