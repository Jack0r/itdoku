using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Xml.Linq;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using ItDoku.Transports.Probe;
using ItDoku.Transports.Vim;

namespace ItDoku.Collectors.Discovery;

public sealed class DiscoveryOptions
{
    /// <summary>
    /// Geprüfte Ports. 22 SSH, 80/443 Web/Redfish, 88/389 Domänencontroller (Kerberos, LDAP), 135/445 Windows,
    /// 161 ist UDP (SNMP, über Profile), 623 IPMI ist UDP, 5985/5986 WinRM, 8006 Proxmox, 9392 Veeam (Konsole), 9419 Veeam (REST-API ab v12), 902 ESXi.
    /// </summary>
    public IReadOnlyList<int> TcpPorts { get; init; } = [22, 80, 88, 135, 389, 443, 445, 902, 5985, 5986, 8006, 9392, 9419];
    public TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromMilliseconds(1500);
    /// <summary>Gleichzeitig geprüfte Hosts (begrenzt die Last und EDR-Auffälligkeit).</summary>
    public int Parallelism { get; init; } = 32;
    /// <summary>Schutz vor versehentlich riesigen Bereichen (z. B. /8).</summary>
    public int MaxHosts { get; init; } = 4096;
    public bool UsePing { get; init; } = true;
    public bool ReverseDns { get; init; } = true;
}

/// <summary>
/// Findet Systeme in den freigegebenen Bereichen und ordnet sie grob ein (Windows, Linux,
/// BMC, …). Liest nur: Ping, TCP-Verbindungsaufbau, SSH-Banner und das öffentliche
/// Redfish-Verzeichnis (/redfish/v1 ohne Anmeldung).
/// </summary>
public sealed class DiscoveryService(TransportSettings transport, IProgress<RunEvent> progress)
{
    /// <param name="found">Meldet jedes gefundene System sofort (fertig eingeordnet), damit die Liste schon während der Suche wächst.</param>
    public async Task<IReadOnlyList<Target>> DiscoverAsync(IEnumerable<IpRange> ranges, DiscoveryOptions options, CancellationToken ct,
        IProgress<Target>? found = null)
    {
        var rangeList = ranges.ToArray();
        foreach (var r in rangeList.Where(r => !r.IsIPv4))
            Report(RunEventLevel.Warning, $"IPv6-Bereich {r} wird nicht durchsucht (zu groß); Ziele dort bitte einzeln eingeben.");
        // Vor dem Aufzählen begrenzen: ein /8 hätte sonst 16 Mio. Adressen im Speicher.
        var total = rangeList.Where(r => r.IsIPv4).Aggregate(System.Numerics.BigInteger.Zero, (sum, r) => sum + r.Count);
        if (total > 4L * options.MaxHosts)
            throw new InvalidOperationException($"{total} Adressen sind mehr als das Limit von {options.MaxHosts}. Bereiche verkleinern.");
        var hosts = rangeList
            .SelectMany(r => r.IsIPv4 ? r.EnumerateHosts() : [])
            .Where(ip => transport.Scope.Check(ip).Allowed)
            .Distinct()
            .Take(options.MaxHosts + 1)
            .ToArray();
        if (hosts.Length > options.MaxHosts)
            throw new InvalidOperationException($"Mehr als {options.MaxHosts} Adressen (Limit). Bereiche verkleinern.");

        var useDns = options.ReverseDns && SafeDns.DnsIsPrivate();
        if (options.ReverseDns && !useDns)
            Report(RunEventLevel.Warning, $"DNS-Rückwärtsauflösung abgeschaltet: Der Rechner nutzt öffentliche DNS-Server ({string.Join(", ", SafeDns.PublicDnsServers())}).");

        Report(RunEventLevel.Info, $"Suche in {hosts.Length} Adressen ({string.Join(", ", rangeList.Select(r => r.Text))})");
        var hits = new ConcurrentBag<Target>();
        var done = 0;
        await Parallel.ForEachAsync(hosts, new ParallelOptions { MaxDegreeOfParallelism = options.Parallelism, CancellationToken = ct }, async (ip, token) =>
        {
            var target = await ProbeHostAsync(ip, options, useDns, token).ConfigureAwait(false);
            var n = Interlocked.Increment(ref done);
            if (target is not null)
            {
                hits.Add(target);
                found?.Report(target);
                Report(RunEventLevel.Success, $"gefunden: {Describe(target)}", target.DisplayName, null, n, hosts.Length);
            }
            else if (n % 64 == 0 || n == hosts.Length)
            {
                Report(RunEventLevel.Step, "Suche läuft", null, null, n, hosts.Length);
            }
        }).ConfigureAwait(false);

        var result = hits.OrderBy(t => IPAddress.Parse(t.Address).GetAddressBytes(), ByteComparer.Instance).ToArray();
        Report(RunEventLevel.Success, $"{result.Length} Systeme gefunden");
        return result;
    }

    private async Task<Target?> ProbeHostAsync(IPAddress ip, DiscoveryOptions options, bool useDns, CancellationToken ct)
    {
        var pingTask = options.UsePing ? SafeProbe.PingAsync(transport, ip, options.ProbeTimeout, ct) : Task.FromResult(false);
        var portTasks = options.TcpPorts.Select(async p => (Port: p, Open: await SafeProbe.TcpOpenAsync(transport, ip, p, options.ProbeTimeout, ct).ConfigureAwait(false))).ToArray();
        var alive = await pingTask.ConfigureAwait(false);
        var open = (await Task.WhenAll(portTasks).ConfigureAwait(false)).Where(p => p.Open).Select(p => p.Port).ToArray();
        if (!alive && open.Length == 0) return null;

        var target = new Target { Address = ip.ToString() };
        foreach (var p in open) target.OpenPorts.Add(p);
        if (useDns) target.HostName = await SafeDns.ReverseLookupAsync(ip, ct).ConfigureAwait(false);

        if (open.Contains(22))
        {
            var banner = await SafeProbe.ReadBannerAsync(transport, ip, 22, options.ProbeTimeout, ct).ConfigureAwait(false);
            if (banner is not null) target.Fingerprints["ssh.banner"] = banner;
        }
        if (open.Contains(443))
            await ProbeRedfishAsync(target, ct).ConfigureAwait(false);
        if (open.Contains(443) && !target.Fingerprints.ContainsKey("redfish.version"))
            await ProbeVsphereAsync(target, ct).ConfigureAwait(false);
        if (open.Contains(ProxmoxFingerprints.Port))
            await ProbeProxmoxAsync(target, ct).ConfigureAwait(false);

        target.Kind = Classify(target);
        transport.Audit.Record(target.Address, "Discovery", "Ping/Port-Check", "gefunden",
            $"Ports {string.Join(",", open)}{(target.HostName is null ? "" : ", " + target.HostName)}");
        return target;
    }

    private async Task ProbeRedfishAsync(Target target, CancellationToken ct)
    {
        // Das Redfish-Stammverzeichnis ist laut Standard ohne Anmeldung lesbar und nennt Hersteller und Produkt.
        try
        {
            var settings = transport.ForDiscovery(TimeSpan.FromSeconds(5));
            using var http = new SafeHttp(settings);
            using var doc = await http.GetJsonAsync(new Uri($"https://{target.Address}/redfish/v1/"), ct).ConfigureAwait(false);
            var root = doc.RootElement;
            target.Fingerprints["redfish.version"] = Str(root, "RedfishVersion") ?? "?";
            if (Str(root, "Vendor") is { } vendor) target.Fingerprints["redfish.vendor"] = vendor;
            if (Str(root, "Product") is { } product) target.Fingerprints["redfish.product"] = product;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Kein Redfish: normal für Webserver, Switches, NAS.
        }
    }

    /// <param name="port">Nur für Tests (Testserver); vSphere antwortet immer auf 443.</param>
    internal async Task ProbeVsphereAsync(Target target, CancellationToken ct, int port = 443)
    {
        // Die Dienstbeschreibung (RetrieveServiceContent) ist ohne Anmeldung abrufbar: vCenter oder ESXi, Version, Build.
        try
        {
            using var vim = new SafeVim(transport.ForDiscovery(TimeSpan.FromSeconds(5)), target.Address, port: port);
            var about = await vim.ConnectAsync(ct).ConfigureAwait(false);
            string? Value(string name) => about.Element(XName.Get(name, "urn:vim25"))?.Value is { Length: > 0 and <= 200 } v ? v : null;
            if (Value("apiType") is not ("VirtualCenter" or "HostAgent")) return;
            target.Fingerprints[VsphereFingerprints.ApiType] = Value("apiType")!;
            if (Value("version") is { } version) target.Fingerprints[VsphereFingerprints.Version] = version;
            if (Value("build") is { } build) target.Fingerprints[VsphereFingerprints.Build] = build;
            if (Value("fullName") is { } product) target.Fingerprints[VsphereFingerprints.Product] = product;
            if (Value("instanceUuid") is { } uuid) target.Fingerprints[VsphereFingerprints.InstanceUuid] = uuid;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Kein vSphere: normal für Webserver, NAS, Firewalls.
        }
    }

    /// <param name="port">Nur für Tests (Testserver); Proxmox antwortet auf 8006.</param>
    internal async Task ProbeProxmoxAsync(Target target, CancellationToken ct, int port = ProxmoxFingerprints.Port)
    {
        // Die Liste der Anmeldebereiche ist ohne Anmeldung lesbar (sonst 401 mit 3 s Verzögerung); jede Antwort nennt
        // den Dienst im Server-Header, und nur Proxmox VE hat den Bereich „pve“ (das Mail Gateway antwortet gleich, hat aber „pmg“).
        // Nur so erkannte Ziele bekommen später das Token. Das schützt vor Verwechslung, nicht vor Täuschung: Ein Gerät im
        // Netz kann beides vorspielen. Deshalb soll das Token nur lesen dürfen (PVEAuditor), siehe Datenblatt.
        try
        {
            using var http = new SafeHttp(transport.ForDiscovery(TimeSpan.FromSeconds(5)));
            var (_, server, body) = await http.ProbeAsync(new Uri(ProxmoxReader.BaseUri(target.Address, port), "access/domains"), ct).ConfigureAwait(false);
            if (ProxmoxFingerprints.IsProxmoxVe(server) && ProxmoxFingerprints.HasPveRealm(body)) target.Fingerprints[ProxmoxFingerprints.Server] = server!;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Kein Proxmox: normal für andere Dienste auf diesem Port.
        }
    }

    internal static TargetKind Classify(Target t)
    {
        if (t.Fingerprints.ContainsKey(VsphereFingerprints.ApiType) || t.Fingerprints.ContainsKey(ProxmoxFingerprints.Server)) return TargetKind.Hypervisor;
        if (t.Fingerprints.ContainsKey("redfish.version")) return TargetKind.Bmc;
        if (t.OpenPorts.Contains(5985) || t.OpenPorts.Contains(5986) || t.OpenPorts.Contains(135) && t.OpenPorts.Contains(445))
            return TargetKind.Windows;
        // Nur die Einstufung im Ergebnis (z. B. bei abgeschalteter Prüfung): Ein Mail Gateway auf 8006 erscheint so auch als
        // Hypervisor, bekommt aber kein Token (das hängt an der Kennung, siehe ProxmoxCollector.AppliesTo).
        if (t.OpenPorts.Contains(8006) || t.OpenPorts.Contains(902)) return TargetKind.Hypervisor;
        var banner = t.Fingerprint("ssh.banner") ?? "";
        if (banner.Contains("OpenSSH", StringComparison.OrdinalIgnoreCase) && !banner.Contains("Cisco", StringComparison.OrdinalIgnoreCase))
            return TargetKind.Linux;
        if (banner.Length > 0) return TargetKind.NetworkDevice;
        return TargetKind.Unknown;
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string Describe(Target t) =>
        $"{t.Kind}, Ports {string.Join(",", t.OpenPorts)}{(t.Fingerprint("redfish.vendor") is { } v ? ", " + v : "")}";

    private void Report(RunEventLevel level, string message, string? target = null, string? collector = null, int? done = null, int? total = null) =>
        progress.Report(new RunEvent(DateTimeOffset.Now, level, message, target, collector, done, total));

    private sealed class ByteComparer : IComparer<byte[]>
    {
        public static readonly ByteComparer Instance = new();

        public int Compare(byte[]? x, byte[]? y)
        {
            if (x is null || y is null) return Comparer<object>.Default.Compare(x, y);
            for (var i = 0; i < Math.Min(x.Length, y.Length); i++)
            {
                var c = x[i].CompareTo(y[i]);
                if (c != 0) return c;
            }
            return x.Length.CompareTo(y.Length);
        }
    }
}
