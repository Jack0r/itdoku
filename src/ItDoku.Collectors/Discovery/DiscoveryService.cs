using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using ItDoku.Transports.Probe;
using ItDoku.Transports.Vim;

namespace ItDoku.Collectors.Discovery;

public sealed class DiscoveryOptions
{
    /// <summary>
    /// Geprüfte Ports. 22 SSH, 53 DNS (Vorschlag als DNS-Server des Kunden), 80/443 Web/Redfish, 88/389 Domänencontroller (Kerberos, LDAP), 135/445 Windows,
    /// 161 ist UDP (SNMP, über Profile), 623 IPMI ist UDP, 5985/5986 WinRM, 8006 Proxmox, 9392 Veeam (Konsole), 9419 Veeam (REST-API ab v12), 902 ESXi.
    /// </summary>
    public IReadOnlyList<int> TcpPorts { get; init; } = [22, 53, 80, 88, 135, 389, 443, 445, 902, 5985, 5986, 8006, 9392, 9419];
    public TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromMilliseconds(1500);
    /// <summary>Gleichzeitig geprüfte Hosts (begrenzt die Last und EDR-Auffälligkeit).</summary>
    public int Parallelism { get; init; } = 32;
    /// <summary>Schutz vor versehentlich riesigen Bereichen (z. B. /8).</summary>
    public int MaxHosts { get; init; } = 4096;
    public bool UsePing { get; init; } = true;
    public bool ReverseDns { get; init; } = true;
    /// <summary>DNS-Server des Kunden (schon geprüft, siehe <see cref="DnsNames.Usable"/>); leer: Windows-Resolver bei privatem DNS.</summary>
    public IReadOnlyList<IPAddress> DnsServers { get; init; } = [];
    /// <summary>Nur für Tests (Antwortgeber auf localhost).</summary>
    internal int DnsPort { get; init; } = 53;

    /// <summary>Gleiche Einstellungen mit den DNS-Servern des Projekts.</summary>
    internal DiscoveryOptions WithDnsServers(IReadOnlyList<IPAddress> servers) => new()
    {
        TcpPorts = TcpPorts, ProbeTimeout = ProbeTimeout, Parallelism = Parallelism, MaxHosts = MaxHosts, UsePing = UsePing,
        ReverseDns = ReverseDns, NetBios = NetBios, DnsServers = servers, DnsPort = DnsPort,
    };
    /// <summary>NetBIOS-Name abfragen (UDP 137, jedes erreichbare Gerät).</summary>
    public bool NetBios { get; init; } = true;
}

/// <summary>
/// Findet Systeme in den freigegebenen Bereichen und ordnet sie grob ein (Windows, Linux,
/// BMC, …). Liest nur: Ping, TCP-Verbindungsaufbau, SSH-Banner, das öffentliche
/// Redfish-Verzeichnis (/redfish/v1 ohne Anmeldung), dazu für die Anzeige die Nachbartabelle (MAC),
/// den NetBIOS-Namen, das TLS-Zertifikat und Server-Kennung und Titel der Startseite.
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

        var names = options.ReverseDns ? new DnsNames(transport, options.DnsServers, DnsNames.QueryTimeout, options.DnsPort) : null;
        if (names is { Active: false })
            Report(RunEventLevel.Warning, $"DNS-Rückwärtsauflösung abgeschaltet: Der Rechner nutzt DNS-Server außerhalb des internen Netzes ({string.Join(", ", SafeDns.PublicDnsServers())}; "
                                          + "auch lokale Weiterleiter wie 127.0.0.1 leiten meist ins Internet weiter), und es gibt keinen nutzbaren DNS-Server des Kunden.");
        if (names is { Active: false }) names = null;

        Report(RunEventLevel.Info, $"Suche in {hosts.Length} Adressen ({string.Join(", ", rangeList.Select(r => r.Text))})");
        // Einmal je Suche: Die Liste der eigenen Netzwerkkarten zu lesen ist unter Windows teuer.
        var own = SafeNeighbors.OwnAddresses();
        var hits = new ConcurrentBag<Target>();
        var done = 0;
        await Parallel.ForEachAsync(hosts, new ParallelOptions { MaxDegreeOfParallelism = options.Parallelism, CancellationToken = ct }, async (ip, token) =>
        {
            var target = await ProbeHostAsync(ip, options, names, own, token).ConfigureAwait(false);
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

        var result = hits.OrderBy(t => t.Address, AddressSort.Comparer).ToArray();
        Report(RunEventLevel.Success, $"{result.Length} Systeme gefunden");
        return result;
    }

    internal async Task<Target?> ProbeHostAsync(IPAddress ip, DiscoveryOptions options, DnsNames? names, IReadOnlyDictionary<IPAddress, string> own, CancellationToken ct)
    {
        var pingTask = options.UsePing ? SafeProbe.PingAsync(transport, ip, options.ProbeTimeout, ct) : Task.FromResult<SafeProbe.PingResult?>(null);
        var portTasks = options.TcpPorts.Select(async p => (Port: p, Open: await SafeProbe.TcpOpenAsync(transport, ip, p, options.ProbeTimeout, ct).ConfigureAwait(false))).ToArray();
        var ping = await pingTask.ConfigureAwait(false);
        var open = (await Task.WhenAll(portTasks).ConfigureAwait(false)).Where(p => p.Open).Select(p => p.Port).ToArray();
        if (ping is null && open.Length == 0) return null;

        var target = new Target { Address = ip.ToString() };
        foreach (var p in open) target.OpenPorts.Add(p);
        if (ping is not null)
        {
            target.Fingerprints[TargetFacts.PingMs] = ping.RoundtripMs.ToString(CultureInfo.InvariantCulture);
            if (ping.Ttl is { } ttl) target.Fingerprints[TargetFacts.PingTtl] = ttl.ToString(CultureInfo.InvariantCulture);
        }

        var dnsTask = names is null ? Task.FromResult<DnsNames.Result?>(null) : names.LookupAsync(ip, ct);
        try
        {
            await AddDisplayFactsAsync(target, ip, options, own, ct).ConfigureAwait(false);
        }
        catch
        {
            // Die DNS-Abfrage läuft noch: ihren Fehler beobachten, sonst meldet ihn die Laufzeit später als unbeobachtet.
            _ = dnsTask.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            throw;
        }
        // Erst nach den übrigen Merkmalen eintragen: Beide schreiben in dieselben Merkmale.
        if (await dnsTask.ConfigureAwait(false) is { } dns) DnsNames.Apply(target, dns);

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
        transport.Audit.Record(target.Address, "Discovery", options.NetBios ? "Ping/Port-Check, NetBIOS, TLS-Zertifikat, GET /" : "Ping/Port-Check, TLS-Zertifikat, GET /", "gefunden",
            $"Ports {string.Join(",", open)}{(target.HostName is null ? "" : ", " + target.HostName)}");
        return target;
    }

    /// <summary>
    /// NetBIOS-Name, Webserver, Zertifikat und MAC, nur zur Anzeige. Ein Fehler dabei (fremdes Gerät, TLS-Stapel, Tabelle)
    /// kostet nur diese Angaben, nie die Suche; außerhalb des Zielbereichs bleibt es ein Fehler.
    /// </summary>
    private async Task AddDisplayFactsAsync(Target target, IPAddress ip, DiscoveryOptions options, IReadOnlyDictionary<IPAddress, string> own, CancellationToken ct)
    {
        try
        {
            var open = target.OpenPorts;
            var netBiosTask = options.NetBios ? SafeNetBios.QueryAsync(transport, ip, options.ProbeTimeout, ct) : Task.FromResult<NetBiosInfo?>(null);
            // Nacheinander statt gleichzeitig: Alte Management-Boards vertragen parallele TLS-Sitzungen schlecht.
            (string? Server, string? Title) web = (null, null);
            if (open.Contains(443)) web = await ProbeWebAsync(target.Address, https: true, ct).ConfigureAwait(false);
            if (web == (null, null) && open.Contains(80)) web = await ProbeWebAsync(target.Address, https: false, ct).ConfigureAwait(false);
            var tls = open.Contains(443) ? await SafeProbe.ReadCertificateAsync(transport, ip, 443, WebTimeout, ct).ConfigureAwait(false) : null;
            var netBios = await netBiosTask.ConfigureAwait(false);
            AddFacts(target, netBios, tls, web);
            // Nach Ping und Port-Prüfung steht ein Gerät im selben Netz in der Nachbartabelle; sonst nennt es Windows per NetBIOS.
            if (SafeNeighbors.MacFor(transport, ip, own) is { } neighbor)
            {
                target.Fingerprints[TargetFacts.Mac] = neighbor.Mac;
                target.Fingerprints[TargetFacts.MacSource] = neighbor.Source;
            }
            else if (netBios?.Mac is { } mac)
            {
                target.Fingerprints[TargetFacts.Mac] = mac;
                target.Fingerprints[TargetFacts.MacSource] = "NetBIOS";
            }
        }
        catch (Exception ex) when (ex is not ScopeViolationException && (ex is not OperationCanceledException || !ct.IsCancellationRequested))
        {
            // Nur Anzeige: ohne diese Angaben weiter.
        }
    }

    /// <summary>Zeitlimit für Webserver und Zertifikat: langsame Management-Boards brauchen für den Handshake länger als für einen Port-Check.</summary>
    private static readonly TimeSpan WebTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Merkmale nur zur Anzeige (siehe <see cref="TargetFacts"/>): keine Wirkung auf Einstufung oder Verbindungsnamen.</summary>
    internal static void AddFacts(Target target, NetBiosInfo? netBios, TlsCertificateInfo? tls, (string? Server, string? Title) web)
    {
        void Set(string key, string? value)
        {
            if (TargetFacts.Clean(value) is { } clean) target.Fingerprints[key] = clean;
        }
        Set(TargetFacts.NetBiosName, netBios?.Name);
        Set(TargetFacts.NetBiosGroup, netBios?.Group);
        Set(TargetFacts.TlsSubject, tls?.Subject);
        Set(TargetFacts.TlsIssuer, tls?.Issuer);
        if (tls is not null) Set(TargetFacts.TlsNotAfter, tls.NotAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        Set(TargetFacts.HttpServer, web.Server);
        Set(TargetFacts.HttpTitle, web.Title);
    }

    /// <summary>Server-Kennung und Titel der Startseite (ohne Anmeldung, wie die übrige Erkennung).</summary>
    /// <param name="port">Nur für Tests (Testserver); sonst 443 bzw. 80.</param>
    internal async Task<(string? Server, string? Title)> ProbeWebAsync(string address, bool https, CancellationToken ct, int? port = null)
    {
        try
        {
            using var http = new SafeHttp(transport.ForDiscovery(WebTimeout));
            var uri = new UriBuilder(https ? "https" : "http", address, port ?? (https ? 443 : 80), "/").Uri;
            var (_, server, body) = await http.ProbeAsync(uri, ct).ConfigureAwait(false);
            return (server, PageTitle(body));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (null, null); // kein Webserver oder keine Antwort
        }
    }

    /// <summary>Inhalt von &lt;title&gt; (dekodiert, gekürzt), sonst null.</summary>
    internal static string? PageTitle(string? html)
    {
        if (html is null) return null;
        try
        {
            var m = Regex.Match(html, @"<title[^>]*>(.*?)</title\s*>", RegexOptions.IgnoreCase | RegexOptions.Singleline, TimeSpan.FromMilliseconds(200));
            return m.Success ? TargetFacts.Clean(WebUtility.HtmlDecode(m.Groups[1].Value), 100) : null;
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }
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
}
