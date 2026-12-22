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
    /// Probed ports. 22 SSH, 53 DNS (suggestion for the customer's DNS server), 80/443 web/Redfish, 88/389 domain controller
    /// (Kerberos, LDAP), 135/445 Windows,
    /// 161 is UDP (SNMP, via profiles), 623 IPMI is UDP, 5985/5986 WinRM, 8006 Proxmox, 9392 Veeam (console), 9419 Veeam (REST
    /// API from v12), 902 ESXi.
    /// </summary>
    public IReadOnlyList<int> TcpPorts { get; init; } = [22, 53, 80, 88, 135, 389, 443, 445, 902, 5985, 5986, 8006, 9392, 9419];
    public TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromMilliseconds(1500);
    /// <summary>Hosts probed at the same time (limits the load and EDR conspicuousness).</summary>
    public int Parallelism { get; init; } = 32;
    /// <summary>Protection against accidentally huge ranges (e.g. /8).</summary>
    public int MaxHosts { get; init; } = 4096;
    public bool UsePing { get; init; } = true;
    public bool ReverseDns { get; init; } = true;
    /// <summary>The customer's DNS servers (already checked, see <see cref="DnsNames.Usable"/>); empty: Windows resolver with
    /// private DNS.</summary>
    public IReadOnlyList<IPAddress> DnsServers { get; init; } = [];
    /// <summary>Only for tests (responder on localhost).</summary>
    internal int DnsPort { get; init; } = 53;

    /// <summary>Same settings with the project's DNS servers.</summary>
    internal DiscoveryOptions WithDnsServers(IReadOnlyList<IPAddress> servers) => new()
    {
        TcpPorts = TcpPorts, ProbeTimeout = ProbeTimeout, Parallelism = Parallelism, MaxHosts = MaxHosts, UsePing = UsePing,
        ReverseDns = ReverseDns, NetBios = NetBios, DnsServers = servers, DnsPort = DnsPort,
    };
    /// <summary>Query the NetBIOS name (UDP 137, every reachable device).</summary>
    public bool NetBios { get; init; } = true;
}

/// <summary>
/// Finds systems in the allowed ranges and roughly classifies them (Windows, Linux, BMC, …). Only reads: ping, TCP connect, SSH
/// banner, the public Redfish directory (/redfish/v1 without logon), plus for display the neighbor table (MAC), the NetBIOS
/// name, the TLS certificate and the server identification and title of the start page.
/// </summary>
public sealed class DiscoveryService(TransportSettings transport, IProgress<RunEvent> progress)
{
    /// <param name="found">Reports each found system immediately (fully classified), so that the list already grows during
    /// discovery.</param>
    public async Task<IReadOnlyList<Target>> DiscoverAsync(IEnumerable<IpRange> ranges, DiscoveryOptions options, CancellationToken ct,
        IProgress<Target>? found = null)
    {
        var rangeList = ranges.ToArray();
        foreach (var r in rangeList.Where(r => !r.IsIPv4))
            Report(RunEventLevel.Warning, Tr($"IPv6 range {r} is not searched (too large); enter targets there individually."));
        // Limit before enumerating: a /8 would otherwise put 16 million addresses into memory.
        var total = rangeList.Where(r => r.IsIPv4).Aggregate(System.Numerics.BigInteger.Zero, (sum, r) => sum + r.Count);
        if (total > 4L * options.MaxHosts)
            throw new InvalidOperationException(Tr($"{total} addresses are more than the limit of {options.MaxHosts}. Reduce the "
                                                   + $"ranges."));
        var hosts = rangeList
            .SelectMany(r => r.IsIPv4 ? r.EnumerateHosts() : [])
            .Where(ip => transport.Scope.Check(ip).Allowed)
            .Distinct()
            .Take(options.MaxHosts + 1)
            .ToArray();
        if (hosts.Length > options.MaxHosts)
            throw new InvalidOperationException(Tr($"More than {options.MaxHosts} addresses (limit). Reduce the ranges."));

        var names = options.ReverseDns ? new DnsNames(transport, options.DnsServers, DnsNames.QueryTimeout, options.DnsPort) : null;
        if (names is { Active: false })
            Report(RunEventLevel.Warning, Tr($"DNS reverse lookup disabled: this computer uses DNS servers outside the internal "
                                             + $"network ({string.Join(", ", SafeDns.PublicDnsServers())}; local forwarders such as "
                                             + $"127.0.0.1 usually forward to the internet as well), and there is no usable DNS server "
                                             + $"of the customer."));
        if (names is { Active: false }) names = null;

        Report(RunEventLevel.Info, Tr($"Discovery in {hosts.Length} addresses ({string.Join(", ", rangeList.Select(r => r.Text))})"));
        // Once per discovery: reading the list of the own network cards is expensive on Windows.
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
                Report(RunEventLevel.Success, Tr($"found: {Describe(target)}"), target.DisplayName, null, n, hosts.Length);
            }
            else if (n % 64 == 0 || n == hosts.Length)
            {
                Report(RunEventLevel.Step, Tr("Discovery running"), null, null, n, hosts.Length);
            }
        }).ConfigureAwait(false);

        var result = hits.OrderBy(t => t.Address, AddressSort.Comparer).ToArray();
        Report(RunEventLevel.Success, Tr($"{result.Length} systems found"));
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
            // The DNS query is still running: observe its error, otherwise the runtime later reports it as unobserved.
            _ = dnsTask.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            throw;
        }
        // Enter only after the other facts: both write into the same facts.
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
        transport.Audit.Record(target.Address, "Discovery", options.NetBios ? Tr("Ping/port check, NetBIOS, TLS certificate, GET /") : Tr("Ping/port check, TLS certificate, GET /"), Tr("found"),
            $"Ports {string.Join(",", open)}{(target.HostName is null ? "" : ", " + target.HostName)}");
        return target;
    }

    /// <summary>
    /// NetBIOS name, web server, certificate and MAC, for display only. An error here (foreign device, TLS stack, table) only
    /// costs these details, never the discovery; outside the target range it remains an error.
    /// </summary>
    private async Task AddDisplayFactsAsync(Target target, IPAddress ip, DiscoveryOptions options, IReadOnlyDictionary<IPAddress, string> own, CancellationToken ct)
    {
        try
        {
            var open = target.OpenPorts;
            var netBiosTask = options.NetBios ? SafeNetBios.QueryAsync(transport, ip, options.ProbeTimeout, ct) : Task.FromResult<NetBiosInfo?>(null);
            // One after another instead of at the same time: old management boards cope badly with parallel TLS sessions.
            (string? Server, string? Title) web = (null, null);
            if (open.Contains(443)) web = await ProbeWebAsync(target.Address, https: true, ct).ConfigureAwait(false);
            if (web == (null, null) && open.Contains(80)) web = await ProbeWebAsync(target.Address, https: false, ct).ConfigureAwait(false);
            var tls = open.Contains(443) ? await SafeProbe.ReadCertificateAsync(transport, ip, 443, WebTimeout, ct).ConfigureAwait(false) : null;
            var netBios = await netBiosTask.ConfigureAwait(false);
            AddFacts(target, netBios, tls, web);
            // After ping and port probe a device on the same network is in the neighbor table; otherwise Windows names it via
            // NetBIOS.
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
            // Display only: carry on without these details.
        }
    }

    /// <summary>Time limit for web server and certificate: slow management boards need longer for the handshake than for a port
    /// check.</summary>
    private static readonly TimeSpan WebTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Facts for display only (see <see cref="TargetFacts"/>): no effect on classification or connection
    /// names.</summary>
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

    /// <summary>Server identification and title of the start page (without logon, like the rest of the detection).</summary>
    /// <param name="port">Only for tests (test server); otherwise 443 or 80.</param>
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
            return (null, null); // no web server or no response
        }
    }

    /// <summary>Content of &lt;title&gt; (decoded, truncated), otherwise null.</summary>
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
        // According to the standard the Redfish root directory is readable without logon and names vendor and product.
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
            // No Redfish: normal for web servers, switches, NAS.
        }
    }

    /// <param name="port">Only for tests (test server); vSphere always answers on 443.</param>
    internal async Task ProbeVsphereAsync(Target target, CancellationToken ct, int port = 443)
    {
        // The service description (RetrieveServiceContent) is available without logon: vCenter or ESXi, version, build.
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
            // No vSphere: normal for web servers, NAS, firewalls.
        }
    }

    /// <param name="port">Only for tests (test server); Proxmox answers on 8006.</param>
    internal async Task ProbeProxmoxAsync(Target target, CancellationToken ct, int port = ProxmoxFingerprints.Port)
    {
        // The list of logon realms is readable without logon (otherwise 401 with a 3 s delay); every response names
        // the service in the Server header, and only Proxmox VE has the realm "pve" (the Mail Gateway answers the same way but
        // has "pmg").
        // Only targets recognized this way get the token later. That protects against mix-ups, not against deception: a device
        // on the
        // network can fake both. So the token should only be allowed to read (PVEAuditor), see data sheet.
        try
        {
            using var http = new SafeHttp(transport.ForDiscovery(TimeSpan.FromSeconds(5)));
            var (_, server, body) = await http.ProbeAsync(new Uri(ProxmoxReader.BaseUri(target.Address, port), "access/domains"), ct).ConfigureAwait(false);
            if (ProxmoxFingerprints.IsProxmoxVe(server) && ProxmoxFingerprints.HasPveRealm(body)) target.Fingerprints[ProxmoxFingerprints.Server] = server!;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // No Proxmox: normal for other services on this port.
        }
    }

    internal static TargetKind Classify(Target t)
    {
        if (t.Fingerprints.ContainsKey(VsphereFingerprints.ApiType) || t.Fingerprints.ContainsKey(ProxmoxFingerprints.Server)) return TargetKind.Hypervisor;
        if (t.Fingerprints.ContainsKey("redfish.version")) return TargetKind.Bmc;
        if (t.OpenPorts.Contains(5985) || t.OpenPorts.Contains(5986) || t.OpenPorts.Contains(135) && t.OpenPorts.Contains(445))
            return TargetKind.Windows;
        // Only the classification in the result (e.g. with the probe turned off): a Mail Gateway on 8006 thus also appears as a
        // hypervisor but gets no token (that depends on the identification, see ProxmoxCollector.AppliesTo).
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
