using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Proxmox;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// Proxmox VE gegen einen HTTPS-Testserver mit erfundenen API-Antworten (<see cref="ProxmoxFake"/>): Token-Regeln,
/// Token-Header, Erkennung ohne Anmeldung, Lesen eines Zwei-Knoten-Clusters, Cluster nur einmal lesen, Planung und Dokument.
/// Nicht lokal testbar: ein echter Proxmox-Server (Rechte eines echten Tokens, Antwort eines ausgefallenen Knotens).
/// </summary>
public sealed class ProxmoxTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Token(string id = ProxmoxFake.TokenId, string secret = ProxmoxFake.Secret,
        CredentialPurpose purpose = CredentialPurpose.Virtualization) =>
        new() { Name = "ZZZ QA Proxmox", Kind = CredentialKind.ApiToken, UserName = id, Secret = CredentialProfile.ToSecure(secret), Purpose = purpose };

    private static TransportSettings Transport(MemoryAuditSink? audit = null) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };

    private static (CollectContext Ctx, CollectorOutput Output) Context(CredentialProfile token, RunShared? shared = null, string host = "zzzqa-pve1",
        MemoryAuditSink? audit = null, string address = "127.0.0.1")
    {
        var output = new CollectorOutput { Collector = "proxmox", Target = address, HostName = host, Category = CollectorCategory.Virtualization };
        return (new CollectContext(new Target { Address = address, HostName = host }, token, Transport(audit), output, _ => { }, Ct, shared: shared), output);
    }

    private static Uri Api(TestHttpServer server) => ProxmoxReader.BaseUri("127.0.0.1", server.Port);

    /// <param name="address">Adresse, unter der die Suche das Ziel gefunden hat (Schlüssel für Einzelserver); gefragt wird immer der Testserver.</param>
    private static async Task<(JsonObject Data, CollectorOutput Output, TestHttpServer Server)> Read(ProxmoxFake fake, RunShared? shared = null,
        string host = "zzzqa-pve1", string address = "127.0.0.1")
    {
        var server = new TestHttpServer(fake.Respond, tls: true);
        var token = Token();
        var (ctx, output) = Context(token, shared, host, address: address);
        var data = await ProxmoxReader.ReadAsync(ctx, token, Api(server), Ct);
        return (data, output, server);
    }

    private static string[] Paths(TestHttpServer server) => server.RequestLines.Select(l => l.Split(' ')[1]).ToArray();

    private static string Serialized(CollectorOutput output) => JsonSerializer.Serialize(output, RunStore.Json);

    private static JsonObject Find(JsonNode? list, string key, object value) =>
        list!.AsArray().OfType<JsonObject>().Single(o => o[key]?.ToString() == value.ToString());

    // ---------- Token-Regeln ----------

    [Theory]
    [InlineData("itdoku@pve!zzzqa")]
    [InlineData("zzzqa.doku@pam!zzzqa-1")]
    [InlineData("zzzqa_doku@zzzqa-ad!t.ok_en")]
    public void Token_ids_in_proxmox_form_are_accepted(string id) => Assert.Null(ProxmoxTokens.IdProblem(id));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("itdoku@pve")] // ohne „!“
    [InlineData("itdoku!zzzqa")] // ohne Realm
    [InlineData("@pve!zzzqa")] // ohne Benutzer
    [InlineData("itdoku@pve!")] // ohne Tokenname
    [InlineData("it doku@pve!zzzqa")]
    [InlineData("itdoku@pve!zzz qa")]
    [InlineData("itdoku@pve!zzzqa\r\n")]
    [InlineData("itdoku@pve!zzzqa\n")]
    [InlineData("itdoku@pve!zzzqa\r")]
    [InlineData("itdoku@pve\r\nX-Zzzqa: 1!zzzqa")]
    [InlineData("it=doku@pve!zzzqa")]
    [InlineData("it/doku@pve!zzzqa")]
    [InlineData("it:doku@pve!zzzqa")]
    [InlineData("itdoku@pve!zzzqa=x")]
    [InlineData("itdoku@pve!1zzzqa")] // Tokenname beginnt mit einem Buchstaben
    public void Token_ids_with_wrong_form_or_header_characters_are_rejected(string? id)
    {
        Assert.Equal($"Token-ID bitte als benutzer@realm!tokenname angeben (z. B. {ProxmoxTokens.Example}).", ProxmoxTokens.IdProblem(id));
        // Gegenprobe: Die Beispiel-ID aus dem Fehlertext selbst ist gültig.
        Assert.Null(ProxmoxTokens.IdProblem(ProxmoxTokens.Example));
    }

    [Theory]
    [InlineData(ProxmoxFake.Secret, true)]
    [InlineData("5F0C1A2B-3C4D-4E5F-8A9B-0C1D2E3F4A5B", true)]
    [InlineData("zzzqa-kein-uuid", false)]
    [InlineData("zzzqa-kein-uuid-zzzqa-kein-uuid-zzzq", false)] // 36 Zeichen, aber keine UUID
    [InlineData(ProxmoxFake.Secret + "\r\n", false)]
    [InlineData(ProxmoxFake.Secret + "\n", false)]
    [InlineData(ProxmoxFake.Secret + " ", false)]
    [InlineData("{" + ProxmoxFake.Secret + "}", false)]
    [InlineData("5f0c1a2b3c4d4e5f8a9b0c1d2e3f4a5b", false)] // ohne Bindestriche
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Token_secret_must_be_a_uuid(string? secret, bool valid) => Assert.Equal(valid, ProxmoxTokens.IsValidSecret(secret));

    // ---------- Header und Transport ----------

    [Fact]
    public async Task Token_is_sent_once_in_the_pve_header_over_https()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(200, """{"data":{"version":"8.2.4"}}"""), tls: true);
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Transport(audit), HttpWritePolicy.ReadOnly, Token(), "127.0.0.1", deviceAccounts: true);

        using var doc = await http.GetJsonAsync(new Uri(server.BaseUri, "api2/json/version"), Ct);

        Assert.Equal("8.2.4", doc.RootElement.GetProperty("data").GetProperty("version").GetString());
        var lines = server.Requests.Single().Split("\r\n");
        var auth = Assert.Single(lines, l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase));
        Assert.Equal($"Authorization: PVEAPIToken={ProxmoxFake.TokenId}={ProxmoxFake.Secret}", auth);
        Assert.DoesNotContain(lines, l => l.Contains("Basic", StringComparison.Ordinal));
        // Das Secret steht nie im Audit-Protokoll (Gegenprobe: die Anfrage selbst ist dort vermerkt).
        Assert.Contains(audit.Entries, e => e.Operation == "GET /api2/json/version");
        Assert.DoesNotContain(ProxmoxFake.Secret, JsonSerializer.Serialize(audit.Entries), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Probe_gives_up_when_the_body_never_arrives()
    {
        // Ein Gerät schickt Header (Proxmox-Kennung, 200) und dann den Rumpf nie: Die Erkennung darf daran nicht hängen.
        using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var serve = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(stop.Token);
            var stream = client.GetStream();
            var buffer = new byte[4096];
            _ = await stream.ReadAsync(buffer, stop.Token);
            var head = "HTTP/1.1 200 OK\r\nServer: pve-api-daemon/3.0\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n{\"data\":[";
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(head), stop.Token);
            try { await Task.Delay(Timeout.Infinite, stop.Token); } catch (OperationCanceledException) { }
        }, Ct);
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(1) };
        using var anonymous = new SafeHttp(transport);

        var watch = System.Diagnostics.Stopwatch.StartNew();
        // WaitAsync: Ein Rückfall soll als Fehler auffallen, nicht den Testlauf aufhalten.
        var ex = await Assert.ThrowsAsync<TimeoutException>(() => anonymous.ProbeAsync(new Uri($"http://127.0.0.1:{port}/api2/json/access/domains"), Ct).WaitAsync(TimeSpan.FromSeconds(10), Ct));
        // Der eigene Text, nicht die TimeoutException von WaitAsync.
        Assert.StartsWith("Keine vollständige Antwort", ex.Message, StringComparison.Ordinal);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(8), $"Dauer {watch.Elapsed}");
        await stop.CancelAsync();
        await serve;
    }

    [Fact]
    public async Task Probe_refuses_an_instance_with_session_headers()
    {
        using var http = new SafeHttp(Transport());
        http.SetSessionHeader("X-Auth-Token", "zzzqa");
        await Assert.ThrowsAsync<InvalidOperationException>(() => http.ProbeAsync(new Uri("https://127.0.0.1:1/"), Ct));
    }

    [Theory]
    [InlineData("X-Auth-Token")]
    [InlineData("vmware-api-session-id")]
    public async Task Session_headers_are_never_sent_over_plain_http(string header)
    {
        // Ein Sitzungs-Token (Redfish, vSphere) berechtigt wie das Kennwort: nie unverschlüsselt.
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(200, """{"data":{}}"""));
        using var http = new SafeHttp(Transport());
        http.SetSessionHeader(header, "zzzqa-sitzung");

        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.GetJsonAsync(new Uri(server.BaseUri, "x"), Ct));
        Assert.Equal(0, server.Connections);

        // Positivkontrolle: über HTTPS geht derselbe Header mit.
        await using var tls = new TestHttpServer(_ => TestHttpServer.Response(200, """{"data":{}}"""), tls: true);
        using var doc = await http.GetJsonAsync(new Uri(tls.BaseUri, "x"), Ct);
        Assert.Contains(header + ": zzzqa-sitzung", tls.Requests.Single(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Csrf_header_of_proxmox_ticket_logins_is_not_allowed()
    {
        // Nur Tokens, keine Ticket-Anmeldung: Der CSRF-Header wird nie gebraucht und ist nicht freigegeben.
        using var http = new SafeHttp(Transport());
        Assert.Throws<ReadOnlyViolationException>(() => http.SetSessionHeader("CSRFPreventionToken", "zzzqa"));
        // Gegenprobe: ein freigegebener Header.
        http.SetSessionHeader("X-Auth-Token", "zzzqa");
    }

    [Fact]
    public async Task Token_is_never_sent_over_plain_http()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(200, """{"data":{}}"""));
        using var http = new SafeHttp(Transport(), HttpWritePolicy.ReadOnly, Token(), "127.0.0.1", deviceAccounts: true);

        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.GetJsonAsync(new Uri(server.BaseUri, "api2/json/version"), Ct));

        Assert.Empty(server.RequestLines);
        Assert.Equal(0, server.Connections);
        // Positivkontrolle: Ohne Zugangsdaten geht dieselbe Anfrage über http durch (die Sperre hängt am Token-Header).
        using var anonymous = new SafeHttp(Transport());
        using var doc = await anonymous.GetJsonAsync(new Uri(server.BaseUri, "api2/json/version"), Ct);
        Assert.Single(server.RequestLines);
        Assert.DoesNotContain("Authorization:", server.Requests.Single(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(ProxmoxFake.TokenId, "zzzqa-kein-uuid")]
    [InlineData(ProxmoxFake.TokenId, ProxmoxFake.Secret + "\r\nX-Zzzqa: 1")]
    [InlineData("itdoku@pve", ProxmoxFake.Secret)]
    [InlineData("itdoku@pve!zzzqa\n", ProxmoxFake.Secret)]
    public void Transport_rejects_a_token_profile_that_would_break_the_header(string id, string secret)
    {
        Assert.Throws<ArgumentException>(() => new SafeHttp(Transport(), basicAuth: Token(id, secret)));
        // Positivkontrolle: ein gültiges Token wird angenommen.
        using var ok = new SafeHttp(Transport(), basicAuth: Token());
    }

    [Fact]
    public async Task Probe_returns_status_and_server_header_without_credentials()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(401, "", "Server: pve-api-daemon/3.0"), tls: true);
        using var anonymous = new SafeHttp(Transport());

        var (status, header, body) = await anonymous.ProbeAsync(new Uri(server.BaseUri, "api2/json/access/domains"), Ct);

        Assert.Equal(401, status);
        Assert.Equal("pve-api-daemon/3.0", header);
        // Bei Fehlern kein Antworttext (nur ein erfolgreiches GET liefert die Bereichsliste).
        Assert.Null(body);
        Assert.DoesNotContain("Authorization:", server.Requests.Single(), StringComparison.OrdinalIgnoreCase);

        // Mit Zugangsdaten nie: Hierüber ginge sonst ein Token an einen ungeprüften Dienst.
        using var withToken = new SafeHttp(Transport(), basicAuth: Token());
        await Assert.ThrowsAsync<InvalidOperationException>(() => withToken.ProbeAsync(new Uri(server.BaseUri, "api2/json/access/domains"), Ct));
        Assert.Single(server.RequestLines);
    }

    // ---------- Erkennung ----------

    // Wie Proxmox VE ab Werk: die fest eingebauten Bereiche „pam“ und „pve“.
    private const string PveRealms = """{"data":[{"realm":"pam","type":"pam"},{"realm":"pve","type":"pve"}]}""";

    private static Task<(Target Target, TestHttpServer Server)> Probe(params string[] headers) => ProbeWith(PveRealms, headers);

    private static async Task<(Target Target, TestHttpServer Server)> ProbeWith(string body, params string[] headers)
    {
        var server = new TestHttpServer(_ => TestHttpServer.Response(200, body, headers), tls: true);
        var discovery = new DiscoveryService(Transport(), new SyncProgress<RunEvent>(_ => { }));
        var target = new Target { Address = "127.0.0.1" };
        await discovery.ProbeProxmoxAsync(target, Ct, server.Port);
        return (target, server);
    }

    [Fact]
    public async Task Discovery_marks_proxmox_by_its_server_header_without_logging_in()
    {
        var (target, server) = await Probe("Server: pve-api-daemon/3.0");
        await using var _s = server;

        Assert.Equal("pve-api-daemon/3.0", target.Fingerprint(ProxmoxFingerprints.Server));
        Assert.Equal(TargetKind.Hypervisor, DiscoveryService.Classify(target));
        Assert.True(new ProxmoxCollector().AppliesTo(target));
        Assert.Equal(["GET /api2/json/access/domains HTTP/1.1"], server.RequestLines);
        Assert.DoesNotContain("Authorization:", server.Requests.Single(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("Server: nginx")]
    [InlineData("Server: proxmox-backup-api")]
    [InlineData(null)]
    public async Task Discovery_ignores_other_services_on_the_port(string? header)
    {
        var (target, server) = await Probe(header is null ? [] : [header]);
        await using var _s = server;

        // Der Dienst wurde gefragt (sonst bewiese das leere Ergebnis nichts), aber nicht als Proxmox erkannt.
        Assert.Single(server.RequestLines);
        Assert.Empty(target.Fingerprints);
        Assert.NotEqual(TargetKind.Hypervisor, DiscoveryService.Classify(target));
        Assert.False(new ProxmoxCollector().AppliesTo(target));
    }

    [Theory]
    // Proxmox Mail Gateway: gleicher Server-Header auf 8006, aber Bereiche „pam“ und „pmg“.
    [InlineData("""{"data":[{"realm":"pam","type":"pam"},{"realm":"pmg","type":"pmg"}]}""")]
    [InlineData("""{"data":[]}""")]
    [InlineData("""{"data":{"type":"pve"}}""")]
    [InlineData("""[{"realm":"pve","type":"pve"}]""")]
    [InlineData("kein JSON")]
    [InlineData("")]
    public async Task Discovery_needs_the_pve_realm_besides_the_header(string body)
    {
        var (target, server) = await ProbeWith(body, "Server: pve-api-daemon/3.0");
        await using var _s = server;

        Assert.Single(server.RequestLines);
        Assert.Empty(target.Fingerprints);
        Assert.False(new ProxmoxCollector().AppliesTo(target));
    }

    [Fact]
    public void Pve_realm_check_accepts_only_a_realm_list_with_type_pve()
    {
        Assert.True(ProxmoxFingerprints.HasPveRealm(PveRealms));
        Assert.True(ProxmoxFingerprints.HasPveRealm("""{"data":[{"realm":"zzzqa-ad","type":"ad"},{"realm":"pve","type":"pve"}]}"""));
        // Gegenproben: der Name allein (ein Bereich „pve“ anderen Typs) und ein Typ als Zahl zählen nicht.
        Assert.False(ProxmoxFingerprints.HasPveRealm("""{"data":[{"realm":"pve","type":"ldap"}]}"""));
        Assert.False(ProxmoxFingerprints.HasPveRealm("""{"data":[{"type":1}]}"""));
        Assert.False(ProxmoxFingerprints.HasPveRealm(null));
    }

    [Fact]
    public async Task Discovery_reads_at_most_64_KiB_of_the_realm_list()
    {
        // Ein riesiger Antworttext wird abgeschnitten und ist dann kein gültiges JSON: nicht als Proxmox erkannt.
        var huge = """{"data":[{"realm":"pve","type":"pve","comment":" """ + new string('x', 200_000) + """ "}]}""";
        var (target, server) = await ProbeWith(huge, "Server: pve-api-daemon/3.0");
        await using var _s = server;
        Assert.Empty(target.Fingerprints);

        using var anonymous = new SafeHttp(Transport());
        var (_, _, body) = await anonymous.ProbeAsync(new Uri(server.BaseUri, "api2/json/access/domains"), Ct);
        Assert.Equal(SafeHttp.MaxProbeBodyBytes, body!.Length);
    }

    [Theory]
    [InlineData("pve-api-daemon/3.0", true)]
    [InlineData(" PVE-API-DAEMON/3.0 ", true)]
    [InlineData("pmg-api-daemon/3.0", false)]
    [InlineData("nginx", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Proxmox_ve_is_told_apart_by_the_server_header(string? server, bool expected) =>
        Assert.Equal(expected, ProxmoxFingerprints.IsProxmoxVe(server));

    [Fact]
    public void Overlong_server_header_is_not_taken_over()
    {
        Assert.False(ProxmoxFingerprints.IsProxmoxVe("pve-api-daemon/" + new string('x', 200)));
        // Gegenprobe: knapp unter der Grenze schon.
        Assert.True(ProxmoxFingerprints.IsProxmoxVe("pve-api-daemon/" + new string('x', 180)));
    }

    // ---------- Lesen ----------

    [Fact]
    public async Task Reads_cluster_nodes_storage_network_guests_and_jobs()
    {
        var (data, output, server) = await Read(new ProxmoxFake());
        await using var _s = server;

        // Jeder Teil hat geantwortet: Ein Pfadfehler zwischen Fake und Reader fiele sonst nur als fehlende Daten auf.
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Warnings);
        Assert.Empty(output.Errors);
        Assert.Same(data, output.Data["proxmox"]);
        Assert.All(server.RequestLines, l => Assert.StartsWith("GET /api2/json/", l, StringComparison.Ordinal));
        Assert.Equal("/api2/json/version", Paths(server)[0]);
        Assert.DoesNotContain(Paths(server), p => p.Contains("ceph", StringComparison.Ordinal));

        Assert.Equal("8.2.4", (string?)data["about"]!["version"]);
        Assert.Equal("zzzqa-pve1", (string?)data["about"]!["readVia"]);
        Assert.Equal("zzzqa-cluster", (string?)data["cluster"]!["name"]);
        Assert.Equal(2L, (long?)data["cluster"]!["nodes"]);
        Assert.True((bool?)data["cluster"]!["quorate"]);

        var pve1 = Find(data["nodes"], "name", "zzzqa-pve1");
        Assert.Equal(2, data["nodes"]!.AsArray().Count);
        Assert.Equal("10.0.0.11", (string?)pve1["ip"]);
        Assert.True((bool?)pve1["online"]);
        Assert.Equal("pve-manager/8.2.4/faa83925c9641325", (string?)pve1["pveVersion"]);
        Assert.Equal("6.8.12-1-pve", (string?)pve1["kernel"]);
        Assert.Equal("ZZZ QA CPU 4210", (string?)pve1["cpuModel"]);
        // Proxmox meldet 8 Kerne je Sockel; abgelegt wird die Summe wie bei vSphere.
        Assert.Equal([2L, 16L, 32L], new[] { "cpuSockets", "cpuCores", "cpuThreads" }.Select(k => (long?)pve1[k]));
        Assert.Equal(68719476736L, (long?)pve1["memoryBytes"]);
        Assert.Equal("efi", (string?)pve1["bootMode"]);
        var sub = pve1["subscription"]!;
        Assert.Equal("active", (string?)sub["status"]);
        Assert.Equal("c", (string?)sub["level"]);
        Assert.Equal("2027-01-31", (string?)sub["nextDueDate"]);
        Assert.Equal("…12345", (string?)sub["keyEnd"]);

        Assert.Equal(4, data["storages"]!.AsArray().Count);
        var nfs = data["storages"]!.AsArray().OfType<JsonObject>().Where(s => (string?)s["name"] == "zzzqa-nfs").ToList();
        Assert.Equal(["zzzqa-pve1", "zzzqa-pve2"], nfs.Select(s => (string?)s["node"]));
        Assert.All(nfs, s => Assert.True((bool?)s["shared"]));
        Assert.Equal(2048 * ProxmoxFake.GiB, (long?)nfs[0]["capacityBytes"]);
        Assert.False((bool?)data["storages"]!.AsArray().OfType<JsonObject>().First(s => (string?)s["name"] == "local-lvm")["shared"]);

        var net = pve1["network"]!;
        var bridge = Find(net, "iface", "vmbr0");
        Assert.Equal("bridge", (string?)bridge["type"]);
        Assert.Equal("eno1", (string?)bridge["bridgePorts"]);
        Assert.True((bool?)bridge["vlanAware"]);
        Assert.Equal("10.0.0.11/24", (string?)bridge["cidr"]);
        Assert.Equal("10.0.0.1", (string?)bridge["gateway"]);
        Assert.Equal("ZZZ QA LAN", (string?)bridge["comment"]);
        var bond = Find(net, "iface", "bond0");
        Assert.Equal("eno2 eno3", (string?)bond["slaves"]);
        Assert.Equal("802.3ad", (string?)bond["bondMode"]);
        Assert.Equal(9000L, (long?)bond["mtu"]);
        var vlan = Find(net, "iface", "vmbr0.20");
        Assert.Equal(20L, (long?)vlan["vlanId"]);
        Assert.Equal("vmbr0", (string?)vlan["vlanRawDevice"]);
        Assert.Equal("10.0.20.11/24", (string?)vlan["cidr"]);

        var guests = data["guests"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal([100L, 101L, 102L, 9000L], guests.Select(g => (long?)g["vmid"]));
        var vm = guests[0];
        Assert.Equal("qemu", (string?)vm["kind"]);
        Assert.Equal("zzzqa-app01", (string?)vm["name"]);
        Assert.Equal("zzzqa-pve1", (string?)vm["node"]);
        Assert.Equal("started", (string?)vm["haState"]);
        Assert.False((bool?)vm["template"]);
        Assert.True((bool?)vm["agent"]);
        Assert.Equal("ZZZ QA Notiz App-Server", (string?)vm["description"]);
        Assert.Equal(8192L, (long?)vm["memoryMb"]);
        var scsi = Find(vm["disks"], "key", "scsi0");
        Assert.Equal("local-lvm", (string?)scsi["storage"]);
        Assert.Equal("32G", (string?)scsi["size"]);
        Assert.Equal("cdrom", (string?)Find(vm["disks"], "key", "ide2")["media"]);
        var nic = Assert.Single(vm["nics"]!.AsArray())!;
        Assert.Equal("virtio", (string?)nic["model"]);
        Assert.Equal("BC:24:11:00:00:01", (string?)nic["mac"]);
        Assert.Equal("vmbr0", (string?)nic["bridge"]);
        Assert.Equal("10", (string?)nic["vlan"]);
        Assert.True((bool?)nic["firewall"]);
        Assert.Equal(["10.0.0.51"], vm["ips"]!.AsArray().Select(i => (string?)i));

        var ct = guests[1];
        Assert.Equal("lxc", (string?)ct["kind"]);
        Assert.True((bool?)ct["unprivileged"]);
        Assert.Null(ct["agent"]); // nur bei VMs
        var mp = Find(ct["disks"], "key", "mp0");
        Assert.Equal("zzzqa-nfs", (string?)mp["storage"]);
        Assert.Equal("100G", (string?)mp["size"]);
        Assert.Equal("/srv/daten", (string?)mp["mountPoint"]);
        Assert.Equal("local-lvm", (string?)Find(ct["disks"], "key", "rootfs")["storage"]);
        var ctNic = Assert.Single(ct["nics"]!.AsArray())!;
        Assert.Equal("eth0", (string?)ctNic["name"]);
        Assert.Equal("BC:24:11:00:00:02", (string?)ctNic["mac"]);
        Assert.Equal("10.0.0.52/24", (string?)ctNic["ip"]);
        Assert.Equal(["10.0.0.52"], ct["ips"]!.AsArray().Select(i => (string?)i));
        Assert.Equal(["10.0.0.53"], guests[2]["ips"]!.AsArray().Select(i => (string?)i));
        Assert.True((bool?)guests[3]["template"]);

        // „current“ ist kein Snapshot: nur der echte bleibt, mit Erstellzeit aus den Unix-Sekunden.
        var snap = Assert.Single(vm["snapshots"]!.AsArray())!;
        Assert.Equal("zzzqa-vor-update", (string?)snap["name"]);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(ProxmoxFake.SnapTime), DateTimeOffset.Parse((string)snap["created"]!, CultureInfo.InvariantCulture));
        Assert.True((bool?)snap["withMemory"]);
        Assert.All(guests.Skip(1), g => Assert.Empty(g["snapshots"]!.AsArray()));

        var job = Assert.Single(data["backupJobs"]!.AsArray())!.AsObject();
        Assert.Equal("backup-zzzqa1", (string?)job["id"]);
        Assert.True((bool?)job["enabled"]);
        Assert.True((bool?)job["all"]);
        Assert.Equal("9000", (string?)job["exclude"]);
        Assert.Equal("zzzqa-nfs", (string?)job["storage"]);
        Assert.Equal("täglich 7, wöchentlich 4", (string?)job["retention"]);
        Assert.False(job.ContainsKey("mailto"));

        var rep = Assert.Single(data["replication"]!.AsArray())!;
        Assert.Equal(100L, (long?)rep["guest"]);
        Assert.Equal("zzzqa-pve2", (string?)rep["target"]);
        Assert.Equal("*/15", (string?)rep["schedule"]);
        Assert.False((bool?)rep["disabled"]);
    }

    [Fact]
    public async Task Secrets_from_configs_and_the_full_subscription_key_never_reach_the_output()
    {
        var fake = new ProxmoxFake();
        var (_, output, server) = await Read(fake);
        await using var _s = server;
        var json = Serialized(output);

        // Positivkontrolle: Der Fake liefert die Geheimnisse wirklich aus, und die Antworten wurden gelesen.
        var vmConfig = fake.Body("nodes/zzzqa-pve1/qemu/100/config")!;
        foreach (var marker in new[] { ProxmoxFake.ArgsSecret, ProxmoxFake.SshKeyMarker, ProxmoxFake.HookScriptMarker, "cipassword" })
            Assert.Contains(marker, vmConfig, StringComparison.Ordinal);
        Assert.Contains(ProxmoxFake.EnvSecret, fake.Body("nodes/zzzqa-pve1/lxc/101/config")!, StringComparison.Ordinal);
        Assert.Contains(ProxmoxFake.MailMarker, fake.Body("cluster/backup")!, StringComparison.Ordinal);
        Assert.Contains(ProxmoxFake.SubscriptionKey, fake.Body("nodes/zzzqa-pve1/subscription")!, StringComparison.Ordinal);
        Assert.Contains("/api2/json/nodes/zzzqa-pve1/qemu/100/config", Paths(server));
        Assert.Contains("/api2/json/nodes/zzzqa-pve1/lxc/101/config", Paths(server));
        Assert.Contains("/api2/json/nodes/zzzqa-pve1/subscription", Paths(server));
        // Gegenprobe: Felder aus denselben Konfigurationen stehen im Ergebnis.
        Assert.Contains("BC:24:11:00:00:01", json, StringComparison.Ordinal);
        Assert.Contains("BC:24:11:00:00:02", json, StringComparison.Ordinal);
        Assert.Contains("backup-zzzqa1", json, StringComparison.Ordinal);

        foreach (var secret in new[]
                 {
                     ProxmoxFake.ArgsSecret, ProxmoxFake.SshKeyMarker, ProxmoxFake.HookScriptMarker, ProxmoxFake.EnvSecret, ProxmoxFake.MailMarker,
                     ProxmoxFake.SubscriptionKey, "pve2c-zzzqa", "**********", "cipassword", "sshkeys", "hookscript", "ZZZQA_TOKEN",
                     "ZZZQA0000000000", ProxmoxFake.Secret,
                 })
            Assert.DoesNotContain(secret, json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Offline_node_gets_no_requests()
    {
        var fake = new ProxmoxFake();
        fake.Nodes[1] = ("zzzqa-pve2", "10.0.0.12", false);
        var (_, _, server) = await Read(fake);
        await using var _s = server;

        // Positivkontrolle: Der erreichbare Knoten wird gefragt.
        Assert.Contains("/api2/json/nodes/zzzqa-pve1/status", Paths(server));
        // Ein ausgefallener Knoten antwortet nicht (ProxmoxReader.cs, Kommentar vor „if (!online) continue“): auch nicht nach seinen Gästen.
        Assert.DoesNotContain(Paths(server), p => p.StartsWith("/api2/json/nodes/zzzqa-pve2/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Offline_node_is_marked_and_named_in_the_document()
    {
        var fake = new ProxmoxFake();
        fake.Nodes[1] = ("zzzqa-pve2", "10.0.0.12", false);
        var (data, output, server) = await Read(fake);
        await using var _s = server;

        var pve2 = Find(data["nodes"], "name", "zzzqa-pve2");
        Assert.False((bool?)pve2["online"]);
        Assert.Null(pve2["pveVersion"]);
        Assert.Null(pve2["subscription"]);
        Assert.DoesNotContain("/api2/json/nodes/zzzqa-pve2/status", Paths(server));
        // Gegenprobe: der andere Knoten ist vollständig gelesen.
        Assert.True((bool?)Find(data["nodes"], "name", "zzzqa-pve1")["online"]);
        Assert.NotNull(Find(data["nodes"], "name", "zzzqa-pve1")["pveVersion"]);

        var section = ProxmoxDoc(DateTimeOffset.Now, output);
        Assert.Contains(Notes(section), n => n.StartsWith("Auffällig:", StringComparison.Ordinal) && n.Contains("Knoten zzzqa-pve2 offline", StringComparison.Ordinal));
        Assert.DoesNotContain(Notes(section), n => n.Contains("Knoten zzzqa-pve1 offline", StringComparison.Ordinal));
        var nodes = Table(section, "Knoten");
        Assert.Equal("offline", nodes.Rows.Single(r => r[0] == "zzzqa-pve2")[^1]);
        Assert.Equal("online", nodes.Rows.Single(r => r[0] == "zzzqa-pve1")[^1]);
    }

    [Theory]
    [InlineData("10.0.0.11", "https://10.0.0.11:8006/api2/json/")]
    [InlineData("fd00::11", "https://[fd00::11]:8006/api2/json/")]
    [InlineData("fe80::1%12", "https://[fe80::1%2512]:8006/api2/json/")]
    public void Base_uri_brackets_ipv6_and_escapes_the_zone(string address, string expected) =>
        Assert.Equal(expected, ProxmoxReader.BaseUri(address).OriginalString);

    [Fact]
    public void Config_booleans_accept_the_proxmox_spellings()
    {
        // Proxmox schreibt in Konfigurationen 1/0, manche Felder auch yes/no oder on/off.
        var guest = new JsonObject();
        ProxmoxReader.MapConfig(guest, "qemu", JsonNode.Parse("""{"onboot":"yes","agent":"enabled=on","net0":"virtio=BC:24:11:00:00:09,bridge=vmbr0,firewall=no"}"""));
        Assert.True((bool?)guest["onBoot"]);
        Assert.True((bool?)guest["agent"]);
        Assert.False((bool?)guest["nics"]![0]!["firewall"]);
        // Gegenprobe: unbekannter Text ist weder ja noch nein.
        var other = new JsonObject();
        ProxmoxReader.MapConfig(other, "qemu", JsonNode.Parse("""{"onboot":"vielleicht","agent":"0"}"""));
        Assert.Null((bool?)other["onBoot"]);
        Assert.False((bool?)other["agent"]);
    }

    [Fact]
    public void Memory_in_the_newer_property_form_is_read()
    {
        var guest = new JsonObject();
        ProxmoxReader.MapConfig(guest, "qemu", JsonNode.Parse("""{"memory":"current=6144"}"""));
        Assert.Equal(6144L, (long?)guest["memoryMb"]);
        // Gegenprobe: die alte Form.
        ProxmoxReader.MapConfig(guest, "qemu", JsonNode.Parse("""{"memory":"2048"}"""));
        Assert.Equal(2048L, (long?)guest["memoryMb"]);
    }

    [Fact]
    public async Task Subscription_status_is_compared_in_lower_case()
    {
        var (data, _, server) = await Read(new ProxmoxFake { SubscriptionStatus = "Active" });
        await using var _s = server;
        Assert.Equal("active", (string?)Find(data["nodes"], "name", "zzzqa-pve1")["subscription"]!["status"]);
    }

    [Fact]
    public async Task Ceph_is_asked_only_with_ceph_storage_and_errors_give_no_warning()
    {
        var fake = new ProxmoxFake();
        fake.ExtraResources.Add(new JsonObject { ["type"] = "storage", ["storage"] = "zzzqa-rbd", ["node"] = "zzzqa-pve1", ["plugintype"] = "rbd", ["shared"] = 1, ["status"] = "available" });
        fake.Overrides["cluster/ceph/status"] = (200, """{"data":{"health":{"status":"HEALTH_WARN"}}}""");
        var (data, output, server) = await Read(fake);
        await using var _s = server;
        Assert.Equal("HEALTH_WARN", (string?)data["ceph"]!["health"]);
        Assert.Contains(Notes(ProxmoxDoc(DateTimeOffset.Now, output)), n => n.Contains("Ceph meldet HEALTH_WARN", StringComparison.Ordinal));

        // Externer Ceph-Cluster: Proxmox kennt keinen Ceph-Zustand und antwortet mit Fehler. Das ist kein Abfragehinweis.
        var external = new ProxmoxFake();
        external.ExtraResources.Add(new JsonObject { ["type"] = "storage", ["storage"] = "zzzqa-rbd", ["node"] = "zzzqa-pve1", ["plugintype"] = "rbd", ["shared"] = 1, ["status"] = "available" });
        external.Overrides["cluster/ceph/status"] = (500, """{"data":null}""");
        var (data2, output2, server2) = await Read(external);
        await using var _s2 = server2;
        Assert.Contains("/api2/json/cluster/ceph/status", Paths(server2));
        Assert.Null(data2["ceph"]);
        Assert.Equal(CollectStatus.Ok, output2.Status);
        Assert.Empty(output2.Warnings);
    }

    [Fact]
    public async Task Disks_column_leaves_out_efi_and_tpm_and_sorts_by_number()
    {
        var fake = new ProxmoxFake();
        fake.Overrides["nodes/zzzqa-pve1/qemu/100/config"] = (200, """
            {"data":{"name":"zzzqa-app01","scsi10":"local-lvm:vm-100-disk-3,size=10G","scsi2":"local-lvm:vm-100-disk-2,size=20G",
            "efidisk0":"local-lvm:vm-100-disk-0,size=4M","tpmstate0":"local-lvm:vm-100-disk-1,size=4M","ide2":"none,media=cdrom"}}
            """);
        var (data, output, server) = await Read(fake);
        await using var _s = server;
        // Abgelegt werden alle Platten (auch EFI/TPM), nur die Spalte im Dokument lässt sie weg.
        Assert.Equal(5, Find(data["guests"], "vmid", 100)["disks"]!.AsArray().Count);
        var row = Table(ProxmoxDoc(DateTimeOffset.Now, output), "VMs und Container").Rows.Single(r => r[0] == "100");
        Assert.Equal("scsi2 20G (local-lvm), scsi10 10G (local-lvm)", row[8]);
    }

    [Fact]
    public async Task Shared_storage_missing_on_one_reachable_node_is_pointed_out()
    {
        var (data, output, server) = await Read(new ProxmoxFake());
        await using var _s = server;
        // Der NFS-Mount hängt nur auf zzzqa-pve2 (der Knoten selbst ist erreichbar).
        foreach (var d in data["storages"]!.AsArray().OfType<JsonObject>().Where(d => (string?)d["name"] == "zzzqa-nfs" && (string?)d["node"] == "zzzqa-pve2"))
            d["status"] = "unknown";
        var note = Assert.Single(Notes(ProxmoxDoc(DateTimeOffset.Now, output)), n => n.StartsWith("Auffällig:", StringComparison.Ordinal));
        Assert.Contains("Storage zzzqa-nfs auf zzzqa-pve2 nicht verfügbar", note, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-nfs auf zzzqa-pve1", note, StringComparison.Ordinal);
        // In der Tabelle bleibt er einmal stehen, vertreten durch den verfügbaren Eintrag.
        Assert.Equal("verfügbar", Table(ProxmoxDoc(DateTimeOffset.Now, output), "Storage").Rows.Single(r => r[0] == "zzzqa-nfs")[^1]);
    }

    [Fact]
    public async Task Storages_of_an_offline_node_are_no_separate_hint()
    {
        var fake = new ProxmoxFake();
        fake.Nodes[1] = ("zzzqa-pve2", "10.0.0.12", false);
        var (_, output, server) = await Read(fake);
        await using var _s = server;
        var note = Assert.Single(Notes(ProxmoxDoc(DateTimeOffset.Now, output)), n => n.StartsWith("Auffällig:", StringComparison.Ordinal));
        // Der Knoten ist genannt, seine Storages („unknown“) nicht noch einmal.
        Assert.Contains("Knoten zzzqa-pve2 offline", note, StringComparison.Ordinal);
        Assert.DoesNotContain("Storage", note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Node_without_quorum_lets_another_node_read_the_cluster()
    {
        var shared = new RunShared();
        var (_, cut, server1) = await Read(new ProxmoxFake { Quorate = false }, shared, "zzzqa-pve1");
        await using var _s1 = server1;
        var (_, healthy, server2) = await Read(new ProxmoxFake(), shared, "zzzqa-pve2");
        await using var _s2 = server2;

        Assert.Equal(CollectStatus.Ok, healthy.Status);
        Assert.Contains("/api2/json/cluster/resources", Paths(server2));
        // Gegenprobe: Hat der erste Quorum, gilt der zweite als anderweitig dokumentiert (Second_node_of_a_read_cluster_is_covered…).
        var section = ProxmoxDoc(DateTimeOffset.Now, cut, healthy);
        Assert.Single(section.Subsections, x => x.Title.StartsWith("Cluster ", StringComparison.Ordinal));
        Assert.True(Bool(Source(section)));

        static bool Bool(Section source) => source.Blocks.OfType<TableBlock>().First(t => t.IsKeyValue).Rows.Single(r => r[0] == "Quorum")[1] == "ja";
    }

    [Fact]
    public async Task Endless_snapshot_list_is_cut_with_a_warning()
    {
        var fake = new ProxmoxFake();
        var many = string.Join(",", Enumerable.Range(1, ProxmoxReader.MaxSnapshotsPerGuest + 50)
            .Select(i => $$"""{"name":"zzzqa-s{{i}}","snaptime":1700000000}"""));
        fake.Overrides["nodes/zzzqa-pve1/qemu/100/snapshot"] = (200, $$"""{"data":[{{many}}]}""");
        var (data, output, server) = await Read(fake);
        await using var _s = server;

        Assert.Equal(ProxmoxReader.MaxSnapshotsPerGuest, Find(data["guests"], "vmid", 100)["snapshots"]!.AsArray().Count);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith($"Mehr als {ProxmoxReader.MaxSnapshotsPerGuest} Snapshots von 100", StringComparison.Ordinal));
        // Gegenprobe: genau an der Grenze kein Hinweis.
        var exact = new ProxmoxFake();
        exact.Overrides["nodes/zzzqa-pve1/qemu/100/snapshot"] = (200, $$"""{"data":[{{string.Join(",", Enumerable.Range(1, ProxmoxReader.MaxSnapshotsPerGuest).Select(i => $$"""{"name":"zzzqa-s{{i}}"}"""))}}]}""");
        var (data2, output2, server2) = await Read(exact);
        await using var _s2 = server2;
        Assert.Equal(ProxmoxReader.MaxSnapshotsPerGuest, Find(data2["guests"], "vmid", 100)["snapshots"]!.AsArray().Count);
        Assert.Equal(CollectStatus.Ok, output2.Status);
    }

    [Fact]
    public async Task Overlong_texts_are_shortened()
    {
        var fake = new ProxmoxFake();
        fake.Overrides["cluster/replication"] = (200, $$"""{"data":[{"id":"100-0","guest":100,"target":"zzzqa-pve2","comment":"{{new string('x', 50_000)}}"}]}""");
        var (data, _, server) = await Read(fake);
        await using var _s = server;

        var comment = (string?)data["replication"]![0]!["comment"];
        Assert.Equal(ItDoku.Collectors.Engine.CollectorText.MaxTextLength + 1, comment!.Length);
        Assert.EndsWith("…", comment, StringComparison.Ordinal);
    }

    // ---------- Rechte und Anmeldung ----------

    [Fact]
    public async Task Missing_right_on_one_part_becomes_a_warning_and_the_rest_is_read()
    {
        var fake = new ProxmoxFake();
        fake.Overrides["cluster/backup"] = (403, """{"data":null}""");
        var (data, output, server) = await Read(fake);
        await using var _s = server;

        Assert.Equal(CollectStatus.Partial, output.Status);
        var warning = Assert.Single(output.Warnings);
        Assert.StartsWith("Sicherungsjobs lesen", warning, StringComparison.Ordinal);
        Assert.Contains("403", warning, StringComparison.Ordinal);
        // Auf Deutsch mit dem Weg zur Lösung, nicht die englische Meldung von .NET.
        Assert.Contains("keine Berechtigung (Rolle PVEAuditor", warning, StringComparison.Ordinal);
        Assert.DoesNotContain("Response status code", warning, StringComparison.Ordinal);
        Assert.Null(data["backupJobs"]);
        // Gegenprobe: Der Rest, auch was nach dem verweigerten Teil kommt, ist gelesen.
        Assert.Single(data["replication"]!.AsArray());
        Assert.Equal(4, data["guests"]!.AsArray().Count);
        Assert.Contains("/api2/json/cluster/replication", Paths(server));
    }

    [Fact]
    public async Task Rejected_token_stops_after_one_request_and_does_not_disable_the_profile()
    {
        var fake = new ProxmoxFake();
        fake.Overrides["version"] = (401, """{"data":null}""");
        await using var server = new TestHttpServer(fake.Respond, tls: true);
        var token = Token();
        var (ctx, output) = Context(token);

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => ProxmoxReader.ReadAsync(ctx, token, Api(server), Ct));

        Assert.True(ex.TargetOnly);
        Assert.False(token.IsDisabled);
        Assert.Equal(["/api2/json/version"], Paths(server));
        Assert.Empty(output.Data);
    }

    [Fact]
    public async Task Rejected_token_without_device_accounts_would_disable_the_profile()
    {
        // Gegenprobe zum Test oben: Erst „deviceAccounts“ im Reader verhindert die Sperre.
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(401, "{}"), tls: true);
        var token = Token();
        using var http = new SafeHttp(Transport(), basicAuth: token);

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => http.GetJsonAsync(new Uri(server.BaseUri, "api2/json/version"), Ct));

        Assert.False(ex.TargetOnly);
        Assert.True(token.IsDisabled);
    }

    // ---------- Cluster nur einmal ----------

    [Fact]
    public async Task Second_node_of_a_read_cluster_is_covered_after_two_requests()
    {
        var fake = new ProxmoxFake();
        var shared = new RunShared();
        var (_, first, server1) = await Read(fake, shared, "zzzqa-pve1");
        await using var _s1 = server1;
        var (_, second, server2) = await Read(fake, shared, "zzzqa-pve2");
        await using var _s2 = server2;

        Assert.Equal(CollectStatus.Ok, first.Status);
        Assert.NotNull(first.Data["proxmox"]!["guests"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        Assert.Empty(second.Data);
        Assert.StartsWith("Wird über Cluster zzzqa-cluster", Assert.Single(second.Warnings), StringComparison.Ordinal);
        Assert.EndsWith("dokumentiert (gleicher Proxmox-Cluster)", second.Warnings[0], StringComparison.Ordinal);
        Assert.Equal(["/api2/json/version", "/api2/json/cluster/status"], Paths(server2));
        // Gegenprobe: Der erste Auftrag hat alles gelesen.
        Assert.True(Paths(server1).Length > 10);
    }

    [Fact]
    public async Task Covered_node_names_the_node_that_read_the_cluster()
    {
        // Wie SkipReason (Quelle = der lesende Auftrag): Der Hinweis soll den Knoten nennen, über den gelesen wurde.
        var fake = new ProxmoxFake();
        var shared = new RunShared();
        var (_, _, server1) = await Read(fake, shared, "zzzqa-pve1");
        await using var _s1 = server1;
        var (_, second, server2) = await Read(fake, shared, "zzzqa-pve2");
        await using var _s2 = server2;

        var warning = Assert.Single(second.Warnings);
        Assert.Contains("zzzqa-pve1", warning, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-pve2", warning, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("zzzqa-cluster2", false)] // anderer Clustername
    [InlineData("zzzqa-cluster", true)] // gleicher Name, andere Knoten
    public async Task Different_clusters_are_both_read(string clusterName, bool renameNodes)
    {
        var shared = new RunShared();
        var (_, first, server1) = await Read(new ProxmoxFake(), shared, "zzzqa-pve1");
        await using var _s1 = server1;
        var other = new ProxmoxFake { ClusterName = clusterName };
        if (renameNodes)
        {
            other.Nodes[0] = ("zzzqa-pve3", "10.0.0.13", true);
            other.Nodes[1] = ("zzzqa-pve4", "10.0.0.14", true);
        }
        var (data, second, server2) = await Read(other, shared, "zzzqa-pve3");
        await using var _s2 = server2;

        Assert.Equal(CollectStatus.Ok, first.Status);
        Assert.Equal(CollectStatus.Ok, second.Status);
        Assert.Same(data, second.Data["proxmox"]);
        Assert.Equal(2, data["nodes"]!.AsArray().Count);
        Assert.Contains(Paths(server2), p => p.EndsWith("/cluster/resources", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_server_cannot_exclude_other_hosts_before_they_are_asked()
    {
        // Der erste Server nennt 10.0.0.11 und 10.0.0.12 als seine Knoten (eine Angabe des Servers, nicht geprüft).
        var shared = new RunShared();
        var (_, first, server1) = await Read(new ProxmoxFake(), shared, "zzzqa-pve1");
        await using var _s1 = server1;
        Assert.Equal(CollectStatus.Ok, first.Status);

        // Kein Auslassen vor der Anmeldung: Auch die genannten Adressen werden selbst gefragt.
        ICollector collector = new ProxmoxCollector();
        Assert.Null(collector.SkipReason(new Target { Address = "10.0.0.12", HostName = "zzzqa-pve2" }, shared));
        // Meldet sich 10.0.0.12 als eigener Server (kein Cluster), wird er gelesen, nicht verdeckt.
        var standalone = new ProxmoxFake { ClusterName = null };
        standalone.Nodes.RemoveAt(1);
        var (data, second, server2) = await Read(standalone, shared, "zzzqa-pve2", address: "10.0.0.12");
        await using var _s2 = server2;
        Assert.Equal(CollectStatus.Ok, second.Status);
        Assert.Single(data["nodes"]!.AsArray());
        // Gegenprobe: Meldet er denselben Cluster, gilt er als anderweitig dokumentiert.
        var (_, third, server3) = await Read(new ProxmoxFake(), shared, "zzzqa-pve2", address: "10.0.0.12");
        await using var _s3 = server3;
        Assert.Equal(CollectStatus.Covered, third.Status);
    }

    [Fact]
    public async Task Two_single_servers_with_the_same_name_are_both_read()
    {
        // Ab Werk heißen Einzelserver oft beide „pve“: Der Schlüssel ist die Fundadresse, nicht der Name.
        var shared = new RunShared();
        ProxmoxFake Single()
        {
            var f = new ProxmoxFake { ClusterName = null };
            f.Nodes.RemoveAt(1);
            f.Nodes[0] = ("pve", "10.0.0.21", true);
            return f;
        }
        var (_, a, server1) = await Read(Single(), shared, "pve", address: "10.0.0.21");
        await using var _s1 = server1;
        var (_, b, server2) = await Read(Single(), shared, "pve", address: "10.0.0.22");
        await using var _s2 = server2;

        Assert.Equal(CollectStatus.Ok, a.Status);
        Assert.Equal(CollectStatus.Ok, b.Status);
        // Beide im Dokument, unterscheidbar an der Adresse.
        var titles = ProxmoxDoc(DateTimeOffset.Now, a, b).Subsections.Select(x => x.Title).ToList();
        Assert.Contains("Proxmox pve (10.0.0.21)", titles);
        Assert.Contains("Proxmox pve (10.0.0.22)", titles);
        // Gegenprobe: dieselbe Adresse ein zweites Mal ist derselbe Server.
        var (_, c, server3) = await Read(Single(), shared, "pve", address: "10.0.0.21");
        await using var _s3 = server3;
        Assert.Equal(CollectStatus.Covered, c.Status);
        Assert.Equal("Wird über pve dokumentiert (gleicher Proxmox-Server)", Assert.Single(c.Warnings));
    }

    [Fact]
    public async Task Missing_resource_list_lets_the_next_node_read_the_cluster()
    {
        // Ohne Ressourcenliste ist der Cluster nicht gelesen: Der nächste Knoten versucht es selbst.
        var shared = new RunShared();
        var broken = new ProxmoxFake();
        broken.Overrides["cluster/resources"] = (500, """{"data":null}""");
        var (_, first, server1) = await Read(broken, shared, "zzzqa-pve1");
        await using var _s1 = server1;
        var (_, second, server2) = await Read(new ProxmoxFake(), shared, "zzzqa-pve2");
        await using var _s2 = server2;

        Assert.Equal(CollectStatus.Partial, first.Status);
        Assert.Equal(CollectStatus.Ok, second.Status);
        Assert.Contains("/api2/json/cluster/resources", Paths(server2));
        // Im Dokument nur einmal, und zwar der vollständige Stand.
        var section = ProxmoxDoc(DateTimeOffset.Now, first, second);
        Assert.Single(section.Subsections, x => x.Title.StartsWith("Cluster ", StringComparison.Ordinal));
        Assert.Contains("1 Cluster gelesen.", WindowsDetailsTests.Texts(section));
        Assert.Equal(4, Table(section, "VMs und Container").Rows.Count);
    }

    [Fact]
    public async Task Single_node_without_cluster_is_read_and_published_under_its_own_name()
    {
        var fake = new ProxmoxFake { ClusterName = null };
        fake.Nodes.RemoveAt(1);
        var shared = new RunShared();
        var (data, output, server) = await Read(fake, shared);
        await using var _s = server;

        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Null(data["cluster"]);
        Assert.Single(data["nodes"]!.AsArray());
        Assert.Contains("1 einzelner Server gelesen.", WindowsDetailsTests.Texts(ProxmoxDoc(DateTimeOffset.Now, output)));
        // Schlüssel ist die Fundadresse, nicht ein Name vom Server.
        Assert.Equal("proxmox:node:127.0.0.1", (string?)data["identity"]);
        Assert.Contains("proxmox:node:127.0.0.1", shared.Published(ProxmoxReader.ReadByKey).Keys);
    }

    // ---------- Planung ----------

    [Fact]
    public void Token_goes_only_to_proxmox_targets_and_only_the_token_goes_there()
    {
        var pve = new Target { Address = "10.0.0.11", OpenPorts = [8006] };
        pve.Fingerprints[ProxmoxFingerprints.Server] = "pve-api-daemon/3.0";
        var token = Token();
        var users = CredentialPurposes.Values.Select(p => new CredentialProfile
        {
            Name = "ZZZ QA " + p, Kind = CredentialKind.UserPassword, UserName = "root", Secret = CredentialProfile.ToSecure("zzzqa"), Purpose = p,
        }).ToList();

        var jobs = CollectorCatalog.Plan([pve], [.. users, token]);

        Assert.Equal([token], Assert.Single(jobs, j => j.Collector.Name == "proxmox").Credentials);
        Assert.All(jobs.Where(j => j.Collector.Name != "proxmox"), j => Assert.DoesNotContain(token, j.Credentials));
        Assert.Equal(["proxmox"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, token)).Select(c => c.Name));
        // Auch mit Zweck „Alle“ geht ein Token nirgends sonst hin (die Art entscheidet).
        Assert.Equal(["proxmox"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, Token(purpose: CredentialPurpose.All))).Select(c => c.Name));
        // Gegenprobe: Kennwort-Profile gehen nie an Proxmox, wohl aber anderswohin.
        Assert.All(users, u => Assert.False(CollectorCatalog.Fits(new ProxmoxCollector(), u)));
        Assert.Contains(CollectorCatalog.All, c => CollectorCatalog.Fits(c, users[0]));
        // Ohne Proxmox-Merkmal aus der Erkennung kein Auftrag, auch wenn 8006 offen ist.
        Assert.DoesNotContain(CollectorCatalog.Plan([new Target { Address = "10.0.0.12", OpenPorts = [8006] }], [token]), j => j.Collector.Name == "proxmox");
    }

    [Fact]
    public void Token_profile_problems_and_domain_rule()
    {
        Assert.Null(CollectorCatalog.ProfileProblem(Token()));
        Assert.Equal(ProxmoxTokens.IdProblem("itdoku@pve"), CollectorCatalog.ProfileProblem(Token("itdoku@pve")));
        // Ein Token „nur für Windows“ würde nirgends verwendet.
        Assert.Equal(CollectorCatalog.UnusableProfileText(CredentialPurpose.Windows), CollectorCatalog.ProfileProblem(Token(purpose: CredentialPurpose.Windows)));
        Assert.True(CollectorCatalog.IsUsable(Token()));

        // Das @ der Token-ID macht es nicht zum Domänenkonto; Gegenprobe: dieselbe Zeichenkette als Kennwort-Profil schon.
        Assert.False(CollectionRunner.IsDomainAccount(Token()));
        Assert.True(CollectionRunner.IsDomainAccount(new CredentialProfile { Name = "x", Kind = CredentialKind.UserPassword, UserName = ProxmoxFake.TokenId }));
    }

    // ---------- Pfade ----------

    [Theory]
    [InlineData("zzzqa-pve1", true)]
    [InlineData("a", true)]
    [InlineData("pve01", true)]
    [InlineData("../x", false)]
    [InlineData("..", false)]
    [InlineData("a/b", false)]
    [InlineData("a\\b", false)]
    [InlineData("zzzqa-pve1/../x", false)]
    [InlineData("zzzqa-pve1?x=1", false)]
    [InlineData("zzzqa-pve1%2f", false)]
    [InlineData("zzzqa-pve1\n", false)]
    [InlineData("-zzzqa", false)]
    [InlineData("zzzqa-", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_valid_node_names_go_into_paths(string? name, bool valid) =>
        Assert.Equal(valid ? name : null, ProxmoxReader.NodeName(name));

    [Fact]
    public void Node_name_length_is_limited()
    {
        Assert.NotNull(ProxmoxReader.NodeName(new string('a', 63)));
        Assert.Null(ProxmoxReader.NodeName(new string('a', 64)));
    }

    [Fact]
    public async Task Nodes_and_guests_with_unsafe_names_are_skipped_without_requests()
    {
        var fake = new ProxmoxFake();
        foreach (var bad in new[] { "../x", "a/b", "", "zzzqa-pve1/../../x" })
        {
            fake.ExtraStatus.Add(new JsonObject { ["type"] = "node", ["name"] = bad, ["ip"] = "10.0.0.66", ["online"] = 1 });
            fake.ExtraResources.Add(new JsonObject { ["type"] = "node", ["node"] = bad, ["status"] = "online" });
        }
        fake.ExtraResources.Add(new JsonObject { ["type"] = "qemu", ["vmid"] = 777, ["name"] = "zzzqa-boese", ["node"] = "../x", ["status"] = "running" });
        fake.ExtraResources.Add(new JsonObject { ["type"] = "lxc", ["vmid"] = 778, ["name"] = "zzzqa-boese2", ["node"] = "zzzqa-pve1/../../x", ["status"] = "running" });
        var shared = new RunShared();
        var (data, output, server) = await Read(fake, shared);
        await using var _s = server;

        Assert.Equal(["zzzqa-pve1", "zzzqa-pve2"], data["nodes"]!.AsArray().Select(n => (string?)n!["name"]));
        Assert.Equal([100L, 101L, 102L, 9000L], data["guests"]!.AsArray().Select(g => (long?)g!["vmid"]));
        // Uri fasst „..“ zusammen, daher eine Positivliste statt der Suche nach „..“.
        string[] clusterPaths = ["version", "cluster/status", "cluster/resources", "cluster/backup", "cluster/replication"];
        Assert.All(Paths(server), p => Assert.True(
            clusterPaths.Any(c => p == "/api2/json/" + c)
            || p.StartsWith("/api2/json/nodes/zzzqa-pve1/", StringComparison.Ordinal)
            || p.StartsWith("/api2/json/nodes/zzzqa-pve2/", StringComparison.Ordinal), p));
        // Positivkontrolle: Gültige Knoten und Gäste werden gefragt.
        Assert.Contains("/api2/json/nodes/zzzqa-pve1/qemu/100/config", Paths(server));
        Assert.Contains("/api2/json/nodes/zzzqa-pve2/status", Paths(server));
        // Die unsicheren Einträge gehen auch nicht in den Schlüssel.
        Assert.DoesNotContain("10.0.0.66", (string?)data["identity"], StringComparison.Ordinal);
        Assert.Equal(CollectStatus.Ok, output.Status);
    }

    // ---------- Dokument ----------

    private static Section ProxmoxDoc(DateTimeOffset date, params CollectorOutput[] outputs) =>
        DocumentBuilder.Build("ZZZ QA Kunde", outputs, date).Sections.Single(s => s.Title == "Virtualisierung (Proxmox VE)");

    private static List<string> Notes(Section s) =>
        s.Blocks.Concat(s.Subsections.SelectMany(x => x.Blocks)).OfType<ParagraphBlock>().Where(p => p.IsNote).Select(p => p.Text).ToList();

    private static Section Source(Section section) => Assert.Single(section.Subsections, s => s.Title.StartsWith("Cluster ", StringComparison.Ordinal));

    private static TableBlock Table(Section section, string title) =>
        (TableBlock)Source(section).Subsections.Single(s => s.Title == title).Blocks.Single();

    /// <summary>Wie ein Bericht aus dem Laufordner: Rundreise über JSON, dabei die Lesezeit setzen (CollectedAt ist init-only).</summary>
    private static CollectorOutput Stored(CollectorOutput output, DateTimeOffset collectedAt)
    {
        var json = JsonSerializer.SerializeToNode(output, RunStore.Json)!;
        json["CollectedAt"] = collectedAt;
        return JsonSerializer.Deserialize<CollectorOutput>(json, RunStore.Json)!;
    }

    private static CollectorOutput Windows(string address, string dnsName)
    {
        var w = new CollectorOutput { Collector = "windows", Target = address, Category = CollectorCategory.Windows };
        w.Data["os"] = new JsonObject { ["Caption"] = "Windows Server 2022" };
        w.Data["computerSystem"] = new JsonObject { ["DNSHostName"] = dnsName };
        return w;
    }

    [Fact]
    public async Task Document_shows_the_cluster_with_all_parts()
    {
        var (_, read, server) = await Read(new ProxmoxFake());
        await using var _s = server;
        var created = DateTimeOffset.FromUnixTimeSeconds(ProxmoxFake.SnapTime);
        var output = Stored(read, created.AddDays(10).AddHours(1));

        // Dokumentdatum weit weg von der Lesezeit: Das Snapshot-Alter muss sich auf die Lesezeit beziehen.
        var section = ProxmoxDoc(created.AddDays(200), output, Windows("10.0.0.20", "zzzqa-app01"), Windows("10.0.0.53", "zzzqa-anders"));
        var texts = WindowsDetailsTests.Texts(section).ToList();
        var source = Source(section);

        Assert.Contains("1 Cluster gelesen.", texts);
        Assert.Equal("Cluster zzzqa-cluster", source.Title);
        Assert.Equal(["Knoten", "Storage", "Netzwerk", "VMs und Container", "Snapshots", "Notizen zu VMs und Containern", "Sicherungsjobs", "Replikation"],
            source.Subsections.Select(s => s.Title));
        Assert.Contains("127.0.0.1 (Knoten zzzqa-pve1)", texts);

        var nodes = Table(section, "Knoten");
        var pve1 = nodes.Rows.Single(r => r[0] == "zzzqa-pve1");
        Assert.Equal("8.2.4", pve1[4]);
        Assert.Equal("aktiv, Community, bis 31.01.2027, …12345", pve1[6]);
        Assert.DoesNotContain(texts, t => t.Contains(ProxmoxFake.SubscriptionKey, StringComparison.Ordinal));

        // Geteilter Storage einmal, lokaler je Knoten.
        var storage = Table(section, "Storage");
        Assert.Equal("geteilt (2 Knoten)", Assert.Single(storage.Rows, r => r[0] == "zzzqa-nfs")[2]);
        Assert.Equal(["zzzqa-pve1", "zzzqa-pve2"], storage.Rows.Where(r => r[0] == "local-lvm").Select(r => r[2]));

        var network = Table(section, "Netzwerk");
        var bridge = network.Rows.Single(r => r[0] == "zzzqa-pve1" && r[1] == "vmbr0");
        Assert.Equal("eno1", bridge[3]);
        Assert.Equal("VLAN-fähig", bridge[4]);
        Assert.Equal("eno2 eno3 (802.3ad)", network.Rows.Single(r => r[0] == "zzzqa-pve1" && r[1] == "bond0")[3]);
        Assert.Equal("20", network.Rows.Single(r => r[0] == "zzzqa-pve1" && r[1] == "vmbr0.20")[4]);

        var guests = Table(section, "VMs und Container");
        var vm = guests.Rows.Single(r => r[0] == "100");
        Assert.Equal(["zzzqa-app01", "VM", "läuft", "zzzqa-pve1"], vm.Skip(1).Take(4));
        Assert.Equal("scsi0 32G (local-lvm)", vm[8]); // CD-Laufwerk nicht
        Assert.Equal("vmbr0 VLAN 10", vm[9]);
        Assert.Equal("zzzqa-app01", vm[^1]); // über den Namen
        Assert.Equal("zzzqa-anders", guests.Rows.Single(r => r[0] == "102")[^1]); // über die feste IP
        var ct = guests.Rows.Single(r => r[0] == "101");
        Assert.Equal("Container", ct[2]);
        Assert.Equal("mp0 100G (zzzqa-nfs), rootfs 8G (local-lvm)", ct[8]);
        Assert.Equal("", ct[^1]); // Gegenprobe: kein Windows-Server
        Assert.Equal("VM (Vorlage)", guests.Rows.Single(r => r[0] == "9000")[2]);

        var snap = Assert.Single(Table(section, "Snapshots").Rows);
        Assert.Equal(["100 zzzqa-app01", "zzzqa-vor-update"], snap.Take(2));
        Assert.Equal("10 Tage", snap[3]);
        Assert.Equal("ja", snap[4]);
        Assert.DoesNotContain("200 Tage", texts);
        Assert.Contains("ZZZ QA Notiz App-Server", texts);

        var job = Assert.Single(Table(section, "Sicherungsjobs").Rows);
        Assert.Equal("alle außer 9000", job[4]);
        Assert.Equal("täglich 7, wöchentlich 4", job[6]);
        Assert.DoesNotContain(texts, t => t.Contains(ProxmoxFake.MailMarker, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(["100-0", "100", "zzzqa-pve2", "*/15", "ja"], Assert.Single(Table(section, "Replikation").Rows));

        // Gesunder Cluster: kein Befund, keine Abfragehinweise.
        Assert.DoesNotContain(Notes(section), n => n.StartsWith("Auffällig", StringComparison.Ordinal));
        Assert.DoesNotContain(section.Subsections, s => s.Title == "Hinweise zur Abfrage");
    }

    [Fact]
    public async Task Document_points_out_low_storage_and_expired_subscription()
    {
        var fake = new ProxmoxFake { SubscriptionStatus = "expired", LocalLvmUsedBytes = 480 * ProxmoxFake.GiB };
        var (_, output, server) = await Read(fake);
        await using var _s = server;

        var note = Assert.Single(Notes(ProxmoxDoc(DateTimeOffset.Now, output)), n => n.StartsWith("Auffällig:", StringComparison.Ordinal));
        Assert.Contains("Subscription von zzzqa-pve1: abgelaufen", note, StringComparison.Ordinal);
        Assert.Contains("Storage local-lvm auf zzzqa-pve1: weniger als 10 % frei", note, StringComparison.Ordinal);
        // Gegenprobe: Der Storage des anderen Knotens und der geteilte haben genug Platz.
        Assert.DoesNotContain("local-lvm auf zzzqa-pve2", note, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-nfs", note, StringComparison.Ordinal);
        Assert.DoesNotContain("offline", note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Covered_nodes_are_no_query_hint_but_partial_reads_are()
    {
        var shared = new RunShared();
        var (_, first, server1) = await Read(new ProxmoxFake(), shared, "zzzqa-pve1");
        await using var _s1 = server1;
        var (_, covered, server2) = await Read(new ProxmoxFake(), shared, "zzzqa-pve2");
        await using var _s2 = server2;
        Assert.Equal(CollectStatus.Covered, covered.Status);

        var section = ProxmoxDoc(DateTimeOffset.Now, first, covered);
        Assert.Contains("1 Cluster gelesen.", WindowsDetailsTests.Texts(section));
        // Offen genannt, welche Knoten nicht selbst gelesen wurden (beruht auf Angaben der Server).
        Assert.Contains(WindowsDetailsTests.Texts(section), t => t.StartsWith("Über einen anderen Proxmox-Knoten dokumentiert", StringComparison.Ordinal) && t.EndsWith(": zzzqa-pve2.", StringComparison.Ordinal));
        Assert.DoesNotContain(section.Subsections, s => s.Title == "Hinweise zur Abfrage");

        // Gegenprobe: ein Lauf mit verweigertem Teil steht in den Hinweisen.
        var partialFake = new ProxmoxFake { ClusterName = "zzzqa-cluster2" };
        partialFake.Overrides["cluster/backup"] = (403, """{"data":null}""");
        var (_, partial, server3) = await Read(partialFake, shared, "zzzqa-pve9");
        await using var _s3 = server3;
        var withHint = ProxmoxDoc(DateTimeOffset.Now, first, covered, partial);
        var hints = Assert.Single(withHint.Subsections, s => s.Title == "Hinweise zur Abfrage");
        var row = Assert.Single(((TableBlock)hints.Blocks.Single()).Rows);
        Assert.Equal("zzzqa-pve9", row[0]);
        Assert.StartsWith("Sicherungsjobs lesen", row[1], StringComparison.Ordinal);

        // Nur anderweitig dokumentiert, nichts gelesen: eigener Satz statt „0 Cluster“.
        Assert.Contains("Proxmox VE konnte an keinem Server gelesen werden.", WindowsDetailsTests.Texts(ProxmoxDoc(DateTimeOffset.Now, covered)));
    }
}
