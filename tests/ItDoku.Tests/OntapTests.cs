using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Linux;
using ItDoku.Collectors.StorageApi;
using ItDoku.Collectors.StorageCli;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// NetApp ONTAP über die REST-API gegen ein nachgebautes System: Wächter (nur GET auf die wörtliche Freigabeliste), Abbildung
/// ins Modell der Speichersysteme, keine Geheimnisse in Daten, Hinweisen, Dokument und Audit, Verhalten bei Ablehnung, fehlenden
/// Rechten und gekürzten Listen. Nicht lokal testbar: ein echtes ONTAP (ob es fields beachtet, welche Felder ältere Versionen
/// kennen, Rechte der Rolle readonly).
/// </summary>
public sealed class OntapTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal static CredentialProfile Profile(string password = OntapFake.Password, string user = OntapFake.User,
        CredentialKind kind = CredentialKind.UserPassword, CredentialPurpose purpose = CredentialPurpose.Storage) => new()
    {
        Name = "ZZZ QA Speicher", Kind = kind, UserName = user, Purpose = purpose, Secret = CredentialProfile.ToSecure(password),
    };

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static Target Listed(int port) => DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"netapp-ontap:{port}")]).Single();

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(OntapFake fake, CredentialProfile? profile = null,
        Action? loginAccepted = null, RunShared? shared = null)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = Listed(server.Port);
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var audit = new MemoryAuditSink();
        var ctx = new CollectContext(target, profile ?? Profile(), Settings(audit), output, _ => { }, Ct, loginAccepted: loginAccepted, shared: shared);
        try
        {
            await new StorageApiCollector().CollectAsync(ctx, Ct);
            return (output, null, audit);
        }
        catch (Exception ex)
        {
            return (output, ex, audit);
        }
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string key, string value) =>
        d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, key) == value);

    private static string Everything(CollectorOutput output, MemoryAuditSink audit, Exception? error = null) => new StringBuilder()
        .Append(output.Data.ToJsonString())
        .AppendJoin("\n", output.Warnings).AppendJoin("\n", output.Errors)
        .AppendJoin("\n", audit.Entries.Select(e => $"{e.Target} {e.Operation} {e.Outcome} {e.Detail}"))
        .Append(string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections)))
        .Append(error?.ToString())
        .ToString();

    private static string Sent(OntapFake fake) => string.Join("\n", fake.Requests.Select(r => r.Path + (r.Query.Length > 0 ? "?" + r.Query : "")));

    // ---------- Wächter ----------

    private static string? Check(HttpMethod method, string pathAndQuery, string? body = null)
    {
        using var request = new HttpRequestMessage(method, "https://192.0.2.9" + pathAndQuery)
        {
            Content = body is null ? null : new StringContent(body, Encoding.UTF8, "application/json"),
        };
        return StorageApiPolicy.Check(StorageApiKind.Ontap, request);
    }

    public static TheoryData<string> Allowed => [.. StorageApiPolicy.OntapRequests];

    [Theory]
    [MemberData(nameof(Allowed))]
    public void Requests_on_the_list_pass_unchanged(string request)
    {
        Assert.Null(Check(HttpMethod.Get, request));
        // So wie der Leser die Adresse baut, bleibt sie wörtlich (sonst stünde auf der Liste etwas anderes als gesendet wird).
        Assert.Equal(request, new Uri(new Uri("https://192.0.2.9:443"), request).PathAndQuery);
        // Jede Anfrage begrenzt ihre Liste selbst und hat feste Felder.
        Assert.Contains("fields=", request, StringComparison.Ordinal);
        Assert.DoesNotContain("*", request, StringComparison.Ordinal);
        if (request != StorageApiPolicy.OntapCluster) Assert.Contains("&max_records=", request, StringComparison.Ordinal);
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Patch, HttpMethod.Delete, HttpMethod.Head, HttpMethod.Options })
            Assert.NotNull(Check(method, request));
        Assert.NotNull(Check(HttpMethod.Get, request, "{}"));
    }

    [Theory]
    // Durchreichen von CLI-Befehlen und Bereiche mit Geheimnissen
    [InlineData("/api/private/cli/security/login?fields=*")]
    [InlineData("/api/private/cli/system/node")]
    [InlineData("/api/security/key-managers")]
    [InlineData("/api/support/autosupport")]
    [InlineData("/api/support/snmp/users")]
    [InlineData("/api/cluster/licensing/license-managers")]
    // Freigegebene Pfade ohne bzw. mit anderen Feldern
    [InlineData("/api/storage/volumes")]
    [InlineData("/api/storage/volumes?fields=*")]
    [InlineData("/api/storage/volumes?fields=**")]
    [InlineData("/api/security/accounts?fields=name,password")]
    [InlineData("/api/cluster?fields=name")]
    // Abwandlungen einer freigegebenen Anfrage
    [InlineData(StorageApiPolicy.OntapVolumes + "&start.uuid=00000000-0000-4000-8000-000000000001")]
    [InlineData(StorageApiPolicy.OntapVolumes + "&return_records=false")]
    [InlineData(StorageApiPolicy.OntapCluster + "&fields=*")]
    [InlineData(StorageApiPolicy.OntapCluster + "#x")]
    [InlineData("/API/cluster?fields=name,uuid,version.full,location,contact,timezone.name,dns_domains,name_servers,ntp_servers,management_interfaces.ip.address")]
    [InlineData("/api/cluster/?fields=name,uuid,version.full,location,contact,timezone.name,dns_domains,name_servers,ntp_servers,management_interfaces.ip.address")]
    [InlineData("/api/cluster?fields=name%2Cuuid,version.full,location,contact,timezone.name,dns_domains,name_servers,ntp_servers,management_interfaces.ip.address")]
    [InlineData("/api/storage/volumes/00000000-0000-4000-8000-000000000001")]
    [InlineData("/api")]
    [InlineData("/")]
    public void Everything_else_is_rejected(string request) => Assert.NotNull(Check(HttpMethod.Get, request));

    [Fact]
    public void Rejection_reasons_never_carry_values_from_the_address()
    {
        const string secret = "ZZZQAwert0123";
        foreach (var reason in new[]
                 {
                     Check(HttpMethod.Get, $"{StorageApiPolicy.OntapCluster}&x={secret}"),
                     Check(HttpMethod.Get, $"/api/security/accounts?fields={secret}"),
                     Check(HttpMethod.Patch, $"/api/storage/volumes?{secret}"),
                 })
        {
            Assert.NotNull(reason);
            Assert.DoesNotContain(secret, reason, StringComparison.Ordinal);
        }
        // Gegenprobe: Der Pfad steht im Grund.
        Assert.Contains("/api/security/accounts", Check(HttpMethod.Get, $"/api/security/accounts?fields={secret}"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Guard_stops_everything_else_before_it_reaches_the_system()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        // Auch eine SafeHttp, die nicht über SafeOntapApi gebaut ist: Der Wächter prüft selbst.
        using var http = new SafeHttp(Settings(audit), HttpWritePolicy.ForStorage(StorageApiKind.Ontap), basicAuth: Profile(), target: "127.0.0.1", deviceAccounts: true);
        var b = server.BaseUri;
        foreach (var (method, path) in new[]
                 {
                     (HttpMethod.Get, "api/private/cli/security/login?fields=*"),
                     (HttpMethod.Get, "api/storage/volumes?fields=*"),
                     (HttpMethod.Get, StorageApiPolicy.OntapVolumes.TrimStart('/') + "&start.uuid=x"),
                     (HttpMethod.Patch, "api/storage/volumes/00000000-0000-4000-8000-000000000001"),
                     (HttpMethod.Post, "api/storage/volumes"),
                     (HttpMethod.Delete, StorageApiPolicy.OntapVolumes.TrimStart('/')),
                     (HttpMethod.Head, StorageApiPolicy.OntapCluster.TrimStart('/')),
                 })
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(new HttpRequestMessage(method, new Uri(b, path)), Ct));
        Assert.Empty(server.Requests);
        Assert.Equal(7, audit.Entries.Count(e => e.Outcome == "blockiert"));

        // Positivkontrolle: eine Anfrage der Liste geht hinaus.
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(b, StorageApiPolicy.OntapCluster.TrimStart('/'))), Ct)).Dispose();
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task A_method_override_parameter_is_still_rejected()
    {
        // Die Teilstring-Prüfung auf „_method“ gilt an Speicher-APIs nicht (Feld authentication_methods); die wörtliche Liste
        // lässt einen echten Override-Parameter trotzdem nicht durch.
        Assert.DoesNotContain(StorageApiPolicy.OntapRequests, r => r.Split('?', 2)[1].Split('&').Any(p => p.StartsWith("_method", StringComparison.OrdinalIgnoreCase)));
        Assert.Contains("authentication_methods", StorageApiPolicy.OntapAccounts, StringComparison.Ordinal);
        await using var server = new TestHttpServer(tls: true);
        using var http = new SafeHttp(Settings(new MemoryAuditSink()), HttpWritePolicy.ForStorage(StorageApiKind.Ontap), basicAuth: Profile(), target: "127.0.0.1", deviceAccounts: true);
        foreach (var path in new[] { StorageApiPolicy.OntapAccounts + "&_method=DELETE", "/api/security/accounts?_method=PATCH", StorageApiPolicy.OntapCluster + "&_METHOD=POST" })
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(server.BaseUri, path.TrimStart('/'))), Ct));
        Assert.Empty(server.Requests);
        // Positivkontrolle: Die Kontenabfrage selbst geht hinaus.
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(server.BaseUri, StorageApiPolicy.OntapAccounts.TrimStart('/'))), Ct)).Dispose();
        Assert.Single(server.Requests);
    }

    [Fact]
    public void Api_only_accepts_listed_requests_and_proper_credentials()
    {
        using var api = new SafeOntapApi(Settings(new MemoryAuditSink()), Profile(), "127.0.0.1", 443);
        Assert.Throws<ArgumentException>(() => api.GetAsync("/api/storage/volumes?fields=*", Ct).GetAwaiter().GetResult());
        Assert.Throws<ArgumentException>(() => new SafeOntapApi(Settings(new MemoryAuditSink()), Profile(user: "zzzqa:ro"), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeOntapApi(Settings(new MemoryAuditSink()), Profile(password: "Kennwört"), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeOntapApi(Settings(new MemoryAuditSink()), Profile(user: " zzzqa"), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeOntapApi(Settings(new MemoryAuditSink()), Profile(kind: CredentialKind.ApiKey), "127.0.0.1", 443));
        // Ohne geprüftes Zertifikat (Einstellungen der Gerätesuche) geht kein Kennwort hinaus.
        var discovery = Settings(new MemoryAuditSink()).ForDiscovery(TimeSpan.FromSeconds(3));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeOntapApi(discovery, Profile(), "127.0.0.1", 443));
        // Gegenprobe: Sonderzeichen im ASCII-Bereich sind erlaubt.
        Assert.Null(StorageApiCredentials.Problem(Profile()));
    }

    // ---------- Lesen ----------

    [Fact]
    public async Task Reads_a_cluster_into_the_storage_model()
    {
        var fake = new OntapFake();
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal(1, accepted);
        var d = output.Data["storageapi"]!;
        var s = d["system"];
        Assert.Equal("Probleme gemeldet", Str(s, "health"));
        Assert.Equal(("netapp-ontap", "NetApp", "ONTAP", "Projektliste"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family"), Str(d, "detectedBy")));
        Assert.Equal(("zzzqa-cluster01", OntapFake.ClusterUuid, "ONTAP 9.13.1P5", "AFF-A250", "ZZZQASN0001, ZZZQASN0002"),
            (Str(s, "name"), Str(s, "uuid"), Str(s, "firmware"), Str(s, "model"), Str(s, "serial")));
        Assert.Equal(("ZZZQA Serverraum", "zzzqa.example.invalid", "192.0.2.53", "192.0.2.123", "Europe/Berlin", "192.0.2.60"),
            (Str(s, "location"), Str(s, "dnsDomains"), Str(s, "dnsServers"), Str(s, "ntpServers"), Str(s, "timezone"), Str(s, "managementIp")));

        var n1 = Named(d, "controllers", "name", "zzzqa-cluster01-01");
        Assert.Equal(("AFF-A250", "ZZZQASN0001", "up", "192.0.2.61", "zzzqa-cluster01-02", "192.0.2.71", "10 Tage"),
            (Str(n1, "model"), Str(n1, "serial"), Str(n1, "status"), Str(n1, "ip"), Str(n1, "haPartner"), Str(n1, "spIp"), Str(n1, "uptime")));
        var aggr = Named(d, "pools", "name", "zzzqa_aggr1");
        Assert.Equal(("10 TB", "5 TB", "50 %", "raid_dp", "12", "online"),
            (Str(aggr, "size"), Str(aggr, "used"), Str(aggr, "usedPercent"), Str(aggr, "raid"), Str(aggr, "diskCount"), Str(aggr, "status")));
        var vol = Named(d, "volumes", "name", "zzzqa_daten");
        Assert.Equal(("zzzqa-svm1", "zzzqa_aggr1", "1 TB", "256 GB", "25 %", "/zzzqa_daten", "default", "Dedupe both, Kompression inline"),
            (Str(vol, "svm"), Str(vol, "pool"), Str(vol, "size"), Str(vol, "used"), Str(vol, "usedPercent"), Str(vol, "path"), Str(vol, "snapshotPolicy"), Str(vol, "efficiency")));
        Assert.Equal(("vmware", "ja", "online"), (Str(Named(d, "luns", "name", "/vol/zzzqa_lun/lun0"), "osType"), Str(Named(d, "luns", "name", "/vol/zzzqa_lun/lun0"), "mapped"),
            Str(Named(d, "luns", "name", "/vol/zzzqa_lun/lun0"), "status")));
        var map = Assert.Single(d["mappings"]!.AsArray())!;
        Assert.Equal(("/vol/zzzqa_lun/lun0", "zzzqa-esx", "0"), (Str(map, "volume"), Str(map, "host"), Str(map, "lun")));
        var igroup = Named(d, "hosts", "name", "zzzqa-esx");
        Assert.Equal(("iscsi vmware", "iqn.1998-01.com.vmware:zzzqa-esx01, iqn.1998-01.com.vmware:zzzqa-esx02"), (Str(igroup, "type"), Str(igroup, "ids")));
        var svm = Named(d, "svms", "name", "zzzqa-svm1");
        Assert.Equal(("SMB, NFS, iSCSI", "ZZZQA-NAS", "zzzqa.example.invalid", "running"), (Str(svm, "protocols"), Str(svm, "cifsName"), Str(svm, "adDomain"), Str(svm, "status")));
        var share = Named(d, "shares", "name", "zzzqa-daten");
        Assert.Equal((@"ZZZQA\Domänen-Benutzer: change; Everyone: read", "ja", "nein"), (Str(share, "acls"), Str(share, "abe"), Str(share, "encryption")));
        Assert.Equal("192.0.2.0/24 (ro sys; rw sys; root none; nfs3; anon 65534)", Str(Named(d, "exports", "name", "default"), "rules"));
        var lif = Named(d, "interfaces", "name", "zzzqa_lif_data1");
        Assert.Equal(("192.0.2.81/24", "zzzqa-cluster01-01 e0c", "data_core, data_cifs, data_nfs"), (Str(lif, "ip"), Str(lif, "home"), Str(lif, "services")));
        Assert.Equal(("10000 Mbit/s", "9000"), (Str(Named(d, "ports", "name", "e0c"), "speed"), Str(Named(d, "ports", "name", "e0c"), "mtu")));
        Assert.Equal("20 auf a0a", Str(Named(d, "ports", "name", "a0a-20"), "vlan"));
        var mirror = Assert.Single(d["replication"]!.AsArray())!;
        Assert.Equal(("zzzqa-dr:zzzqa_daten_dst", "zzzqa-svm1:zzzqa_daten", "snapmirrored, nicht gesund", "PT26H", "MirrorAllSnapshots (async)", "Transfer failed."),
            (Str(mirror, "name"), Str(mirror, "partner"), Str(mirror, "status"), Str(mirror, "lag"), Str(mirror, "policy"), Str(mirror, "reason")));
        Assert.Equal("hourly ×6, daily ×2", Str(Named(d, "snapshotPolicies", "name", "default"), "copies"));
        Assert.Equal(("ssd", "3,5 TB", "zzzqa_aggr1", "ZZZQADISK0001", "present"),
            (Str(Named(d, "disks", "location", "1.0.0"), "type"), Str(Named(d, "disks", "location", "1.0.0"), "size"), Str(Named(d, "disks", "location", "1.0.0"), "pool"),
             Str(Named(d, "disks", "location", "1.0.0"), "serial"), Str(Named(d, "disks", "location", "1.0.0"), "status")));
        Assert.Equal(("DS224-12", "ok"), (Str(Named(d, "shelves", "name", "1.0"), "model"), Str(Named(d, "shelves", "name", "1.0"), "status")));
        Assert.Equal("2027-03-31T00:00:00+00:00", Str(Named(d, "licenses", "name", "snapmirror"), "expiry"));
        // Konten: nur Name, Besitzer, Rolle, Sperre und Anmeldewege.
        var accounts = d["accounts"]!.AsArray();
        Assert.Equal(2, accounts.Count);
        Assert.All(accounts, a => Assert.Subset(new HashSet<string> { "name", "owner", "role", "locked", "applications" }, a!.AsObject().Select(p => p.Key).ToHashSet()));
        Assert.Equal(("admin", "ssh (password), http (password)"), (Str(Named(d, "accounts", "name", "admin"), "role"), Str(Named(d, "accounts", "name", "admin"), "applications")));
        var ev = Assert.Single(d["events"]!.AsArray())!;
        Assert.Equal(("alert", "zzzqa-cluster01-02"), (Str(ev, "severity"), Str(ev, "node")));
        Assert.StartsWith("callhome.node.down: Node zzzqa-cluster01-02 is down.", Str(ev, "text"), StringComparison.Ordinal);

        // Vom System gemeldet: Knoten aus, Volume offline, Laufwerk defekt, SnapMirror nicht gesund, Schnittstelle down, Ereignis.
        var problems = string.Join("\n", d["problems"]!.AsArray().Select(p => p!.ToString()));
        Assert.Contains("1 Knoten nicht in Ordnung: zzzqa-cluster01-02 (down)", problems, StringComparison.Ordinal);
        Assert.Contains("1 Volume(s) nicht in Ordnung: zzzqa_alt (offline)", problems, StringComparison.Ordinal);
        Assert.Contains("1 Laufwerk(e) nicht in Ordnung: 1.0.11 (broken)", problems, StringComparison.Ordinal);
        Assert.Contains("1 SnapMirror-Beziehung(en) nicht gesund: zzzqa-dr:zzzqa_daten_dst", problems, StringComparison.Ordinal);
        Assert.Contains("1 eingeschaltete Netzwerkschnittstelle(n) nicht aktiv: zzzqa_lif_data2", problems, StringComparison.Ordinal);
        // Gegenprobe: Was in Ordnung ist, steht nicht da (Aggregate online, Shelf ok, Laufwerk present).
        Assert.DoesNotContain("Aggregate", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("Shelf", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("1.0.0 ", problems, StringComparison.Ordinal);

        var all = Everything(output, audit);
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{OntapFake.User}:{OntapFake.Password}"));
        foreach (var secret in OntapFake.Secrets.Append(OntapFake.Password).Append(basic))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Gegenprobe: Der Basic-Kopf ging tatsächlich hinaus, und die Antworten enthielten die Lockvögel.
        Assert.Contains(basic, fake.Requests.First().Raw, StringComparison.Ordinal);
        var responses = string.Join("\n", fake.Responses);
        Assert.All(OntapFake.Secrets.Where(x => x != "ZZZQA-echo-geheim"), x => Assert.Contains(x, responses, StringComparison.Ordinal));

        // Genau die Anfragen der Liste, jede einmal, nur GET, jede mit Basic und JSON; die erste liest den Cluster.
        var requests = fake.Requests.ToList();
        Assert.Equal(StorageApiPolicy.OntapRequests.Order(StringComparer.Ordinal),
            requests.Select(r => r.Path + (r.Query.Length > 0 ? "?" + r.Query : "")).Order(StringComparer.Ordinal));
        Assert.All(requests, r =>
        {
            Assert.Equal("GET", r.Method);
            Assert.Contains("Authorization: Basic ", r.Raw, StringComparison.Ordinal);
            Assert.Contains("Accept: application/json", r.Raw, StringComparison.Ordinal);
        });
        Assert.Equal(StorageApiPolicy.OntapCluster, requests[0].Path + "?" + requests[0].Query);
    }

    [Fact]
    public async Task A_truncated_list_is_reported_and_never_continued()
    {
        var fake = new OntapFake
        {
            Override = key => key == "storage/volumes"
                ? OntapFake.Json(200, """{"records":[{"name":"zzzqa_v1","state":"online"}],"num_records":1,"_links":{"self":{"href":"/api/storage/volumes"},"next":{"href":"/api/storage/volumes?start.uuid=zzzqa&fields=*"}}}""")
                : null,
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.StartsWith("Volumes: mehr als 5000 Einträge", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Equal("zzzqa_v1", Str(Assert.Single(output.Data["storageapi"]!["volumes"]!.AsArray()), "name"));
        // Keine Fortsetzung: genau die Liste, nichts mit start.uuid.
        Assert.Equal(StorageApiPolicy.OntapRequests.Count, fake.Requests.Count);
        Assert.DoesNotContain("start.uuid", Sent(fake), StringComparison.Ordinal);
        // Gegenprobe: Ohne next-Link kein Hinweis (siehe Hauptlauf ohne Warnungen).
    }

    [Theory]
    [InlineData(403, "6", "Volumes: keine Leserechte (HTTP 403, Code 6")]
    [InlineData(400, "6", "Volumes: keine Leserechte (Code 6")]
    [InlineData(400, "262197", "Volumes: Anfrage von dieser ONTAP-Version nicht angenommen (HTTP 400, Code 262197")]
    [InlineData(404, "3", "Volumes: in dieser ONTAP-Version nicht vorhanden (HTTP 404, Code 3)")]
    public async Task A_section_without_rights_or_fields_costs_only_that_section(int status, string code, string warning)
    {
        // Die Fehlermeldung des Geräts spiegelt Teile der Anfrage: Sie darf nirgends ankommen, nur der Zahlencode.
        var fake = new OntapFake
        {
            Override = key => key == "storage/volumes"
                ? OntapFake.Json(status, $$$"""{"error":{"message":"ZZZQA-echo-geheim not authorized","code":"{{{code}}}","target":"ZZZQA-echo-geheim"}}""")
                : null,
        };
        var (output, error, audit) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith(warning, StringComparison.Ordinal));
        Assert.Empty(output.Data["storageapi"]!["volumes"]!.AsArray());
        // Der Rest ist gelesen (Gegenprobe), und alle übrigen Anfragen gingen hinaus.
        Assert.NotEmpty(output.Data["storageapi"]!["pools"]!.AsArray());
        Assert.Equal(StorageApiPolicy.OntapRequests.Count, fake.Requests.Count);
        Assert.DoesNotContain("ZZZQA-echo-geheim", Everything(output, audit), StringComparison.Ordinal);
        Assert.Contains("ZZZQA-echo-geheim", string.Join("\n", fake.Responses), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_wrong_password_ends_after_the_first_request()
    {
        var fake = new OntapFake();
        var (output, error, audit) = await Collect(fake, Profile(password: "ZZZQA-falsch"));
        var auth = Assert.IsType<AuthenticationFailedException>(error);
        // Wie bei der SSH-CLI: Das Profil ist für den Lauf gesperrt (oft ein AD-Konto), nicht nur an diesem System.
        Assert.False(auth.TargetOnly);
        Assert.False(auth.AccessDenied);
        Assert.Single(fake.Requests);
        Assert.Null(output.Data["storageapi"]);
        Assert.DoesNotContain("ZZZQA-falsch", Everything(output, audit, error), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_rejection_after_acceptance_stops_all_further_requests()
    {
        var fake = new OntapFake { RejectFrom = 4 };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(4, fake.Requests.Count);
        // Das Profil bleibt für den Lauf gesperrt (Konto vermutlich inzwischen gesperrt oder geändert).
        Assert.True(profile.IsDisabled);
        Assert.Contains(output.Warnings, w => w.Contains("HTTP 401 nach angenommener Anfrage", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, output.Status);
        // Gegenprobe: Was davor kam, ist gelesen.
        Assert.NotEmpty(output.Data["storageapi"]!["controllers"]!.AsArray());
    }

    [Theory]
    [InlineData(404, "<html>nicht hier</html>")]
    [InlineData(200, "<html>Anmeldung</html>")]
    [InlineData(200, "{}")]
    [InlineData(403, "{\"message\":\"forbidden\"}")]
    public async Task A_foreign_service_is_not_read(int status, string body)
    {
        var fake = new OntapFake { Override = key => key == "cluster" ? TestHttpServer.Response(status, body) : null };
        var (output, error, _) = await Collect(fake);
        Assert.IsType<IOException>(error);
        Assert.Single(fake.Requests);
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task The_same_cluster_under_a_second_address_is_documented_once()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new OntapFake(), shared: shared);
        var (second, e2, _) = await Collect(new OntapFake(), shared: shared);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.NotNull(first.Data["storageapi"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        Assert.Null(second.Data["storageapi"]);
        // Gegenprobe: ein anderer Cluster (andere Kennung) wird eigens dokumentiert.
        var other = new OntapFake { Override = key => key == "cluster" ? OntapFake.Json(200, """{"name":"zzzqa-cluster02","uuid":"00000000-0000-4000-8000-00000000c002"}""") : null };
        var (third, e3, _) = await Collect(other, shared: shared);
        Assert.Null(e3);
        Assert.NotNull(third.Data["storageapi"]);
    }

    [Theory]
    [InlineData("""{"error":{"message":"x","code":"6"}}""", "6")]
    [InlineData("""{"error":{"message":"x","code":262197,"target":"fields"}}""", "262197")]
    [InlineData("""{"error":{"message":"x","code":"6; rm"}}""", null)]
    [InlineData("""{"error":{"message":"x"}}""", null)]
    [InlineData("""{"message":"x","code":"6"}""", null)]
    [InlineData("<html>6</html>", null)]
    public void Only_digit_error_codes_of_ontap_count(string body, string? code) => Assert.Equal(code, StorageApiPolicy.OntapErrorCode(body));

    [Theory]
    [InlineData("NetApp Release 9.13.1P5: Tue Oct 01 12:00:00 UTC 2024", "ONTAP 9.13.1P5")]
    [InlineData("NetApp Release 9.8: Fri Jan 01 00:00:00 UTC 2021", "ONTAP 9.8")]
    [InlineData("9.15.1", "9.15.1")]
    public void Version_is_shortened(string full, string expected) => Assert.Equal(expected, OntapReader.Version(full));

    // ---------- Planung ----------

    [Fact]
    public void Only_listed_systems_and_storage_profiles_are_planned()
    {
        var collector = new StorageApiCollector();
        var listed = Listed(443);
        Assert.Equal(TargetKind.Storage, listed.Kind);
        Assert.True(collector.AppliesTo(listed));
        Assert.True(CollectorCatalog.Fits(collector, Profile(), listed));
        // Nicht eingetragen (auch nicht als Speichersystem der CLI): kein Zugang.
        var unlisted = new Target { Address = "192.0.2.60", Kind = TargetKind.Storage, OpenPorts = new SortedSet<int> { 22, 443 } };
        Assert.False(collector.AppliesTo(unlisted));
        var cli = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.50", "hpe-msa")]).Single();
        Assert.False(collector.AppliesTo(cli));
        // Andere Zwecke, SSH-Schlüssel und Benutzer, die Basic nicht trägt, gehen nicht hierher.
        Assert.False(CollectorCatalog.Fits(collector, Profile(purpose: CredentialPurpose.All), listed));
        Assert.False(CollectorCatalog.Fits(collector, Profile(purpose: CredentialPurpose.Linux), listed));
        Assert.False(CollectorCatalog.Fits(collector, Profile(purpose: CredentialPurpose.Network), listed));
        Assert.False(CollectorCatalog.Fits(collector, Profile(kind: CredentialKind.SshKey), listed));
        Assert.False(CollectorCatalog.Fits(collector, Profile(user: "zzzqa:ro"), listed));
        Assert.True(collector.StopAfterRejection);

        // Ein eingetragenes ONTAP mit SSH bekommt weder Linux- noch CLI-Zugang.
        var withSsh = DeviceList.Apply([new Target { Address = "127.0.0.1", Fingerprints = { ["ssh.banner"] = "SSH-2.0-OpenSSH_8.0" } }],
            [new NetworkDeviceEntry("127.0.0.1", "netapp-ontap")]).Single();
        Assert.False(new LinuxCollector().AppliesTo(withSsh));
        Assert.NotNull(new StorageCliCollector().SkipReason(withSsh, new RunShared()));
        // Gegenprobe: ohne Eintrag wäre es ein Linux-Ziel.
        Assert.True(new LinuxCollector().AppliesTo(new Target { Address = "127.0.0.1", Fingerprints = { ["ssh.banner"] = "SSH-2.0-OpenSSH_8.0" } }));
    }

    [Fact]
    public void Device_list_entries_carry_platform_and_port()
    {
        Assert.Null(DeviceList.EntryProblem("192.0.2.60", "netapp-ontap"));
        Assert.Null(DeviceList.EntryProblem("192.0.2.60", "netapp-ontap:8443"));
        Assert.NotNull(DeviceList.EntryProblem("192.0.2.60", "netapp-ontap:0"));
        Assert.NotNull(DeviceList.EntryProblem("192.0.2.60", "netapp-ontap:x"));
        Assert.Contains("netapp-ontap", DeviceList.Ids);
        var t = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.60", "netapp-ontap:8443")]).Single();
        Assert.Equal((StorageApiPlatforms.Ontap, 8443), (StorageApiPlatforms.Listed(t)!.Value.Platform.Id, StorageApiPlatforms.Listed(t)!.Value.Port));
        Assert.Equal(443, StorageApiPlatforms.Listed(DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.60", "netapp-ontap")]).Single())!.Value.Port);
        // Umtragen auf eine andere Plattform lässt keine Merkmale der Speicher-API zurück (und umgekehrt).
        var moved = DeviceList.Apply([t], [new NetworkDeviceEntry("192.0.2.60", "hpe-msa")]).Single();
        Assert.Null(moved.Fingerprint(StorageApiPlatforms.ListedFingerprint));
        Assert.Null(moved.Fingerprint(StorageApiPlatforms.PortFingerprint));
        Assert.Equal(StoragePlatforms.HpeMsa, moved.Fingerprint(StoragePlatforms.ListedFingerprint));
        var back = DeviceList.Apply([moved], [new NetworkDeviceEntry("192.0.2.60", "netapp-ontap")]).Single();
        Assert.Null(back.Fingerprint(StoragePlatforms.ListedFingerprint));
        Assert.Equal(StorageApiPlatforms.Ontap, back.Fingerprint(StorageApiPlatforms.ListedFingerprint));
    }

    [Fact]
    public void Storage_purpose_names_both_ways() =>
        Assert.Equal("Nur Speichersysteme (SSH, API)", CredentialPurposes.Label(CredentialPurpose.Storage));

    // ---------- Dokument ----------

    [Fact]
    public async Task Document_shows_the_system_in_the_storage_chapter()
    {
        var (output, error, _) = await Collect(new OntapFake());
        Assert.Null(error);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Speichersysteme (API)");
        var text = string.Join("\n", UniFiTests.Texts([chapter]));
        Assert.Contains("Ein Speichersystem wurde über die API des Herstellers gelesen", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-cluster01 | NetApp ONTAP | AFF-A250 | ZZZQASN0001, ZZZQASN0002 | ONTAP 9.13.1P5", text, StringComparison.Ordinal);
        foreach (var title in new[] { "Knoten", "Aggregates", "SVMs (Storage VMs)", "Volumes", "LUNs", "SMB-Freigaben", "NFS-Export-Richtlinien", "SnapMirror",
                     "Netzwerkschnittstellen (LIFs)", "Ports", "Laufwerke", "Lizenzen", "Konten", "Ereignisse (Notfälle, Alarme, Fehler)" })
            Assert.Contains(chapter.Subsections.Single().Subsections, s => s.Title == title);
        Assert.Contains("Vom System gemeldet: 1 Knoten nicht in Ordnung", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Speichersysteme-Ausgaben", text, StringComparison.Ordinal);
        // Gegenprobe zu PowerStore: dessen Begriffe und Zeilen erscheinen bei ONTAP nicht.
        Assert.DoesNotContain("Verschlüsselung ruhender Daten", text, StringComparison.Ordinal);
        Assert.DoesNotContain(chapter.Subsections.Single().Subsections, s => s.Title == "Appliances");
    }

    [Fact]
    public async Task Cli_and_api_systems_share_one_chapter_and_snmp_does_not_repeat_the_api_system()
    {
        var (api, error, _) = await Collect(new OntapFake());
        Assert.Null(error);
        var cli = new CollectorOutput
        {
            Collector = "storagecli", Target = "192.0.2.50", Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now,
            Data = { ["storagecli"] = new JsonObject { ["system"] = new JsonObject { ["name"] = "ZZZ-QA-MSA01" }, ["vendor"] = "HPE", ["family"] = "MSA" } },
        };
        JsonObject Snmp(string name) => new() { ["system"] = new JsonObject { ["name"] = name, ["objectId"] = "1.3.6.1.4.1.789.2.5" } };
        var snmpSame = new CollectorOutput { Collector = "snmp", Target = api.Target, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now, Data = { ["snmp"] = Snmp("zzzqa-netapp-snmp") } };
        var snmpOther = new CollectorOutput { Collector = "snmp", Target = "192.0.2.2", Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now, Data = { ["snmp"] = Snmp("zzzqa-switch") } };
        var doc = DocumentBuilder.Build("ZZZ QA", [api, cli, snmpSame, snmpOther], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title.StartsWith("Speichersysteme (", StringComparison.Ordinal));
        Assert.Equal("Speichersysteme (API und SSH-CLI)", chapter.Title);
        Assert.Equal(["ZZZ-QA-MSA01", "zzzqa-cluster01"], chapter.Subsections.Select(s => s.Title).Where(t => t.StartsWith("ZZZ", StringComparison.OrdinalIgnoreCase)));
        var all = string.Join("\n", UniFiTests.Texts(doc.Sections));
        Assert.DoesNotContain("zzzqa-netapp-snmp", all, StringComparison.Ordinal);
        // Gegenprobe: Ein anderes SNMP-Gerät bleibt unter Netzwerkgeräte.
        Assert.Contains("zzzqa-switch", all, StringComparison.Ordinal);
        // Ohne API-System hätte SNMP das NetApp gezeigt.
        Assert.Contains("zzzqa-netapp-snmp", string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [cli, snmpSame], DateTimeOffset.Now).Sections)), StringComparison.Ordinal);
    }

    // ---------- Nachträge aus dem Review ----------

    [Theory]
    [InlineData(403, "6", true)]
    [InlineData(403, "1", true)]
    [InlineData(400, "6", true)]
    [InlineData(404, "3", false)]
    [InlineData(400, "262197", false)]
    [InlineData(500, "1", false)]
    [InlineData(503, "6", false)]
    public async Task On_the_first_request_only_missing_rights_prove_an_accepted_account(int status, string code, bool accepted)
    {
        // Vor der Annahme zeigt nur „keine Rechte“, dass ONTAP das Konto geprüft hat; 404 oder 400 auf die Clusterdaten passen nicht
        // zu ONTAP, und ein 5xx sagt über das Konto nichts.
        var fake = new OntapFake
        {
            Override = key => key == "cluster" ? OntapFake.Json(status, "{\"error\":{\"message\":\"x\",\"code\":\"" + code + "\"}}") : null,
        };
        var logins = 0;
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile, loginAccepted: () => logins++);
        // Keine dieser Antworten ist ein falsches Kennwort: Das Profil bleibt frei.
        Assert.False(profile.IsDisabled);
        if (accepted)
        {
            Assert.Null(error);
            Assert.Equal(1, logins);
            Assert.Equal(StorageApiPolicy.OntapRequests.Count, fake.Requests.Count);
            Assert.Contains(output.Warnings, w => w.StartsWith("Cluster: keine Leserechte", StringComparison.Ordinal));
            Assert.Equal(CollectStatus.Partial, output.Status);
        }
        else
        {
            Assert.IsType<IOException>(error);
            Assert.Equal(0, logins);
            Assert.Single(fake.Requests);
            Assert.Null(output.Data["storageapi"]);
        }
    }

    [Fact]
    public async Task Later_server_errors_cost_only_the_section_and_404_after_acceptance_is_a_missing_endpoint()
    {
        // Gegenprobe zur ersten Anfrage: Nach der Annahme ist ein 404 nur ein fehlender Endpunkt, ein 5xx ein Fehler des Abschnitts.
        var fake = new OntapFake
        {
            Override = key => key switch
            {
                "storage/shelves" => OntapFake.Json(404, """{"error":{"message":"x","code":"3"}}"""),
                "storage/disks" => OntapFake.Json(500, """{"error":{"message":"x","code":"1"}}"""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.StartsWith("Shelves: in dieser ONTAP-Version nicht vorhanden", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.StartsWith("Laufwerke lesen: ONTAP: storage/disks: HTTP 500", StringComparison.Ordinal));
        Assert.Equal(StorageApiPolicy.OntapRequests.Count, fake.Requests.Count);
        // Nicht alle Abschnitte gelesen: kein „OK“ als Gesamtzustand.
        Assert.NotEqual("OK", Str(output.Data["storageapi"]!["system"], "health"));
    }

    [Fact]
    public async Task More_events_than_requested_are_normal_but_more_volumes_are_not()
    {
        const string Next = ""","_links":{"next":{"href":"/api/x?start=1"}}}""";
        var events = new OntapFake
        {
            Override = key => key == "support/ems/events"
                ? OntapFake.Json(200, """{"records":[{"time":"2026-11-30T10:00:00+01:00","message":{"name":"zzzqa.test","severity":"error"},"log_message":"ZZZQA Test"}],"num_records":1""" + Next)
                : null,
        };
        var (output, error, _) = await Collect(events);
        Assert.Null(error);
        Assert.DoesNotContain(output.Warnings, w => w.Contains("mehr als", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Single(output.Data["storageapi"]!["events"]!.AsArray());
        // Gegenprobe: dieselbe Antwortform bei den Volumes ist eine gekürzte Liste.
        var volumes = new OntapFake
        {
            Override = key => key == "storage/volumes" ? OntapFake.Json(200, """{"records":[{"name":"zzzqa_v1","state":"online"}],"num_records":1""" + Next) : null,
        };
        var (cut, error2, _) = await Collect(volumes);
        Assert.Null(error2);
        Assert.Contains(cut.Warnings, w => w.StartsWith("Volumes: mehr als", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, cut.Status);
    }

    [Fact]
    public async Task A_healthy_cluster_reads_ok()
    {
        // Ohne gemeldete Probleme und mit allen Abschnitten heißt der Gesamtzustand „OK“; Gegenprobe ist der Hauptlauf.
        var empty = OntapFake.Json(200, """{"records":[],"num_records":0}""");
        var fake = new OntapFake
        {
            Override = key => key is "cluster/nodes" or "storage/volumes" or "storage/disks" or "snapmirror/relationships" or "network/ip/interfaces" or "support/ems/events"
                ? empty : null,
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Data["storageapi"]!["problems"]!.AsArray());
        Assert.Equal("OK", Str(output.Data["storageapi"]!["system"], "health"));
    }

    [Fact]
    public async Task A_stopped_read_does_not_claim_the_cluster_for_other_addresses()
    {
        // Nach einem 401 mitten im Lesen soll eine andere eingetragene Adresse desselben Clusters es noch vollständig lesen.
        var shared = new RunShared();
        var first = Profile();
        var (stopped, e1, _) = await Collect(new OntapFake { RejectFrom = 4 }, first, shared: shared);
        Assert.Null(e1);
        Assert.Equal(CollectStatus.Partial, stopped.Status);
        Assert.NotNull(stopped.Data["storageapi"]);
        // Das erste Profil ist gesperrt; die andere Adresse liest mit einem zweiten Profil.
        Assert.True(first.IsDisabled);
        var (second, e2, _) = await Collect(new OntapFake(), Profile(), shared: shared);
        Assert.Null(e2);
        Assert.NotEqual(CollectStatus.Covered, second.Status);
        Assert.NotNull(second.Data["storageapi"]);
        // Gegenprobe: Ein vollständiges Lesen beansprucht ihn, eine dritte Adresse ist dann „Covered“.
        var (third, e3, _) = await Collect(new OntapFake(), shared: shared);
        Assert.Null(e3);
        Assert.Equal(CollectStatus.Covered, third.Status);
    }

    [Fact]
    public async Task A_profile_locked_elsewhere_ends_reading_as_partial_without_further_requests()
    {
        // Paralleler Lauf: Ein anderes System lehnt dasselbe Profil ab, während dieses ONTAP es schon angenommen hat.
        var profile = Profile();
        var fake = new OntapFake();
        fake.Override = _ =>
        {
            if (fake.Requests.Count == 3) profile.Disable("ZZZQA an anderem System abgelehnt");
            return null;
        };
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(3, fake.Requests.Count);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.Contains("Profil inzwischen an einem anderen System abgelehnt", StringComparison.Ordinal));
        Assert.DoesNotContain(output.Warnings, w => w.Contains("HTTP 401", StringComparison.Ordinal));
        Assert.NotEmpty(output.Data["storageapi"]!["controllers"]!.AsArray());
    }

    [Fact]
    public void Paging_parameters_match_their_constants() =>
        Assert.Equal($"&max_records={StorageApiPolicy.OntapMaxRecords}&return_timeout={StorageApiPolicy.OntapReturnTimeout}",
            StorageApiPolicy.OntapVolumes[StorageApiPolicy.OntapVolumes.IndexOf("&max_records=", StringComparison.Ordinal)..]);

    [Theory]
    [InlineData("netapp-ontap", "storage-device")]
    [InlineData("netapp-ontap:8443", "storage-device")]
    [InlineData("hpe-msa", "storage-device")]
    [InlineData("cisco-ios", "network-device")]
    [InlineData("fortigate", "firewall-device")]
    [InlineData("unifi", "wlan-device")]
    public void Command_line_option_follows_the_platform(string platform, string option) =>
        Assert.Equal(option, DeviceList.CliOption(platform)?.Option);

    [Fact]
    public void Unknown_platforms_have_no_command_line_option() => Assert.Null(DeviceList.CliOption("zzzqa-unbekannt"));

    private static CollectorOutput StorageOutput(string collector, string target, JsonObject? data, CollectStatus status = CollectStatus.Ok)
    {
        var o = new CollectorOutput { Collector = collector, Target = target, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now, Status = status };
        if (data is not null) o.Data[collector] = data;
        if (data is null && status == CollectStatus.Failed) o.Errors.Add("ZZZQA abgelehnt");
        return o;
    }

    private static string ChapterText(params CollectorOutput[] outputs) => string.Join("\n",
        UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", outputs, DateTimeOffset.Now).Sections.Where(s => s.Title.StartsWith("Speichersysteme (", StringComparison.Ordinal))));

    [Fact]
    public void Chapter_texts_without_api_systems_stay_as_before()
    {
        JsonObject Msa() => new() { ["system"] = new JsonObject { ["name"] = "ZZZ-QA-MSA01" }, ["vendor"] = "HPE", ["family"] = "MSA" };
        var read = ChapterText(StorageOutput("storagecli", "192.0.2.50", Msa()));
        Assert.StartsWith("Speichersysteme (SSH-CLI)", read, StringComparison.Ordinal);
        Assert.Contains("Ein Speichersystem wurde per SSH mit festen Anzeigebefehlen gelesen.", read, StringComparison.Ordinal);
        Assert.DoesNotContain("API", read, StringComparison.Ordinal);
        var failed = ChapterText(StorageOutput("storagecli", "192.0.2.50", null, CollectStatus.Failed));
        Assert.Contains("Kein Speichersystem konnte per SSH-CLI gelesen werden", failed, StringComparison.Ordinal);
        // Gegenprobe: Nur ein fehlgeschlagenes API-System nennt keine SSH-CLI.
        var apiFailed = ChapterText(StorageOutput("storageapi", "192.0.2.60", null, CollectStatus.Failed));
        Assert.StartsWith("Speichersysteme (API)", apiFailed, StringComparison.Ordinal);
        Assert.Contains("Kein Speichersystem konnte gelesen werden", apiFailed, StringComparison.Ordinal);
        Assert.DoesNotContain("SSH", apiFailed, StringComparison.Ordinal);
    }

    [Fact]
    public void Snmp_hides_only_systems_the_api_read_or_covered()
    {
        JsonObject Snmp(string name) => new() { ["system"] = new JsonObject { ["name"] = name, ["objectId"] = "1.3.6.1.4.1.789.2.5" } };
        CollectorOutput SnmpAt(string target, string name) =>
            new() { Collector = "snmp", Target = target, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now, Data = { ["snmp"] = Snmp(name) } };
        string All(params CollectorOutput[] outputs) => string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", outputs, DateTimeOffset.Now).Sections));

        // Fehlgeschlagen (z. B. abgelehnt): SNMP bleibt die einzige Quelle und zeigt das System.
        Assert.Contains("zzzqa-netapp-snmp", All(StorageOutput("storageapi", "192.0.2.60", null, CollectStatus.Failed), SnmpAt("192.0.2.60", "zzzqa-netapp-snmp")),
            StringComparison.Ordinal);
        // Über eine andere Adresse desselben Clusters gelesen: nicht noch einmal unter SNMP.
        Assert.DoesNotContain("zzzqa-netapp-snmp", All(StorageOutput("storageapi", "192.0.2.61", null, CollectStatus.Covered), SnmpAt("192.0.2.61", "zzzqa-netapp-snmp")),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task In_a_run_a_rejected_profile_is_locked_and_no_further_profile_is_sent_to_that_system()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-zzzqa-" + Guid.NewGuid().ToString("N"));
        try
        {
            async Task<(OntapFake Fake, CredentialProfile First, CredentialProfile Second)> Run(string firstPassword)
            {
                var fake = new OntapFake();
                await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
                var first = Profile(password: firstPassword);
                var second = Profile();
                using var store = RunStore.Create(dir, "ZZZ QA Kunde", DateTimeOffset.Now);
                var runner = new CollectionRunner(Settings(new MemoryAuditSink()), store, new SyncProgress<RunEvent>(_ => { }), new RunOptions { Parallelism = 1 });
                await runner.RunAsync([new CollectJob(Listed(server.Port), new StorageApiCollector(), [first, second])], Ct);
                return (fake, first, second);
            }

            var (rejected, bad, good) = await Run("ZZZQA-falsch");
            // Eine einzige Anfrage mit dem falschen Kennwort, das zweite Profil geht nicht hinaus, das erste ist gesperrt.
            Assert.Single(rejected.Requests);
            Assert.True(bad.IsDisabled);
            Assert.False(good.IsDisabled);
            var goodBasic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{OntapFake.User}:{OntapFake.Password}"));
            Assert.DoesNotContain(rejected.Requests, r => r.Raw.Contains(goodBasic, StringComparison.Ordinal));

            // Gegenprobe: Mit dem richtigen Profil zuerst wird gelesen, ohne das zweite zu brauchen.
            var (read, first, _) = await Run(OntapFake.Password);
            Assert.Equal(StorageApiPolicy.OntapRequests.Count, read.Requests.Count);
            Assert.False(first.IsDisabled);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }
}
