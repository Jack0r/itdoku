using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.StorageApi;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// NetApp E-Series and Lenovo DE via the embedded SANtricity Web Services against a simulated controller: guard (only GETs from
/// the list, detection only without password), detection before the password (embedded only, not the proxy), mapping into the
/// model with sizes as text, no secrets in data, notes, document and audit, rejection (401 disables, abort after acceptance),
/// missing permissions, "OK" only with evidence, duplicates across both controllers. Not testable locally: a real system
/// (fields per version, permissions of the monitor role, Lenovo model names, behavior with SAML or Basic switched off).
/// </summary>
public sealed class SantricityTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Profile(string password = SantricityFake.Password, string user = SantricityFake.User) => new()
    {
        Name = "ZZZ QA SANtricity", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.Storage,
        Secret = CredentialProfile.ToSecure(password),
    };

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(SantricityFake fake, CredentialProfile? profile = null,
        Action? loginAccepted = null, RunShared? shared = null, string platform = StorageApiPlatforms.LenovoDe)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"{platform}:{server.Port}")]).Single();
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

    private static bool HasPassword(string raw) => raw.Contains("Authorization", StringComparison.OrdinalIgnoreCase);

    // ---------- Guard ----------

    private static string? Check(HttpMethod method, string pathAndQuery, bool password = true, HttpContent? content = null)
    {
        using var request = new HttpRequestMessage(method, new Uri(new UriBuilder(Uri.UriSchemeHttps, "192.0.2.60", 8443).Uri, pathAndQuery)) { Content = content };
        if (password) request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", "WlpaUUE6eA==");
        return StorageApiPolicy.Check(StorageApiKind.Santricity, request);
    }

    public static TheoryData<string> Allowed => [.. StorageApiPolicy.SantricityRequests];

    [Theory]
    [MemberData(nameof(Allowed))]
    public void Requests_on_the_list_pass_unchanged(string request)
    {
        Assert.Equal(request, new Uri(new UriBuilder(Uri.UriSchemeHttps, "192.0.2.60", 8443).Uri, request).PathAndQuery);
        Assert.Null(Check(HttpMethod.Get, request));
        Assert.DoesNotContain("?", request, StringComparison.Ordinal);
        // Counter-check: the same address with POST, DELETE or content never.
        Assert.NotNull(Check(HttpMethod.Post, request));
        Assert.NotNull(Check(HttpMethod.Delete, request));
        Assert.NotNull(Check(HttpMethod.Get, request, content: new StringContent("{}")));
    }

    [Fact]
    public void Detection_passes_only_without_password()
    {
        Assert.Null(Check(HttpMethod.Get, StorageApiPolicy.SantricityAbout, password: false));
        Assert.NotNull(Check(HttpMethod.Get, StorageApiPolicy.SantricityAbout, password: true));
        Assert.NotNull(Check(HttpMethod.Get, StorageApiPolicy.SantricityAbout + "?x=1", password: false));
        // Counter-check: the read requests are valid with a password.
        Assert.Null(Check(HttpMethod.Get, StorageApiPolicy.SantricityVolumes, password: true));
        Assert.False(StorageApiPolicy.MethodAllowed(StorageApiKind.Santricity, HttpMethod.Post));
        Assert.False(StorageApiPolicy.MethodAllowed(StorageApiKind.Santricity, HttpMethod.Delete));
    }

    [Theory]
    [InlineData("/devmgr/v2/storage-systems/1/graph")]
    [InlineData("/devmgr/v2/storage-systems/1/graph/xpath-filter?query=/sa/saData")]
    [InlineData("/devmgr/v2/storage-systems/1/security-key/export?passPhrase=x&fileName=y")]
    [InlineData("/devmgr/v2/storage-systems/1/symbol/getSAData")]
    [InlineData("/devmgr/utils/login?uid=admin&pwd=x&xsrf=false&onlycheck=false")]
    [InlineData("/devmgr/v2/storage-systems/1/forward/devmgr/v2/storage-systems")]
    [InlineData("/devmgr/v2/storage-systems/1/firmware/drives")]
    [InlineData("/devmgr/v2/storage-systems/1/events?wait=1")]
    [InlineData("/devmgr/v2/storage-systems/1/remote-mirror-pairs/test-remote-mirror-communication/1")]
    [InlineData("/devmgr/v2/storage-systems/1/about")]
    [InlineData("/devmgr/v2/storage-systems/1/iscsi/target-settings")]
    [InlineData("/devmgr/v2/storage-systems/1/ldap")]
    [InlineData("/devmgr/v2/storage-systems/1/mel-events?count=50")]
    [InlineData("/devmgr/v2/storage-systems/2/volumes")]
    [InlineData("/devmgr/v2/storage-systems/1/Volumes")]
    [InlineData("/devmgr/v2/storage-systems/1/volumes?usecache=false")]
    [InlineData("/devmgr/v2/storage-systems/1/volumes#x")]
    [InlineData("/devmgr/v2/storage-systems/1/volumes/")]
    [InlineData("/devmgr/v2/storage-systems/1/volumes;jsessionid=1")]
    [InlineData("/devmgr/v2/storage-systems/1%2Fgraph")]
    [InlineData("/devmgr/v2/storage-systems/1/./graph")]
    [InlineData("/devmgr/v2/storage-systems/1/volumes/../graph")]
    [InlineData("/devmgr/v2/storage-systems/1/%67raph")]
    [InlineData("/DEVMGR/utils/about")]
    public void Everything_else_is_rejected(string request) => Assert.NotNull(Check(HttpMethod.Get, request));

    [Fact]
    public void Api_only_accepts_proper_credentials()
    {
        var settings = Settings(new MemoryAuditSink());
        Assert.Throws<ArgumentException>(() => new SafeSantricityApi(settings, Profile(user: "zzzqa:ro"), "127.0.0.1", 8443));
        Assert.Throws<ArgumentException>(() => new SafeSantricityApi(settings, Profile(password: "Kennwört"), "127.0.0.1", 8443));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeSantricityApi(settings.ForDiscovery(TimeSpan.FromSeconds(3)), Profile(), "127.0.0.1", 8443));
        using var api = new SafeSantricityApi(settings, Profile(), "127.0.0.1", 8443);
        // Read nothing without detection; nothing outside the list.
        Assert.Throws<InvalidOperationException>(() => api.GetAsync(StorageApiPolicy.SantricitySystems, Ct).GetAwaiter().GetResult());
        Assert.Throws<ArgumentException>(() => api.GetAsync(StorageApiPolicy.SantricityAbout, Ct).GetAwaiter().GetResult());
    }

    // ---------- Reading ----------

    [Fact]
    public async Task Reads_a_system_into_the_storage_model()
    {
        var fake = new SantricityFake();
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal(1, accepted);
        var d = output.Data["storageapi"]!;
        var s = d["system"];
        Assert.Equal(("lenovo-de", "Lenovo", "ThinkSystem DE"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family")));
        Assert.Equal("SANtricity Web Services 11.80.0000.0001 (eingebettet, Benutzer und Kennwort, nur GET)", Str(d, "api"));
        Assert.Equal(("zzzqa-de4000", "2806", SantricityFake.Serial, SantricityFake.Wwn, "11.80.0", "192.0.2.60, 192.0.2.61"),
            (Str(s, "name"), Str(s, "model"), Str(s, "serial"), Str(s, "wwn"), Str(s, "firmware"), Str(s, "managementIp")));
        // Sizes come as text of digits: still read.
        Assert.Equal(("5 TB in Pools, 3 TB frei", "optimal", "an", "nein", "1", "2 Snapshot-Gruppe(n)"),
            (Str(s, "capacity"), Str(s, "state"), Str(s, "autoSupport"), Str(s, "encryption"), Str(s, "hotSpares"), Str(s, "snapshots")));
        // Both controllers report the same two servers: each server exactly once.
        Assert.Equal(("192.0.2.53, 192.0.2.54", "192.0.2.123, 192.0.2.124"), (Str(s, "dnsServers"), Str(s, "ntpServers")));
        Assert.Equal("192.0.2.61, 2001:0db8:0000:0000:0000:0000:0000:0061",
            Str(d["interfaces"]!.AsArray().Single(i => Str(i, "name") == "Controller 2 wan0"), "ip"));
        Assert.Equal("Probleme gemeldet", Str(s, "health"));

        Assert.Equal(["Controller A", "Controller B"], d["controllers"]!.AsArray().Select(c => Str(c, "name")));
        Assert.Equal(("ZZZQA-CTL", "ZZZQACTLA", "ja", "optimal"), (Str(Named(d, "controllers", "name", "Controller A"), "model"),
            Str(Named(d, "controllers", "name", "Controller A"), "serial"), Str(Named(d, "controllers", "name", "Controller A"), "active"),
            Str(Named(d, "controllers", "name", "Controller A"), "status")));
        Assert.Equal("ZZZQATRAY1", Str(Named(d, "shelves", "name", "Gehäuse 99"), "serial"));
        Assert.Equal("ausgefallen", Str(Named(d, "hardware", "name", "Netzteil (Gehäuse 99, Platz 2)"), "status"));
        Assert.Equal("Lernzyklus", Str(Named(d, "hardware", "name", "Batterie (Gehäuse 99, Platz 1)"), "status"));

        var ddp = Named(d, "pools", "name", "zzzqa-ddp");
        Assert.Equal(("Disk Pool (DDP)", "DDP", "SSD", "4 TB", "2 TB", "2 TB", "50 %", "optimal"), (Str(ddp, "type"), Str(ddp, "raid"), Str(ddp, "media"),
            Str(ddp, "size"), Str(ddp, "used"), Str(ddp, "free"), Str(ddp, "usedPercent"), Str(ddp, "status")));
        Assert.Equal(("Volume-Gruppe", "RAID 6", "1 TB", "beeinträchtigt"), (Str(Named(d, "pools", "name", "zzzqa-vg"), "type"),
            Str(Named(d, "pools", "name", "zzzqa-vg"), "raid"), Str(Named(d, "pools", "name", "zzzqa-vg"), "size"), Str(Named(d, "pools", "name", "zzzqa-vg"), "status")));

        var drive = Named(d, "disks", "location", "99:1");
        Assert.Equal(("SAS SSD", "1,7 TB", "zzzqa-ddp", "ZZZQA SSD1920", "ZZZQADRV1", "ZZ01", "optimal"), (Str(drive, "type"), Str(drive, "size"),
            Str(drive, "pool"), Str(drive, "model"), Str(drive, "serial"), Str(drive, "firmware"), Str(drive, "status")));
        Assert.Equal("Hot-Spare", Str(Named(d, "disks", "location", "99:3"), "usage"));

        var vol = Named(d, "volumes", "name", "zzzqa-vmfs01");
        Assert.Equal(("zzzqa-ddp", "1 TB", "nein", "DDP", "ja", "optimal"), (Str(vol, "pool"), Str(vol, "size"), Str(vol, "thin"), Str(vol, "raid"),
            Str(vol, "mapped"), Str(vol, "status")));
        var thin = Named(d, "volumes", "name", "zzzqa-thin");
        Assert.Equal(("2 TB", "512 GB", "25 %", "ja"), (Str(thin, "size"), Str(thin, "used"), Str(thin, "usedPercent"), Str(thin, "thin")));

        var esx = Named(d, "hosts", "name", "zzzqa-esx01");
        Assert.Equal(("zzzqa-cluster", "VMware", "100000109BZZQA01, 100000109BZZQA02", "ja"), (Str(esx, "group"), Str(esx, "type"), Str(esx, "ids"), Str(esx, "chap")));
        var win = Named(d, "hosts", "name", "zzzqa-win01");
        Assert.Equal((null, "Typ 99", "nein"), (Str(win, "group"), Str(win, "type"), Str(win, "chap")));
        Assert.Equal("zzzqa-esx01", Str(Named(d, "hostGroups", "name", "zzzqa-cluster"), "members"));
        Assert.Equal(("Gruppe zzzqa-cluster", "1"), (Str(Named(d, "mappings", "volume", "zzzqa-vmfs01"), "host"), Str(Named(d, "mappings", "volume", "zzzqa-vmfs01"), "lun")));
        Assert.Equal("zzzqa-win01", Str(Named(d, "mappings", "volume", "zzzqa-thin"), "host"));

        Assert.Equal(("192.0.2.60", "statisch", "verbunden"), (Str(Named(d, "interfaces", "name", "Controller 1 wan0"), "ip"),
            Str(Named(d, "interfaces", "name", "Controller 1 wan0"), "mode"), Str(Named(d, "interfaces", "name", "Controller 1 wan0"), "status")));
        Assert.Equal(("asynchron", "primär", "zzzqa-dr", "optimal"), (Str(Named(d, "replication", "name", "zzzqa-amg"), "mode"),
            Str(Named(d, "replication", "name", "zzzqa-amg"), "role"), Str(Named(d, "replication", "name", "zzzqa-amg"), "partner"),
            Str(Named(d, "replication", "name", "zzzqa-amg"), "status")));

        var problems = d["problems"]!.AsArray().Select(p => p!.ToString()).ToList();
        Assert.Equal(new[]
        {
            "Netzteil (Gehäuse 99, Platz 2): ausgefallen", "Pool zzzqa-vg: beeinträchtigt", "Laufwerk 99:2: ausgefallen",
            "Laufwerk 99:3: Ausfall vorhergesagt", "Ausfall gemeldet: failedDrive (drive)",
        }, problems);

        var all = Everything(output, audit);
        foreach (var secret in SantricityFake.Secrets.Append(SantricityFake.Password).Append(SantricityFake.Basic()["Basic ".Length..]))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Counter-check: the decoys actually arrived (except the echo, which only error responses carry).
        var responses = string.Join("\n", fake.Responses);
        Assert.All(SantricityFake.Secrets.Where(x => x != "ZZZQA-echo-geheim"), x => Assert.Contains(x, responses, StringComparison.Ordinal));

        // Sequence: detection without password, then every request of the list exactly once with Basic, nothing else.
        var requests = fake.Requests.ToList();
        Assert.Equal(StorageApiPolicy.SantricityAbout, requests[0].Path);
        Assert.False(HasPassword(requests[0].Raw));
        Assert.Equal(StorageApiPolicy.SantricitySystems, requests[1].Path);
        Assert.All(requests, r => Assert.Equal("GET", r.Method));
        Assert.All(requests.Skip(1), r => Assert.Contains("Authorization: " + SantricityFake.Basic(), r.Raw, StringComparison.Ordinal));
        Assert.All(requests, r => Assert.Contains("Accept: application/json", r.Raw, StringComparison.Ordinal));
        Assert.Equal(StorageApiPolicy.SantricityRequests.Order(StringComparer.Ordinal), requests.Skip(1).Select(r => r.Path).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Rarer_states_become_problems()
    {
        var fake = new SantricityFake
        {
            Override = key => key switch
            {
                "controllers" => SantricityFake.Json(200, """[{"status":"failed","physicalLocation":{"label":"A"}},{"status":"optimal","physicalLocation":{"label":"B"}}]"""),
                "thin-volumes" => SantricityFake.Json(200, """[{"label":"zzzqa-thin","status":"full"}]"""),
                "async-mirrors" => SantricityFake.Json(200, """[{"label":"zzzqa-amg","localRole":"secondary","groupState":"unsynchronized"}]"""),
                "remote-mirror-pairs" => SantricityFake.Json(200, """[{"status":"failed"}]"""),
                "hardware-inventory" => SantricityFake.Json(200, """{"batteries":[{"status":"expired"}],"thermalSensors":[{"status":"maxTempExceed"}]}"""),
                "storage-pools" => SantricityFake.Json(200, """[{"label":"zzzqa-mix","raidLevel":"raid1","raidStatus":"optimal","driveMediaType":"mixed"}]"""),
                "failures" => SantricityFake.Json(200, "[" + string.Join(",", Enumerable.Range(0, 25).Select(_ => """{"failureType":"failedDrive"}""")) + "]"),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        var d = output.Data["storageapi"]!;
        var problems = d["problems"]!.AsArray().Select(p => p!.ToString()).ToList();
        Assert.Contains("Controller A: ausgefallen", problems);
        Assert.DoesNotContain(problems, p => p.Contains("Controller Controller", StringComparison.Ordinal));
        Assert.Contains("Volume zzzqa-thin: voll", problems);
        Assert.Contains("Spiegelgruppe zzzqa-amg: nicht synchron", problems);
        Assert.Contains("Spiegelpaar ?: ausgefallen", problems);
        Assert.Contains("Batterie: abgelaufen", problems);
        Assert.Contains("Temperaturfühler: Temperatur kritisch", problems);
        Assert.Equal("sekundär", Str(Named(d, "replication", "name", "zzzqa-amg"), "role"));
        Assert.Equal(("RAID 1/10", "gemischt"), (Str(Named(d, "pools", "name", "zzzqa-mix"), "raid"), Str(Named(d, "pools", "name", "zzzqa-mix"), "media")));
        // At most 20 failures individually, the rest counted.
        Assert.Equal(20, problems.Count(p => p == "Ausfall gemeldet: failedDrive"));
        Assert.Contains("… und 5 weitere Ausfälle", problems);
        // Counter-check: controller B (optimal) is not a problem.
        Assert.DoesNotContain(problems, p => p.StartsWith("Controller B", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("drives", "{}", "Laufwerke: Antwort ist keine Liste")]
    [InlineData("hardware-inventory", "[]", "Hardware: Antwort ist kein Objekt")]
    [InlineData("snapshot-groups", "{}", "Snapshot-Gruppen: Antwort ist keine Liste")]
    [InlineData("failures", "[\"x\"]", "Ausfälle: unerwarteter Eintrag in der Liste")]
    public async Task An_unexpected_format_is_not_read_as_empty(string key, string body, string warning)
    {
        var (output, error, _) = await Collect(new SantricityFake { Override = k => k == key ? SantricityFake.Json(200, body) : Healthy(k) });
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(warning, output.Warnings);
        Assert.Null(Str(output.Data["storageapi"]!["system"], "health"));
    }

    private static string? Healthy(string key) => key switch
    {
        "failures" => SantricityFake.Json(200, "[]"),
        "storage-pools" or "drives" or "hardware-inventory" => SantricityFake.Json(200, key == "hardware-inventory" ? "{}" : "[]"),
        _ => null,
    };

    [Fact]
    public async Task Ok_only_with_optimal_status_and_read_failures()
    {
        var (output, error, _) = await Collect(new SantricityFake { Override = Healthy });
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Data["storageapi"]!["problems"]!.AsArray());
        Assert.Equal("OK", Str(output.Data["storageapi"]!["system"], "health"));
        // Counter-check 1: failures not readable (role) means no "OK".
        var (denied, error2, _) = await Collect(new SantricityFake { Override = key => key == "failures" ? SantricityFake.Error(403, "accessDenied") : Healthy(key) });
        Assert.Null(error2);
        Assert.Equal(CollectStatus.Partial, denied.Status);
        Assert.Contains("Ausfälle: keine Leserechte (HTTP 403, Code accessDenied; Rolle des Kontos prüfen)", denied.Warnings);
        Assert.Null(Str(denied.Data["storageapi"]!["system"], "health"));
        // Counter-check 1b: failures as an object instead of a list are no evidence.
        var (odd, error4, _) = await Collect(new SantricityFake { Override = key => key == "failures" ? SantricityFake.Json(200, "{}") : Healthy(key) });
        Assert.Null(error4);
        Assert.Equal(CollectStatus.Partial, odd.Status);
        Assert.Contains("Ausfälle: Antwort ist keine Liste", odd.Warnings);
        Assert.Null(Str(odd.Data["storageapi"]!["system"], "health"));
        // Counter-check 1c: failures read and empty, but another section is missing: no "OK".
        var (gap, error5, _) = await Collect(new SantricityFake { Override = key => key == "volumes" ? SantricityFake.Error(403, "accessDenied") : Healthy(key) });
        Assert.Null(error5);
        Assert.Equal(CollectStatus.Partial, gap.Status);
        Assert.Null(Str(gap.Data["storageapi"]!["system"], "health"));
        // Counter-check 1d: without a readable system state no "OK" (a text with spaces does not count as an identifier).
        var (blank, error6, _) = await Collect(new SantricityFake { Override = Healthy, SystemStatus = "opti mal" });
        Assert.Null(error6);
        Assert.Equal(CollectStatus.Ok, blank.Status);
        Assert.Null(Str(blank.Data["storageapi"]!["system"], "health"));
        // Counter-check 2: a state other than "optimal" is a problem, even without failures.
        var (attention, error3, _) = await Collect(new SantricityFake { Override = Healthy, SystemStatus = "needsAttn" });
        Assert.Null(error3);
        Assert.Equal("Probleme gemeldet", Str(attention.Data["storageapi"]!["system"], "health"));
        Assert.Equal("Systemzustand: Wartung nötig", Assert.Single(attention.Data["storageapi"]!["problems"]!.AsArray())!.ToString());
    }

    [Theory]
    [InlineData(404, "<html>nicht hier</html>")]
    [InlineData(200, "<html>Anmeldung</html>")]
    [InlineData(200, """{"runningAsProxy":true,"version":"03.20.9000.0004"}""")]
    [InlineData(200, """{"runningAsProxy":"false"}""")]
    [InlineData(200, """{"version":"11.80"}""")]
    [InlineData(200, """[{"runningAsProxy":false}]""")]
    [InlineData(401, """{"retcode":"authFailPassword"}""")]
    [InlineData(406, "")]
    public async Task A_foreign_service_or_the_proxy_gets_no_password(int status, string body)
    {
        var fake = new SantricityFake { Override = key => key == "about" ? SantricityFake.Json(status, body) : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Single(fake.Requests);
        Assert.DoesNotContain(fake.Requests, r => HasPassword(r.Raw));
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task A_rejected_password_locks_the_profile_after_one_attempt()
    {
        var fake = new SantricityFake();
        var profile = Profile(password: "ZZZQA-falsch");
        var logins = 0;
        var (output, error, audit) = await Collect(fake, profile, loginAccepted: () => logins++);
        Assert.False(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.True(profile.IsDisabled);
        Assert.Equal(0, logins);
        // Detection and exactly one attempt (SANtricity locks for 10 minutes after several failed attempts).
        Assert.Equal(2, fake.Requests.Count);
        Assert.Null(output.Data["storageapi"]);
        Assert.DoesNotContain("ZZZQA-falsch", Everything(output, audit, error), StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA-echo-geheim", Everything(output, audit, error), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_profile_rejected_elsewhere_stops_reading()
    {
        var profile = Profile();
        var fake = new SantricityFake();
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
    }

    [Theory]
    [InlineData("invalid lockdown", "vom System nicht beantwortet (HTTP 422)")]
    [InlineData("invalidLockdownState", "vom System nicht beantwortet (HTTP 422, Code invalidLockdownState)")]
    public async Task Only_a_plain_retcode_is_taken_over(string retcode, string expected)
    {
        var (output, error, _) = await Collect(new SantricityFake { Override = k => k == "volumes" ? SantricityFake.Error(422, retcode) : null });
        Assert.Null(error);
        Assert.Contains("Volumes: " + expected, output.Warnings);
    }

    [Fact]
    public async Task A_rejection_after_acceptance_stops_reading()
    {
        var fake = new SantricityFake { RejectFrom = 5 };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Errors.Concat(output.Warnings), w => w.Contains("HTTP 401 nach angenommener Anfrage", StringComparison.Ordinal));
        // The abort comes from the own 401, not only via the disabling of the profile; after that the remaining sections stay
        // silent.
        Assert.DoesNotContain(output.Errors.Concat(output.Warnings), w => w.Contains("anderen System", StringComparison.Ordinal));
        Assert.True(profile.IsDisabled);
        // No further request after the first 401; the partial result remains.
        Assert.Equal(5, fake.Requests.Count);
        Assert.NotNull(output.Data["storageapi"]);
        Assert.NotEqual("OK", Str(output.Data["storageapi"]!["system"], "health"));
    }

    [Theory]
    [InlineData("""[]""")]
    [InlineData("""[{"id":"1","wwn":"600A0980ZZZQA1"},{"id":"2","wwn":"600A0980ZZZQA2"}]""")]
    [InlineData("""[{"id":"600A0980ZZZQA1","wwn":"600A0980ZZZQA1"}]""")]
    [InlineData("""[{"id":"1"}]""")]
    [InlineData("""{"id":"1","wwn":"600A0980ZZZQA1"}""")]
    public async Task Only_one_embedded_system_is_read(string systems)
    {
        var fake = new SantricityFake { Override = key => key == "systems" ? SantricityFake.Json(200, systems) : null };
        var accepted = 0;
        var (output, error, _) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.IsType<IOException>(error);
        Assert.Equal(0, accepted);
        Assert.Equal(2, fake.Requests.Count);
        Assert.Null(output.Data["storageapi"]);
    }

    [Theory]
    [InlineData(404, "", "in dieser SANtricity-Version nicht vorhanden (HTTP 404)")]
    [InlineData(403, "", "keine Leserechte (HTTP 403; Rolle des Kontos prüfen)")]
    [InlineData(422, """{"retcode":"invalidLockdownState","errorMessage":"ZZZQA-echo-geheim"}""", "vom System nicht beantwortet (HTTP 422, Code invalidLockdownState)")]
    public async Task A_missing_section_costs_only_that_section(int status, string body, string problem)
    {
        var fake = new SantricityFake { Override = key => key == "remote-mirror-pairs" ? SantricityFake.Json(status, body) : null };
        var (output, error, audit) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains("Synchrone Spiegelung: " + problem, output.Warnings);
        Assert.DoesNotContain("ZZZQA-echo-geheim", Everything(output, audit), StringComparison.Ordinal);
        Assert.Equal(StorageApiPolicy.SantricityRequests.Count + 1, fake.Requests.Count);
        // Counter-check: a server error or non-JSON is not a missing version but an abort of the section with an error.
        foreach (var bad in new[] { SantricityFake.Json(500, ""), SantricityFake.Json(200, "<html>x</html>") })
        {
            var (broken, error2, _) = await Collect(new SantricityFake { Override = key => key == "remote-mirror-pairs" ? bad : null });
            Assert.Null(error2);
            Assert.Contains(broken.Errors.Concat(broken.Warnings), w => w.Contains("remote-mirror-pairs", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Forbidden_system_list_still_counts_as_accepted()
    {
        var fake = new SantricityFake { Override = key => key == "systems" ? SantricityFake.Error(403, "accessDenied") : null };
        var accepted = 0;
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Equal(1, accepted);
        Assert.False(profile.IsDisabled);
        Assert.Contains(output.Warnings, w => w.StartsWith("System: keine Leserechte", StringComparison.Ordinal));
        // Counter-check: 404 on the first request does not fit SANtricity and ends the job.
        var (_, error2, _) = await Collect(new SantricityFake { Override = key => key == "systems" ? SantricityFake.Json(404, "") : null });
        Assert.IsType<IOException>(error2);
        // Counter-check: a bare 403 without a SANtricity error response is not an acceptance.
        var bare = 0;
        var (_, error3, _) = await Collect(new SantricityFake { Override = key => key == "systems" ? SantricityFake.Json(403, "<html>nein</html>") : null },
            loginAccepted: () => bare++);
        Assert.IsType<IOException>(error3);
        Assert.Equal(0, bare);
    }

    [Fact]
    public async Task Detection_and_password_go_to_the_same_address()
    {
        // A name is resolved once; both connections go to this address (the Host header shows it).
        var fake = new SantricityFake();
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("localhost", $"{StorageApiPlatforms.LenovoDe}:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var ctx = new CollectContext(target, Profile(), Settings(new MemoryAuditSink()), output, _ => { }, Ct);
        await new StorageApiCollector().CollectAsync(ctx, Ct);
        Assert.True(fake.Requests.Count > 2);
        Assert.All(fake.Requests, r => Assert.Contains($"Host: 127.0.0.1:{server.Port}", r.Raw, StringComparison.OrdinalIgnoreCase));
        // Counter-check: the name itself appears in no request.
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains("localhost", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("1099511627776", 1099511627776L)]
    [InlineData("0", 0L)]
    [InlineData("12a", null)]
    [InlineData("-5", null)]
    [InlineData("", null)]
    [InlineData("99999999999999999999", null)]
    public void Sizes_as_text_are_read_only_when_purely_digits(string text, long? expected)
    {
        using var doc = JsonDocument.Parse($$"""{"v":"{{text}}"}""");
        Assert.Equal(expected, SantricityReader.Bytes(doc.RootElement, "v"));
        // Counter-check: as a number likewise.
        using var number = JsonDocument.Parse("""{"v":42}""");
        Assert.Equal(42L, SantricityReader.Bytes(number.RootElement, "v"));
    }

    [Fact]
    public async Task Both_controllers_document_the_system_once()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new SantricityFake(), shared: shared);
        var (second, e2, _) = await Collect(new SantricityFake(), shared: shared, platform: StorageApiPlatforms.NetAppEseries);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.NotNull(first.Data["storageapi"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        // Counter-check: a different WWN is a different system.
        var (third, e3, _) = await Collect(new SantricityFake { SystemWwn = "600A0980ZZZQA00000000000000000002" }, shared: shared);
        Assert.Null(e3);
        Assert.NotEqual(CollectStatus.Covered, third.Status);
    }

    // ---------- Planning and document ----------

    [Fact]
    public void Both_platform_ids_are_listed_with_port_8443()
    {
        var collector = new StorageApiCollector();
        foreach (var id in new[] { StorageApiPlatforms.NetAppEseries, StorageApiPlatforms.LenovoDe })
        {
            var target = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.60", id)]).Single();
            Assert.True(collector.AppliesTo(target));
            Assert.Equal((id, 8443), (StorageApiPlatforms.Listed(target)!.Value.Platform.Id, StorageApiPlatforms.Listed(target)!.Value.Port));
            Assert.Equal(StorageApiKind.Santricity, StorageApiPlatforms.Listed(target)!.Value.Platform.Api);
            Assert.Contains(id, DeviceList.Ids);
        }
        // Counter-check: not entered means not read.
        Assert.False(collector.AppliesTo(new Target { Address = "192.0.2.60", Kind = TargetKind.Storage, OpenPorts = new SortedSet<int> { 8443 } }));
    }

    [Fact]
    public async Task Document_shows_the_system_with_santricity_terms()
    {
        var (output, error, _) = await Collect(new SantricityFake());
        Assert.Null(error);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Speichersysteme (API)");
        var text = string.Join("\n", UniFiTests.Texts([chapter]));
        var titles = chapter.Subsections.Single().Subsections.Select(s => s.Title).ToList();
        foreach (var title in new[] { "Controller", "Gehäuse", "Hardware", "Pools und Volume-Gruppen", "Laufwerke", "Volumes", "Hosts", "Host-Gruppen",
                     "Zuordnungen (LUN-Mapping)", "Verwaltungsanschlüsse", "Spiegelung" })
            Assert.Contains(title, titles);
        Assert.DoesNotContain("Aggregates", titles);
        Assert.DoesNotContain("CPGs (Common Provisioning Groups)", titles);
        Assert.Contains("Vom System gemeldet: Netzteil (Gehäuse 99, Platz 2): ausgefallen", text, StringComparison.Ordinal);
        Assert.Contains("Ereignisprotokoll (MEL) liest ITDoku nicht", text, StringComparison.Ordinal);
        Assert.Contains("Wartung nötig", Translate("needsAttn"));
        Assert.Contains("newThing", Translate("newThing"));
        // Counter-check: the MEL note appears only for SANtricity.
        var (hpe, error2) = await HpeCollect();
        Assert.Null(error2);
        Assert.DoesNotContain("Ereignisprotokoll (MEL)", string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [hpe], DateTimeOffset.Now).Sections)),
            StringComparison.Ordinal);
    }

    private static string Translate(string value) => SantricityReader.Translate(value);

    private static async Task<(CollectorOutput Output, Exception? Error)> HpeCollect()
    {
        var fake = new HpeWsapiFake();
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"hpe-alletra:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var profile = new CredentialProfile
        {
            Name = "ZZZ QA HPE", Kind = CredentialKind.UserPassword, UserName = HpeWsapiFake.User, Purpose = CredentialPurpose.Storage,
            Secret = CredentialProfile.ToSecure(HpeWsapiFake.Password),
        };
        var ctx = new CollectContext(target, profile, Settings(new MemoryAuditSink()), output, _ => { }, Ct);
        try
        {
            await new StorageApiCollector().CollectAsync(ctx, Ct);
            return (output, null);
        }
        catch (Exception ex)
        {
            return (output, ex);
        }
    }
}
