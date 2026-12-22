using System.Text;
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
/// HPE 3PAR, Primera and Alletra 9000/MP via WSAPI v1 against a simulated system: guards (detection without password, logon
/// only via POST with fixed content, log off only the own session, only GET of the list, key never in the audit), mapping into
/// the model, no secrets in data, notes, document and audit, rejection (403 with code 5), session end (code 6), missing
/// permissions, missing license and truncated lists. Not testable locally: a real system (fields per version, permissions of
/// the browse role, port on B10000, whether the /hosts collection contains the paths, size of responses without paging).
/// </summary>
public sealed class HpeWsapiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Profile(string password = HpeWsapiFake.Password, string user = HpeWsapiFake.User) => new()
    {
        Name = "ZZZ QA HPE", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.Storage,
        Secret = CredentialProfile.ToSecure(password),
    };

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static Target Listed(int port, string platform = StorageApiPlatforms.HpeAlletra) =>
        DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"{platform}:{port}")]).Single();

    private static Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(HpeWsapiFake fake, CredentialProfile? profile = null,
        Action? loginAccepted = null, RunShared? shared = null, string platform = StorageApiPlatforms.HpeAlletra) =>
        CollectUntil(fake, Ct, profile, loginAccepted, shared, platform);

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> CollectUntil(HpeWsapiFake fake, CancellationToken token,
        CredentialProfile? profile = null, Action? loginAccepted = null, RunShared? shared = null, string platform = StorageApiPlatforms.HpeAlletra)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = Listed(server.Port, platform);
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var audit = new MemoryAuditSink();
        var ctx = new CollectContext(target, profile ?? Profile(), Settings(audit), output, _ => { }, token, loginAccepted: loginAccepted, shared: shared);
        try
        {
            await new StorageApiCollector().CollectAsync(ctx, token);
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

    private static string Target(string path, string query) => path + (query.Length > 0 ? "?" + query : "");

    // ---------- Guards ----------

    private static string? Check(HttpMethod method, string pathAndQuery, HttpContent? content = null, string? session = null, bool password = false,
        StorageApiKind kind = StorageApiKind.HpeWsapi)
    {
        using var request = new HttpRequestMessage(method, new Uri(new UriBuilder(Uri.UriSchemeHttps, "192.0.2.9", 443).Uri, pathAndQuery)) { Content = content };
        if (session is not null) request.Headers.TryAddWithoutValidation(SafeHttp.HpeSessionHeader, session);
        if (password) request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", "WlpaUUE6eA==");
        return StorageApiPolicy.Check(kind, request);
    }

    private static HpeLoginContent Login() => new(Profile());

    public static TheoryData<string> Allowed => [.. StorageApiPolicy.HpeRequests];

    [Theory]
    [MemberData(nameof(Allowed))]
    public void Requests_on_the_list_pass_unchanged(string request)
    {
        // Built exactly as in SafeHpeApi: .NET must not change anything in the address (e.g. at the colon in
        // eventlog/minutes:1440).
        Assert.Equal(request, new Uri(new UriBuilder(Uri.UriSchemeHttps, "192.0.2.9", 443).Uri, request).PathAndQuery);
        Assert.Null(Check(HttpMethod.Get, request, session: HpeWsapiFake.Key));
        Assert.DoesNotContain("?", request, StringComparison.Ordinal);
        // Counter-check: Basic is never sent (WSAPI does not know it), and no read request via POST.
        Assert.NotNull(Check(HttpMethod.Get, request, session: HpeWsapiFake.Key, password: true));
        Assert.NotNull(Check(HttpMethod.Post, request, Login()));
    }

    [Fact]
    public async Task Login_and_logout_of_the_own_session_are_the_only_exceptions()
    {
        const string key = HpeWsapiFake.Key;
        // Detection without a session; logon only with the fixed content; log off only on the own key.
        Assert.Null(Check(HttpMethod.Get, StorageApiPolicy.HpeVersion));
        Assert.Null(Check(HttpMethod.Post, StorageApiPolicy.HpeCredentials, Login()));
        Assert.Null(Check(HttpMethod.Delete, StorageApiPolicy.HpeCredentials + "/" + key, session: key));
        // Same text, but not the fixed content: rejected (the guard checks the origin, not the text).
        var text = await Login().ReadAsStringAsync(Ct);
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.HpeCredentials, new StringContent(text, Encoding.UTF8, "application/json")));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.HpeCredentials));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.HpeCredentials, Login(), session: key));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.HpeCredentials, Login(), password: true));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.HpeCredentials + "?x=1", Login()));
        Assert.NotNull(Check(HttpMethod.Post, "/api/v1/ports/0:2:1", Login()));
        Assert.NotNull(Check(HttpMethod.Post, "/api/v1/spacereporter", Login()));
        // Log off: only the own key, without content, without parameters; never any other DELETE.
        Assert.NotNull(Check(HttpMethod.Delete, StorageApiPolicy.HpeCredentials + "/1-ZZZQAfremd", session: key));
        Assert.NotNull(Check(HttpMethod.Delete, StorageApiPolicy.HpeCredentials + "/" + key));
        Assert.NotNull(Check(HttpMethod.Delete, StorageApiPolicy.HpeCredentials, session: key));
        Assert.NotNull(Check(HttpMethod.Delete, StorageApiPolicy.HpeCredentials + "/" + key + "?x=1", session: key));
        Assert.NotNull(Check(HttpMethod.Delete, StorageApiPolicy.HpeCredentials + "/" + key, new StringContent("{}"), session: key));
        Assert.NotNull(Check(HttpMethod.Delete, "/api/v1/volumes/zzzqa-vmfs01", session: key));
        Assert.NotNull(Check(HttpMethod.Delete, "/api/v1/volumes/" + key, session: key));
        Assert.NotNull(Check(HttpMethod.Delete, StorageApiPolicy.HpeCredentials + "/a.b", session: "a.b"));
        Assert.NotNull(Check(HttpMethod.Put, StorageApiPolicy.HpeCredentials + "/" + key, session: key));
        Assert.NotNull(Check(HttpMethod.Get, StorageApiPolicy.HpeCredentials, session: key));
        // The exceptions apply only to WSAPI: Unity and PowerStore accept neither DELETE nor the logon content.
        foreach (var other in new[] { StorageApiKind.Unity, StorageApiKind.PowerStore, StorageApiKind.Ontap })
        {
            Assert.False(StorageApiPolicy.MethodAllowed(other, HttpMethod.Delete));
            Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.UnityLogout, Login(), kind: other));
        }
        Assert.True(StorageApiPolicy.MethodAllowed(StorageApiKind.HpeWsapi, HttpMethod.Delete));
        Assert.False(StorageApiPolicy.MethodAllowed(StorageApiKind.HpeWsapi, HttpMethod.Put));
        Assert.False(StorageApiPolicy.MethodAllowed(StorageApiKind.HpeWsapi, HttpMethod.Head));
    }

    [Theory]
    [InlineData("/api/v1/snmpusers")]
    [InlineData("/api/v1/volumes/zzzqa-vmfs01/objectKeyValues")]
    [InlineData("/api/v1/eventstream")]
    [InlineData("/api/v1/volumes?query=%22name%20EQ%20x%22")]
    [InlineData("/api/v1/eventlog")]
    [InlineData("/api/v1/eventlog/minutes:2147483647")]
    [InlineData("/api/v1/Volumes")]
    [InlineData("/api/v1/hosts/zzzqa-esx01")]
    [InlineData("/api/v1/certificates")]
    [InlineData("/api/v1/system#x")]
    [InlineData("/api/v3/system")]
    public void Everything_else_is_rejected(string request) => Assert.NotNull(Check(HttpMethod.Get, request, session: HpeWsapiFake.Key));

    [Fact]
    public void The_session_key_never_appears_in_audit_paths_or_reasons()
    {
        var uri = new Uri("https://192.0.2.9/api/v1/credentials/" + HpeWsapiFake.Key);
        Assert.Equal("/api/v1/credentials/***", StorageApiPolicy.AuditPath(StorageApiKind.HpeWsapi, uri));
        // Counter-check: other paths and other APIs remain unchanged.
        Assert.Equal("/api/v1/system", StorageApiPolicy.AuditPath(StorageApiKind.HpeWsapi, new Uri("https://192.0.2.9/api/v1/system")));
        Assert.Equal("/api/v1/credentials", StorageApiPolicy.AuditPath(StorageApiKind.HpeWsapi, new Uri("https://192.0.2.9/api/v1/credentials")));
        Assert.Equal(uri.AbsolutePath, StorageApiPolicy.AuditPath(StorageApiKind.Unity, uri));
        var reason = Check(HttpMethod.Delete, "/api/v1/credentials/" + HpeWsapiFake.Key, session: "1-ZZZQAanderer");
        Assert.NotNull(reason);
        Assert.DoesNotContain(HpeWsapiFake.Key, reason, StringComparison.Ordinal);
        Assert.Contains("/api/v1/credentials/***", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Api_only_accepts_proper_credentials()
    {
        var settings = Settings(new MemoryAuditSink());
        Assert.Throws<ArgumentException>(() => new SafeHpeApi(settings, Profile(user: "zzzqa:ro"), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeHpeApi(settings, Profile(password: "Kennwört"), "127.0.0.1", 443)); // non-ASCII password on purpose
        Assert.Throws<ReadOnlyViolationException>(() => new SafeHpeApi(settings.ForDiscovery(TimeSpan.FromSeconds(3)), Profile(), "127.0.0.1", 443));
        using var api = new SafeHpeApi(settings, Profile(), "127.0.0.1", 443);
        // No logon without detection, nothing read without logon, and detection is not a read request.
        Assert.Throws<InvalidOperationException>(() => api.LoginAsync(Ct).GetAwaiter().GetResult());
        Assert.Throws<InvalidOperationException>(() => api.GetAsync(StorageApiPolicy.HpeSystem, Ct).GetAwaiter().GetResult());
        Assert.Throws<ArgumentException>(() => api.GetAsync(StorageApiPolicy.HpeVersion, Ct).GetAwaiter().GetResult());
        Assert.Throws<ArgumentException>(() => api.GetAsync(StorageApiPolicy.HpeCredentials, Ct).GetAwaiter().GetResult());
    }

    [Fact]
    public void Session_header_is_allowed_only_for_wsapi()
    {
        var settings = Settings(new MemoryAuditSink());
        using var hpe = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.HpeWsapi), target: "127.0.0.1");
        hpe.SetStorageHeader(SafeHttp.HpeSessionHeader, HpeWsapiFake.Key);
        Assert.Throws<ReadOnlyViolationException>(() => hpe.SetStorageHeader("Cookie", "x=ZZZQA"));
        using var unity = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Unity), target: "127.0.0.1");
        Assert.Throws<ReadOnlyViolationException>(() => unity.SetStorageHeader(SafeHttp.HpeSessionHeader, HpeWsapiFake.Key));
    }

    // ---------- Reading ----------

    [Fact]
    public async Task Reads_a_system_into_the_storage_model()
    {
        var fake = new HpeWsapiFake();
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal(1, accepted);
        var d = output.Data["storageapi"]!;
        var s = d["system"];
        Assert.Equal(("hpe-alletra", "HPE", "Alletra 9000 / Alletra MP / Primera"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family")));
        Assert.Equal("HPE WSAPI 1.10.0 (session, GET only; log off via DELETE)", Str(d, "api"));
        Assert.Equal(("zzzqa-alletra01", "HPE Alletra 9060", HpeWsapiFake.Serial, "9.5.10 (Patches: P01)", "192.0.2.150", "Europe/Berlin"),
            (Str(s, "name"), Str(s, "model"), Str(s, "serial"), Str(s, "firmware"), Str(s, "managementIp"), Str(s, "timezone")));
        Assert.Equal(("2 of 2 online", "10 TB total, 5 TB free", "192.0.2.10", "ZZZQA IT, it@example.invalid", "1", "started, normal"),
            (Str(s, "nodes"), Str(s, "capacity"), Str(s, "syslog"), Str(s, "contact"), Str(s, "snapshots"), Str(s, "remoteCopy")));
        Assert.StartsWith("ZZZQA Basement", Str(s, "location"), StringComparison.Ordinal);
        // Never "OK": WSAPI v1 reports no hardware state.
        Assert.Equal("Problems reported", Str(s, "health"));

        var cpg = Named(d, "pools", "name", "zzzqa-ssd-r6");
        Assert.Equal(("4 TB", "3 TB", "1 TB", "75%", "3", "normal"),
            (Str(cpg, "size"), Str(cpg, "used"), Str(cpg, "free"), Str(cpg, "usedPercent"), Str(cpg, "volumes"), Str(cpg, "status")));
        // Older form without totalSpaceMiB: sum of user, admin and snapshot space.
        Assert.Equal(("3 GB", "1.5 GB", "degraded"), (Str(Named(d, "pools", "name", "zzzqa-old"), "size"),
            Str(Named(d, "pools", "name", "zzzqa-old"), "used"), Str(Named(d, "pools", "name", "zzzqa-old"), "status")));
        // Only base volumes: no snapshot, no system volume.
        Assert.Equal(["zzzqa-vmfs01", "zzzqa-old01"], d["volumes"]!.AsArray().Select(v => Str(v, "name")));
        var vol = Named(d, "volumes", "name", "zzzqa-vmfs01");
        Assert.Equal(("zzzqa-ssd-r6", "thin", "2 TB", "512 GB", "25%", "Deduplication", "zzzqa-rcg", "normal"),
            (Str(vol, "pool"), Str(vol, "type"), Str(vol, "size"), Str(vol, "used"), Str(vol, "usedPercent"), Str(vol, "efficiency"), Str(vol, "replication"),
                Str(vol, "status")));
        Assert.Equal(("1 GB", "down"), (Str(Named(d, "volumes", "name", "zzzqa-old01"), "used"), Str(Named(d, "volumes", "name", "zzzqa-old01"), "status")));

        var esx = Named(d, "hosts", "name", "zzzqa-esx01");
        Assert.Equal(("VMware", "VMware ESXi 8.0", "100000109BZZQA01, 100000109BZZQA02", "no"), (Str(esx, "type"), Str(esx, "os"), Str(esx, "ids"), Str(esx, "chap")));
        var win = Named(d, "hosts", "name", "zzzqa-win01");
        Assert.Equal(("WindowsServer", "iqn.1991-05.com.microsoft:zzzqa-win01", "Initiator"), (Str(win, "type"), Str(win, "ids"), Str(win, "chap")));
        Assert.Equal(("Persona 99", null), (Str(Named(d, "hosts", "name", "zzzqa-old"), "type"), Str(Named(d, "hosts", "name", "zzzqa-old"), "chap")));
        Assert.Equal("zzzqa-esx01", Str(Named(d, "hostSets", "name", "zzzqa-cluster"), "members"));
        // Mappings from the template, not per path.
        var map = Assert.Single(d["mappings"]!.AsArray())!;
        Assert.Equal(("zzzqa-vmfs01", "set:zzzqa-cluster", "1", "Host-Set"), (Str(map, "volume"), Str(map, "host"), Str(map, "lun"), Str(map, "type")));

        var fc = Named(d, "ports", "name", "0:2:1");
        Assert.Equal(("zzzqa-fab-a", "Target", "Host", "FC", "20210002ACZZQA01", "ready", "no failover"),
            (Str(fc, "label"), Str(fc, "mode"), Str(fc, "type"), Str(fc, "protocol"), Str(fc, "wwn"), Str(fc, "status"), Str(fc, "failover")));
        Assert.Equal(("2001:db8::150", "no signal"), (Str(Named(d, "ports", "name", "0:3:1"), "ip"), Str(Named(d, "ports", "name", "0:3:1"), "status")));
        Assert.Equal("192.0.2.151", Str(Named(d, "ports", "name", "1:3:1"), "ip"));
        var disk = Named(d, "disks", "location", "0:0:0");
        Assert.Equal(("SAS SSD (MLC)", "3.5 TB", null, "ZZZQA SSD3840", "ZZZQADISK0", "ZZ01", "normal"),
            (Str(disk, "type"), Str(disk, "size"), Str(disk, "rpm"), Str(disk, "model"), Str(disk, "serial"), Str(disk, "firmware"), Str(disk, "status")));
        Assert.Equal(("SAS HDD", "10", "down"), (Str(Named(d, "disks", "location", "0:1:0"), "type"), Str(Named(d, "disks", "location", "0:1:0"), "rpm"),
            Str(Named(d, "disks", "location", "0:1:0"), "status")));

        Assert.Equal(("IP", "zzzqa-alletra-dr", "active", "ready"), (Str(Named(d, "rcTargets", "name", "zzzqa-dr"), "type"),
            Str(Named(d, "rcTargets", "name", "zzzqa-dr"), "partner"), Str(Named(d, "rcTargets", "name", "zzzqa-dr"), "quorum"),
            Str(Named(d, "rcTargets", "name", "zzzqa-dr"), "status")));
        var rcg = Named(d, "replication", "name", "zzzqa-rcg");
        Assert.Equal(("primary", "zzzqa-dr", "periodic", "1", "started"), (Str(rcg, "role"), Str(rcg, "partner"), Str(rcg, "mode"), Str(rcg, "volumes"), Str(rcg, "status")));
        Assert.Equal("stopped", Str(Named(d, "replication", "name", "zzzqa-rcg2"), "status"));
        Assert.Equal(("0:3:2", "active"), (Str(Named(d, "rcLinks", "name", "link0"), "port"), Str(Named(d, "rcLinks", "name", "link0"), "status")));
        Assert.Equal("all: browse, zzzqa: edit", Str(Named(d, "accounts", "name", "zzzqa-browse"), "role"));
        Assert.Equal(("perpetual", "2027-01-01T00:00:00Z"), (Str(Named(d, "licenses", "name", "Remote Copy"), "expiry"),
            Str(Named(d, "licenses", "name", "Peer Persistence"), "expiry")));
        // Only fatal to major, newest first; free texts redacted.
        var events = d["events"]!.AsArray();
        Assert.Equal(["Critical", "Major"], events.Select(e => Str(e, "severity")));
        Assert.Equal("Port 1:2:1", Str(events[0], "node"));
        Assert.StartsWith("Port 1:2:1 failed", Str(events[0], "text"), StringComparison.Ordinal);

        var problems = string.Join("\n", d["problems"]!.AsArray().Select(p => p!.ToString()));
        foreach (var expected in new[]
                 {
                     "1 CPG(s) not OK: zzzqa-old (degraded)", "1 volume(s) not OK: zzzqa-old01 (down)",
                     "1 drive(s) not OK: 0:1:0 (down)", "1 Port(s) not OK: 1:2:1 (Error)",
                     "1 port(s) in failover not OK: 1:3:1 (taken over by partner)", "1 Remote Copy group(s) not OK: zzzqa-rcg2 (stopped)",
                     "1 Remote Copy link(s) not OK: zzzqa-dr (interrupted)", "2 events of severity Fatal, Critical or Major",
                 })
            Assert.Contains(expected, problems, StringComparison.Ordinal);
        // Counter-check: healthy and normal things (port without signal, ready target, all nodes online) are not a problem.
        Assert.DoesNotContain("0:3:1", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("Remote Copy target", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("Node", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-ssd-r6", problems, StringComparison.Ordinal);

        var all = Everything(output, audit);
        foreach (var secret in HpeWsapiFake.Secrets.Append(HpeWsapiFake.Password).Append(HpeWsapiFake.Key))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Counter-check: the decoys actually arrived, and the logoff is in the audit (without key).
        var responses = string.Join("\n", fake.Responses);
        Assert.All(HpeWsapiFake.Secrets.Where(x => x != "ZZZQA-echo-secret"), x => Assert.Contains(x, responses, StringComparison.Ordinal));
        Assert.Contains(HpeWsapiFake.Key, responses, StringComparison.Ordinal);
        Assert.Contains(audit.Entries, e => e.Operation == "DELETE /api/v1/credentials/***" && e.Outcome == "200");

        // Sequence: detection without anything, logon with password in the content, each read request once with key, finally
        // the logoff.
        var requests = fake.Requests.ToList();
        Assert.Equal(("GET", StorageApiPolicy.HpeVersion), (requests[0].Method, requests[0].Path));
        Assert.DoesNotContain("SessionKey", requests[0].Raw, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(("POST", StorageApiPolicy.HpeCredentials), (requests[1].Method, requests[1].Path));
        Assert.Contains("Content-Type: application/json\r\n", requests[1].Raw, StringComparison.Ordinal);
        var login = System.Text.Json.JsonDocument.Parse(requests[1].Raw.Split("\r\n\r\n", 2)[1]).RootElement;
        Assert.Equal(["password", "user"], login.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
        Assert.Equal((HpeWsapiFake.User, HpeWsapiFake.Password), (login.GetProperty("user").GetString(), login.GetProperty("password").GetString()));
        // Verbatim: "&" unchanged, only quotation marks and backslash escaped (counter-check: the .NET default would turn &
        // into \u0026).
        Assert.Equal("""{"user":"zzzqa-browse","password":"ZZZQA-Hpe:\"Password&\\"}""", requests[1].Raw.Split("\r\n\r\n", 2)[1]);
        Assert.Contains("\\u0026", System.Text.Json.JsonSerializer.Serialize(HpeWsapiFake.Password), StringComparison.Ordinal);
        Assert.Equal(("DELETE", "/api/v1/credentials/" + HpeWsapiFake.Key), (requests[^1].Method, requests[^1].Path));
        var reads = requests.Skip(2).SkipLast(1).ToList();
        Assert.All(reads, r =>
        {
            Assert.Equal("GET", r.Method);
            Assert.DoesNotContain("Authorization", r.Raw, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("X-HP3PAR-WSAPI-SessionKey: " + HpeWsapiFake.Key, r.Raw, StringComparison.Ordinal);
            Assert.DoesNotContain(HpeWsapiFake.Password, r.Raw, StringComparison.Ordinal);
        });
        Assert.Equal(StorageApiPolicy.HpeRequests.Order(StringComparer.Ordinal), reads.Select(r => Target(r.Path, r.Query)).Order(StringComparer.Ordinal));
        Assert.All(requests, r => Assert.DoesNotContain("Authorization", r.Raw, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Problems_are_found_in_every_language_of_one_process()
    {
        // The app can read one run in English and the next in German: the states must not keep the first language.
        foreach (var language in new[] { Language.English, Language.German, Language.English })
        {
            using var _ = Texts.Use(language);
            var (output, error, _) = await Collect(new HpeWsapiFake());
            Assert.Null(error);
            var problems = string.Join("\n", output.Data["storageapi"]!["problems"]!.AsArray().Select(p => p!.ToString()));
            Assert.Contains(language == Language.German ? "nicht in Ordnung: " : "not OK: ", problems, StringComparison.Ordinal);
            Assert.Contains("CPG(s)", problems, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Without_problems_the_health_stays_open()
    {
        // A system without reported problems still gets no "OK" (WSAPI v1 lacks hardware state).
        var fake = new HpeWsapiFake
        {
            Override = key => key switch
            {
                "cpgs" or "volumes" or "ports" or "disks" or "remotecopygroups" or "remotecopylinks" or "eventlog/minutes:1440" => HpeWsapiFake.Members(""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        var d = output.Data["storageapi"]!;
        Assert.Empty(d["problems"]!.AsArray());
        Assert.Null(Str(d["system"], "health"));
        // Counter-check: a missing node is a problem.
        var missing = new HpeWsapiFake
        {
            Override = key => key == "system" ? HpeWsapiFake.Json(200, """{"name":"zzzqa","serialNumber":"ZZZQA0002","totalNodes":2,"onlineNodes":[0]}""") : null,
        };
        var (output2, error2, _) = await Collect(missing);
        Assert.Null(error2);
        Assert.Contains(output2.Data["storageapi"]!["problems"]!.AsArray(), p => p!.ToString() == "1 node(s) not online (1 of 2 online)");
    }

    [Fact]
    public async Task Rarer_values_follow_the_manual()
    {
        var events = string.Join(",", Enumerable.Range(1, HpeWsapiReader.MaxEvents + 10).Select(i =>
            $$"""{"time":"t{{i:D3}}","timeSecs":{{i}},"severity":1,"resource":4,"resourceName":"zzzqa-v{{i}}","description":"x"}"""));
        var fake = new HpeWsapiFake
        {
            Override = key => key switch
            {
                "system" => HpeWsapiFake.Json(200, """
                    {"name":"zzzqa","serialNumber":"ZZZQA0003","totalNodes":2,"onlineNodes":[0,1],
                     "licenseInfo":{"licenses":[{"name":"Virtual Copy","expiryTimeSec":1798761600}]}}
                    """),
                "volumes" => HpeWsapiFake.Members("""
                    {"name":"zzzqa-base","copyType":1,"provisioningType":1,"compressionState":5,"state":1},
                    {"name":"zzzqa-clone","copyType":2,"provisioningType":2,"compressionState":6,"state":1},
                    {"name":"zzzqa-base.snap","copyType":3,"provisioningType":3,"state":1}
                    """),
                "vluns" => HpeWsapiFake.Members("""
                    {"lun":7,"volumeName":"zzzqa-base","hostname":"zzzqa-h1","type":4,"active":true,"portPos":{"node":0,"slot":2,"cardPort":1}},
                    {"lun":7,"volumeName":"zzzqa-base","hostname":"zzzqa-h1","type":4,"active":true,"portPos":{"node":1,"slot":2,"cardPort":1}},
                    {"lun":7,"volumeName":"zzzqa-base","hostname":"zzzqa-h1","type":4,"active":true,"portPos":{"node":1,"slot":2,"cardPort":1}},
                    {"lun":8,"volumeName":"zzzqa-clone","hostname":"zzzqa-h1","type":4,"active":true,"portPos":{"node":0,"slot":2,"cardPort":1}}
                    """),
                "ports" => HpeWsapiFake.Members("""
                    {"portPos":{"node":0,"slot":2,"cardPort":1},"mode":2,"linkState":77,"failoverState":4},
                    {"portPos":{"node":1,"slot":2,"cardPort":1},"mode":2,"linkState":7,"failoverState":1}
                    """),
                "disks" => HpeWsapiFake.Members("""{"position":{"cage":0,"slot":5,"diskPos":0},"state":3,"mediaType":2,"RPM":100}"""),
                "remotecopygroups" => HpeWsapiFake.Members("""
                    {"name":"zzzqa-rev1","role":3,"volumes":[],"targets":[]},
                    {"name":"zzzqa-rev2","role":4,"volumes":[{"localVolumeName":"zzzqa-base"}]}
                    """),
                "eventlog/minutes:1440" => HpeWsapiFake.Members(events),
                "cpgs" or "remotecopytargets" or "remotecopylinks" => HpeWsapiFake.Members(""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        var d = output.Data["storageapi"]!;

        // A physical copy is a volume of its own, only the virtual snapshot counts; compression also for values 5 and 6.
        Assert.Equal(["zzzqa-base", "zzzqa-clone"], d["volumes"]!.AsArray().Select(v => Str(v, "name")));
        Assert.Equal("1", Str(d["system"], "snapshots"));
        Assert.Equal(("full", "Compression"), (Str(Named(d, "volumes", "name", "zzzqa-base"), "type"), Str(Named(d, "volumes", "name", "zzzqa-base"), "efficiency")));
        Assert.Equal(("thin, physical copy", "Compression"),
            (Str(Named(d, "volumes", "name", "zzzqa-clone"), "type"), Str(Named(d, "volumes", "name", "zzzqa-clone"), "efficiency")));

        // Without templates: one row per volume, host and LUN with all ports (each port once).
        var mappings = d["mappings"]!.AsArray();
        Assert.Equal(2, mappings.Count);
        Assert.Equal(("7", "0:2:1, 1:2:1", "Host and port"), (Str(mappings[0], "lun"), Str(mappings[0], "port"), Str(mappings[0], "type")));
        Assert.Equal(("8", "0:2:1"), (Str(mappings[1], "lun"), Str(mappings[1], "port")));

        // An unknown number stays readable; "taking over partner" is not a problem, neither is "new" for drives.
        var p0 = Named(d, "ports", "name", "0:2:1");
        Assert.Equal(("value 77", "taking over partner"), (Str(p0, "status"), Str(p0, "failover")));
        Assert.Equal("unknown (XXX)", Str(Named(d, "ports", "name", "1:2:1"), "status"));
        Assert.Equal(("new", "100"), (Str(Named(d, "disks", "location", "0:5:0"), "status"), Str(Named(d, "disks", "location", "0:5:0"), "rpm")));

        // Reversed roles; a group without a target is still listed once.
        Assert.Equal(("primary (reversed)", null, "0"), (Str(Named(d, "replication", "name", "zzzqa-rev1"), "role"),
            Str(Named(d, "replication", "name", "zzzqa-rev1"), "partner"), Str(Named(d, "replication", "name", "zzzqa-rev1"), "volumes")));
        Assert.Equal("secondary (reversed)", Str(Named(d, "replication", "name", "zzzqa-rev2"), "role"));

        // Expiry without ISO value from the seconds.
        Assert.Equal("2027-01-01 00:00 UTC", Str(Named(d, "licenses", "name", "Virtual Copy"), "expiry"));

        // More than MaxEvents: the newest are shown, all are counted.
        var shown = d["events"]!.AsArray();
        Assert.Equal(HpeWsapiReader.MaxEvents, shown.Count);
        Assert.Equal("t060", Str(shown[0], "time"));
        var problems = d["problems"]!.AsArray().Select(p => p!.ToString()).ToList();
        Assert.Contains($"{HpeWsapiReader.MaxEvents + 10} events of severity Fatal, Critical or Major in the last 24 hours (the latest {HpeWsapiReader.MaxEvents} in the Events section)",
            problems);
        // Counter-check for the states: only the events are a problem.
        Assert.Single(problems);
    }

    [Theory]
    [InlineData(404, "<html>not here</html>")]
    [InlineData(200, "<html>Logon</html>")]
    [InlineData(200, """{"major":"1","minor":10}""")]
    [InlineData(200, """{"version":"1.10"}""")]
    [InlineData(401, """{"code":5}""")]
    [InlineData(403, "<html>forbidden</html>")]
    [InlineData(403, """{"code":5,"desc":"x"}""")]
    [InlineData(503, """{"code":31}""")]
    public async Task A_foreign_service_gets_no_password(int status, string body)
    {
        var fake = new HpeWsapiFake { Override = key => key == "api" ? TestHttpServer.Response(status, body) : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Single(fake.Requests);
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains(HpeWsapiFake.Password, StringComparison.Ordinal));
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task A_b10000_without_open_version_is_still_recognised()
    {
        // B10000 from OS 10.3 reports the version only after logon: 403 with code 6 is still WSAPI.
        var fake = new HpeWsapiFake { Override = key => key == "api" ? HpeWsapiFake.Error(403, 6) : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal("HPE WSAPI 1.10.0 (session, GET only; log off via DELETE)", Str(output.Data["storageapi"], "api"));
        // Without a readable configuration the version stays open (no note: auxiliary data only).
        var quiet = new HpeWsapiFake
        {
            Override = key => key switch { "api" => HpeWsapiFake.Error(403, 6), "wsapiconfiguration" => HpeWsapiFake.Error(403, 13), _ => null },
        };
        var (output2, error2, _) = await Collect(quiet);
        Assert.Null(error2);
        Assert.Equal(CollectStatus.Ok, output2.Status);
        Assert.Equal("HPE WSAPI (session, GET only; log off via DELETE)", Str(output2.Data["storageapi"], "api"));
    }

    [Fact]
    public async Task A_rejected_login_locks_the_profile_and_sends_nothing_else()
    {
        var fake = new HpeWsapiFake();
        var profile = Profile(password: "ZZZQA-wrong");
        var logins = 0;
        var (output, error, audit) = await Collect(fake, profile, loginAccepted: () => logins++);
        var auth = Assert.IsType<AuthenticationFailedException>(error);
        Assert.False(auth.TargetOnly);
        Assert.False(auth.AccessDenied);
        Assert.True(profile.IsDisabled);
        Assert.Equal(0, logins);
        // Detection and logon, no logoff without a session.
        Assert.Equal(2, fake.Requests.Count);
        Assert.Null(output.Data["storageapi"]);
        Assert.DoesNotContain("ZZZQA-wrong", Everything(output, audit, error), StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA-echo-secret", Everything(output, audit, error), StringComparison.Ordinal);
        // A 401 on logon (not documented, but conceivable) and a 403 with another WSAPI code also disable in case of doubt.
        foreach (var answer in new[] { HpeWsapiFake.Error(401, 5), HpeWsapiFake.Error(403, 22), HpeWsapiFake.Error(403, 29) })
        {
            var other = Profile();
            var (_, error2, _) = await Collect(new HpeWsapiFake { Override = key => key == "credentials" ? answer : null }, other);
            Assert.False(Assert.IsType<AuthenticationFailedException>(error2).AccessDenied);
            Assert.True(other.IsDisabled);
        }
    }

    [Theory]
    [InlineData(403, 13, true)]
    [InlineData(403, 6, false)]
    [InlineData(403, 70, false)]
    [InlineData(503, 31, false)]
    [InlineData(400, 270, false)]
    public async Task A_login_without_rights_or_slot_does_not_lock(int status, int code, bool denied)
    {
        var fake = new HpeWsapiFake { Override = key => key == "credentials" ? HpeWsapiFake.Error(status, code) : null };
        var profile = Profile();
        var (_, error, audit) = await Collect(fake, profile);
        if (denied) Assert.True(Assert.IsType<AuthenticationFailedException>(error).AccessDenied);
        else Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Equal(2, fake.Requests.Count);
        if (code == 31) Assert.Contains("all sessions", error!.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA-echo-secret", error!.ToString(), StringComparison.Ordinal);
        // Counter-check: 403 without a WSAPI error response (other service) is no verdict on the account.
        var foreign = new HpeWsapiFake { Override = key => key == "credentials" ? TestHttpServer.Response(403, "<html>forbidden</html>") : null };
        var other = Profile();
        var (_, error2, _) = await Collect(foreign, other);
        Assert.IsType<IOException>(error2);
        Assert.False(other.IsDisabled);
    }

    [Theory]
    [InlineData("""{"key":"../system"}""")]
    [InlineData("""{"key":"a/b"}""")]
    [InlineData("""{"key":"a.b"}""")]
    [InlineData("""{"key":"a%2Fb"}""")]
    [InlineData("""{"key":"a b"}""")]
    [InlineData("""{"key":""}""")]
    [InlineData("""{"key":12345}""")]
    [InlineData("""{"Key":"1-ZZZQA"}""")]
    [InlineData("""[{"key":"1-ZZZQA"}]""")]
    [InlineData("long")]
    public async Task A_login_with_an_odd_key_is_not_used(string body)
    {
        if (body == "long") body = "{\"key\":\"" + new string('Z', 257) + "\"}";
        var fake = new HpeWsapiFake { Override = key => key == "credentials" ? HpeWsapiFake.Json(201, body) : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        // No reading and no DELETE on a foreign path.
        Assert.Equal(2, fake.Requests.Count);
        Assert.Null(output.Data["storageapi"]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_session_ending_while_reading_stops_without_new_login_and_without_locking(bool unauthorized)
    {
        // Request 1 detection, 2 logon, 3–5 read, from 6 on session invalid (403 with code 6, or 401).
        var fake = new HpeWsapiFake { ExpireFrom = unauthorized ? 0 : 6 };
        if (unauthorized) fake.Override = key => fake.Requests.Count >= 6 && key != "logout" ? HpeWsapiFake.Error(401, 6) : null;
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings.Concat(output.Errors), w => w.Contains(unauthorized ? "HTTP 401 after logon" : "session expired", StringComparison.Ordinal));
        Assert.False(profile.IsDisabled);
        var requests = fake.Requests.ToList();
        // Five requests, the one rejected, then only the logoff.
        Assert.Equal(7, requests.Count);
        Assert.Single(requests, r => r.Method == "POST");
        Assert.Equal("DELETE", requests[^1].Method);
        Assert.NotEmpty(output.Data["storageapi"]!["pools"]!.AsArray());
    }

    [Theory]
    [InlineData(403, 13, "Accounts: no read permissions (HTTP 403, code 13")]
    [InlineData(404, 11, "Accounts: not available in this WSAPI version (HTTP 404, code 11)")]
    [InlineData(400, 148, "Accounts: request not accepted by this WSAPI version (HTTP 400, code 148)")]
    public async Task A_section_without_rights_or_support_costs_only_that_section(int status, int code, string warning)
    {
        var fake = new HpeWsapiFake { Override = key => key == "users" ? HpeWsapiFake.Error(status, code) : null };
        var (output, error, audit) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith(warning, StringComparison.Ordinal));
        Assert.Empty(output.Data["storageapi"]!["accounts"]!.AsArray());
        Assert.NotEmpty(output.Data["storageapi"]!["hosts"]!.AsArray());
        Assert.DoesNotContain("ZZZQA-echo-secret", Everything(output, audit), StringComparison.Ordinal);
        // Counter-check: without a WSAPI error response it is not a missing section but a system error.
        var foreign = new HpeWsapiFake { Override = key => key == "users" ? TestHttpServer.Response(status, "<html>x</html>") : null };
        var (output2, error2, _) = await Collect(foreign);
        Assert.Null(error2);
        Assert.Contains(output2.Errors.Concat(output2.Warnings), w => w.Contains("without a WSAPI error response", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Without_remote_copy_license_nothing_is_missing()
    {
        static string? Unlicensed(string key) => key.StartsWith("remotecopy", StringComparison.Ordinal) ? HpeWsapiFake.Error(403, 70) : null;
        var (output, error, _) = await Collect(new HpeWsapiFake { Override = Unlicensed });
        Assert.Null(error);
        Assert.Empty(output.Warnings);
        Assert.Equal(CollectStatus.Ok, output.Status);
        var d = output.Data["storageapi"]!;
        Assert.Equal("Remote Copy", Str(d["system"], "unlicensed"));
        Assert.Empty(d["replication"]!.AsArray());
        // Without a license ITDoku does not even ask for targets, groups and links.
        var unlicensed = new HpeWsapiFake { Override = Unlicensed };
        await Collect(unlicensed);
        var paths = unlicensed.Requests.Select(r => r.Path).ToList();
        Assert.Contains(StorageApiPolicy.HpeRemoteCopy, paths);
        Assert.DoesNotContain(StorageApiPolicy.HpeRemoteCopyTargets, paths);
        Assert.DoesNotContain(StorageApiPolicy.HpeRemoteCopyGroups, paths);
        Assert.DoesNotContain(StorageApiPolicy.HpeRemoteCopyLinks, paths);
        // Counter-check: code 13 at the same point is a missing permission (note, partial result), and the remaining queries
        // follow.
        var deniedFake = new HpeWsapiFake { Override = key => key == "remotecopy" ? HpeWsapiFake.Error(403, 13) : null };
        var (denied, error2, _) = await Collect(deniedFake);
        Assert.Null(error2);
        Assert.Equal(CollectStatus.Partial, denied.Status);
        Assert.Null(Str(denied.Data["storageapi"]!["system"], "unlicensed"));
        Assert.Contains(deniedFake.Requests, r => r.Path == StorageApiPolicy.HpeRemoteCopyGroups);
    }

    [Fact]
    public async Task A_short_collection_is_reported_but_events_are_a_window()
    {
        var short1 = new HpeWsapiFake { Override = key => key == "volumes" ? HpeWsapiFake.Members("""{"name":"zzzqa-v1","copyType":1,"state":1}""", total: 3) : null };
        var (cut, error, _) = await Collect(short1);
        Assert.Null(error);
        Assert.Contains(cut.Warnings, w => w.StartsWith("Volumes: fewer entries returned than reported", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, cut.Status);
        Assert.Single(short1.Requests, r => r.Path == StorageApiPolicy.HpeVolumes);
        // Counter-check: events are an excerpt anyway.
        var events = new HpeWsapiFake
        {
            Override = key => key == "eventlog/minutes:1440"
                ? HpeWsapiFake.Members("""{"time":"2026-11-30T10:00:00+01:00","timeSecs":1,"severity":1,"resource":3,"description":"x"}""", total: 500)
                : null,
        };
        var (window, error2, _) = await Collect(events);
        Assert.Null(error2);
        Assert.Empty(window.Warnings);
        Assert.Equal(CollectStatus.Ok, window.Status);
        Assert.Equal("Fatal", Str(Assert.Single(window.Data["storageapi"]!["events"]!.AsArray()), "severity"));
    }

    [Fact]
    public async Task A_rejected_logout_is_not_an_error()
    {
        foreach (var answer in new[] { HpeWsapiFake.Error(403, 6), HpeWsapiFake.Error(401, 6), TestHttpServer.Response(500, "<html>x</html>") })
        {
            var fake = new HpeWsapiFake { Override = key => key == "logout" ? answer : null };
            var profile = Profile();
            var (output, error, _) = await Collect(fake, profile);
            Assert.Null(error);
            Assert.Equal(CollectStatus.Ok, output.Status);
            Assert.Empty(output.Warnings);
            Assert.False(profile.IsDisabled);
            Assert.Equal("DELETE", fake.Requests.Last().Method);
        }
    }

    [Fact]
    public async Task Logout_follows_even_after_cancellation()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var fake = new HpeWsapiFake
        {
            Override = key =>
            {
                if (key == "cpgs") cts.Cancel();
                return null;
            },
        };
        var (_, error, audit) = await CollectUntil(fake, cts.Token);
        Assert.IsAssignableFrom<OperationCanceledException>(error);
        var requests = fake.Requests.ToList();
        Assert.Equal(("DELETE", "/api/v1/credentials/" + HpeWsapiFake.Key), (requests[^1].Method, requests[^1].Path));
        Assert.True(requests.Count < StorageApiPolicy.HpeRequests.Count, $"{requests.Count} requests");
        Assert.DoesNotContain(HpeWsapiFake.Key, string.Join("\n", audit.Entries.Select(e => e.Operation + " " + e.Detail)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_same_system_is_documented_once_even_under_both_platform_ids()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new HpeWsapiFake(), shared: shared);
        var (second, e2, _) = await Collect(new HpeWsapiFake(), shared: shared, platform: StorageApiPlatforms.Hpe3Par);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.NotNull(first.Data["storageapi"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        // Counter-check: a different serial number is a different system (under the same test address, so the number counts).
        var (third, e3, _) = await Collect(new HpeWsapiFake { SystemSerial = "ZZZQA0002" }, shared: shared);
        Assert.Null(e3);
        Assert.NotEqual(CollectStatus.Covered, third.Status);
    }

    [Fact]
    public async Task After_a_stopped_read_a_second_address_is_still_read()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new HpeWsapiFake { ExpireFrom = 6 }, shared: shared);
        Assert.Null(e1);
        Assert.Equal(CollectStatus.Partial, first.Status);
        var (second, e2, _) = await Collect(new HpeWsapiFake(), shared: shared);
        Assert.Null(e2);
        Assert.Equal(CollectStatus.Ok, second.Status);
    }

    [Theory]
    [InlineData("""{"code":5,"desc":"invalid user or password"}""", 5)]
    [InlineData("""{"code":"5"}""", null)]
    [InlineData("""{"code":0}""", null)]
    [InlineData("""{"code":-6}""", null)]
    [InlineData("""{"code":1.5}""", null)]
    [InlineData("""{"error":{"code":5}}""", null)]
    [InlineData("""[{"code":5}]""", null)]
    [InlineData("<html>5</html>", null)]
    public void Only_numeric_error_codes_of_wsapi_count(string body, int? code) => Assert.Equal(code, StorageApiPolicy.HpeErrorCode(body));

    // ---------- Planning and document ----------

    [Fact]
    public void Both_platform_ids_are_listed_with_their_ports()
    {
        var collector = new StorageApiCollector();
        var alletra = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.150", "hpe-alletra")]).Single();
        var threePar = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.160", "hpe-3par")]).Single();
        Assert.Equal(TargetKind.Storage, alletra.Kind);
        Assert.True(collector.AppliesTo(alletra));
        Assert.True(CollectorCatalog.Fits(collector, Profile(), alletra));
        Assert.Equal((StorageApiPlatforms.HpeAlletra, 443), (StorageApiPlatforms.Listed(alletra)!.Value.Platform.Id, StorageApiPlatforms.Listed(alletra)!.Value.Port));
        Assert.Equal((StorageApiPlatforms.Hpe3Par, 8080), (StorageApiPlatforms.Listed(threePar)!.Value.Platform.Id, StorageApiPlatforms.Listed(threePar)!.Value.Port));
        Assert.Equal(StorageApiKind.HpeWsapi, StorageApiPlatforms.Listed(threePar)!.Value.Platform.Api);
        Assert.Equal("storage-device", DeviceList.CliOption("hpe-3par")?.Option);
        Assert.Contains("hpe-alletra", DeviceList.Ids);
        Assert.Equal(8443, StorageApiPlatforms.Parse("hpe-3par:8443")!.Value.Port);
        // Counter-check: not entered means not read.
        Assert.False(collector.AppliesTo(new Target { Address = "192.0.2.150", Kind = TargetKind.Storage, OpenPorts = new SortedSet<int> { 443, 8080 } }));
    }

    [Fact]
    public async Task Document_shows_the_system_with_wsapi_terms()
    {
        var (output, error, _) = await Collect(new HpeWsapiFake());
        Assert.Null(error);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Storage systems (API)");
        var text = string.Join("\n", UniFiTests.Texts([chapter]));
        Assert.Contains("zzzqa-alletra01 | HPE Alletra 9000 / Alletra MP / Primera | HPE Alletra 9060 | " + HpeWsapiFake.Serial + " | 9.5.10 (Patches: P01) | Problems reported",
            text, StringComparison.Ordinal);
        var titles = chapter.Subsections.Single().Subsections.Select(s => s.Title).ToList();
        foreach (var title in new[] { "CPGs (Common Provisioning Groups)", "Volumes", "Hosts", "Host-Sets", "Mappings (VLUNs)", "Ports", "Drives",
                     "Remote Copy targets", "Remote Copy groups", "Remote Copy links", "Licenses", "Accounts", "Events (last 24 hours, Fatal to Major)" })
            Assert.Contains(title, titles);
        // Counter-check: no terms from ONTAP, PowerStore or Unity.
        Assert.DoesNotContain("Aggregates", titles);
        Assert.DoesNotContain("Appliances", titles);
        Assert.DoesNotContain("Storage processors", titles);
        Assert.Contains("Reported by the system: 1 CPG(s) not OK", text, StringComparison.Ordinal);
        Assert.Contains("WSAPI v1 does not provide", text, StringComparison.Ordinal);
        Assert.Contains("2 of 2 online", text, StringComparison.Ordinal);
        // Counter-check: the note about missing hardware data appears only for WSAPI.
        var (unity, error2) = await UnityCollect();
        Assert.Null(error2);
        Assert.DoesNotContain("WSAPI v1 does not provide", string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [unity], DateTimeOffset.Now).Sections)),
            StringComparison.Ordinal);
    }

    private static async Task<(CollectorOutput Output, Exception? Error)> UnityCollect()
    {
        var fake = new UnityFake();
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"dell-unity:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var profile = new CredentialProfile
        {
            Name = "ZZZ QA Unity", Kind = CredentialKind.UserPassword, UserName = UnityFake.User, Purpose = CredentialPurpose.Storage,
            Secret = CredentialProfile.ToSecure(UnityFake.Password),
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
