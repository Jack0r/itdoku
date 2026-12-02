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
/// Dell Unity über die REST-API gegen ein nachgebautes System: Wächter (Erkennung ohne Kennwort, Kennwort nur auf der Anmeldung,
/// nur GET der Liste, POST nur zum Abmelden mit festem Inhalt), Abbildung ins Modell, keine Geheimnisse in Daten, Hinweisen,
/// Dokument und Audit, Ablehnung, Sitzungsende, erneuerte Cookies, fehlende Rechte und gekürzte Listen. Nicht lokal testbar: ein
/// echtes Unity (Feldnamen je Version, Rechte der Rolle Operator, Filter- und Sortier-Syntax, ob Unity Cookies erneuert).
/// </summary>
public sealed class UnityTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Profile(string password = UnityFake.Password, string user = UnityFake.User) => new()
    {
        Name = "ZZZ QA Unity", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.Storage,
        Secret = CredentialProfile.ToSecure(password),
    };

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static Target Listed(int port) => DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"dell-unity:{port}")]).Single();

    private static Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(UnityFake fake, CredentialProfile? profile = null,
        Action? loginAccepted = null, RunShared? shared = null) => CollectUntil(fake, Ct, profile, loginAccepted, shared);

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> CollectUntil(UnityFake fake, CancellationToken token,
        CredentialProfile? profile = null, Action? loginAccepted = null, RunShared? shared = null)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = Listed(server.Port);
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

    private static string Session(string cookie = UnityFake.Cookie, string csrf = UnityFake.Csrf) =>
        TestHttpServer.Response(200, """{"entries":[{"content":{"id":"zzzqa-session-1"}}]}""", "Content-Type: application/json",
            $"EMC-CSRF-TOKEN: {csrf}", $"Set-Cookie: {cookie}; path=/; secure; HttpOnly");

    // ---------- Wächter ----------

    private static string? Check(HttpMethod method, string pathAndQuery, HttpContent? content = null, bool password = false,
        StorageApiKind kind = StorageApiKind.Unity)
    {
        using var request = new HttpRequestMessage(method, new Uri(new UriBuilder(Uri.UriSchemeHttps, "192.0.2.9", 443).Uri, pathAndQuery)) { Content = content };
        if (password) request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", "WlpaUUE6eA==");
        return StorageApiPolicy.Check(kind, request);
    }

    public static TheoryData<string> Allowed => [.. StorageApiPolicy.UnityRequests];

    [Theory]
    [MemberData(nameof(Allowed))]
    public void Requests_on_the_list_pass_unchanged(string request)
    {
        // Genau so gebaut wie in SafeUnityApi: .NET darf an der Adresse (z. B. %20 im Filter) nichts ändern.
        Assert.Equal(request, new Uri(new UriBuilder(Uri.UriSchemeHttps, "192.0.2.9", 443).Uri, request).PathAndQuery);
        Assert.Null(Check(HttpMethod.Get, request));
        Assert.Contains("fields=", request, StringComparison.Ordinal);
        // Gegenprobe: mit Kennwort geht keine Leseanfrage hinaus, auch nicht die Erkennung.
        Assert.NotNull(Check(HttpMethod.Get, request, password: true));
    }

    [Fact]
    public void Login_and_logout_are_the_only_exceptions()
    {
        // Anmelden: GET mit Kennwort; Abmelden: POST mit dem festen Inhalt, ohne Kennwort.
        Assert.Null(Check(HttpMethod.Get, StorageApiPolicy.UnityLogin, password: true));
        Assert.Null(Check(HttpMethod.Post, StorageApiPolicy.UnityLogout, new UnityLogoutContent()));
        // Gleicher Text, aber nicht der feste Inhalt: abgelehnt (der Wächter prüft die Herkunft, nicht den Text).
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.UnityLogout, new StringContent(UnityLogoutContent.Body, Encoding.UTF8, "application/json")));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.UnityLogout));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.UnityLogout, new UnityLogoutContent(), password: true));
        // Der feste Inhalt öffnet keinen anderen Pfad, und PowerStore nimmt ihn nicht.
        Assert.NotNull(Check(HttpMethod.Post, "/api/types/user/instances", new UnityLogoutContent()));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.UnityLogout + "?compact=true", new UnityLogoutContent()));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.PowerStoreLogout, new UnityLogoutContent(), kind: StorageApiKind.PowerStore));
        // Gegenprobe PowerStore: dort weiter ohne Inhalt.
        Assert.Null(Check(HttpMethod.Post, StorageApiPolicy.PowerStoreLogout, kind: StorageApiKind.PowerStore));
        Assert.NotNull(Check(HttpMethod.Delete, "/api/instances/storageResource/sv_1"));
        Assert.NotNull(Check(HttpMethod.Get, StorageApiPolicy.UnityLogin + "&fields=id", password: true));
    }

    [Theory]
    [InlineData("/download/encryption/keystore")]
    [InlineData("/download/nfs/nasServer/nas_1")]
    [InlineData("/download/x509Certificate/cert_1")]
    [InlineData("/api/types/user/instances")]
    [InlineData("/api/types/alertConfigSNMPTarget/instances?fields=id,community&compact=true&per_page=2000")]
    [InlineData("/api/types/user/instances?fields=id,name,role.id&compact=true&per_page=2000&page=2")]
    [InlineData("/api/types/user/instances?fields=id,name,role.id&compact=true&per_page=2001")]
    [InlineData("/api/types/alert/instances?fields=id,timestamp,severity,message,isAcknowledged,state&compact=true&per_page=50")]
    [InlineData("/api/instances/system/0?fields=id,name")]
    [InlineData("/api/types/system/instances?fields=id,name,model,serialNumber,platform,isAllFlash,health&compact=true&per_page=2000#x")]
    public void Everything_else_is_rejected(string request) => Assert.NotNull(Check(HttpMethod.Get, request));

    [Fact]
    public void Api_only_accepts_proper_credentials()
    {
        var settings = Settings(new MemoryAuditSink());
        Assert.Throws<ArgumentException>(() => new SafeUnityApi(settings, Profile(user: "zzzqa:ro"), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeUnityApi(settings, Profile(password: "Kennwört"), "127.0.0.1", 443));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeUnityApi(settings.ForDiscovery(TimeSpan.FromSeconds(3)), Profile(), "127.0.0.1", 443));
        using var api = new SafeUnityApi(settings, Profile(), "127.0.0.1", 443);
        // Die Erkennung ist keine Leseanfrage der Sitzung, und ohne Anmeldung wird nichts gelesen.
        Assert.Throws<ArgumentException>(() => api.GetAsync(StorageApiPolicy.UnityBasicInfo, Ct).GetAwaiter().GetResult());
        Assert.Throws<InvalidOperationException>(() => api.GetAsync(StorageApiPolicy.UnitySystem, Ct).GetAwaiter().GetResult());
        Assert.Throws<InvalidOperationException>(() => api.LoginAsync(Ct).GetAwaiter().GetResult());
    }

    // ---------- Lesen ----------

    [Fact]
    public async Task Reads_a_system_into_the_storage_model()
    {
        var fake = new UnityFake();
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal(1, accepted);
        var d = output.Data["storageapi"]!;
        var s = d["system"];
        Assert.Equal(("dell-unity", "Dell", "Unity"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family")));
        Assert.Equal(("zzzqa-unity01", "Unity 480F", UnityFake.Serial, "Unity OE 5.4.0.0.5.094", "192.0.2.100/24", "ja"),
            (Str(s, "name"), Str(s, "model"), Str(s, "serial"), Str(s, "firmware"), Str(s, "managementIp"), Str(s, "allFlash")));
        Assert.Equal(("192.0.2.123", "192.0.2.53", "zzzqa.example.invalid", "Probleme gemeldet"),
            (Str(s, "ntpServers"), Str(s, "dnsServers"), Str(s, "dnsDomains"), Str(s, "health")));

        Assert.Equal(("ZZZQASPA", "128 GB", "OK"), (Str(Named(d, "controllers", "name", "SP A"), "serial"), Str(Named(d, "controllers", "name", "SP A"), "memory"),
            Str(Named(d, "controllers", "name", "SP A"), "status")));
        Assert.Equal("schwerer Fehler, Austausch nötig", Str(Named(d, "controllers", "name", "SP B"), "status"));
        Assert.Equal(2, d["shelves"]!.AsArray().Count);
        Assert.Equal(4, d["hardware"]!.AsArray().Count);
        var disk = Assert.Single(d["disks"]!.AsArray())!;
        Assert.Equal(("Extreme Performance (SSD)", "3,5 TB", "ZZ01", "zzzqa-pool", null), (Str(disk, "type"), Str(disk, "size"), Str(disk, "firmware"), Str(disk, "pool"), Str(disk, "rpm")));
        var pool = Assert.Single(d["pools"]!.AsArray())!;
        Assert.Equal(("RAID 6", "10 TB", "2,5 TB", "25 %", "12 TB"), (Str(pool, "raid"), Str(pool, "size"), Str(pool, "used"), Str(pool, "usedPercent"), Str(pool, "subscribed")));
        var lun = Assert.Single(d["volumes"]!.AsArray())!;
        Assert.Equal(("zzzqa-pool", "2 TB", "512 GB", "25 %", "ja", "zzzqa-taeglich"),
            (Str(lun, "pool"), Str(lun, "size"), Str(lun, "used"), Str(lun, "usedPercent"), Str(lun, "thin"), Str(lun, "snapshotPolicy")));
        // Zuordnung über die Host-ID (der Fake nennt den Host beim Initiator bewusst anders).
        Assert.Equal("iqn.1998-01.com.vmware:zzzqa-esx01", Str(Named(d, "hosts", "name", "zzzqa-esx01"), "ids"));
        Assert.Equal("SP A Management Port", Str(Named(d, "interfaces", "services", "Verwaltung"), "owner"));
        var map = Assert.Single(d["mappings"]!.AsArray())!;
        Assert.Equal(("zzzqa-vmfs01", "zzzqa-esx01", "1"), (Str(map, "volume"), Str(map, "host"), Str(map, "lun")));
        Assert.Equal(("SP A", "zzzqa-pool"), (Str(Named(d, "svms", "name", "zzzqa-nas01"), "sp"), Str(Named(d, "svms", "name", "zzzqa-nas01"), "pool")));
        Assert.Equal(("zzzqa-nas01", "1 TB", "25 %"), (Str(Named(d, "filesystems", "name", "zzzqa-daten"), "svm"),
            Str(Named(d, "filesystems", "name", "zzzqa-daten"), "size"), Str(Named(d, "filesystems", "name", "zzzqa-daten"), "usedPercent")));
        Assert.Equal(("ja", "nein"), (Str(Named(d, "shares", "name", "zzzqa-daten"), "abe"), Str(Named(d, "shares", "name", "zzzqa-daten"), "encryption")));
        Assert.Equal(("kein Zugriff", "Sys"), (Str(Named(d, "exports", "name", "zzzqa-nfs"), "defaultAccess"), Str(Named(d, "exports", "name", "zzzqa-nfs"), "security")));
        Assert.Equal(("192.0.2.101/24", "30", "zzzqa-nas01"), (Str(Named(d, "interfaces", "services", "Datei (NAS)"), "ip"),
            Str(Named(d, "interfaces", "services", "Datei (NAS)"), "vlan"), Str(Named(d, "interfaces", "services", "Datei (NAS)"), "owner")));
        Assert.Equal("2001:db8::51/64", Str(Named(d, "interfaces", "services", "iSCSI"), "ip"));
        Assert.Equal(("25 Gbit/s", "verbunden"), (Str(Named(d, "ports", "type", "Ethernet"), "speed"), Str(Named(d, "ports", "type", "Ethernet"), "link")));
        Assert.Equal("16 Gbit/s", Str(Named(d, "ports", "type", "Fibre Channel"), "speed"));
        Assert.Equal(("zzzqa-unity-dr", "Quelle"), (Str(Named(d, "replication", "name", "zzzqa-rep-vmfs01"), "partner"), Str(Named(d, "replication", "name", "zzzqa-rep-vmfs01"), "role")));
        Assert.Equal("operator", Str(Named(d, "accounts", "name", "zzzqa-operator"), "role"));
        Assert.All(d["accounts"]!.AsArray(), a => Assert.Subset(new HashSet<string> { "name", "role" }, a!.AsObject().Select(p => p.Key).ToHashSet()));
        Assert.Equal(("unbefristet", "nein"), (Str(Named(d, "licenses", "name", "ANTIVIRUS"), "expiry"), Str(Named(d, "licenses", "name", "Remote Replication"), "valid")));
        // Nur aktive Alarme der Stufe Fehler und schlimmer (der Fake übergeht den Filter der Anfrage).
        var ev = Assert.Single(d["events"]!.AsArray())!;
        Assert.Equal(("Fehler", "Storage processor SP B is faulted."), (Str(ev, "severity"), Str(ev, "text")));

        var problems = string.Join("\n", d["problems"]!.AsArray().Select(p => p!.ToString()));
        Assert.Contains("1 Storage-Prozessor(en) nicht in Ordnung: SP B (schwerer Fehler, Austausch nötig)", problems, StringComparison.Ordinal);
        Assert.Contains("1 Replikation(en) nicht in Ordnung: zzzqa-rep-vmfs01 (schwerer Fehler)", problems, StringComparison.Ordinal);
        Assert.Contains("1 aktive Alarme", problems, StringComparison.Ordinal);
        // Gegenprobe: Gesunde Teile sind kein Problem.
        Assert.DoesNotContain("Laufwerk", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("Pool", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("Gesamtzustand", problems, StringComparison.Ordinal);

        var all = Everything(output, audit);
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{UnityFake.User}:{UnityFake.Password}"));
        foreach (var secret in UnityFake.Secrets.Append(UnityFake.Password).Append(basic).Append(UnityFake.Cookie).Append(UnityFake.Csrf))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Gegenprobe: Die Lockvögel kamen tatsächlich an.
        var responses = string.Join("\n", fake.Responses);
        Assert.All(UnityFake.Secrets.Where(x => x != "ZZZQA-echo-geheim"), x => Assert.Contains(x, responses, StringComparison.Ordinal));

        // Ablauf: Erkennung ohne Kennwort, Anmeldung mit Kennwort, dann jede Leseanfrage einmal mit Cookie, zuletzt das Abmelden.
        var requests = fake.Requests.ToList();
        Assert.Equal(StorageApiPolicy.UnityBasicInfo, Target(requests[0].Path, requests[0].Query));
        Assert.DoesNotContain("Authorization", requests[0].Raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Cookie", requests[0].Raw, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(StorageApiPolicy.UnityLogin, Target(requests[1].Path, requests[1].Query));
        Assert.Contains("Authorization: Basic " + basic, requests[1].Raw, StringComparison.Ordinal);
        Assert.Equal(("POST", StorageApiPolicy.UnityLogout), (requests[^1].Method, requests[^1].Path));
        Assert.Contains("EMC-CSRF-TOKEN: " + UnityFake.Csrf, requests[^1].Raw, StringComparison.Ordinal);
        Assert.EndsWith("\r\n\r\n" + UnityLogoutContent.Body, requests[^1].Raw, StringComparison.Ordinal);
        var reads = requests.Skip(2).SkipLast(1).ToList();
        Assert.All(reads, r =>
        {
            Assert.Equal("GET", r.Method);
            Assert.DoesNotContain("Authorization", r.Raw, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Cookie: mod_sec_emc=" + UnityFake.Cookie, r.Raw, StringComparison.Ordinal);
            Assert.Contains("X-EMC-REST-CLIENT: true", r.Raw, StringComparison.Ordinal);
            Assert.DoesNotContain("EMC-CSRF-TOKEN", r.Raw, StringComparison.OrdinalIgnoreCase);
        });
        Assert.Equal(StorageApiPolicy.UnityRequests.Where(r => r != StorageApiPolicy.UnityBasicInfo).Order(StringComparer.Ordinal),
            reads.Select(r => Target(r.Path, r.Query)).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData(404, "<html>nicht hier</html>")]
    [InlineData(200, "<html>Anmeldung</html>")]
    [InlineData(200, """{"entries":[{"content":{"id":"0","name":"x"}}]}""")] // ohne Modell und API-Version
    [InlineData(200, """[{"model":"Unity 480F","apiVersion":"14.0"}]""")] // keine Unity-Liste
    [InlineData(302, "")]
    [InlineData(401, """{"error":{"errorCode":131149829}}""")]
    public async Task A_foreign_service_gets_no_password(int status, string body)
    {
        var fake = new UnityFake { Override = key => key == "basicSystemInfo" ? TestHttpServer.Response(status, body) : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Single(fake.Requests);
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains("Authorization", StringComparison.OrdinalIgnoreCase));
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task A_rejected_login_locks_the_profile_and_sends_nothing_else()
    {
        var fake = new UnityFake();
        var profile = Profile(password: "ZZZQA-falsch");
        var logins = 0;
        var (output, error, audit) = await Collect(fake, profile, loginAccepted: () => logins++);
        var auth = Assert.IsType<AuthenticationFailedException>(error);
        Assert.False(auth.TargetOnly);
        Assert.False(auth.AccessDenied);
        Assert.True(profile.IsDisabled);
        Assert.Equal(0, logins);
        // Erkennung und Anmeldung, kein Abmelden ohne Sitzung.
        Assert.Equal(2, fake.Requests.Count);
        Assert.Null(output.Data["storageapi"]);
        Assert.DoesNotContain("ZZZQA-falsch", Everything(output, audit, error), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_login_without_rights_is_access_denied_and_the_runner_decides()
    {
        var fake = new UnityFake { Override = key => key == "loginSessionInfo" ? UnityFake.Error(403, 131149830) : null };
        var profile = Profile();
        var (_, error, _) = await Collect(fake, profile);
        var auth = Assert.IsType<AuthenticationFailedException>(error);
        Assert.True(auth.AccessDenied);
        Assert.False(profile.IsDisabled);
        Assert.Equal(2, fake.Requests.Count);
        // Gegenprobe: 403 ohne Unity-Fehlerantwort (anderer Dienst) ist kein Urteil über das Konto.
        var foreign = new UnityFake { Override = key => key == "loginSessionInfo" ? TestHttpServer.Response(403, "<html>verboten</html>") : null };
        var other = Profile();
        var (_, error2, _) = await Collect(foreign, other);
        Assert.IsType<IOException>(error2);
        Assert.False(other.IsDisabled);
        Assert.Equal(2, foreign.Requests.Count);
    }

    [Theory]
    [InlineData("mod_sec_emc=ZZZQA sitzung")]
    [InlineData("mod_sec_emc=ZZZQA\"sitzung")]
    [InlineData("mod_sec_emc=ZZZQA\\sitzung")]
    [InlineData("mod sec=ZZZQA")]
    [InlineData("")]
    [InlineData("long")]
    public async Task A_login_with_odd_cookies_is_not_used(string cookie)
    {
        if (cookie == "long") cookie = "mod_sec_emc=" + new string('Z', 4097);
        var fake = new UnityFake
        {
            Override = key => key == "loginSessionInfo"
                ? cookie.Length == 0
                    ? TestHttpServer.Response(200, """{"entries":[{"content":{"id":"zzzqa-session-1"}}]}""", "Content-Type: application/json")
                    : Session(cookie)
                : null,
        };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Equal(2, fake.Requests.Count);
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task Too_many_cookies_are_not_used()
    {
        var many = Enumerable.Range(0, SafeUnityApi.MaxCookies + 1).Select(i => $"Set-Cookie: zzzqa{i}=wert{i}; path=/").ToArray();
        var fake = new UnityFake
        {
            Override = key => key == "loginSessionInfo"
                ? TestHttpServer.Response(200, """{"entries":[{"content":{"id":"zzzqa-session-1"}}]}""", ["Content-Type: application/json", .. many])
                : null,
        };
        var (_, error, _) = await Collect(fake);
        Assert.IsType<IOException>(error);
        Assert.Equal(2, fake.Requests.Count);
        // Gegenprobe: genau so viele wie erlaubt reichen für eine Sitzung (die Leseanfragen gehen hinaus, auch wenn das Cookie
        // dem Fake fremd ist und es mit 401 antwortet).
        var enough = new UnityFake
        {
            Override = key => key == "loginSessionInfo"
                ? TestHttpServer.Response(200, """{"entries":[{"content":{"id":"zzzqa-session-1"}}]}""", ["Content-Type: application/json", .. many.Skip(1)])
                : null,
        };
        var (_, error2, _) = await Collect(enough);
        Assert.Null(error2);
        Assert.True(enough.Requests.Count > 2);
    }

    [Fact]
    public async Task Without_csrf_token_it_reads_but_does_not_log_out()
    {
        var fake = new UnityFake
        {
            Override = key => key == "loginSessionInfo"
                ? TestHttpServer.Response(200, """{"entries":[{"content":{"id":"zzzqa-session-1"}}]}""", "Content-Type: application/json",
                    $"Set-Cookie: mod_sec_emc={UnityFake.Cookie}; path=/")
                : null,
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.DoesNotContain(fake.Requests, r => r.Method == "POST");
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains("EMC-CSRF-TOKEN", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(output.Warnings, w => w.StartsWith("Abmelden nicht möglich", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("ZZZQA csrf")]
    [InlineData("ZZZQA;csrf")]
    [InlineData("ZZZQA\"csrf")]
    public async Task An_odd_csrf_token_is_not_sent(string csrf)
    {
        var fake = new UnityFake { Override = key => key == "loginSessionInfo" ? Session("mod_sec_emc=" + UnityFake.Cookie, csrf) : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.DoesNotContain(fake.Requests, r => r.Method == "POST");
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains("EMC-CSRF-TOKEN", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(output.Warnings, w => w.StartsWith("Abmelden nicht möglich", StringComparison.Ordinal));
        // Gegenprobe: die URL-sichere Base64-Form gilt.
        var urlSafe = new UnityFake { Override = key => key == "loginSessionInfo" ? Session("mod_sec_emc=" + UnityFake.Cookie, "ZZZQA-csrf_0=") : null };
        await Collect(urlSafe);
        Assert.Contains("EMC-CSRF-TOKEN: ZZZQA-csrf_0=", urlSafe.Requests.Last().Raw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Odd_extra_cookies_beside_the_session_cookie_are_left_out()
    {
        var fake = new UnityFake
        {
            Override = key => key == "loginSessionInfo"
                ? TestHttpServer.Response(200, """{"entries":[{"content":{"id":"zzzqa-session-1"}}]}""", "Content-Type: application/json",
                    $"EMC-CSRF-TOKEN: {UnityFake.Csrf}", "Set-Cookie: lb=ZZZQA wert; path=/", "Set-Cookie: ohnewert",
                    $"Set-Cookie: mod_sec_emc={UnityFake.Cookie}; path=/; secure; HttpOnly")
                : null,
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.All(fake.Requests.Skip(2), r => Assert.Contains("Cookie: mod_sec_emc=" + UnityFake.Cookie + "\r\n", r.Raw, StringComparison.Ordinal));
        // Gegenprobe: ein Wert in Anführungszeichen ist gültig und geht unverändert zurück.
        var quoted = new UnityFake
        {
            Override = key => key == "loginSessionInfo" ? Session("mod_sec_emc=\"ZZZQA\"") : null,
        };
        await Collect(quoted);
        Assert.Contains("Cookie: mod_sec_emc=\"ZZZQA\"", quoted.Requests.ElementAt(2).Raw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Every_read_field_is_requested()
    {
        // Ein Fake, der „fields“ beachtet, muss dasselbe Ergebnis liefern wie einer, der alles schickt.
        var laxFake = new UnityFake();
        var strictFake = new UnityFake { StrictFields = true };
        var (lax, e1, _) = await Collect(laxFake);
        var (strict, e2, _) = await Collect(strictFake);
        Assert.Null(e1);
        Assert.Null(e2);
        // Der Port ist je Testserver verschieden.
        static string Without(CollectorOutput o)
        {
            var d = o.Data["storageapi"]!.DeepClone().AsObject();
            d.Remove("port");
            return d.ToJsonString();
        }
        Assert.Equal(Without(lax), Without(strict));
        // Gegenprobe: der strenge Fake lässt tatsächlich etwas weg (die Lockvögel), der andere nicht.
        Assert.Contains("ZZZQA-chap-geheim", string.Join("\n", laxFake.Responses), StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA-chap-geheim", string.Join("\n", strictFake.Responses), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_system_and_software_the_identity_fills_in_cleaned()
    {
        var fake = new UnityFake
        {
            Override = key => key switch
            {
                "system" or "installedSoftwareVersion" => UnityFake.Error(403, 131149830),
                "basicSystemInfo" => UnityFake.List("""{"id":"0","model":"Unity\u0007 380","name":"zzzqa-unity\u000101","softwareVersion":"5.3.0","apiVersion":"13.0"}"""),
                "hostLUN" => UnityFake.List("""{"id":"x","hlu":7,"host":{"id":"Host_1","name":"zzzqa-esx01"},"snap":{"id":"s","name":"zzzqa-snap"}}"""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        var s = output.Data["storageapi"]!["system"];
        // Steuerzeichen ersetzt Clean durch Leerzeichen (wie bei jedem Gerätetext).
        Assert.Equal(("Unity OE 5.3.0", "Unity  380", "zzzqa-unity 01"), (Str(s, "firmware"), Str(s, "model"), Str(s, "name")));
        Assert.Equal("zzzqa-snap (Snapshot)", Str(Assert.Single(output.Data["storageapi"]!["mappings"]!.AsArray()), "volume"));
    }

    [Fact]
    public void Session_headers_are_allowed_per_platform()
    {
        var settings = Settings(new MemoryAuditSink());
        using var unity = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Unity), target: "127.0.0.1");
        unity.SetStorageHeader("Cookie", "mod_sec_emc=ZZZQA");
        Assert.Throws<ReadOnlyViolationException>(() => unity.SetStorageHeader(SafeHttp.PowerStoreTokenHeader, "ZZZQA"));
        Assert.Throws<ReadOnlyViolationException>(() => unity.SetStorageHeader(SafeHttp.UnityCsrfHeader, "ZZZQA"));
        using var powerStore = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.PowerStore), target: "127.0.0.1");
        powerStore.SetStorageHeader(SafeHttp.PowerStoreTokenHeader, "ZZZQA");
        using var ontap = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Ontap), target: "127.0.0.1");
        Assert.Throws<ReadOnlyViolationException>(() => ontap.SetStorageHeader("Cookie", "x=ZZZQA"));
    }

    [Fact]
    public async Task A_renewed_cookie_is_used_for_the_next_requests()
    {
        const string renewed = "ZZZQAneu%2Bsitzung&1";
        var fake = new UnityFake();
        fake.Override = key =>
        {
            if (key != "storageProcessor") return null;
            fake.Expected = renewed;
            return TestHttpServer.Response(200, """{"links":[],"entries":[]}""", "Content-Type: application/json", $"Set-Cookie: mod_sec_emc={renewed}; path=/");
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        var requests = fake.Requests.ToList();
        var index = requests.FindIndex(r => r.Path == "/api/types/storageProcessor/instances");
        Assert.All(requests.Skip(index + 1), r => Assert.Contains("Cookie: mod_sec_emc=" + renewed, r.Raw, StringComparison.Ordinal));
        Assert.Equal("POST", requests[^1].Method);
        // Gegenprobe: Ein ungültiger neuer Wert wird nicht übernommen (die alte Sitzung gilt weiter).
        var odd = new UnityFake();
        odd.Override = key => key == "storageProcessor"
            ? TestHttpServer.Response(200, """{"links":[],"entries":[]}""", "Content-Type: application/json", "Set-Cookie: mod_sec_emc=ZZZQA neu; path=/")
            : null;
        var (output2, error2, _) = await Collect(odd);
        Assert.Null(error2);
        Assert.Equal(CollectStatus.Ok, output2.Status);
        Assert.All(odd.Requests.Skip(2), r => Assert.Contains("Cookie: mod_sec_emc=" + UnityFake.Cookie, r.Raw, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_session_ending_while_reading_stops_without_new_login_and_without_locking()
    {
        // Anfrage 1 Erkennung, 2 Anmeldung, 3–5 gelesen, ab 6 abgelehnt (Sitzung abgelaufen).
        var fake = new UnityFake { RejectFrom = 6 };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.Contains("HTTP 401 nach der Anmeldung", StringComparison.Ordinal));
        Assert.False(profile.IsDisabled);
        var requests = fake.Requests.ToList();
        Assert.Equal(7, requests.Count);
        Assert.Single(requests, r => r.Path == "/api/types/loginSessionInfo/instances");
        Assert.Equal("POST", requests[^1].Method);
        Assert.NotEmpty(output.Data["storageapi"]!["controllers"]!.AsArray());
    }

    [Theory]
    [InlineData(403, "LUNs: keine Leserechte (HTTP 403, Code 131149830")]
    [InlineData(422, "LUNs: Anfrage von dieser Unity-Version nicht angenommen (HTTP 422, Code 131149830")]
    [InlineData(400, "LUNs: Anfrage von dieser Unity-Version nicht angenommen (HTTP 400, Code 131149830")]
    [InlineData(404, "LUNs: in dieser Unity-Version nicht vorhanden (HTTP 404, Code 131149830)")]
    public async Task A_section_without_rights_or_fields_costs_only_that_section(int status, string warning)
    {
        var fake = new UnityFake { Override = key => key == "lun" ? UnityFake.Error(status, 131149830) : null };
        var (output, error, audit) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith(warning, StringComparison.Ordinal));
        Assert.Empty(output.Data["storageapi"]!["volumes"]!.AsArray());
        Assert.NotEmpty(output.Data["storageapi"]!["hosts"]!.AsArray());
        Assert.DoesNotContain("ZZZQA-echo-geheim", Everything(output, audit), StringComparison.Ordinal);
        // Gegenprobe: ohne Unity-Fehlerantwort ist es kein fehlender Abschnitt, sondern ein Fehler des Systems.
        var foreign = new UnityFake { Override = key => key == "lun" ? TestHttpServer.Response(status, "<html>x</html>") : null };
        var (output2, error2, _) = await Collect(foreign);
        Assert.Null(error2);
        Assert.Contains(output2.Errors.Concat(output2.Warnings), w => w.Contains("ohne Unity-Fehlerantwort", StringComparison.Ordinal));
    }

    [Fact]
    public async Task More_alerts_are_normal_but_more_luns_are_not()
    {
        var alerts = new UnityFake
        {
            Override = key => key == "alert" ? UnityFake.List("""{"id":"a","timestamp":"2026-11-30T10:00:00.000Z","severity":2,"state":1}""", next: true) : null,
        };
        var (output, error, _) = await Collect(alerts);
        Assert.Null(error);
        Assert.DoesNotContain(output.Warnings, w => w.Contains("mehr als", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal("Kritisch", Str(Assert.Single(output.Data["storageapi"]!["events"]!.AsArray()), "severity"));
        var luns = new UnityFake
        {
            Override = key => key == "lun" ? UnityFake.List("""{"id":"sv_9","name":"zzzqa-l9"}""", next: true) : null,
        };
        var (cut, error2, _) = await Collect(luns);
        Assert.Null(error2);
        Assert.Contains(cut.Warnings, w => w.StartsWith("LUNs: mehr als 2000 Einträge", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, cut.Status);
        Assert.Single(luns.Requests, r => r.Path == "/api/types/lun/instances");
        Assert.DoesNotContain(luns.Requests, r => r.Query.Contains("page=", StringComparison.Ordinal) && !r.Query.Contains("per_page=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_rejected_logout_is_not_an_error()
    {
        var fake = new UnityFake { Override = key => key == "logout" ? UnityFake.Error(401, 131149829) : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Warnings);
        Assert.False(profile.IsDisabled);
        Assert.Equal("POST", fake.Requests.Last().Method);
        Assert.StartsWith("HTTP/1.1 401", fake.Responses.Last(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Logout_follows_even_after_cancellation()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var fake = new UnityFake
        {
            Override = key =>
            {
                if (key == "dpe") cts.Cancel();
                return null;
            },
        };
        var (_, error, _) = await CollectUntil(fake, cts.Token);
        Assert.IsAssignableFrom<OperationCanceledException>(error);
        var requests = fake.Requests.ToList();
        Assert.Equal(("POST", StorageApiPolicy.UnityLogout), (requests[^1].Method, requests[^1].Path));
        Assert.True(requests.Count < StorageApiPolicy.UnityRequests.Count, $"{requests.Count} Anfragen");
    }

    [Fact]
    public async Task The_same_system_under_a_second_address_is_documented_once()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new UnityFake(), shared: shared);
        var (second, e2, _) = await Collect(new UnityFake(), shared: shared);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.NotNull(first.Data["storageapi"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        // Gegenprobe: eine andere Seriennummer ist ein anderes System (unter derselben Testadresse, also zählt die Nummer).
        var other = new UnityFake
        {
            Override = key => key == "system" ? UnityFake.List("""{"id":"0","name":"zzzqa-unity02","model":"Unity 480F","serialNumber":"CKMZZZQA0002"}""") : null,
        };
        var (third, e3, _) = await Collect(other, shared: shared);
        Assert.Null(e3);
        Assert.NotEqual(CollectStatus.Covered, third.Status);
    }

    [Fact]
    public async Task Without_system_the_dpe_serial_recognises_the_same_system()
    {
        static UnityFake NoSystem(string dpe) => new()
        {
            Override = key => key switch
            {
                "system" => UnityFake.Error(403, 131149830),
                "dpe" => UnityFake.List($$"""{"id":"dpe","name":"DPE","emcSerialNumber":"{{dpe}}"}"""),
                _ => null,
            },
        };
        var shared = new RunShared();
        var (first, e1, _) = await Collect(NoSystem("ZZZQADPE1"), shared: shared);
        var (second, e2, _) = await Collect(NoSystem("ZZZQADPE1"), shared: shared);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.NotNull(first.Data["storageapi"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        // Gegenprobe: ein anderes DPE ist ein anderes System (unter derselben Testadresse, also zählt die Nummer).
        var (third, e3, _) = await Collect(NoSystem("ZZZQADPE2"), shared: shared);
        Assert.Null(e3);
        Assert.NotEqual(CollectStatus.Covered, third.Status);
    }

    [Fact]
    public async Task After_a_stopped_read_a_second_address_is_still_read()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new UnityFake { RejectFrom = 6 }, shared: shared);
        Assert.Null(e1);
        Assert.Equal(CollectStatus.Partial, first.Status);
        var (second, e2, _) = await Collect(new UnityFake(), shared: shared);
        Assert.Null(e2);
        Assert.Equal(CollectStatus.Ok, second.Status);
    }

    [Theory]
    [InlineData("""{"error":{"errorCode":131149829,"httpStatusCode":404}}""", 131149829L)]
    [InlineData("""{"error":{"errorCode":"131149829"}}""", null)]
    [InlineData("""{"error":{"errorCode":-1}}""", null)]
    [InlineData("""{"error":{"errorCode":1.5}}""", null)]
    [InlineData("""{"messages":[{"code":"0xE01"}]}""", null)]
    [InlineData("<html>131149829</html>", null)]
    public void Only_numeric_error_codes_of_unity_count(string body, long? code) => Assert.Equal(code, StorageApiPolicy.UnityErrorCode(body));

    // ---------- Planung und Dokument ----------

    [Fact]
    public void Only_listed_systems_and_storage_profiles_are_planned()
    {
        var collector = new StorageApiCollector();
        var listed = Listed(443);
        Assert.Equal(TargetKind.Storage, listed.Kind);
        Assert.True(collector.AppliesTo(listed));
        Assert.True(CollectorCatalog.Fits(collector, Profile(), listed));
        Assert.Equal((StorageApiPlatforms.Unity, 443), (StorageApiPlatforms.Listed(listed)!.Value.Platform.Id, StorageApiPlatforms.Listed(listed)!.Value.Port));
        Assert.Equal("storage-device", DeviceList.CliOption("dell-unity")?.Option);
        Assert.Contains("dell-unity", DeviceList.Ids);
        Assert.False(collector.AppliesTo(new Target { Address = "192.0.2.100", Kind = TargetKind.Storage, OpenPorts = new SortedSet<int> { 443 } }));
    }

    [Fact]
    public async Task Document_shows_the_system_with_unity_terms()
    {
        var (output, error, _) = await Collect(new UnityFake());
        Assert.Null(error);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Speichersysteme (API)");
        var text = string.Join("\n", UniFiTests.Texts([chapter]));
        Assert.Contains("zzzqa-unity01 | Dell Unity | Unity 480F | " + UnityFake.Serial + " | Unity OE 5.4.0.0.5.094 | Probleme gemeldet", text, StringComparison.Ordinal);
        var titles = chapter.Subsections.Single().Subsections.Select(s => s.Title).ToList();
        foreach (var title in new[] { "Storage-Prozessoren", "Gehäuse", "Hardware", "Laufwerke", "Pools", "LUNs", "Hosts", "Zuordnungen (LUN-Zugriff)",
                     "NAS-Server", "Dateisysteme", "SMB-Freigaben", "NFS-Exporte", "Replikation", "Netzwerkadressen", "Ports", "Konten", "Lizenzen",
                     "Alarme (aktiv, Fehler und schlimmer)" })
            Assert.Contains(title, titles);
        // Gegenprobe: keine Begriffe von ONTAP oder PowerStore.
        Assert.DoesNotContain("Aggregates", titles);
        Assert.DoesNotContain("Appliances", titles);
        Assert.DoesNotContain("Schutzrichtlinien", titles);
        Assert.Contains("Vom System gemeldet: 1 Storage-Prozessor(en) nicht in Ordnung", text, StringComparison.Ordinal);
    }
}
