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
/// Synology DSM über die Web API gegen ein nachgebautes NAS: Wächter (API, Methode und Parameter je Aufruf, Anmelden nur per POST mit
/// festem Inhalt, Sitzung nur in der Adresse und nur über HTTPS), Erkennung vor dem Kennwort, Versionen innerhalb der Spanne des
/// Systems, Abbildung ins Modell, keine Geheimnisse in Daten, Hinweisen, Dokument und Audit, Ablehnung (Code 400 sperrt nach einem
/// Versuch), zweiter Faktor, fehlende Rechte, beendete Sitzung, Abmelden, Dubletten. Nicht lokal testbar: ein echtes NAS (Felder der
/// undokumentierten SYNO.Core-APIs, Rechte einer delegierten Rolle, Verhalten bei 2FA, Auto Block, DSM 6.2).
/// </summary>
public sealed class SynologyTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Profile(string password = SynologyFake.Password, string user = SynologyFake.User) => new()
    {
        Name = "ZZZ QA Synology", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.Storage,
        Secret = CredentialProfile.ToSecure(password),
    };

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(SynologyFake fake, CredentialProfile? profile = null,
        Action? loginAccepted = null, RunShared? shared = null, string address = "127.0.0.1")
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry(address, $"{StorageApiPlatforms.SynologyDsm}:{server.Port}")]).Single();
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

    private static List<string> Problems(CollectorOutput output) => output.Data["storageapi"]!["problems"]!.AsArray().Select(p => p!.ToString()).ToList();

    // ---------- Wächter ----------

    private const string Sid = SynologyFake.Sid;

    private static string? Check(HttpMethod method, string pathAndQuery, HttpContent? content = null, bool authorization = false, string scheme = "https")
    {
        using var request = new HttpRequestMessage(method, new Uri(new UriBuilder(scheme, "192.0.2.70", 5001).Uri, pathAndQuery)) { Content = content };
        if (authorization) request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", "WlpaUUE6eA==");
        return StorageApiPolicy.Check(StorageApiKind.Synology, request);
    }

    public static TheoryData<string> Calls => [.. StorageApiPolicy.SynologyCalls.Select(c => c.Api)];

    [Theory]
    [MemberData(nameof(Calls))]
    public void Calls_on_the_list_pass_with_any_version_and_own_session(string api)
    {
        var call = StorageApiPolicy.SynologyCalls.Single(c => c.Api == api);
        foreach (var version in new[] { 1, 2, 7, 12 })
        {
            var request = call.PathAndQuery(version, Sid);
            // Die Adresse geht unverändert hinaus (keine zweite Lesart nach dem Kodieren).
            Assert.Equal(request, new Uri(new UriBuilder(Uri.UriSchemeHttps, "192.0.2.70", 5001).Uri, request).PathAndQuery);
            Assert.Null(Check(HttpMethod.Get, request));
        }
        // Gegenproben: andere Methode, ohne oder mit doppelter Sitzung, mit Inhalt, als POST, mit Basic, unverschlüsselt.
        var ok = call.PathAndQuery(1, Sid);
        Assert.NotNull(Check(HttpMethod.Get, ok.Replace("&method=" + call.Method, "&method=set", StringComparison.Ordinal)));
        Assert.NotNull(Check(HttpMethod.Get, ok[..ok.IndexOf("&_sid=", StringComparison.Ordinal)]));
        Assert.NotNull(Check(HttpMethod.Get, ok + "&_sid=" + Sid));
        Assert.NotNull(Check(HttpMethod.Get, ok, content: new StringContent("x")));
        Assert.NotNull(Check(HttpMethod.Post, ok));
        Assert.NotNull(Check(HttpMethod.Get, ok, authorization: true));
        Assert.NotNull(Check(HttpMethod.Get, ok, scheme: "http"));
    }

    [Theory]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.Share&version=1&method=set&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.Share&version=1&method=list&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.Share.KeyManager.AutoKey&version=1&method=list&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.Certificate&version=1&method=export&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Backup.Task&version=1&method=get&task_id=1&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Backup.Task&version=1&method=list&_sid=" + Sid + "&x=1")]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.System&version=1&method=reboot&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.System&version=1&method=info&type=network&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.TrustDevice&version=1&method=get&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.Upgrade.Server&version=1&method=check&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Entry.Request&version=1&method=request&compound=%5B%5D&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.System&version=0&method=info&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.System&version=100&method=info&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?version=1&api=SYNO.Core.System&method=info&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.System&version=1&method=info&_sid=a%2Fb")]
    [InlineData("/webapi/entry.cgi?api=SYNO.API.Auth&version=6&method=login&account=x&passwd=y")]
    [InlineData("/webapi/entry.cgi?api=SYNO.API.Info&version=1&method=query&query=all&_sid=" + Sid)]
    [InlineData("/webapi/ENTRY.cgi?api=SYNO.Core.System&version=1&method=info&_sid=" + Sid)]
    [InlineData("/webapi/auth.cgi?api=SYNO.API.Auth&version=6&method=logout&_sid=" + Sid)]
    [InlineData("/webapi/entry.cgi/../query.cgi?api=SYNO.API.Info&version=1&method=query&query=all")]
    [InlineData("/webapi/entry.cgi?api=SYNO.Core.System&version=1&method=info&_sid=" + Sid + "#x")]
    public void Everything_else_is_rejected(string request) => Assert.NotNull(Check(HttpMethod.Get, request));

    [Fact]
    public void Login_only_by_post_with_the_fixed_content()
    {
        var profile = Profile();
        foreach (var version in new[] { 3, 6, 7 })
        {
            Assert.Null(Check(HttpMethod.Post, StorageApiPolicy.SynologyLoginPath(version), new SynologyLoginContent(profile)));
            // Gegenproben: gleichlautender Inhalt anderer Herkunft, ohne Inhalt, als GET, mit Sitzung, mit Basic.
            Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.SynologyLoginPath(version),
                new FormUrlEncodedContent([new("account", SynologyFake.User), new("passwd", SynologyFake.Password), new("format", "sid")])));
            Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.SynologyLoginPath(version)));
            Assert.NotNull(Check(HttpMethod.Get, StorageApiPolicy.SynologyLoginPath(version)));
            Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.SynologyLoginPath(version) + "&_sid=" + Sid, new SynologyLoginContent(profile)));
            Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.SynologyLoginPath(version), new SynologyLoginContent(profile), authorization: true));
        }
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.SynologyLoginPath(2), new SynologyLoginContent(profile)));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.SynologyLoginPath(8), new SynologyLoginContent(profile)));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.SynologyShares.PathAndQuery(1, Sid), new SynologyLoginContent(profile)));
        // Erkennung nur ohne Sitzung; DELETE und PUT nie.
        Assert.Null(Check(HttpMethod.Get, StorageApiPolicy.SynologyInfo));
        Assert.False(StorageApiPolicy.MethodAllowed(StorageApiKind.Synology, HttpMethod.Delete));
        Assert.False(StorageApiPolicy.MethodAllowed(StorageApiKind.Synology, HttpMethod.Put));
        Assert.True(StorageApiPolicy.MethodAllowed(StorageApiKind.Synology, HttpMethod.Post));
    }

    [Fact]
    public void Api_only_accepts_proper_credentials()
    {
        var settings = Settings(new MemoryAuditSink());
        Assert.Throws<ArgumentException>(() => new SafeSynologyApi(settings, Profile(user: "zzzqa:ro"), "127.0.0.1", 5001));
        Assert.Throws<ArgumentException>(() => new SafeSynologyApi(settings, Profile(password: "Kennwört"), "127.0.0.1", 5001));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeSynologyApi(settings.ForDiscovery(TimeSpan.FromSeconds(3)), Profile(), "127.0.0.1", 5001));
        using var api = new SafeSynologyApi(settings, Profile(), "127.0.0.1", 5001);
        Assert.Throws<InvalidOperationException>(() => api.LoginAsync(Ct).GetAwaiter().GetResult());
        Assert.Throws<InvalidOperationException>(() => api.GetAsync(StorageApiPolicy.SynologyShares, Ct).GetAwaiter().GetResult());
        Assert.Throws<ArgumentException>(() => api.GetAsync(new SynologyCall("SYNO.Core.Share", "list", "", 1), Ct).GetAwaiter().GetResult());
    }

    // ---------- Lesen ----------

    [Fact]
    public async Task Reads_a_nas_into_the_storage_model()
    {
        var fake = new SynologyFake();
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal(1, accepted);
        var d = output.Data["storageapi"]!;
        var s = d["system"];
        Assert.Equal(("synology-dsm", "Synology", "DSM"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family")));
        Assert.Equal(("zzzqa-nas", "DS920+", SynologyFake.Serial, "DSM 7.2.2-72806 Update 3", "4096 MB", "10 Tage"),
            (Str(s, "name"), Str(s, "model"), Str(s, "serial"), Str(s, "firmware"), Str(s, "memory"), Str(s, "uptime")));
        Assert.Equal(("(GMT+01:00) Amsterdam, Berlin", "192.0.2.123", "192.0.2.53, 192.0.2.54", "192.0.2.1", "ZZZQA"),
            (Str(s, "timezone"), Str(s, "ntpServers"), Str(s, "dnsServers"), Str(s, "gateway"), Str(s, "workgroup")));
        Assert.Equal(("SMB an, NFS aus, SSH an (Port 22), Telnet aus", "an, Profil zzzqa-profil password=<geschwärzt>", "für Administratoren", "an, 10 Versuche in 5 Minuten", "Risiko"),
            (Str(s, "services"), Str(s, "firewall"), Str(s, "twoFactor"), Str(s, "autoBlock"), Str(s, "securityAdvisor")));
        // Nie „OK“: Lüfter, Netzteile und Temperaturen liest ITDoku hier nicht.
        Assert.Equal("Probleme gemeldet", Str(s, "health"));

        var pool = Named(d, "pools", "name", "reuse_1");
        Assert.Equal(("SHR", "7,3 TB", "6,4 TB", "88 %", "Laufwerk 1, Laufwerk 2", "beeinträchtigt"), (Str(pool, "raid"), Str(pool, "size"), Str(pool, "used"),
            Str(pool, "usedPercent"), Str(pool, "disks"), Str(pool, "status")));
        var vol = Named(d, "volumes", "path", "/volume1");
        Assert.Equal(("reuse_1", "btrfs", "7 TB", "1 TB", "14 %", "normal"), (Str(vol, "pool"), Str(vol, "type"), Str(vol, "size"), Str(vol, "used"),
            Str(vol, "usedPercent"), Str(vol, "status")));
        var disk = Named(d, "disks", "location", "Laufwerk 2");
        Assert.Equal(("SATA", "7,3 TB", "ZZZQA HDD8000", "ZZZQADSK2", "ZZ01", "41 °C", "ausgefallen, S.M.A.R.T. Ausfall droht"), (Str(disk, "type"),
            Str(disk, "size"), Str(disk, "model"), Str(disk, "serial"), Str(disk, "firmware"), Str(disk, "temperature"), Str(disk, "status")));

        var share = Named(d, "shares", "name", "zzzqa-daten");
        Assert.Equal(("/volume1", "nein", "nein", "ja", "ja"), (Str(share, "path"), Str(share, "hidden"), Str(share, "encryption"), Str(share, "recycleBin"),
            Str(share, "snapshots")));
        Assert.Null(Str(share, "quota"));
        var vault = Named(d, "shares", "name", "zzzqa-tresor");
        Assert.Equal(("ja", "ja", "100 GB"), (Str(vault, "hidden"), Str(vault, "encryption"), Str(vault, "quota")));
        Assert.Equal(("deaktiviert", "aktiv"), (Str(Named(d, "accounts", "name", "admin"), "state"), Str(Named(d, "accounts", "name", "zzzqa-itdoku"), "state")));
        Assert.Equal("Team", Str(Named(d, "groups", "name", "zzzqa-team"), "comment"));
        Assert.Equal("4.1.0-3718", Str(Named(d, "packages", "name", "Hyper Backup"), "version"));
        Assert.Equal(("lan", "192.0.2.70, 2001:db8::70", "00:11:32:00:00:01"), (Str(Named(d, "interfaces", "name", "eth0"), "type"),
            Str(Named(d, "interfaces", "name", "eth0"), "ip"), Str(Named(d, "interfaces", "name", "eth0"), "mac")));
        Assert.Equal(("data", "cloud_image", "backupable"), (Str(Named(d, "backups", "name", "zzzqa-cloud pw <geschwärzt>"), "type"),
            Str(Named(d, "backups", "name", "zzzqa-cloud pw <geschwärzt>"), "target"), Str(Named(d, "backups", "name", "zzzqa-cloud pw <geschwärzt>"), "status")));

        Assert.Equal(new[]
        {
            "Laufwerk 2: ausgefallen", "Laufwerk 2: S.M.A.R.T. Ausfall droht",
            "Laufwerk 2: Schwelle für defekte Sektoren überschritten", "Speicherpool reuse_1: beeinträchtigt", "Sicherheitsberater: Risiko",
        }, Problems(output));

        // Keine Geheimnisse, auch nicht Kennwort, Sitzung oder Schwärzungsrest; die Lockvögel kamen aber an.
        var all = Everything(output, audit);
        foreach (var secret in SynologyFake.Secrets.Append(SynologyFake.Password).Append(SynologyFake.Sid))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        var responses = string.Join("\n", fake.Responses);
        Assert.All(SynologyFake.Secrets.Where(x => x != "ZZZQA-echo-geheim"), x => Assert.Contains(x, responses, StringComparison.Ordinal));

        // Ablauf: Erkennung ohne Sitzung, Anmeldung per POST (Kennwort nur im Inhalt), jeder Aufruf genau einmal, zuletzt Abmelden.
        var requests = fake.Requests.ToList();
        Assert.Equal(("GET", "SYNO.API.Info"), (requests[0].Method, requests[0].Api));
        Assert.DoesNotContain("_sid", requests[0].Query, StringComparison.Ordinal);
        Assert.Equal(("POST", "SYNO.API.Auth", "api=SYNO.API.Auth&version=6&method=login"), (requests[1].Method, requests[1].Api, requests[1].Query));
        Assert.DoesNotContain(requests, r => r.Query.Contains("passwd", StringComparison.Ordinal) || r.Raw.Contains("Authorization", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain("enable_device_token", requests[1].Body, StringComparison.Ordinal);
        Assert.Equal(StorageApiPolicy.SynologyCalls.Select(c => c.Api).Order(StringComparer.Ordinal),
            requests.Skip(2).SkipLast(1).Select(r => r.Api).Order(StringComparer.Ordinal));
        Assert.All(requests.Skip(2), r => Assert.EndsWith("&_sid=" + Sid, r.Query, StringComparison.Ordinal));
        Assert.Equal(("GET", "SYNO.API.Auth"), (requests[^1].Method, requests[^1].Api));
        Assert.Contains("method=logout", requests[^1].Query, StringComparison.Ordinal);
        // Versionen: bevorzugt, aber innerhalb der Spanne des Systems (SMB gibt es hier nur in Version 3).
        Assert.Contains("version=3&", requests.Single(r => r.Api == "SYNO.Core.FileServ.SMB").Query, StringComparison.Ordinal);
        Assert.Contains("version=2&", requests.Single(r => r.Api == "SYNO.DSM.Info").Query, StringComparison.Ordinal);
        Assert.Contains("version=1&", requests.Single(r => r.Api == "SYNO.Core.System").Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_reported_problems_there_is_still_no_ok()
    {
        var fake = new SynologyFake
        {
            Override = api => api switch
            {
                "SYNO.Storage.CGI.Storage" => SynologyFake.Ok("""{"disks":[],"storagePools":[],"volumes":[]}"""),
                "SYNO.Core.SecurityScan.Status" => SynologyFake.Ok("""{"sysStatus":"safe"}"""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Empty(Problems(output));
        Assert.Null(Str(output.Data["storageapi"]!["system"], "health"));
        Assert.Equal("sicher", Str(output.Data["storageapi"]!["system"], "securityAdvisor"));
    }

    [Theory]
    [InlineData(404, "<html>nicht hier</html>")]
    [InlineData(200, "<html>Anmeldung</html>")]
    [InlineData(200, """{"success":false,"error":{"code":102}}""")]
    [InlineData(200, """{"success":true,"data":{"SYNO.DSM.Info":{"maxVersion":2,"minVersion":1,"path":"entry.cgi"}}}""")]
    [InlineData(200, """{"success":true,"data":{"SYNO.API.Auth":{"maxVersion":6,"minVersion":1,"path":"auth.cgi"}}}""")]
    [InlineData(200, """{"success":true,"data":{"SYNO.API.Auth":{"maxVersion":2,"minVersion":1,"path":"entry.cgi"}}}""")]
    [InlineData(200, """{"success":"true","data":{"SYNO.API.Auth":{"maxVersion":7,"minVersion":1,"path":"entry.cgi"}}}""")]
    [InlineData(401, "")]
    public async Task A_foreign_service_gets_no_password(int status, string body)
    {
        var fake = new SynologyFake { Override = key => key == "info" ? SynologyFake.Json(body, status) : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        var request = Assert.Single(fake.Requests);
        Assert.DoesNotContain(SynologyFake.Password, request.Raw, StringComparison.Ordinal);
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task A_rejected_password_locks_the_profile_after_one_attempt()
    {
        var fake = new SynologyFake();
        var profile = Profile(password: "ZZZQA-falsch");
        var logins = 0;
        var (output, error, audit) = await Collect(fake, profile, loginAccepted: () => logins++);
        Assert.False(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.True(profile.IsDisabled);
        Assert.Equal(0, logins);
        // Erkennung und genau ein Versuch (Auto Block sperrt nach mehreren Fehlversuchen die Adresse); kein Abmelden ohne Sitzung.
        Assert.Equal(2, fake.Requests.Count);
        Assert.Null(output.Data["storageapi"]);
        Assert.DoesNotContain("ZZZQA-falsch", Everything(output, audit, error), StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA-echo-geheim", Everything(output, audit, error), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(401, true, "Zugriff per HTTP verweigert")]
    [InlineData(402, true, "Zugriff per HTTP verweigert")]
    [InlineData(408, true, "Zugriff per HTTP verweigert")]
    [InlineData(409, true, "Zugriff per HTTP verweigert")]
    [InlineData(410, true, "Zugriff per HTTP verweigert")]
    [InlineData(403, false, "zweiten Faktor")]
    [InlineData(404, false, "zweiten Faktor")]
    [InlineData(405, false, "Code 405")]
    [InlineData(406, false, "zweiten Faktor")]
    [InlineData(407, false, "Auto Block")]
    [InlineData(999, false, "Code 999")]
    public async Task Other_login_answers_do_not_lock_the_profile(int code, bool denied, string message)
    {
        var fake = new SynologyFake { Override = key => key == "login" ? SynologyFake.Error(code) : null };
        var profile = Profile();
        var (_, error, _) = await Collect(fake, profile);
        Assert.NotNull(error);
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
        if (denied) Assert.True(Assert.IsType<AuthenticationFailedException>(error).AccessDenied);
        else Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Equal(2, fake.Requests.Count);
        Assert.DoesNotContain("ZZZQA-echo-geheim", error.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"success":true,"data":{}}""")]
    [InlineData("""{"success":true,"data":{"sid":"a/b"}}""")]
    [InlineData("""{"success":true}""")]
    public async Task A_login_without_a_proper_session_stops(string body)
    {
        var fake = new SynologyFake { Override = key => key == "login" ? SynologyFake.Json(body) : null };
        var (_, error, _) = await Collect(fake);
        Assert.IsType<IOException>(error);
        Assert.Equal(2, fake.Requests.Count);
    }

    [Theory]
    [InlineData(105, "Benutzer: keine Rechte (Code 105; Konto in der Gruppe administrators?)")]
    [InlineData(102, "Benutzer: in dieser DSM-Version nicht vorhanden (Code 102)")]
    [InlineData(103, "Benutzer: in dieser DSM-Version nicht vorhanden (Code 103)")]
    [InlineData(104, "Benutzer: in dieser DSM-Version nicht vorhanden (Code 104)")]
    [InlineData(117, "Benutzer: vom System nicht beantwortet (Code 117)")]
    public async Task A_missing_section_costs_only_that_section(int code, string warning)
    {
        var fake = new SynologyFake { Override = api => api == "SYNO.Core.User" ? SynologyFake.Error(code) : null };
        var (output, error, audit) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Equal(warning, Assert.Single(output.Warnings));
        Assert.Empty(output.Data["storageapi"]!["accounts"]!.AsArray());
        // Gegenprobe: Die übrigen Abschnitte sind da.
        Assert.NotEmpty(output.Data["storageapi"]!["shares"]!.AsArray());
        Assert.DoesNotContain("ZZZQA-echo-geheim", Everything(output, audit), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_api_the_system_does_not_list_is_not_asked()
    {
        var info = SynologyFake.Info.Replace("""
            "SYNO.Backup.Task":{"maxVersion":1,"minVersion":1,"path":"entry.cgi"},
            """, "", StringComparison.Ordinal);
        Assert.NotEqual(SynologyFake.Info, info);
        var fake = new SynologyFake { Override = key => key == "info" ? SynologyFake.Ok(info) : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.DoesNotContain(fake.Requests, r => r.Api == "SYNO.Backup.Task");
        Assert.Contains("Hyper Backup: in dieser DSM-Version nicht vorhanden (nicht in SYNO.API.Info)", output.Warnings);
        Assert.Equal(CollectStatus.Partial, output.Status);
    }

    [Theory]
    [InlineData(119)]
    [InlineData(106)]
    [InlineData(107)]
    [InlineData(150)]
    public async Task An_ended_session_stops_reading(int code)
    {
        var fake = new SynologyFake { Override = api => api == "SYNO.Core.Share" ? SynologyFake.Error(code) : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Errors.Concat(output.Warnings), w => w.Contains($"Sitzung beendet (Code {code})", StringComparison.Ordinal));
        // Nach dem Aufruf mit Fehler kein weiterer Leseaufruf, nur noch das Abmelden.
        var requests = fake.Requests.ToList();
        var index = requests.FindIndex(r => r.Api == "SYNO.Core.Share");
        var rest = Assert.Single(requests.Skip(index + 1));
        Assert.Equal(("SYNO.API.Auth", "logout"), (rest.Api, Method(rest.Query)));
        Assert.NotNull(output.Data["storageapi"]);
        Assert.NotEmpty(output.Data["storageapi"]!["disks"]!.AsArray());
    }

    private static string? Method(string query) =>
        query.Split('&').Select(p => p.Split('=', 2)).FirstOrDefault(p => p[0] == "method") is [_, var m] ? m : null;

    [Fact]
    public async Task A_failure_while_reading_still_logs_out()
    {
        // Ein Abbruch mitten im Lesen (Antwort nicht wie DSM): die Sitzung wird trotzdem beendet, als letzte Anfrage.
        var fake = new SynologyFake { Override = api => api == "SYNO.Core.Share" ? SynologyFake.Json("<html>Fehler</html>", 500) : null };
        var (output, error, _) = await Collect(fake);
        Assert.True(error is not null || output.Status == CollectStatus.Partial, $"{error} {output.Status}");
        var requests = fake.Requests.ToList();
        Assert.Contains(requests, r => r.Api == "SYNO.Core.Share");
        Assert.Equal(("SYNO.API.Auth", "logout"), (requests[^1].Api, Method(requests[^1].Query)));
        // Gegenprobe: abgemeldet wird genau einmal, und erst nach dem Fehler.
        Assert.Single(requests, r => Method(r.Query) == "logout");
    }

    [Theory]
    [InlineData("""{"success":true,"data":{"users":[{"name":"a"}],"total":1500}}""", true)]
    [InlineData("""{"success":true,"data":{"users":[{"name":"a"}],"total":2}}""", true)]
    [InlineData("""{"success":true,"data":{"users":[{"name":"a"}],"total":1}}""", false)]
    public async Task More_users_than_delivered_are_reported(string body, bool truncated)
    {
        var fake = new SynologyFake { Override = api => api == "SYNO.Core.User" ? SynologyFake.Json(body) : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(truncated, output.Warnings.Contains("Benutzer: weniger Einträge geliefert als gemeldet; nur die gelieferten übernommen"));
        Assert.Equal(truncated ? CollectStatus.Partial : CollectStatus.Ok, output.Status);
    }

    [Fact]
    public async Task Two_addresses_of_one_nas_document_it_once()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new SynologyFake(), shared: shared);
        var (second, e2, _) = await Collect(new SynologyFake(), shared: shared);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.NotNull(first.Data["storageapi"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        // Gegenprobe: eine andere Seriennummer ist ein anderes NAS.
        var (third, e3, _) = await Collect(new SynologyFake { SystemSerial = "ZZZQA0921" }, shared: shared);
        Assert.Null(e3);
        Assert.NotEqual(CollectStatus.Covered, third.Status);
    }

    [Fact]
    public async Task Detection_login_and_reading_go_to_the_same_address()
    {
        // Ein Name wird einmal aufgelöst; alle Verbindungen gehen an diese Adresse (Host-Kopf zeigt sie).
        var fake = new SynologyFake();
        var (output, error, _) = await Collect(fake, address: "localhost");
        Assert.Null(error);
        Assert.NotNull(output.Data["storageapi"]);
        Assert.Contains(fake.Requests, r => r.Method == "POST");
        Assert.All(fake.Requests, r => Assert.Contains("Host: 127.0.0.1:", r.Raw, StringComparison.OrdinalIgnoreCase));
        // Gegenprobe: Der Name selbst taucht in keiner Anfrage auf.
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains("localhost", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Sizes_as_text_are_read_only_when_purely_digits()
    {
        using var doc = System.Text.Json.JsonDocument.Parse("""{"a":"8001563222016","b":"12a","c":-5,"d":42}""");
        Assert.Equal(8001563222016L, SynologyReader.Bytes(doc.RootElement, "a"));
        Assert.Null(SynologyReader.Bytes(doc.RootElement, "b"));
        Assert.Equal(42L, SynologyReader.Bytes(doc.RootElement, "d"));
        Assert.Null(SynologyReader.Bytes(doc.RootElement, "c"));
    }

    // ---------- Planung und Dokument ----------

    [Fact]
    public void Platform_is_listed_with_port_5001()
    {
        var collector = new StorageApiCollector();
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.70", StorageApiPlatforms.SynologyDsm)]).Single();
        Assert.True(collector.AppliesTo(target));
        Assert.Equal((StorageApiPlatforms.SynologyDsm, 5001, StorageApiKind.Synology), (StorageApiPlatforms.Listed(target)!.Value.Platform.Id,
            StorageApiPlatforms.Listed(target)!.Value.Port, StorageApiPlatforms.Listed(target)!.Value.Platform.Api));
        Assert.Contains(StorageApiPlatforms.SynologyDsm, DeviceList.Ids);
        // Gegenprobe: nicht eingetragen heißt nicht gelesen, auch wenn 5001 offen ist.
        Assert.False(collector.AppliesTo(new Target { Address = "192.0.2.70", Kind = TargetKind.Storage, OpenPorts = new SortedSet<int> { 5001 } }));
        // Lüfter, Netzteile und Temperaturen kommen weiter über SNMP: derselbe Eintrag bleibt ein SNMP-Ziel.
        Assert.True(new ItDoku.Collectors.Snmp.SnmpCollector().AppliesTo(target));
    }

    [Fact]
    public async Task Http_401_after_login_stops_reading_without_locking()
    {
        // 401 nach angenommener Anmeldung: Sitzung weg, kein neuer Versuch, Teilergebnis, Profil frei; abgemeldet wird trotzdem.
        var fake = new SynologyFake { Override = api => api == "SYNO.Core.Share" ? SynologyFake.Json("{}", 401) : null };
        var logins = 0;
        var (output, error, _) = await Collect(fake, loginAccepted: () => logins++);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Errors.Concat(output.Warnings), w => w.Contains("HTTP 401 nach der Anmeldung", StringComparison.Ordinal));
        var requests = fake.Requests.ToList();
        var index = requests.FindIndex(r => r.Api == "SYNO.Core.Share");
        var rest = Assert.Single(requests.Skip(index + 1));
        Assert.Equal(("SYNO.API.Auth", "logout"), (rest.Api, Method(rest.Query)));
        Assert.Single(requests, r => Method(r.Query) == "login");
        Assert.Equal(1, logins);
    }

    [Fact]
    public async Task Document_shows_the_nas_with_dsm_terms()
    {
        var (output, error, _) = await Collect(new SynologyFake());
        Assert.Null(error);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Speichersysteme (API)");
        var text = string.Join("\n", UniFiTests.Texts([chapter]));
        var titles = chapter.Subsections.Single().Subsections.Select(s => s.Title).ToList();
        foreach (var title in new[] { "Speicherpools", "Volumes", "Laufwerke", "Freigegebene Ordner", "Lokale Benutzer", "Lokale Gruppen",
                     "Netzwerkschnittstellen", "Pakete", "Hyper-Backup-Aufträge" })
            Assert.Contains(title, titles);
        Assert.DoesNotContain("Aggregates", titles);
        Assert.Contains("Vom System gemeldet: Laufwerk 2: ausgefallen", text, StringComparison.Ordinal);
        Assert.Contains("Lüfter, Netzteile und Temperaturen liest ITDoku über SNMP", text, StringComparison.Ordinal);
        Assert.Contains("SMB an, NFS aus, SSH an (Port 22), Telnet aus", text, StringComparison.Ordinal);
        Assert.Contains("unbekannt_neu", SynologyReader.Translate("unbekannt_neu"));
        // Gegenprobe: Der SNMP-Hinweis steht nur bei Synology.
        var (santricity, error2) = await OtherSystem();
        Assert.Null(error2);
        Assert.DoesNotContain("liest ITDoku über SNMP", string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [santricity], DateTimeOffset.Now).Sections)),
            StringComparison.Ordinal);
    }

    private static async Task<(CollectorOutput Output, Exception? Error)> OtherSystem()
    {
        var fake = new SantricityFake();
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"{StorageApiPlatforms.LenovoDe}:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var profile = new CredentialProfile
        {
            Name = "ZZZ QA SANtricity", Kind = CredentialKind.UserPassword, UserName = SantricityFake.User, Purpose = CredentialPurpose.Storage,
            Secret = CredentialProfile.ToSecure(SantricityFake.Password),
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
