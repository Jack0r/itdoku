using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Wlan;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// HPE Aruba über die REST-API (AOS 8 und Instant) gegen nachgebaute Controller: Wächter (nur Anmelden, Abmelden und Show-Befehle
/// der Freigabeliste), Abbildung ins gemeinsame WLAN-Modell, keine Geheimnisse in Daten, Hinweisen, Dokument und Audit, Erkennung
/// von Instant ohne Zugangsdaten, Sitzungsablauf. Nicht lokal testbar: echte Geräte (Titel und Spalten der Tabellen von AOS 8,
/// Spaltenausrichtung der Textausgabe von Instant, Antworten bei fehlenden Rechten).
/// </summary>
public sealed class ArubaTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal static CredentialProfile Profile(string user, string password) => new()
    {
        Name = "ZZZ QA Aruba", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.Wlan, Secret = CredentialProfile.ToSecure(password),
    };

    private static CredentialProfile Os8Profile(string password = ArubaOs8Fake.Password) => Profile(ArubaOs8Fake.User, password);

    private static CredentialProfile InstantProfile(string password = ArubaInstantFake.Password) => Profile(ArubaInstantFake.User, password);

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(Func<string, string> respond, string platform, CredentialProfile profile)
    {
        await using var server = TestHttpServer.ForRequests(respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"{platform}:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "wlan", Target = target.Address, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        var audit = new MemoryAuditSink();
        var ctx = new CollectContext(target, profile, Settings(audit), output, _ => { }, Ct);
        try
        {
            await new WlanCollector().CollectAsync(ctx, Ct);
            return (output, null, audit);
        }
        catch (Exception ex)
        {
            return (output, ex, audit);
        }
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string name) => d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, "name") == name);

    private static string J(JsonNode? node) => node is null ? "" : string.Join(",", node.AsArray().Select(x => x!.ToString()));

    private static string Everything(CollectorOutput output, MemoryAuditSink audit, Exception? error = null) => new StringBuilder()
        .Append(output.Data.ToJsonString())
        .AppendJoin("\n", output.Warnings).AppendJoin("\n", output.Errors)
        .AppendJoin("\n", audit.Entries.Select(e => $"{e.Target} {e.Operation} {e.Outcome} {e.Detail}"))
        .Append(string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections)))
        .Append(error?.ToString())
        .ToString();

    // ---------- Wächter AOS 8 ----------

    private static async Task<string?> CheckOs8(HttpMethod method, string pathAndQuery, string? form = null)
    {
        using var request = new HttpRequestMessage(method, "https://192.0.2.2:4343" + pathAndQuery)
        {
            Content = form is null ? null : new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded"),
        };
        return await WlanApiPolicy.CheckAsync(WlanApiKind.ArubaOs8, request, Ct);
    }

    [Theory]
    [InlineData("/v1/configuration/showcommand?command=show+version")]
    [InlineData("/v1/configuration/showcommand?command=show+ap+database+long&UIDARUBA=zzzqa-UID_0123%2B%3D")]
    [InlineData("/v1/configuration/showcommand?UIDARUBA=abc&command=show+aaa+authentication-server+radius")]
    [InlineData("/v1/configuration/showcommand?command=show+mgmt-user")]
    [InlineData("/v1/api/logout")]
    public async Task Os8_reads_on_the_list_pass(string path) => Assert.Null(await CheckOs8(HttpMethod.Get, path));

    [Theory]
    // Kennwörter im Klartext (laut Handbuch) bzw. die Konfiguration
    [InlineData("/v1/configuration/showcommand?command=show+local-userdb")]
    [InlineData("/v1/configuration/showcommand?command=show+running-config")]
    [InlineData("/v1/configuration/showcommand?command=show+user-table")]
    [InlineData("/v1/configuration/showcommand?command=show+ap+association")]
    [InlineData("/v1/configuration/showcommand?command=show+version+x")]
    [InlineData("/v1/configuration/showcommand?command=show%20version")]
    [InlineData("/v1/configuration/showcommand?command=SHOW+VERSION")]
    [InlineData("/v1/configuration/showcommand?command=show++version")]
    [InlineData("/v1/configuration/showcommand?command=show+version&command=show+local-userdb")]
    [InlineData("/v1/configuration/showcommand?command=show+version&UIDARUBA=a&UIDARUBA=b")]
    [InlineData("/v1/configuration/showcommand?command=show+version&UIDARUBA=a%0D%0Ab")]
    [InlineData("/v1/configuration/showcommand?command=show+version&UIDARUBA=a b")]
    [InlineData("/v1/configuration/showcommand?command=show+version&config_path=%2Fmm")]
    [InlineData("/v1/configuration/showcommand?command")]
    [InlineData("/v1/configuration/showcommand?UIDARUBA=abc")]
    [InlineData("/v1/configuration/showcommand")]
    [InlineData("/v1/configuration/object/config?config_path=%2Fmm&type=committed")]
    [InlineData("/v1/configuration/object/write_memory")]
    [InlineData("/v1/configuration/container/ssid_prof")]
    [InlineData("/v1/api/logout?x=1")]
    [InlineData("/v1/api/login")]
    [InlineData("/screens/wms/wms.login")]
    public async Task Os8_everything_else_is_rejected(string path) => Assert.NotNull(await CheckOs8(HttpMethod.Get, path));

    [Fact]
    public async Task Os8_only_the_login_form_may_be_posted()
    {
        Assert.Null(await CheckOs8(HttpMethod.Post, "/v1/api/login", "username=a&password=b%26c"));
        Assert.Null(await CheckOs8(HttpMethod.Post, "/v1/api/login", "password=b&username=a"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/api/login"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/api/login", "username=a&password=b&x=1"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/api/login", "username=a&username=b&password=c"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/api/login", "username=a"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/api/login", "username=a&password"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/api/login?UIDARUBA=x", "username=a&password=b"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/configuration/object/write_memory", "username=a&password=b"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/configuration/showcommand?command=show+version", "username=a&password=b"));
        Assert.NotNull(await CheckOs8(HttpMethod.Post, "/v1/api/logout"));
        Assert.NotNull(await CheckOs8(HttpMethod.Get, "/v1/api/logout", "username=a&password=b"));
        foreach (var method in new[] { HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
            Assert.NotNull(await CheckOs8(method, "/v1/configuration/showcommand?command=show+version"));
    }

    // ---------- Wächter Instant ----------

    private static async Task<string?> CheckInstant(HttpMethod method, string pathAndQuery, string? json = null)
    {
        using var request = new HttpRequestMessage(method, "https://192.0.2.4:4343" + pathAndQuery)
        {
            Content = json is null ? null : new StringContent(json, Encoding.UTF8, "application/json"),
        };
        return await WlanApiPolicy.CheckAsync(WlanApiKind.ArubaInstant, request, Ct);
    }

    [Theory]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20version")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps&sid=KT27ZZZQAyqGdrZzv7N0")]
    [InlineData("/rest/show-cmd?sid=abcdefgh12&cmd=show%20network&iap_ip_addr=192.0.2.4")]
    public async Task Instant_reads_on_the_list_pass(string path) => Assert.Null(await CheckInstant(HttpMethod.Get, path));

    [Theory]
    // Befehl an einen anderen AP des Verbunds
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.5&cmd=show%20aps")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.04&cmd=show%20aps")]
    [InlineData("/rest/show-cmd?cmd=show%20aps")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20clients")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20running-config")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20summary")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20network%20zzzqa")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show+aps")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20Aps")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%2520aps")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps&cmd=show%20clients")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps&sid=x")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps&sid=abcdefgh12%0A")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps&x=1")]
    [InlineData("/rest/configuration")]
    [InlineData("/rest/login")]
    [InlineData("/rest/logout")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&iap_ip_addr=192.0.2.5&cmd=show%20aps")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4;cmd=show%20clients&cmd=show%20aps")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps%3Bshow%20clients")]
    [InlineData("/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps%7Cinclude")]
    public async Task Instant_everything_else_is_rejected(string path) => Assert.NotNull(await CheckInstant(HttpMethod.Get, path));

    [Fact]
    public async Task Rejection_reasons_never_carry_values_from_the_address()
    {
        const string secret = "ZZZQAsitzung0123";
        foreach (var reason in new[]
                 {
                     await CheckOs8(HttpMethod.Post, $"/v1/api/login?UIDARUBA={secret}", "username=a&password=b"),
                     await CheckOs8(HttpMethod.Get, $"/v1/configuration/showcommand?command=show+version&{secret}"),
                     await CheckOs8(HttpMethod.Get, $"/v1/configuration/showcommand?command=show+version&x={secret}"),
                     await CheckOs8(HttpMethod.Get, $"/v1/configuration/showcommand?command=show+version&UIDARUBA={secret}&UIDARUBA={secret}"),
                     await CheckInstant(HttpMethod.Delete, $"/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps&sid={secret}"),
                     await CheckInstant(HttpMethod.Get, $"/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps&sid={secret}!"),
                 })
        {
            Assert.NotNull(reason);
            Assert.DoesNotContain(secret, reason, StringComparison.Ordinal);
        }
        // Gegenprobe: Namen der Liste stehen im Grund.
        Assert.Contains("UIDARUBA", await CheckOs8(HttpMethod.Get, $"/v1/configuration/showcommand?command=show+version&UIDARUBA={secret}&UIDARUBA={secret}"),
            StringComparison.Ordinal);

        // Auch im Audit eines blockierten Versuchs nicht.
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Settings(audit), HttpWritePolicy.ForWlan(WlanApiKind.ArubaOs8), target: "127.0.0.1", deviceAccounts: true);
        var error = await Assert.ThrowsAsync<ReadOnlyViolationException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Put, new Uri(server.BaseUri, $"v1/configuration/showcommand?command=show+version&UIDARUBA={secret}")), Ct));
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(audit.Entries, e => $"{e.Target} {e.Operation} {e.Outcome} {e.Detail}".Contains(secret, StringComparison.Ordinal));
        Assert.Contains(audit.Entries, e => e.Outcome == "blockiert");
    }

    [Fact]
    public async Task Instant_only_login_and_logout_may_be_posted()
    {
        Assert.Null(await CheckInstant(HttpMethod.Post, "/rest/login", """{"user":"a","passwd":"b"}"""));
        Assert.Null(await CheckInstant(HttpMethod.Post, "/rest/logout", """{"sid":"abc"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/login", """{"user":"a","passwd":"b","x":"c"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/login", """{"user":"a"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/login", """{"user":"a","passwd":1}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/login"));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/login?x=1", """{"user":"a","passwd":"b"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/logout", """{"sid":"abc","x":"y"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/logout"));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/ssid", """{"sid":"abc"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Post, "/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps", """{"sid":"abc"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Get, "/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps", """{"sid":"abc"}"""));
        Assert.NotNull(await CheckInstant(HttpMethod.Delete, "/rest/show-cmd?iap_ip_addr=192.0.2.4&cmd=show%20aps"));
    }

    [Fact]
    public async Task Guard_stops_writes_before_they_reach_the_controller()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        using var os8 = new SafeHttp(Settings(audit), HttpWritePolicy.ForWlan(WlanApiKind.ArubaOs8), target: "127.0.0.1", deviceAccounts: true);
        using var instant = new SafeHttp(Settings(audit), HttpWritePolicy.ForWlan(WlanApiKind.ArubaInstant), target: "127.0.0.1", deviceAccounts: true);
        var b = server.BaseUri;
        foreach (var (http, method, path) in new[]
                 {
                     (os8, HttpMethod.Get, "v1/configuration/showcommand?command=show+local-userdb"),
                     (os8, HttpMethod.Post, "v1/configuration/object/write_memory?config_path=%2Fmm"),
                     (instant, HttpMethod.Get, "rest/show-cmd?iap_ip_addr=127.0.0.1&cmd=show%20clients"),
                     (instant, HttpMethod.Get, "rest/show-cmd?iap_ip_addr=192.0.2.9&cmd=show%20aps"),
                 })
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(new HttpRequestMessage(method, new Uri(b, path)), Ct));
        Assert.Empty(server.Requests);
        Assert.Equal(4, audit.Entries.Count(e => e.Outcome == "blockiert"));

        // Positivkontrolle: Befehle der Liste gehen hinaus.
        (await os8.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(b, "v1/configuration/showcommand?command=show+version")), Ct)).Dispose();
        (await instant.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(b, "rest/show-cmd?iap_ip_addr=127.0.0.1&cmd=show%20aps")), Ct)).Dispose();
        Assert.Equal(2, server.Requests.Count);
    }

    // ---------- AOS 8 ----------

    [Fact]
    public async Task Os8_reads_a_controller_into_the_common_model()
    {
        var fake = new ArubaOs8Fake();
        var (output, error, audit) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        var d = output.Data["wlan"]!;
        var s = d["system"];
        Assert.Equal(("aruba-os8", "HPE Aruba", "ArubaOS 8 (Mobility Controller Aruba7010)", "8.10.0.7", "zzzqa-mc1"),
            (Str(d, "platform"), Str(d, "vendor"), Str(s, "controller"), Str(s, "version"), Str(s, "hostname")));
        Assert.Equal("ZZZQA-Lager,ZZZQA-Zentrale", string.Join(",", d["sites"]!.AsArray().Select(x => Str(x, "name"))));

        var mc2 = Named(d, "devices", "zzzqa-mc2");
        Assert.Equal(("Controller (MD)", "Aruba7010", "192.0.2.3", "8.10.0.7_86460", "false"),
            (Str(mc2, "type"), Str(mc2, "model"), Str(mc2, "ip"), Str(mc2, "firmware"), Str(mc2, "connected")));
        var ap = Named(d, "devices", "zzzqa-ap-flur");
        Assert.Equal(("ZZZQA-Zentrale", "Access Point", "515", "192.0.2.21", "02:00:00:00:00:21", "ZZZQA0021", "Up 3d:4h:5m:6s", "true"),
            (Str(ap, "site"), Str(ap, "type"), Str(ap, "model"), Str(ap, "ip"), Str(ap, "mac"), Str(ap, "serial"), Str(ap, "state"), Str(ap, "connected")));
        Assert.Equal("false", Str(Named(d, "devices", "zzzqa-ap-lager"), "connected"));

        var office = Named(d, "ssids", "ZZZQA Büro");
        Assert.Equal(("wpa2-psk-aes", "personal", "false", "10"), (Str(office, "security"), Str(office, "securityClass"), Str(office, "legacyWpa"), Str(office, "vlan")));
        Assert.Equal(("open", "30"), (Str(Named(d, "ssids", "ZZZQA Gast"), "securityClass"), Str(Named(d, "ssids", "ZZZQA Gast"), "vlan")));
        var old = Named(d, "ssids", "ZZZQA Alt");
        Assert.Equal(("enterprise", "true", "10,20"), (Str(old, "securityClass"), Str(old, "legacyWpa"), Str(old, "vlan")));
        Assert.Equal(("enterprise", "false"), (Str(Named(d, "ssids", "ZZZQA Radius"), "securityClass"), Str(Named(d, "ssids", "ZZZQA Radius"), "legacyWpa")));

        Assert.Equal("30", Str(Named(d, "networks", "ZZZQA-Gast"), "vlan"));
        var nps = Named(d, "radius", "ZZZQA-NPS");
        Assert.Equal(("192.0.2.10:1812", "192.0.2.10:1813"), (J(nps["servers"]), J(nps["accounting"])));
        // Konten: nur Name und Rolle, nie die Kennwortspalte.
        var admins = d["admins"]!.AsArray();
        Assert.Equal(2, admins.Count);
        Assert.All(admins, a => Assert.Equal(["name", "role"], a!.AsObject().Select(p => p.Key).Order()));
        Assert.Equal("root", Str(Named(d, "admins", "zzzqa-admin"), "role"));

        var findings = J(d["findings"]);
        Assert.Contains("SSID „ZZZQA Gast“ ist offen", findings, StringComparison.Ordinal);
        Assert.Contains("SSID „ZZZQA Alt“ erlaubt WPA (Version 1)", findings, StringComparison.Ordinal);
        Assert.Contains("2 Geräte sind nicht mit dem Controller verbunden: zzzqa-mc2, zzzqa-ap-lager.", findings, StringComparison.Ordinal);

        var all = Everything(output, audit);
        foreach (var secret in ArubaOs8Fake.Secrets.Concat([ArubaOs8Fake.Password, ArubaOs8Fake.Uid, ArubaOs8Fake.Csrf]))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Gegenprobe: Die Antworten enthielten die Geheimnisse der gelesenen Befehle.
        var responses = string.Join("\n", fake.Responses);
        Assert.Contains("ZZZQA-mgmt-hash", responses, StringComparison.Ordinal);
        Assert.Contains("ZZZQA-radius-key", responses, StringComparison.Ordinal);

        // Anmelden zuerst, dann jeder Befehl mit Sitzung und CSRF-Token, zuletzt abmelden; nie local-userdb.
        var requests = fake.Requests.ToList();
        Assert.Equal(("POST", "/v1/api/login"), (requests[0].Method, requests[0].Path));
        Assert.Equal(("GET", "/v1/api/logout"), (requests[^1].Method, requests[^1].Path));
        var shows = requests.Where(r => r.Path == "/v1/configuration/showcommand").ToList();
        Assert.Equal(8, shows.Count);
        Assert.All(shows, r =>
        {
            Assert.Contains("Cookie: SESSION=" + ArubaOs8Fake.Uid, r.Raw, StringComparison.Ordinal);
            Assert.Contains("X-CSRF-Token: " + ArubaOs8Fake.Csrf, r.Raw, StringComparison.Ordinal);
            Assert.Contains("UIDARUBA=" + ArubaOs8Fake.Uid, r.Query, StringComparison.Ordinal);
        });
        Assert.DoesNotContain(requests, r => r.Query.Contains("local-userdb", StringComparison.Ordinal));
        Assert.Equal(1, fake.Logins);
    }

    [Fact]
    public async Task Os8_document_shows_the_controller_chapter()
    {
        var (output, error, _) = await Collect(new ArubaOs8Fake().Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        var text = string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections));
        Assert.Contains("HPE Aruba", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-ap-flur", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Büro", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Os8_wrong_password_is_rejected_here_after_the_login_only()
    {
        var fake = new ArubaOs8Fake();
        var (_, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile("ZZZQA-falsch"));
        Assert.True(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.Equal(["/v1/api/login"], fake.Requests.Select(r => r.Path));
        // Ebenso bei HTTP 401 auf die Anmeldung.
        var http401 = new ArubaOs8Fake { LoginOverride = ArubaOs8Fake.Json(401, "{}") };
        var (_, error401, _) = await Collect(http401.Respond, "aruba-os8", Os8Profile());
        Assert.True(Assert.IsType<AuthenticationFailedException>(error401).TargetOnly);
    }

    [Theory]
    [InlineData(404, "<html>nicht hier</html>", "kein JSON")]
    [InlineData(200, """{"_global_result":{"status":"1","status_str":"Account locked"}}""", "Status 1: Account locked")]
    [InlineData(200, """{"_global_result":{"status":"0","status_str":"ok"}}""", "ohne gültige Sitzung")]
    [InlineData(200, """{"_global_result":{"status":"0","UIDARUBA":"a\r\nb"}}""", "ohne gültige Sitzung")]
    public async Task Os8_other_answers_at_the_login_stop_without_reading(int status, string body, string hint)
    {
        var fake = new ArubaOs8Fake { LoginOverride = ArubaOs8Fake.Json(status, body) };
        var (_, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Contains(hint, Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        Assert.Equal(["/v1/api/login"], fake.Requests.Select(r => r.Path));
    }

    [Fact]
    public async Task Os8_device_messages_never_repeat_password_or_session()
    {
        var fake = new ArubaOs8Fake
        {
            Override = c => c == "show vlan"
                ? ArubaOs8Fake.Json(200, $$$"""{"_global_result":{"status":"2","status_str":"bad {{{ArubaOs8Fake.Uid}}} {{{ArubaOs8Fake.Csrf}}} \u001b[31m"}}""")
                : null,
            LoginOverride = null,
        };
        var (output, error, audit) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        var warning = Assert.Single(output.Warnings, w => w.Contains("show vlan", StringComparison.Ordinal));
        Assert.Contains("Status 2: bad *** ***", warning, StringComparison.Ordinal);
        Assert.DoesNotContain('\u001b', warning);

        var login = new ArubaOs8Fake
        {
            LoginOverride = ArubaOs8Fake.Json(200, System.Text.Json.JsonSerializer.Serialize(new { _global_result = new { status = "1", status_str = "no " + ArubaOs8Fake.Password } })),
        };
        var (_, loginError, _) = await Collect(login.Respond, "aruba-os8", Os8Profile());
        Assert.Contains("no ***", loginError!.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(ArubaOs8Fake.Password, loginError.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(ArubaOs8Fake.Uid, Everything(output, audit), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Os8_missing_rights_cost_only_that_section()
    {
        var fake = new ArubaOs8Fake { Override = c => c == "show mgmt-user" ? ArubaOs8Fake.Json(403, "{}") : null };
        var (output, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.Contains("Verwaltungskonten nicht lesbar", StringComparison.Ordinal));
        // Ohne Rechte keine leere Liste („keine Konten“), sondern keine Angabe.
        Assert.Null(output.Data["wlan"]!["admins"]);
        Assert.Equal(4, output.Data["wlan"]!["devices"]!.AsArray().Count);
        Assert.Equal("GET", fake.Requests.Last().Method);
        Assert.Equal("/v1/api/logout", fake.Requests.Last().Path);
    }

    [Fact]
    public async Task Os8_an_expired_session_is_renewed_once()
    {
        var fake = new ArubaOs8Fake { ExpireNext = 1 };
        var (output, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Empty(output.Warnings);
        Assert.Equal(2, fake.Logins);
        Assert.Equal("8.10.0.7", Str(output.Data["wlan"]!["system"], "version"));

        // Läuft sie gleich wieder ab, kostet das einen Abschnitt, keine Schleife und kein Gesamtabbruch.
        var again = new ArubaOs8Fake { ExpireNext = 2 };
        var (againOutput, againError, _) = await Collect(again.Respond, "aruba-os8", Os8Profile());
        Assert.Null(againError);
        Assert.Equal(2, again.Logins);
        Assert.Single(againOutput.Warnings, w => w.Contains("show version: HTTP 401", StringComparison.Ordinal));
        Assert.Equal("zzzqa-mc1", Str(againOutput.Data["wlan"]!["system"], "hostname"));
    }

    [Fact]
    public async Task Os8_without_csrf_token_reads_with_cookie_and_uid()
    {
        var fake = new ArubaOs8Fake { NoCsrf = true };
        var (output, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Empty(output.Warnings);
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains("X-CSRF-Token", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Os8_unknown_table_formats_cost_only_that_section_and_empty_tables_are_empty()
    {
        var fake = new ArubaOs8Fake
        {
            Override = c => c switch
            {
                "show ap database long" => ArubaOs8Fake.Json(200, """{"Something":[{"Foo":"x"}]}"""),
                "show aaa authentication-server radius" => ArubaOs8Fake.Json(200, """{"RADIUS Server List":[],"_data":["Total Servers: 0"]}"""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Single(output.Warnings, w => w.Contains("show ap database long: keine Tabelle", StringComparison.Ordinal));
        Assert.Empty(output.Data["wlan"]!["radius"]!.AsArray());
        Assert.Equal(2, output.Data["wlan"]!["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task Os8_logs_out_even_when_every_command_fails()
    {
        var fake = new ArubaOs8Fake { Override = _ => ArubaOs8Fake.Json(500, "boom") };
        var (output, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Equal(8, output.Warnings.Count(w => w.Contains("HTTP 500", StringComparison.Ordinal)));
        Assert.Equal("/v1/api/logout", fake.Requests.Last().Path);
    }

    // ---------- Instant ----------

    [Fact]
    public async Task Instant_reads_a_virtual_controller_into_the_common_model()
    {
        var fake = new ArubaInstantFake();
        var (output, error, audit) = await Collect(fake.Respond, "aruba-instant", InstantProfile());
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        var d = output.Data["wlan"]!;
        Assert.Equal(("aruba-instant", "Aruba Instant (virtueller Controller, AP 515)", "8.12.0.1"),
            (Str(d, "platform"), Str(d["system"], "controller"), Str(d["system"], "version")));
        var ap1 = Named(d, "devices", "zzzqa-ap1");
        Assert.Equal(("192.0.2.31", "Access Point (Conductor)", "515", "ZZZQA0031", "access"),
            (Str(ap1, "ip"), Str(ap1, "type"), Str(ap1, "model"), Str(ap1, "serial"), Str(ap1, "state")));
        Assert.Equal(("192.0.2.32", "Access Point", "505"), (Str(Named(d, "devices", "zzzqa-ap2"), "ip"), Str(Named(d, "devices", "zzzqa-ap2"), "type"), Str(Named(d, "devices", "zzzqa-ap2"), "model")));

        var office = Named(d, "ssids", "ZZZQA Büro");
        Assert.Equal(("zzzqa-buero", "true", "wpa2-aes / 802.1x", "enterprise", "false", "all"),
            (Str(office, "network"), Str(office, "enabled"), Str(office, "security"), Str(office, "securityClass"), Str(office, "legacyWpa"), J(office["bands"])));
        var guest = Named(d, "ssids", "ZZZQA-Gast");
        Assert.Equal(("open", "true"), (Str(guest, "securityClass"), Str(guest, "guest")));
        var old = Named(d, "ssids", "ZZZQA-Alt");
        Assert.Equal(("false", "personal", "true"), (Str(old, "enabled"), Str(old, "securityClass"), Str(old, "legacyWpa")));
        Assert.Equal(("personal", "false"), (Str(Named(d, "ssids", "ZZZQA-PSK"), "securityClass"), Str(Named(d, "ssids", "ZZZQA-PSK"), "legacyWpa")));
        // Instant liefert über die freigegebenen Befehle keine Konten: keine Angabe statt „keine Konten“.
        Assert.Null(d["admins"]);

        var findings = J(d["findings"]);
        Assert.Contains("SSID „ZZZQA-Gast“ ist offen (ohne Verschlüsselung), als Gastnetz eingerichtet.", findings, StringComparison.Ordinal);
        // Abgeschaltete SSID: kein Hinweis.
        Assert.DoesNotContain("ZZZQA-Alt", findings, StringComparison.Ordinal);

        var all = Everything(output, audit);
        Assert.DoesNotContain(ArubaInstantFake.Password, all, StringComparison.Ordinal);
        Assert.DoesNotContain(ArubaInstantFake.Sid, all, StringComparison.Ordinal);

        // Erkennung ohne Zugangsdaten, dann Anmelden, Befehle mit Sitzung an genau diese Adresse, zuletzt abmelden.
        var requests = fake.Requests.ToList();
        Assert.Equal(("GET", "/rest/show-cmd"), (requests[0].Method, requests[0].Path));
        Assert.DoesNotContain("sid=", requests[0].Query, StringComparison.Ordinal);
        Assert.Equal(("POST", "/rest/login"), (requests[1].Method, requests[1].Path));
        Assert.Equal(("POST", "/rest/logout"), (requests[^1].Method, requests[^1].Path));
        Assert.Contains(ArubaInstantFake.Sid, requests[^1].Raw, StringComparison.Ordinal);
        var shows = requests.Skip(2).SkipLast(1).ToList();
        Assert.Equal(3, shows.Count);
        Assert.All(shows, r => Assert.StartsWith("iap_ip_addr=127.0.0.1&cmd=show%20", r.Query, StringComparison.Ordinal));
        Assert.All(shows, r => Assert.EndsWith("&sid=" + ArubaInstantFake.Sid, r.Query, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("REST API Service is not enabled", "Die REST-API ist ausgeschaltet")]
    [InlineData("This command is supported only on the master", "Conductor-AP")]
    [InlineData("<html>Login</html>", "antwortet nicht wie die REST-API von Instant")]
    [InlineData("""{"Status":"Success"}""", "antwortet nicht wie die REST-API von Instant")]
    // Allgemeines JSON eines anderen Dienstes führt zu keiner Anmeldung.
    [InlineData("""{"message":"Not Found"}""", "antwortet nicht wie die REST-API von Instant")]
    [InlineData("""{"Status":"Failed","Error message":"Invalid session id"}""", "antwortet nicht wie die REST-API von Instant")]
    public async Task Instant_without_a_matching_answer_gets_no_credentials(string probe, string hint)
    {
        var fake = new ArubaInstantFake { ProbeOverride = ArubaInstantFake.Json(probe) };
        var (_, error, _) = await Collect(fake.Respond, "aruba-instant", InstantProfile());
        Assert.Contains(hint, Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        var only = Assert.Single(fake.Requests);
        Assert.Equal("GET", only.Method);
        Assert.DoesNotContain(ArubaInstantFake.Password, only.Raw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Instant_needs_an_ipv4_address()
    {
        using var api = new SafeArubaInstantApi(Settings(new MemoryAuditSink()), InstantProfile(), "zzzqa-vc.example.invalid", 4343);
        Assert.Contains("IPv4-Adresse", (await Assert.ThrowsAsync<IOException>(() => api.DetectAsync(Ct))).Message, StringComparison.Ordinal);
        // Ohne Erkennung keine Anmeldung.
        await Assert.ThrowsAsync<InvalidOperationException>(() => api.LoginAsync(Ct));
    }

    [Fact]
    public async Task Instant_wrong_password_is_rejected_here()
    {
        var fake = new ArubaInstantFake();
        var (_, error, _) = await Collect(fake.Respond, "aruba-instant", InstantProfile("ZZZQA-falsch"));
        Assert.True(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.Equal(["/rest/show-cmd", "/rest/login"], fake.Requests.Select(r => r.Path));
    }

    [Theory]
    [InlineData("zzzqa")]
    [InlineData("zzzqa sid 12345")]
    [InlineData("zzzqa&cmd=show%20clients")]
    public async Task Instant_a_session_id_in_an_unexpected_form_stops_at_the_login(string sid)
    {
        var fake = new ArubaInstantFake { LoginSid = sid };
        var (_, error, _) = await Collect(fake.Respond, "aruba-instant", InstantProfile());
        Assert.Contains("Anmeldung", Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        // Kein Befehl nach der Anmeldung; Gegenprobe: mit gültiger Kennung liest derselbe Ablauf (siehe oben).
        Assert.Equal(["/rest/show-cmd", "/rest/login"], fake.Requests.Select(r => r.Path));
    }

    [Fact]
    public async Task Instant_an_expired_session_is_renewed_once()
    {
        var fake = new ArubaInstantFake { ExpireNext = 1 };
        var (output, error, _) = await Collect(fake.Respond, "aruba-instant", InstantProfile());
        Assert.Null(error);
        Assert.Empty(output.Warnings);
        Assert.Equal(2, fake.Logins);

        var again = new ArubaInstantFake { ExpireNext = 2 };
        var (againOutput, againError, _) = await Collect(again.Respond, "aruba-instant", InstantProfile());
        Assert.Null(againError);
        Assert.Equal(2, again.Logins);
        Assert.Single(againOutput.Warnings, w => w.Contains("show version: Status-code 1", StringComparison.Ordinal));
        Assert.Equal(2, againOutput.Data["wlan"]!["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task Instant_unknown_commands_and_unreadable_rows_are_reported()
    {
        var fake = new ArubaInstantFake
        {
            Override = c => c switch
            {
                "show version" => ArubaInstantFake.Json("""{"Status":"Failed","Status-code":6,"Error message":"% Parse error."}"""),
                "show aps" => ArubaInstantFake.Output(c, ArubaInstantFake.Aps.Replace("zzzqa-ap2 192.0.2.32", "zzzqa ap2 192.0.2.32", StringComparison.Ordinal)),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake.Respond, "aruba-instant", InstantProfile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.Contains("Version nicht lesbar", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("1 Tabellenzeile(n) nicht lesbar", StringComparison.Ordinal));
        Assert.Single(output.Data["wlan"]!["devices"]!.AsArray());
    }

    [Fact]
    public async Task Instant_device_messages_never_repeat_password_or_session()
    {
        var fake = new ArubaInstantFake
        {
            Override = c => c == "show aps"
                ? ArubaInstantFake.Json($$"""{"Status":"Failed","Status-code":3,"Error message":"bad {{ArubaInstantFake.Sid}} here"}""")
                : null,
        };
        var (output, error, _) = await Collect(fake.Respond, "aruba-instant", InstantProfile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.Contains("Status-code 3: bad *** here", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Os8_renewal_logs_out_the_old_session_and_drops_its_csrf_token()
    {
        var fake = new ArubaOs8Fake { ExpireNext = 1, CsrfOnlyFirst = true };
        var (output, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Empty(output.Warnings);
        var paths = fake.Requests.Select(r => r.Path).ToList();
        // Anmelden, Befehl (401), alte Sitzung abmelden, neu anmelden, weiter.
        Assert.Equal(["/v1/api/login", "/v1/configuration/showcommand", "/v1/api/logout", "/v1/api/login"], paths.Take(4));
        var afterRenewal = fake.Requests.Skip(4).Where(r => r.Path == "/v1/configuration/showcommand").ToList();
        Assert.Equal(8, afterRenewal.Count);
        Assert.All(afterRenewal, r => Assert.DoesNotContain("X-CSRF-Token", r.Raw, StringComparison.OrdinalIgnoreCase));
        // Gegenprobe: der Befehl vor dem Ablauf trug das Token.
        Assert.Contains("X-CSRF-Token: " + ArubaOs8Fake.Csrf, fake.Requests.ElementAt(1).Raw, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Os8_a_failed_renewal_costs_the_remaining_sections_without_new_logins()
    {
        var fake = new ArubaOs8Fake { ExpireNext = 1 };
        fake.LoginOverride = null;
        var calls = 0;
        var wrapped = (string raw) =>
        {
            // Die zweite Anmeldung wird abgelehnt.
            if (raw.StartsWith("POST /v1/api/login", StringComparison.Ordinal) && ++calls == 2)
                return ArubaOs8Fake.Json(200, """{"_global_result":{"status":"1","status_str":"Unauthorized request, authentication failed"}}""");
            return fake.Respond(raw);
        };
        var (output, error, _) = await Collect(wrapped, "aruba-os8", Os8Profile());
        Assert.Null(error);
        Assert.Equal(2, calls);
        Assert.Contains(output.Warnings, w => w.Contains("erneute Anmeldung ist gescheitert", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("keine Sitzung mehr", StringComparison.Ordinal));
        Assert.Equal(1, fake.Requests.Count(r => r.Path == "/v1/configuration/showcommand"));
    }

    [Fact]
    public async Task Os8_encoded_repetitions_of_the_password_are_redacted()
    {
        var fake = new ArubaOs8Fake
        {
            LoginOverride = ArubaOs8Fake.Json(200, System.Text.Json.JsonSerializer.Serialize(new
            {
                _global_result = new { status = "1", status_str = $"no {Uri.EscapeDataString(ArubaOs8Fake.Password)} {System.Net.WebUtility.HtmlEncode(ArubaOs8Fake.Password)}" },
            })),
        };
        var (_, error, _) = await Collect(fake.Respond, "aruba-os8", Os8Profile());
        var message = Assert.IsType<IOException>(error).Message;
        Assert.Contains("no *** ***", message, StringComparison.Ordinal);
        Assert.DoesNotContain(Uri.EscapeDataString(ArubaOs8Fake.Password), message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Instant_missing_rights_401_and_errors_cost_only_that_section_and_still_log_out()
    {
        var fake = new ArubaInstantFake
        {
            Override = c => c switch
            {
                "show version" => TestHttpServer.Response(403, "{}"),
                "show aps" => TestHttpServer.Response(401, "{}"),
                _ => TestHttpServer.Response(500, "boom"),
            },
        };
        var (output, error, _) = await Collect(fake.Respond, "aruba-instant", InstantProfile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.Contains("Version nicht lesbar (Befehl am Controller unbekannt oder Konto ohne Rechte)", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("show aps: HTTP 401", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("show network: HTTP 500", StringComparison.Ordinal));
        Assert.Equal(("POST", "/rest/logout"), (fake.Requests.Last().Method, fake.Requests.Last().Path));
    }

    [Theory]
    [InlineData("127.0.0.01")]
    [InlineData("127.1")]
    public async Task Instant_needs_the_usual_ipv4_spelling(string host)
    {
        using var api = new SafeArubaInstantApi(Settings(new MemoryAuditSink()), InstantProfile(), host, 4343);
        Assert.Contains("üblichen Schreibweise", (await Assert.ThrowsAsync<IOException>(() => api.DetectAsync(Ct))).Message, StringComparison.Ordinal);
    }

    // ---------- Tabellen und Einordnung ----------

    [Theory]
    [InlineData("wpa2-psk-aes", null, "personal", false)]
    [InlineData("wpa3-sae-aes", null, "personal", false)]
    [InlineData("mpsk-aes", null, "personal", false)]
    [InlineData("wpa2-aes", "802.1x", "enterprise", false)]
    [InlineData("wpa3-aes-gcm-256", null, "enterprise", false)]
    [InlineData("wpa-tkip", null, "enterprise", true)]
    [InlineData("wpa-psk-aes", null, "personal", true)]
    [InlineData("wpa2-psk-tkip", null, "personal", true)]
    [InlineData("mixed", "wpa2-psk", "personal", true)]
    [InlineData("opensystem", null, "open", null)]
    [InlineData("None", "None", "open", null)]
    [InlineData("static-wep", null, "wep", null)]
    [InlineData("enhanced-open", null, "enhanced-open", null)]
    [InlineData("OWE", null, "enhanced-open", null)]
    [InlineData("none", "MAC Authentication", null, null)]
    [InlineData("rätselhaft", null, null, null)]
    public void Security_is_classified_from_the_cli_names(string a, string? b, string? cls, bool? legacy) =>
        Assert.Equal((cls, legacy), ArubaReader.Security(a, b));

    [Fact]
    public void Aos8_tables_unknown_formats_are_not_empty_lists()
    {
        using var mixed = System.Text.Json.JsonDocument.Parse("""{"Leer":[],"Fremd":[{"Foo":"x"}]}""");
        Assert.Null(ArubaTables.Aos8(mixed.RootElement, "Name"));
        using var empty = System.Text.Json.JsonDocument.Parse("""{"Leer":[],"_data":["x"]}""");
        Assert.Empty(ArubaTables.Aos8(empty.RootElement, "Name")!);
        // Platzhalter in der ersten Spalte verdeckt keinen Wert in der nächsten.
        using var host = System.Text.Json.JsonDocument.Parse("""{"T":[{"Name":"r","IP address":"--","Host":"192.0.2.10"}]}""");
        Assert.Equal("192.0.2.10", ArubaTables.Aos8(host.RootElement, "Name")![0]["IP address|Host"]);
    }

    [Fact]
    public void Version_and_model_come_from_show_version()
    {
        Assert.Equal(("8.10.0.7", "Aruba7010"), ArubaReader.Version(["ArubaOS (MODEL: Aruba7010), Version 8.10.0.7"]));
        Assert.Equal(("8.6.0.4-2.2.0.0_78123", "AP-515"), ArubaReader.Version(["x", "ArubaOS (MODEL: AP-515), Version 8.6.0.4-2.2.0.0_78123"]));
        Assert.Equal((null, null), ArubaReader.Version(["Aruba Operating System Software."]));
    }

    [Fact]
    public void Instant_tables_split_by_whitespace_or_column_starts()
    {
        var aligned = ArubaInstantFake.Table("T", ["A Name", "B"], ["x y", "1"], ["z", "2"]);
        var (rows, bad) = ArubaTables.Instant(aligned, "A Name", "B")!.Value;
        Assert.Equal(0, bad);
        Assert.Equal(("x y", "1", "z", "2"), (rows[0]["A Name"], rows[0]["B"], rows[1]["A Name"], rows[1]["B"]));
        // Gegenprobe: verschoben und mit falscher Zahl an Werten ist nicht lesbar.
        var shifted = aligned.Replace("x y     1", "x y 1 2", StringComparison.Ordinal);
        Assert.NotEqual(aligned, shifted);
        Assert.Equal(1, ArubaTables.Instant(shifted, "A Name")!.Value.Unreadable);
        // Ohne passende Spalten keine Tabelle.
        Assert.Null(ArubaTables.Instant(aligned, "ESSID"));

        // Ausgerichtet mit Leerzeichen im Wert und leerer Zelle: an den Spaltenanfängen getrennt, nichts rutscht weiter.
        var gaps = ArubaInstantFake.Table("T", ["Name", "Auth", "Keys", "Status"], ["Gast WLAN", "", "wpa2-psk", "Enabled"], ["x", "802.1x", "wpa2-aes", ""]);
        var (gapRows, gapBad) = ArubaTables.Instant(gaps, "Name", "Keys")!.Value;
        Assert.Equal(0, gapBad);
        Assert.Equal(("Gast WLAN", null, "wpa2-psk", "Enabled"), (gapRows[0]["Name"], gapRows[0]["Auth"], gapRows[0]["Keys"], gapRows[0]["Status"]));
        Assert.Equal(("802.1x", null), (gapRows[1]["Auth"], gapRows[1]["Status"]));

        // Eine leere Tabelle mit fremden Spalten davor verdeckt die passende nicht; eine leere passende ist eine leere Liste.
        var other = ArubaInstantFake.Table("Andere", ["Foo", "Bar"]) + "\n" + aligned;
        Assert.Equal(2, ArubaTables.Instant(other, "A Name", "B")!.Value.Rows.Count);
        Assert.Empty(ArubaTables.Instant(ArubaInstantFake.Table("T", ["A Name", "B"]), "A Name", "B")!.Value.Rows);
        Assert.Null(ArubaTables.Instant("2 Access Points\n---------------\n", "Name"));
    }

    // ---------- Geräteliste, Profile, Befehlszeile ----------

    [Fact]
    public void Listing_and_ports()
    {
        Assert.Equal(("aruba-os8", 4343), (WlanPlatforms.Parse("aruba-os8")!.Value.Platform.Id, WlanPlatforms.Parse("aruba-os8")!.Value.Port));
        Assert.Equal(("aruba-instant", 8443), (WlanPlatforms.Parse("aruba-instant:8443")!.Value.Platform.Id, WlanPlatforms.Parse("aruba-instant:8443")!.Value.Port));
        Assert.Null(WlanPlatforms.Parse("aruba-os8@abc"));
        Assert.Null(DeviceList.EntryProblem("192.0.2.2", "aruba-os8"));
        // Aruba-CX bleibt ein Switch für die SSH-CLI (Gegenprobe: kein WLAN-Controller).
        Assert.Null(WlanPlatforms.Find("aruba-cx"));
        var t = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.2", "aruba-os8")]).Single();
        Assert.Equal("aruba-os8", WlanPlatforms.Listed(t)!.Value.Platform.Id);
    }

    [Fact]
    public void Wlan_passwords_go_to_every_password_controller_and_keys_never_to_aruba()
    {
        var os8 = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.2", "aruba-os8")]).Single();
        var instant = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.4", "aruba-instant")]).Single();
        var omada = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.7", "omada")]).Single();
        var collector = new WlanCollector();
        Assert.True(CollectorCatalog.Fits(collector, Os8Profile(), os8));
        Assert.True(CollectorCatalog.Fits(collector, Os8Profile(), instant));
        Assert.True(CollectorCatalog.Fits(collector, UniFiTests.LoginProfile(), os8));
        Assert.False(CollectorCatalog.Fits(collector, UniFiTests.KeyProfile(), os8));
        Assert.False(CollectorCatalog.Fits(collector, OmadaTests.KeyProfile(), instant));
        // Kein Kennwort an Omada (Gegenprobe zur Regel oben) und keins mit „Alle Systeme“ an Aruba.
        Assert.False(CollectorCatalog.Fits(collector, Os8Profile(), omada));
        var all = new CredentialProfile
        {
            Name = "ZZZ QA Alle", Kind = CredentialKind.UserPassword, UserName = ArubaOs8Fake.User, Purpose = CredentialPurpose.All,
            Secret = CredentialProfile.ToSecure(ArubaOs8Fake.Password),
        };
        Assert.False(CollectorCatalog.Fits(collector, all, os8));
        Assert.DoesNotContain(CollectorCatalog.All.Where(c => c is not WlanCollector), c => CollectorCatalog.Fits(c, Os8Profile(), os8));
        Assert.DoesNotContain(ApiKeyPlatforms.All, p => p.Id.StartsWith("aruba", StringComparison.Ordinal));
    }

    [Fact]
    public void Command_line_hint_for_aruba_names_only_the_user()
    {
        var entries = RunPlanning.ParseNetworkDevices("192.0.2.2=aruba-os8 192.0.2.4=aruba-instant");
        var hints = RunPlanning.ListingsWithoutProfile(entries, [], null).ToList();
        Assert.Equal(2, hints.Count);
        Assert.All(hints, h => Assert.EndsWith("(--user mit --purpose wlan).", h, StringComparison.Ordinal));
        Assert.DoesNotContain(hints, h => h.Contains("--wlan-key", StringComparison.Ordinal));
        Assert.Empty(RunPlanning.ListingsWithoutProfile(entries, [], CredentialPurpose.Wlan));
        // Gegenprobe: UniFi nennt weiter beides.
        Assert.Contains("--wlan-key unifi oder --user mit --purpose wlan", Assert.Single(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.5=unifi"), [], null)),
            StringComparison.Ordinal);
    }

    [Fact]
    public void Only_password_profiles_with_checked_certificates()
    {
        var discovery = Settings(new MemoryAuditSink()).ForDiscovery(TimeSpan.FromSeconds(3));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeArubaOs8Api(discovery, Os8Profile(), "127.0.0.1", 4343));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeArubaInstantApi(discovery, InstantProfile(), "127.0.0.1", 4343));
        Assert.Throws<ArgumentException>(() => new SafeArubaOs8Api(Settings(new MemoryAuditSink()), OmadaTests.KeyProfile(), "127.0.0.1", 4343));
        Assert.Throws<ArgumentException>(() => new SafeArubaInstantApi(Settings(new MemoryAuditSink()), OmadaTests.KeyProfile(), "127.0.0.1", 4343));
        Assert.Null(CollectorCatalog.ProfileProblem(Os8Profile()));
        // Positivkontrolle
        using var os8 = new SafeArubaOs8Api(Settings(new MemoryAuditSink()), Os8Profile(), "127.0.0.1", 4343);
        using var instant = new SafeArubaInstantApi(Settings(new MemoryAuditSink()), InstantProfile(), "127.0.0.1", 4343);
    }
}
