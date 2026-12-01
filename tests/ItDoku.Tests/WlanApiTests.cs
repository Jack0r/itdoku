using System.Text;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// Wächter der WLAN-Controller-APIs (UniFi): Erlaubt sind nur die Lesepfade der Freigabeliste, Anmelden mit genau Benutzer und
/// Kennwort und Abmelden. Jede gesperrte Form muss abgewiesen werden, bevor etwas beim Gerät ankommt; die erlaubten Formen gehen
/// durch (Positivkontrolle).
/// </summary>
public sealed class WlanApiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Site = "11111111-2222-4333-8444-555555555555";
    private const string Id = "aaaaaaaa-0000-4000-8000-000000000001";

    private static async Task<string?> Check(HttpMethod method, string pathAndQuery, string? json = null)
    {
        using var request = new HttpRequestMessage(method, "https://192.0.2.5" + pathAndQuery)
        {
            Content = json is null ? null : new StringContent(json, Encoding.UTF8, "application/json"),
        };
        return await WlanApiPolicy.CheckAsync(WlanApiKind.UniFi, request, Ct);
    }

    [Theory]
    [InlineData("/status")]
    [InlineData("/proxy/network/status")]
    [InlineData("/")]
    [InlineData("/proxy/network/integration/v1/info")]
    [InlineData("/integration/v1/sites?offset=0&limit=200")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices?offset=400&limit=200")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices/" + Id)]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/networks/" + Id)]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/wifi/broadcasts")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/radius/profiles")]
    [InlineData("/api/self/sites")]
    [InlineData("/proxy/network/api/s/default/rest/wlanconf")]
    [InlineData("/api/s/ab12cd34/stat/device")]
    [InlineData("/api/stat/admin")]
    public async Task Reads_on_the_list_pass(string path) => Assert.Null(await Check(HttpMethod.Get, path));

    [Theory]
    // Einzelansicht einer SSID: enthält die Passphrase.
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/wifi/broadcasts/" + Id)]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/clients")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/hotspot/vouchers")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices/" + Id + "/statistics/latest")]
    [InlineData("/proxy/network/integration/v1/pending-devices")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices?filter=name.eq('x')")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices?limit=500")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices?offset=0&offset=1")]
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices?limit=-1")]
    [InlineData("/proxy/network/integration/v1/sites/default/devices")] // keine UUID
    [InlineData("/proxy/network/integration/v1/sites/" + Site + "/devices/" + Id + "/x")]
    [InlineData("/proxy/network/integration/v2/sites")]
    [InlineData("/api/s/default/stat/sta")] // Clients
    [InlineData("/api/s/default/stat/voucher")]
    [InlineData("/api/s/default/rest/user")]
    [InlineData("/api/s/default/cmd/devmgr")]
    [InlineData("/api/s/def%2Fault/rest/wlanconf")]
    [InlineData("/api/s/default/rest/wlanconf?x=1")]
    [InlineData("/api/s/default/rest/wlanconf/1")]
    [InlineData("/api/self")]
    [InlineData("/api/auth/login")]
    [InlineData("/manage/account/login")]
    public async Task Everything_else_read_is_rejected(string path) => Assert.NotNull(await Check(HttpMethod.Get, path));

    [Fact]
    public async Task Only_login_and_logout_may_be_posted()
    {
        const string ok = """{"username":"a","password":"b"}""";
        Assert.Null(await Check(HttpMethod.Post, "/api/login", ok));
        Assert.Null(await Check(HttpMethod.Post, "/api/auth/login", ok));
        Assert.Null(await Check(HttpMethod.Post, "/api/logout"));
        Assert.Null(await Check(HttpMethod.Post, "/api/auth/logout"));

        Assert.NotNull(await Check(HttpMethod.Post, "/api/login", """{"username":"a","password":"b","remember":true}"""));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/login", """{"username":"a"}"""));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/login", """{"username":"a","password":1}"""));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/login", """[{"username":"a","password":"b"}]"""));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/login", "username=a&password=b"));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/login"));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/logout", "{}"));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/login?x=1", ok));
        Assert.NotNull(await Check(HttpMethod.Post, "/proxy/network/integration/v1/sites/" + Site + "/devices/" + Id + "/actions", """{"action":"RESTART"}"""));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/s/default/cmd/devmgr", """{"cmd":"restart"}"""));
        Assert.NotNull(await Check(HttpMethod.Post, "/api/s/default/rest/wlanconf", "{}"));
        Assert.NotNull(await Check(HttpMethod.Get, "/integration/v1/info", "{}"));
    }

    [Fact]
    public async Task Guard_stops_writes_before_they_reach_the_controller()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };
        using var http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.UniFi), target: "127.0.0.1", deviceAccounts: true);
        var baseUri = server.BaseUri;
        foreach (var (method, path) in new[]
                 {
                     (HttpMethod.Delete, $"proxy/network/integration/v1/sites/{Site}/devices/{Id}"),
                     (HttpMethod.Put, "api/s/default/rest/wlanconf/1"),
                     (HttpMethod.Patch, $"proxy/network/integration/v1/sites/{Site}/networks/{Id}"),
                     (HttpMethod.Post, $"proxy/network/integration/v1/sites/{Site}/devices/{Id}/actions"),
                     (HttpMethod.Get, "api/s/default/stat/sta"),
                 })
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(new HttpRequestMessage(method, new Uri(baseUri, path)), Ct));
        Assert.Empty(server.Requests);
        Assert.Equal(5, audit.Entries.Count(e => e.Outcome == "blockiert"));

        // Positivkontrolle: eine Leseanfrage der Liste geht hinaus.
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, "api/self/sites")), Ct)).Dispose();
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task Controller_headers_count_as_credentials_for_the_discovery_guard()
    {
        await using var server = new TestHttpServer(tls: true);
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        foreach (var (name, value) in new[] { ("X-API-KEY", "zzzqa"), ("Cookie", "TOKEN=zzzqa"), ("X-CSRF-Token", "zzzqa") })
        {
            using (var discovery = new SafeHttp(settings.ForDiscovery(TimeSpan.FromSeconds(5)), HttpWritePolicy.ForWlan(WlanApiKind.UniFi)))
            {
                discovery.SetWlanHeader(name, value);
                await Assert.ThrowsAsync<ReadOnlyViolationException>(() => discovery.GetAsync(new Uri(server.BaseUri, "status"), Ct));
                // Auch die Erkennung ohne Zugangsdaten verweigert eine Instanz, die einen solchen Header trägt.
                await Assert.ThrowsAsync<InvalidOperationException>(() => discovery.ProbeAsync(new Uri(server.BaseUri, "status"), Ct));
            }
        }
        Assert.Empty(server.Requests);
        // Positivkontrolle: mit geprüften Zertifikaten geht derselbe Header hinaus.
        using var checkedHttp = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.UniFi));
        checkedHttp.SetWlanHeader("X-API-KEY", "zzzqa");
        (await checkedHttp.GetAsync(new Uri(server.BaseUri, "status"), Ct)).Dispose();
        Assert.Contains("X-API-KEY: zzzqa", Assert.Single(server.Requests), StringComparison.OrdinalIgnoreCase);
        Assert.Throws<ReadOnlyViolationException>(() => checkedHttp.SetWlanHeader("Authorization", "x"));
    }

    // ---------- Omada ----------

    private const string Oid = "0a1b2c3d4e5f60718293a4b5c6d7e8f9";
    private const string Osite = "aaaaaaaaaaaaaaaaaaaaaaa1";
    private const string Owlan = "bbbbbbbbbbbbbbbbbbbbbbb1";

    private static async Task<string?> CheckOmada(HttpMethod method, string pathAndQuery, string? json = null)
    {
        using var request = new HttpRequestMessage(method, "https://192.0.2.7:8043" + pathAndQuery)
        {
            Content = json is null ? null : new StringContent(json, Encoding.UTF8, "application/json"),
        };
        return await WlanApiPolicy.CheckAsync(WlanApiKind.Omada, request, Ct);
    }

    [Theory]
    [InlineData("/api/info")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=1&pageSize=1000")]
    [InlineData("/openapi/v1/" + Oid + "/system/setting/controller-status")]
    [InlineData("/openapi/v1/" + Oid + "/users?page=2&pageSize=1000")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/devices?page=1&pageSize=1000")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/lan-networks?page=1&pageSize=1000")]
    [InlineData("/openapi/v2/" + Oid + "/sites/" + Osite + "/lan-networks?page=1&pageSize=1000")]
    [InlineData("/openapi/v2/" + Oid + "/sites/" + Osite + "/wireless-network/ssids?page=1&pageSize=1000")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/wireless-network/wlans")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/wireless-network/wlans/" + Owlan + "/ssids?page=1&pageSize=1000")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/profiles/radius")]
    public async Task Omada_reads_on_the_list_pass(string path) => Assert.Null(await CheckOmada(HttpMethod.Get, path));

    [Theory]
    // Einzelansicht einer SSID: enthält das WLAN-Kennwort (pskSetting.securityKey).
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/wireless-network/ssids/s1")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/wireless-network/wlans/" + Owlan + "/ssids/s1")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/clients?page=1&pageSize=10")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/profiles/radius-server/users?page=1&pageSize=10")]
    [InlineData("/openapi/v1/" + Oid + "/global/controller/setting/network/radius-server")]
    [InlineData("/openapi/v1/" + Oid + "/sites/" + Osite + "/hotspot/vouchers?page=1&pageSize=10")]
    [InlineData("/openapi/v1/" + Oid + "/users/u1")]
    [InlineData("/openapi/v1/msp/" + Oid + "/sites")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=1&pageSize=1001")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=0&pageSize=10")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=1&page=2")]
    [InlineData("/openapi/v1/" + Oid + "/sites?searchKey=x")]
    [InlineData("/openapi/v1/" + Oid + "/sites?sorts.name=asc")]
    [InlineData("/openapi/v1/zzz.qa/sites")]
    [InlineData("/openapi/v1/zzz%2Fqa/sites")]
    [InlineData("/openapi/v3/" + Oid + "/sites/" + Osite + "/lan-networks")]
    [InlineData("/api/info?x=1")]
    [InlineData("/api/v2/login")]
    [InlineData("/openapi/authorize/token?grant_type=client_credentials")]
    public async Task Omada_everything_else_read_is_rejected(string path) => Assert.NotNull(await CheckOmada(HttpMethod.Get, path));

    [Fact]
    public async Task Omada_only_the_client_credentials_token_may_be_posted()
    {
        const string token = "/openapi/authorize/token?grant_type=client_credentials";
        var ok = """{"omadacId":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","client_id":"a","client_secret":"b"}""";
        Assert.Null(await CheckOmada(HttpMethod.Post, token, ok));

        Assert.NotNull(await CheckOmada(HttpMethod.Post, "/openapi/authorize/token?grant_type=refresh_token&refresh_token=x", ok));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, "/openapi/authorize/token?grant_type=authorization_code&code=x", ok));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, token + "&x=1", ok));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, "/openapi/authorize/token", ok));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, token));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, token, """{"omadacId":"x","client_id":"a"}"""));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, token, """{"omadacId":"x","client_id":"a","client_secret":"b","scope":"x"}"""));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, token, """{"omadacId":1,"client_id":"a","client_secret":"b"}"""));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, token, "omadacId=x&client_id=a&client_secret=b"));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, "/openapi/authorize/login?client_id=a&omadac_id=" + Oid, """{"username":"a","password":"b"}"""));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, "/openapi/v1/" + Oid + "/sites/" + Osite + "/devices/02-00-00-00-00-01/start-online-upgrade", "{}"));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, "/openapi/v1/" + Oid + "/batch", "{}"));
        Assert.NotNull(await CheckOmada(HttpMethod.Get, "/api/info", "{}"));
    }

    [Fact]
    public async Task Omada_guard_stops_writes_before_they_reach_the_controller()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };
        using var http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.Omada), target: "127.0.0.1", deviceAccounts: true);
        foreach (var (method, path) in new[]
                 {
                     (HttpMethod.Delete, $"openapi/v1/{Oid}/sites/{Osite}/ip-mac-binds/x"),
                     (HttpMethod.Put, $"openapi/v1/{Oid}/sites/{Osite}/application-control/status"),
                     (HttpMethod.Patch, $"openapi/v1/{Oid}/sites/{Osite}/wireless-network/ssids/s1"),
                     (HttpMethod.Post, $"openapi/v1/{Oid}/sites/{Osite}/devices/02-00-00-00-00-01/reboot"),
                     (HttpMethod.Get, $"openapi/v1/{Oid}/sites/{Osite}/wireless-network/ssids/s1"),
                 })
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(new HttpRequestMessage(method, new Uri(server.BaseUri, path)), Ct));
        Assert.Empty(server.Requests);
        Assert.Equal(5, audit.Entries.Count(e => e.Outcome == "blockiert"));
        // Positivkontrolle: eine Leseanfrage der Liste geht hinaus.
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(server.BaseUri, $"openapi/v1/{Oid}/sites?page=1&pageSize=1000")), Ct)).Dispose();
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task Omada_authorization_header_only_on_the_omada_api_and_never_for_the_discovery()
    {
        await using var server = new TestHttpServer(tls: true);
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        using (var unifi = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.UniFi)))
            Assert.Throws<ReadOnlyViolationException>(() => unifi.SetWlanAuthorization("Bearer zzzqa"));
        using (var omada = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.Omada)))
        {
            Assert.Throws<ReadOnlyViolationException>(() => omada.SetWlanAuthorization("Bearer zzzqa\r\nX-Evil: 1"));
            Assert.Throws<ReadOnlyViolationException>(() => omada.SetWlanAuthorization("Basic zzzqa"));
            Assert.Throws<ReadOnlyViolationException>(() => omada.SetWlanAuthorization("Bearer "));
        }
        using (var discovery = new SafeHttp(settings.ForDiscovery(TimeSpan.FromSeconds(5)), HttpWritePolicy.ForWlan(WlanApiKind.Omada)))
        {
            discovery.SetWlanAuthorization("AccessToken=AT-zzzqa");
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => discovery.GetAsync(new Uri(server.BaseUri, "api/info"), Ct));
        }
        Assert.Empty(server.Requests);
        // Positivkontrolle: mit geprüften Zertifikaten geht der Header hinaus, unverändert.
        using var checkedHttp = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.Omada));
        checkedHttp.SetWlanAuthorization("AccessToken=AT-zzzqa");
        (await checkedHttp.GetAsync(new Uri(server.BaseUri, "api/info"), Ct)).Dispose();
        Assert.Contains("Authorization: AccessToken=AT-zzzqa", Assert.Single(server.Requests), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("/openapi/v1/" + Oid + "/sites/")]
    [InlineData("/openapi/v1/" + Oid + "//sites")]
    [InlineData("/OpenAPI/v1/" + Oid + "/sites")]
    [InlineData("/openapi/v1/" + Oid + "/Sites")]
    [InlineData("/openapi/v1/" + Oid + "/sites;x=1")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=1&&pageSize=10")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=1&pageSize=0")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=1&pageSize=")]
    [InlineData("/openapi/v1/" + Oid + "/sites?page=1%0A&pageSize=10")]
    public async Task Omada_near_misses_of_the_list_are_rejected(string path) => Assert.NotNull(await CheckOmada(HttpMethod.Get, path));

    [Fact]
    public async Task Omada_only_get_and_post_and_no_duplicate_token_keys()
    {
        const string token = "/openapi/authorize/token?grant_type=client_credentials";
        var ok = """{"omadacId":"0a1b2c3d4e5f60718293a4b5c6d7e8f9","client_id":"a","client_secret":"b"}""";
        Assert.NotNull(await CheckOmada(HttpMethod.Put, token, ok));
        Assert.NotNull(await CheckOmada(HttpMethod.Patch, token, ok));
        Assert.NotNull(await CheckOmada(HttpMethod.Head, "/openapi/v1/" + Oid + "/sites"));
        Assert.NotNull(await CheckOmada(HttpMethod.Post, token, """{"omadacId":"x","omadacId":"y","client_id":"a","client_secret":"b"}"""));
        // Positivkontrolle: dasselbe als POST bzw. GET geht.
        Assert.Null(await CheckOmada(HttpMethod.Post, token, ok));
        Assert.Null(await CheckOmada(HttpMethod.Get, "/openapi/v1/" + Oid + "/sites"));
    }

    [Theory]
    [InlineData("Bearer zzzqa\n")]
    [InlineData("AccessToken=zzzqa\n")]
    [InlineData("AccessToken=zzzqa\r\nX-Evil: 1")]
    [InlineData("AccessToken=zz qa")]
    [InlineData("bearer zzzqa")]
    public void Omada_authorization_header_rejects_line_breaks_and_other_forms(string value)
    {
        Assert.False(WlanApiPolicy.IsOmadaAuthorization(value));
        // Gegenprobe: die beiden erlaubten Formen.
        Assert.True(WlanApiPolicy.IsOmadaAuthorization("Bearer AK-zzzqa"));
        Assert.True(WlanApiPolicy.IsOmadaAuthorization("AccessToken=AT-zzzqa"));
    }

    [Fact]
    public void Omada_ids_end_without_a_line_break() =>
        Assert.Equal((true, false, false), (WlanApiPolicy.IsOmadaId("abc0"), WlanApiPolicy.IsOmadaId("abc0\n"), WlanApiPolicy.IsOmadaId("ab.c")));
}
