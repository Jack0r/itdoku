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
}
