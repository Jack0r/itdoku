using System.Net;
using System.Text;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using P = ItDoku.Transports.Http.FirewallApiPolicy;

namespace ItDoku.Tests;

/// <summary>
/// Wächter der Firewall-APIs: Bei Firewalls sagt die Methode nichts (PAN-OS schreibt per GET, Sophos liest per POST), also
/// zählt nur die Freigabeliste aus Pfad, Parametern und Inhalt. Jede gesperrte Form muss abgewiesen werden, bevor etwas beim
/// Gerät ankommt; die erlaubte Form muss durchgehen (Positivkontrolle).
/// </summary>
public sealed class FirewallApiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static TransportSettings Settings(MemoryAuditSink? audit = null) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };

    internal static CredentialProfile Key(string secret = "zzzqa-key-0123456789") =>
        new() { Name = "ZZZ QA Firewall", Kind = CredentialKind.ApiKey, Purpose = CredentialPurpose.Firewall, Secret = CredentialProfile.ToSecure(secret) };

    internal static CredentialProfile Login(string user = "zzzqa-api", string password = "zzzqa-pass<&>") =>
        new() { Name = "ZZZ QA Sophos", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.Firewall, Secret = CredentialProfile.ToSecure(password) };

    // ---------- PAN-OS: Formular ----------

    [Theory]
    [InlineData("type=config&action=show&xpath=%2Fconfig%2Fmgt-config%2Fusers")]
    [InlineData("type=op&cmd=%3Cshow%3E%3Csystem%3E%3Cinfo%3E%3C%2Finfo%3E%3C%2Fsystem%3E%3C%2Fshow%3E")]
    public void Pan_reads_on_the_list_pass(string body) => Assert.Null(P.CheckPanForm(body));

    [Theory]
    [InlineData("type=config&action=set&xpath=%2Fconfig%2Fmgt-config%2Fusers&element=%3Cx%2F%3E")]
    [InlineData("type=config&action=edit&xpath=%2Fconfig%2Fmgt-config%2Fusers")]
    [InlineData("type=config&action=delete&xpath=%2Fconfig%2Fmgt-config%2Fusers")]
    [InlineData("type=config&action=get&xpath=%2Fconfig%2Fmgt-config%2Fusers")] // Kandidat statt laufender Konfiguration: nicht freigegeben
    [InlineData("type=config&action=show&xpath=%2Fconfig")] // ganze Konfiguration
    [InlineData("type=config&action=show&xpath=%2Fconfig%2Fmgt-config%2Fusers&xpath=%2Fconfig")] // doppeltes Feld
    [InlineData("type=config&action=show&xpath=%2Fconfig%2Fmgt-config%2Fusers&target=1")] // zusätzliches Feld
    [InlineData("type=commit&cmd=%3Ccommit%3E%3C%2Fcommit%3E")]
    [InlineData("type=keygen&user=admin&password=x")]
    [InlineData("type=export&category=configuration")]
    [InlineData("type=op&cmd=%3Crequest%3E%3Crestart%3E%3Csystem%3E%3C%2Fsystem%3E%3C%2Frestart%3E%3C%2Frequest%3E")]
    [InlineData("type=op&cmd=%3Cshow%3E%3Csystem%3E%3Cinfo%3E%3C%2Finfo%3E%3C%2Fsystem%3E%3C%2Fshow%3E%20")] // nicht wörtlich
    [InlineData("type=user-id&cmd=x")]
    [InlineData("type=config&action=show&xpath=%2Fconfig%2Fmgt-config%2Fusers&XPATH=%2Fconfig")] // dasselbe Feld in anderer Schreibweise
    [InlineData("TYPE=config&action=show&xpath=%2Fconfig%2Fmgt-config%2Fusers")]
    [InlineData("")]
    public void Pan_everything_else_is_rejected(string body) => Assert.NotNull(P.CheckPanForm(body));

    // ---------- Sophos: reqxml ----------

    private const string SophosOk = "<Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request>";

    [Theory]
    [InlineData(SophosOk)]
    [InlineData("<Request APIVersion=\"2000.1\">\n  <Login><Username>a</Username><Password>b</Password></Login>\n  <Get><IPHost></IPHost></Get>\n</Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><User/></Get></Request>")]
    public void Sophos_get_on_the_list_passes(string xml) => Assert.Null(P.CheckSophosXml(xml));

    [Theory]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Set><FirewallRule/></Set></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Remove><FirewallRule/></Remove></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get><Set><IPHost/></Set></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/><IPHost/></Get></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule><Filter><key name='Name' criteria='='>x</key></Filter></FirewallRule></Get></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><BackupRestore/></Get></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><LiveUserLogin/></Get></Request>")]
    [InlineData("<Request><LiveUserLogin><Username>a</Username><Password>b</Password></LiveUserLogin><Get><FirewallRule/></Get></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password><Extra/></Login><Get><FirewallRule/></Get></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule transactionid='1'/></Get></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><!-- x --><FirewallRule/></Get></Request>")]
    [InlineData("<?xml version='1.0'?><!DOCTYPE Request [<!ENTITY e 'x'>]><Request><Login><Username>&e;</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request>")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request><Request/>")]
    [InlineData("<Request xmlns='urn:x'><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request>")]
    [InlineData("kein xml")]
    [InlineData("<Request><Login><?pi x?><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request>")]
    [InlineData("<Request><Login><!-- x --><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request>")]
    [InlineData("<!-- nur ein Kommentar -->")]
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><HAConfigure/></Get></Request>")] // Passphrase
    [InlineData("<Request><Login><Username>a</Username><Password>b</Password></Login><Get><Admin/></Get></Request>")] // gibt es nicht
    [InlineData("<?xml version=\"1.0\" encoding=\"utf-16\"?><Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request>")]
    public void Sophos_everything_else_is_rejected(string xml) => Assert.NotNull(P.CheckSophosXml(xml));

    // ---------- FortiGate über die Leitung ----------

    [Fact]
    public async Task Forti_get_on_the_list_goes_out_with_the_token_in_the_header()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(200, """{"results":[{"name":"zzzqa"}]}"""), tls: true);
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.FortiGate, Key(), "127.0.0.1", server.Port);
        using var doc = await api.FortiGetAsync("cmdb/firewall/policy", "root", Ct);
        Assert.Equal("zzzqa", doc!.RootElement.GetProperty("results")[0].GetProperty("name").GetString());
        var request = Assert.Single(server.Requests);
        Assert.StartsWith("GET /api/v2/cmdb/firewall/policy?vdom=root HTTP/1.1", request, StringComparison.Ordinal);
        Assert.Contains("Authorization: Bearer zzzqa-key-0123456789", request, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("GET", "api/v2/monitor/system/config/backup?scope=global")]
    [InlineData("GET", "api/v2/cmdb/vpn.ipsec/phase1-interface?plain-text-password=1")]
    [InlineData("GET", "api/v2/cmdb/firewall/policy?access_token=x")]
    [InlineData("GET", "api/v2/cmdb/firewall/policy?vdom=root&with_meta=1")]
    [InlineData("GET", "api/v2/cmdb/firewall/policy/../../monitor/system/config/backup")]
    [InlineData("GET", "api/v2/cmdb/firewall/policy%2F1")]
    [InlineData("GET", "api/v2/cmdb/firewall/policy/1")]
    [InlineData("POST", "api/v2/monitor/system/os/reboot")]
    [InlineData("PUT", "api/v2/cmdb/firewall/policy")]
    [InlineData("DELETE", "api/v2/cmdb/firewall/policy")]
    [InlineData("HEAD", "api/v2/cmdb/firewall/policy")]
    [InlineData("GET", "API/v2/cmdb/firewall/policy")]
    [InlineData("GET", "api/v2/cmdb/firewall/Policy")]
    [InlineData("GET", "api/v2//cmdb/firewall/policy")]
    [InlineData("GET", "api/v2/cmdb/firewall/%2e%2e/%2e%2e/monitor/system/config/backup")]
    [InlineData("GET", "api/v2/monitor/system/firmware")] // nicht gebraucht, fragt womöglich FortiGuard
    public async Task Forti_anything_off_the_list_is_blocked_before_the_device_sees_it(string method, string path)
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(200, "{}"), tls: true);
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Settings(audit), HttpWritePolicy.ForFirewall(FirewallApiKind.FortiGate), target: "127.0.0.1", deviceAccounts: true);
        using var request = new HttpRequestMessage(new HttpMethod(method), new Uri(server.BaseUri, path));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(request, Ct));
        Assert.Empty(server.Requests);
        Assert.Contains(audit.Entries, e => e.Outcome == "blockiert");
        // Positivkontrolle über dieselbe Instanz: ein freigegebener Pfad geht durch.
        using var ok = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(server.BaseUri, "api/v2/monitor/system/status")), Ct);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
    }

    [Fact]
    public async Task Forti_rejected_token_counts_only_for_this_device()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(401, "{}"), tls: true);
        var key = Key();
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.FortiGate, key, "127.0.0.1", server.Port);
        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => api.FortiGetAsync("monitor/system/status", null, Ct));
        Assert.True(ex.TargetOnly);
        Assert.False(key.IsDisabled);
    }

    [Fact]
    public async Task Forti_token_never_goes_over_plain_http()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(200, "{}"));
        using var http = new SafeHttp(Settings(), HttpWritePolicy.ForFirewall(FirewallApiKind.FortiGate), target: "127.0.0.1", deviceAccounts: true);
        http.SetBearer("zzzqa-key");
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(server.BaseUri, "api/v2/monitor/system/status")), Ct));
        Assert.Equal(0, server.Connections);
    }

    // ---------- PAN-OS über die Leitung ----------

    [Fact]
    public async Task Pan_reads_go_as_form_post_with_the_key_in_the_header()
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(200, "<response status=\"success\"><result><system><hostname>zzzqa-pa</hostname></system></result></response>"), tls: true);
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.PanOs, Key(), "127.0.0.1", server.Port);
        var result = await api.PanOpAsync(P.PanSystemInfo, Ct);
        Assert.Equal("zzzqa-pa", result.Element("system")!.Element("hostname")!.Value);
        var request = Assert.Single(server.Requests);
        Assert.StartsWith("POST /api/ HTTP/1.1", request, StringComparison.Ordinal);
        Assert.Contains("X-PAN-KEY: zzzqa-key-0123456789", request, StringComparison.Ordinal);
        Assert.Contains("type=op&cmd=%3Cshow%3E", request, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-key", request.Split("\r\n")[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pan_write_forms_are_blocked_even_when_sent_directly()
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(200, "<response status=\"success\"><result/></response>"), tls: true);
        using var http = new SafeHttp(Settings(), HttpWritePolicy.ForFirewall(FirewallApiKind.PanOs), target: "127.0.0.1", deviceAccounts: true);
        foreach (var (method, path, form) in new (string, string, KeyValuePair<string, string>[]?)[]
                 {
                     ("POST", "api/", [new("type", "config"), new("action", "set"), new("xpath", P.PanDevice + "/deviceconfig/system"), new("element", "<x/>")]),
                     ("POST", "api/", [new("type", "commit"), new("cmd", "<commit></commit>")]),
                     ("GET", "api/?type=config&action=set&xpath=/config", null),
                     ("POST", "api/?type=commit", [new("type", "op"), new("cmd", P.PanSystemInfo)]),
                     ("POST", "php/login.php", [new("type", "op"), new("cmd", P.PanSystemInfo)]),
                 })
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), new Uri(server.BaseUri, path)) { Content = form is null ? null : new FormUrlEncodedContent(form) };
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(request, Ct));
        }
        Assert.Empty(server.Requests);
        // Positivkontrolle: dieselbe Instanz, freigegebene Form.
        using var ok = new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/"))
        {
            Content = new FormUrlEncodedContent([new("type", "op"), new("cmd", P.PanSystemInfo)]),
        };
        using var response = await http.SendAsync(ok, Ct);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task Pan_invalid_key_counts_only_for_this_device()
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(403, "<response status = 'error' code = '403'><result><msg>Invalid Credential</msg></result></response>"), tls: true);
        var key = Key();
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.PanOs, key, "127.0.0.1", server.Port);
        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => api.PanOpAsync(P.PanSystemInfo, Ct));
        Assert.True(ex.TargetOnly);
        // Gegenprobe: ein anderer Fehler des Geräts ist kein Anmeldefehler.
        await using var other = TestHttpServer.ForRequests(_ => Xml(200, "<response status=\"error\"><msg><line>Malformed Request</line></msg></response>"), tls: true);
        using var api2 = new SafeFirewallApi(Settings(), FirewallApiKind.PanOs, key, "127.0.0.1", other.Port);
        var io = await Assert.ThrowsAsync<IOException>(() => api2.PanConfigAsync(P.PanVsys + "/global-protect", Ct));
        Assert.Contains("Malformed Request", io.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Pan_missing_branch_is_empty_only_for_configuration()
    {
        foreach (var body in new[]
                 {
                     "<response status=\"success\" code=\"7\"><result/></response>",
                     "<response status=\"error\" code=\"7\"><msg><line>No such node</line></msg></response>",
                     "<response status=\"error\"><msg><line>No such node</line></msg></response>",
                 })
        {
            await using var server = TestHttpServer.ForRequests(_ => Xml(200, body), tls: true);
            using var api = new SafeFirewallApi(Settings(), FirewallApiKind.PanOs, Key(), "127.0.0.1", server.Port);
            Assert.False((await api.PanConfigAsync(P.PanVsys + "/global-protect", Ct)).HasElements);
            // Gegenprobe: Ein Anzeigebefehl ohne Ergebnis ist ein Fehler, keine leere Antwort.
            if (body.Contains("error", StringComparison.Ordinal))
                await Assert.ThrowsAsync<IOException>(() => api.PanOpAsync(P.PanRuleHits, Ct));
        }
    }

    [Fact]
    public async Task Pan_error_messages_carry_only_the_message_text()
    {
        // Eine Fehlerantwort mit Inhalt, aber ohne <msg>: Nichts davon darf in die Meldung (sie wird zum Hinweis im Dokument).
        foreach (var attributes in new[] { "status=\"error\"", "status=\"error\" code=\"16\"" })
        {
            await using var server = TestHttpServer.ForRequests(_ => Xml(200, $"<response {attributes}><result><system><authpwd>zzzqaAuthGeheim</authpwd></system></result></response>"), tls: true);
            using var api = new SafeFirewallApi(Settings(), FirewallApiKind.PanOs, Key(), "127.0.0.1", server.Port);
            var ex = await Assert.ThrowsAsync<IOException>(() => api.PanConfigAsync(P.PanDevice + "/deviceconfig/system", Ct));
            Assert.DoesNotContain("zzzqa", ex.Message, StringComparison.Ordinal);
        }
        // Positivkontrolle: Der Meldungstext des Geräts erscheint.
        await using var withMsg = TestHttpServer.ForRequests(_ => Xml(200, "<response status=\"error\" code=\"16\"><msg><line>Unauthorized request</line></msg></response>"), tls: true);
        using var api2 = new SafeFirewallApi(Settings(), FirewallApiKind.PanOs, Key(), "127.0.0.1", withMsg.Port);
        Assert.Contains("Unauthorized request", (await Assert.ThrowsAsync<IOException>(() => api2.PanConfigAsync(P.PanDevice + "/deviceconfig/system", Ct))).Message, StringComparison.Ordinal);
    }

    // ---------- Sophos über die Leitung ----------

    [Fact]
    public async Task Sophos_get_goes_as_multipart_post_without_credentials_in_the_address()
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(200,
            "<Response APIVersion=\"2000.1\"><Login><status>Authentication Successful</status></Login><FirewallRule transactionid=\"\"><Name>zzzqa</Name></FirewallRule></Response>"), tls: true);
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, Login(), "127.0.0.1", server.Port);
        var response = await api.SophosGetAsync("FirewallRule", Ct);
        Assert.Equal("zzzqa", Assert.Single(response).Element("Name")!.Value);
        Assert.True(api.SophosLoginAccepted);
        var request = Assert.Single(server.Requests);
        Assert.StartsWith("POST /webconsole/APIController HTTP/1.1", request, StringComparison.Ordinal);
        Assert.Contains("name=reqxml", request, StringComparison.Ordinal);
        // Sonderzeichen im Kennwort sind maskiert, kein eingeschleustes XML.
        Assert.Contains("<Password>zzzqa-pass&lt;&amp;&gt;</Password>", request, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa", request.Split("\r\n")[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sophos_entity_off_the_list_is_blocked()
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(200, "<Response/>"), tls: true);
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, Login(), "127.0.0.1", server.Port);
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => api.SophosGetAsync("BackupRestore", Ct));
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task Sophos_authentication_failure_counts_only_for_this_device()
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(200,
            "<Response APIVersion=\"2000.1\"><Login><status>Authentication Failure</status></Login></Response>"), tls: true);
        var login = Login();
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, login, "127.0.0.1", server.Port);
        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => api.SophosGetAsync("FirewallRule", Ct));
        Assert.True(ex.TargetOnly);
        Assert.False(login.IsDisabled);
        // Gegenprobe: API ausgeschaltet ist ein Gerätefehler mit Text, kein Anmeldefehler.
        await using var off = TestHttpServer.ForRequests(_ => Xml(200, "<Response><Status code=\"532\">You need to enable the API Configuration.</Status></Response>"), tls: true);
        using var api2 = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, login, "127.0.0.1", off.Port);
        var io = await Assert.ThrowsAsync<IOException>(() => api2.SophosGetAsync("FirewallRule", Ct));
        Assert.Contains("532", io.Message, StringComparison.Ordinal);
        Assert.False(api2.SophosLoginAccepted);
    }

    private const string SophosLoginOk = "<Response APIVersion=\"2000.2\"><Login><status>Authetication Successful</status></Login>";

    [Theory]
    [InlineData("Authentication Unsuccessful")]
    [InlineData("Login denied")]
    [InlineData("")]
    public async Task Sophos_only_known_success_texts_count_as_accepted(string status)
    {
        // Jeder andere Anmeldestatus ist eine Ablehnung, auch wenn er „success“ enthält oder „fail“ nicht.
        await using var server = TestHttpServer.ForRequests(_ => Xml(200, $"<Response><Login><status>{status}</status></Login><FirewallRule><Name>a</Name></FirewallRule></Response>"), tls: true);
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, Login(), "127.0.0.1", server.Port);
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => api.SophosGetAsync("FirewallRule", Ct));
        Assert.False(api.SophosLoginAccepted);
    }

    [Fact]
    public async Task Sophos_requests_must_be_one_reqxml_part_without_address_parameters()
    {
        const string ok = "<Request><Login><Username>a</Username><Password>b</Password></Login><Get><FirewallRule/></Get></Request>";
        static HttpRequestMessage Post(string path, HttpContent content) => new(HttpMethod.Post, "https://127.0.0.1:4444" + path) { Content = content };
        static MultipartFormDataContent Parts(params (string Name, string Xml)[] parts)
        {
            var m = new MultipartFormDataContent();
            foreach (var (name, xml) in parts) m.Add(new StringContent(xml), name);
            return m;
        }
        Assert.NotNull(await P.CheckAsync(FirewallApiKind.Sophos, Post(P.SophosPath, new StringContent(ok)), Ct));
        Assert.NotNull(await P.CheckAsync(FirewallApiKind.Sophos, Post(P.SophosPath, Parts(("reqxml", ok), ("reqxml", ok))), Ct));
        Assert.NotNull(await P.CheckAsync(FirewallApiKind.Sophos, Post(P.SophosPath, Parts(("other", ok))), Ct));
        Assert.NotNull(await P.CheckAsync(FirewallApiKind.Sophos, Post(P.SophosPath + "?SecureStorageMasterKey=x", Parts(("reqxml", ok))), Ct));
        Assert.NotNull(await P.CheckAsync(FirewallApiKind.Sophos, Post("/webconsole/Controller", Parts(("reqxml", ok))), Ct));
        // Positivkontrolle: genau ein Feld reqxml an den freigegebenen Pfad.
        Assert.Null(await P.CheckAsync(FirewallApiKind.Sophos, Post(P.SophosPath, Parts(("reqxml", ok))), Ct));
    }

    private static async Task<IOException> SophosFails(string body, string entity = "FirewallRule")
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(200, body), tls: true);
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, Login(), "127.0.0.1", server.Port);
        return await Assert.ThrowsAsync<IOException>(() => api.SophosGetAsync(entity, Ct));
    }

    [Theory]
    [InlineData("<FirewallRule transactionid=\"\"><Status>Number of records Zero.</Status></FirewallRule>")]
    [InlineData("<FirewallRule transactionid=\"\"><Status>No. of records Zero.</Status></FirewallRule>")]
    public async Task Sophos_zero_records_is_an_empty_list(string entity)
    {
        await using var server = TestHttpServer.ForRequests(_ => Xml(200, SophosLoginOk + entity + "</Response>"), tls: true);
        using var api = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, Login(), "127.0.0.1", server.Port);
        Assert.Empty(await api.SophosGetAsync("FirewallRule", Ct));
        // Gegenprobe: Einträge neben der Meldung zählen, Einträge anderer Entities nicht.
        await using var mixed = TestHttpServer.ForRequests(_ => Xml(200, SophosLoginOk + "<IPHost><Name>x</Name></IPHost><FirewallRule><Name>a</Name></FirewallRule>"
                                                                       + "<FirewallRule><Name>b</Name></FirewallRule></Response>"), tls: true);
        using var api2 = new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, Login(), "127.0.0.1", mixed.Port);
        Assert.Equal(["a", "b"], (await api2.SophosGetAsync("FirewallRule", Ct)).Select(r => r.Element("Name")!.Value));
    }

    [Fact]
    public async Task Sophos_errors_carry_only_the_message_text()
    {
        // Fehler einer Entity (z. B. fehlende Rechte): nur der Meldungstext, nie mitgelieferte Elemente.
        var io = await SophosFails(SophosLoginOk + "<FirewallRule><Status code=\"599\">Not having privilege<Secret>zzzqa-geheim</Secret></Status></FirewallRule></Response>");
        Assert.Contains("599", io.Message, StringComparison.Ordinal);
        Assert.Contains("Not having privilege", io.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-geheim", io.Message, StringComparison.Ordinal);
        // Allgemeine Fehler unter <Response> ebenso.
        io = await SophosFails("<Response><Status code=\"541\">Operation failed<Secret>zzzqa-geheim</Secret></Status></Response>");
        Assert.Contains("Operation failed", io.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-geheim", io.Message, StringComparison.Ordinal);
        Assert.Contains("API-Freigabeliste", (await SophosFails("<Response><Status code=\"534\">x</Status></Response>")).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("<html><body>Anmeldung</body></html>", "keine Antwort der Sophos-API")]
    [InlineData("<Response APIVersion=\"2000.2\"><FirewallRule><Name>a</Name></FirewallRule></Response>", "ohne Anmeldebestätigung")]
    [InlineData(SophosLoginOk + "<IPHost><Name>a</Name></IPHost></Response>", "keine Angaben zu FirewallRule")]
    public async Task Sophos_answers_that_are_not_from_the_api_are_errors(string body, string message) =>
        Assert.Contains(message, (await SophosFails(body)).Message, StringComparison.Ordinal);

    // ---------- Profile ----------

    [Theory]
    [InlineData("", false)]
    [InlineData("zzzqa\r\nX-Evil: 1", false)]
    [InlineData("zzzqä", false)]
    [InlineData("zzzqa-ABC_123=/+", true)]
    public void Secrets_must_be_printable_ascii(string secret, bool ok) => Assert.Equal(ok, SafeFirewallApi.SecretProblem(secret) is null);

    [Fact]
    public void Api_keys_never_go_through_plain_safe_http()
    {
        // Ein Schlüssel als Basic-Anmeldung ginge an der Freigabeliste je Hersteller vorbei.
        Assert.Throws<ArgumentException>(() => new SafeHttp(Settings(), basicAuth: Key()));
        // Gegenprobe: Benutzer und Kennwort gehen.
        using var ok = new SafeHttp(Settings(), basicAuth: Login());
    }

    [Fact]
    public void Wrong_profile_kind_is_refused()
    {
        Assert.Throws<ArgumentException>(() => new SafeFirewallApi(Settings(), FirewallApiKind.FortiGate, Login(), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeFirewallApi(Settings(), FirewallApiKind.Sophos, Key(), "127.0.0.1", 443));
        // Gegenprobe: passende Art geht.
        using var ok = new SafeFirewallApi(Settings(), FirewallApiKind.PanOs, Key(), "127.0.0.1", 443);
    }

    internal static string Xml(int status, string body)
    {
        var bytes = Encoding.UTF8.GetByteCount(body);
        return $"HTTP/1.1 {status} X\r\nContent-Type: application/xml\r\nConnection: close\r\nContent-Length: {bytes}\r\n\r\n{body}";
    }
}
