using System.Text;
using System.Text.Json;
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
/// Cisco Catalyst 9800 über RESTCONF gegen einen nachgebauten Controller: Wächter (nur GET auf die wörtliche Freigabeliste),
/// Abbildung ins gemeinsame WLAN-Modell, keine Geheimnisse in Daten, Hinweisen, Dokument und Audit, Verhalten bei Ablehnung und
/// fehlenden Rechten. Nicht lokal testbar: ein echter Controller (ob er fields beachtet, Antworten bei NACM-Leseregeln, Einheit
/// der Kanalbreite).
/// </summary>
public sealed class CiscoTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Profile(string password = CiscoFake.Password, string user = CiscoFake.User) => ArubaTests.Profile(user, password);

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(CiscoFake fake, CredentialProfile? profile = null, Action? loginAccepted = null)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"cisco-9800:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "wlan", Target = target.Address, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        var audit = new MemoryAuditSink();
        var ctx = new CollectContext(target, profile ?? Profile(), Settings(audit), output, _ => { }, Ct, loginAccepted: loginAccepted);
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

    // ---------- Wächter ----------

    private static async Task<string?> Check(HttpMethod method, string pathAndQuery, string? body = null)
    {
        using var request = new HttpRequestMessage(method, "https://192.0.2.9" + pathAndQuery)
        {
            Content = body is null ? null : new StringContent(body, Encoding.UTF8, "application/yang-data+json"),
        };
        return await WlanApiPolicy.CheckAsync(WlanApiKind.CiscoRestconf, request, Ct);
    }

    public static TheoryData<string> Allowed => [.. WlanApiPolicy.CiscoRequests];

    [Theory]
    [MemberData(nameof(Allowed))]
    public async Task Requests_on_the_list_pass_unchanged(string request)
    {
        Assert.Null(await Check(HttpMethod.Get, request));
        // So wie der Leser die Adresse baut, bleibt sie wörtlich (sonst stünde auf der Liste etwas anderes als gesendet wird).
        Assert.Equal(request, new Uri(new Uri("https://192.0.2.9:443"), request).PathAndQuery);
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Patch, HttpMethod.Delete, HttpMethod.Head })
            Assert.NotNull(await Check(method, request));
        Assert.NotNull(await Check(HttpMethod.Get, request, "{}"));
    }

    [Theory]
    // Ganze Konfiguration mit Kennwörtern, Schlüsseln und PSKs
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/username")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/username?fields=name;privilege;secret")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/username=zzzqa?fields=name;privilege")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/radius")]
    // WLANs ohne bzw. mit anderen Feldern (psk, wep-key)
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/wlan-cfg-entries")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/wlan-cfg-entries?fields=wlan-cfg-entry(profile-name;psk)")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/wlan-cfg-entries/wlan-cfg-entry=ZZZQA-Corp")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data")]
    // Verwaltungskonto der APs, Clients
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-site-cfg:site-cfg-data")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-client-oper:client-oper-data")]
    // Abwandlungen einer freigegebenen Anfrage
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/hostname?depth=5")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/hostname?fields=hostname")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/hostname/")]
    [InlineData("/restconf/data/cisco-ios-xe-native:native/hostname")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/%2568ostname")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native%2Fhostname")]
    [InlineData("/restconf/data/Cisco-IOS-XE-aaa-oper:aaa-data/aaa-radius-stats")]
    [InlineData("/restconf/data/Cisco-IOS-XE-aaa-oper:aaa-data/aaa-radius-stats?fields=group-name;radius-server-ip;auth-port;acct-port&depth=1")]
    [InlineData("/restconf/data/Cisco-IOS-XE-aaa-oper:aaa-data/aaa-radius-stats?fields=group-name%3Bradius-server-ip%3Bauth-port%3Bacct-port")]
    [InlineData("/restconf/operations/cisco-ia:save-config")]
    [InlineData("/restconf")]
    [InlineData("/.well-known/host-meta")]
    public async Task Everything_else_is_rejected(string request) => Assert.NotNull(await Check(HttpMethod.Get, request));

    [Theory]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/%68ostname")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/x/../hostname")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/./hostname")]
    public async Task Spellings_that_net_normalizes_are_checked_and_sent_as_the_listed_request(string spelling)
    {
        // .NET bringt die Adresse vor dem Wächter in die übliche Form; geprüft und gesendet wird genau diese.
        Assert.Equal(WlanApiPolicy.CiscoHostname, new Uri(new Uri("https://192.0.2.9"), spelling).PathAndQuery);
        Assert.Null(await Check(HttpMethod.Get, spelling));
        await using var server = new TestHttpServer(tls: true);
        using var http = new SafeHttp(Settings(new MemoryAuditSink()), HttpWritePolicy.ForWlan(WlanApiKind.CiscoRestconf), basicAuth: Profile(), target: "127.0.0.1", deviceAccounts: true);
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(server.BaseUri, spelling.TrimStart('/'))), Ct)).Dispose();
        Assert.StartsWith("GET " + WlanApiPolicy.CiscoHostname + " ", Assert.Single(server.Requests), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rejection_reasons_never_carry_values_from_the_address()
    {
        const string secret = "ZZZQAwert0123";
        foreach (var reason in new[]
                 {
                     await Check(HttpMethod.Get, $"{WlanApiPolicy.CiscoHostname}?x={secret}"),
                     await Check(HttpMethod.Get, $"/restconf/data/Cisco-IOS-XE-native:native/username?fields={secret}"),
                     await Check(HttpMethod.Put, $"{WlanApiPolicy.CiscoHostname}?{secret}"),
                 })
        {
            Assert.NotNull(reason);
            Assert.DoesNotContain(secret, reason, StringComparison.Ordinal);
        }
        // Gegenprobe: Der Pfad steht im Grund.
        Assert.Contains("native/username", await Check(HttpMethod.Get, $"/restconf/data/Cisco-IOS-XE-native:native/username?fields={secret}"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Guard_stops_writes_before_they_reach_the_controller()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Settings(audit), HttpWritePolicy.ForWlan(WlanApiKind.CiscoRestconf), basicAuth: Profile(), target: "127.0.0.1", deviceAccounts: true);
        var b = server.BaseUri;
        foreach (var (method, path) in new[]
                 {
                     (HttpMethod.Get, "restconf/data/Cisco-IOS-XE-native:native"),
                     (HttpMethod.Patch, "restconf/data/Cisco-IOS-XE-native:native/hostname"),
                     (HttpMethod.Post, "restconf/operations/cisco-ia:save-config"),
                     (HttpMethod.Delete, WlanApiPolicy.CiscoWlans.TrimStart('/')),
                 })
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(new HttpRequestMessage(method, new Uri(b, path)), Ct));
        Assert.Empty(server.Requests);
        Assert.Equal(4, audit.Entries.Count(e => e.Outcome == "blockiert"));

        // Positivkontrolle: eine Anfrage der Liste geht hinaus.
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(b, WlanApiPolicy.CiscoHostname.TrimStart('/'))), Ct)).Dispose();
        Assert.Single(server.Requests);
    }

    // ---------- Lesen ----------

    [Fact]
    public async Task Reads_a_controller_into_the_common_model()
    {
        var fake = new CiscoFake();
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        Assert.Equal(1, accepted);
        var d = output.Data["wlan"]!;
        var s = d["system"];
        Assert.Equal(("cisco-9800", "Cisco", "Catalyst 9800 (C9800-40-K9)", "17.12.3", "zzzqa-wlc01"),
            (Str(d, "platform"), Str(d, "vendor"), Str(s, "controller"), Str(s, "version"), Str(s, "hostname")));
        Assert.Equal("ZZZQA-Lager,ZZZQA-Zentrale", string.Join(",", d["sites"]!.AsArray().Select(x => Str(x, "name"))));

        var wlc = Named(d, "devices", "zzzqa-wlc01");
        Assert.Equal(("Controller", "C9800-40-K9", "ZZZQA9800SN", "17.12.3"), (Str(wlc, "type"), Str(wlc, "model"), Str(wlc, "serial"), Str(wlc, "firmware")));
        var ap = Named(d, "devices", "zzzqa-ap-flur");
        Assert.Equal(("ZZZQA-Zentrale", "Access Point", "C9120AXI-E", "192.0.2.31", "02:00:00:00:00:31", "ZZZQAAP0031", "17.12.3.0", "verbunden", "true"),
            (Str(ap, "site"), Str(ap, "type"), Str(ap, "model"), Str(ap, "ip"), Str(ap, "mac"), Str(ap, "serial"), Str(ap, "firmware"), Str(ap, "state"), Str(ap, "connected")));
        Assert.Equal("2,4 GHz Kanal 6 (20 MHz); 5 GHz Kanal 36 (40 MHz)", Str(ap, "radios"));
        var lager = Named(d, "devices", "zzzqa-ap-lager");
        // Ohne Ethernet-MAC die Funk-MAC; abgeschaltetes Funkmodul mit „aus“, unklare Breite (7) weggelassen.
        // Funkmodul gehört trotz MAC in Großbuchstaben zum AP.
        Assert.Equal(("Access Point (FlexConnect)", "02:00:00:00:10:0a", "lädt Software, abgeschaltet", "2,4 GHz Kanal 1 aus"),
            (Str(lager, "type"), Str(lager, "mac"), Str(lager, "state"), Str(lager, "radios")));

        var corp = Named(d, "ssids", "ZZZQA Büro");
        // Ohne Schalter in der Antwort gilt der YANG-Standard: WPA2 mit 802.1X.
        Assert.Equal(("WPA2 802.1X", "enterprise", "false", "10", "ZZZQA-PP-Buero", "true", "false"),
            (Str(corp, "security"), Str(corp, "securityClass"), Str(corp, "legacyWpa"), Str(corp, "vlan"), Str(corp, "network"), Str(corp, "enabled"), Str(corp, "hidden")));
        var psk = Named(d, "ssids", "ZZZQA Lager");
        Assert.Equal(("WPA + WPA2 PSK", "personal", "true", "10, ZZZQA-GAST", "ZZZQA-PP-Buero, ZZZQA-PP-Gast"),
            (Str(psk, "security"), Str(psk, "securityClass"), Str(psk, "legacyWpa"), Str(psk, "vlan"), Str(psk, "network")));
        var guest = Named(d, "ssids", "ZZZQA Gast");
        Assert.Equal(("offen mit Web-Anmeldung", "open", "true", "ZZZQA-GAST"), (Str(guest, "security"), Str(guest, "securityClass"), Str(guest, "hidden"), Str(guest, "vlan")));
        var wep = Named(d, "ssids", "ZZZQA Alt");
        Assert.Equal(("WEP", "wep", "false"), (Str(wep, "security"), Str(wep, "securityClass"), Str(wep, "enabled")));
        var sae = Named(d, "ssids", "ZZZQA Neu");
        Assert.Equal(("WPA3 SAE", "personal", "false", null), (Str(sae, "security"), Str(sae, "securityClass"), Str(sae, "legacyWpa"), Str(sae, "enabled")));

        Assert.Equal(("10", "true"), (Str(Named(d, "networks", "ZZZQA-PP-Buero"), "vlan"), Str(Named(d, "networks", "ZZZQA-PP-Buero"), "enabled")));
        // Ohne interface-name gilt der YANG-Standard „1“.
        Assert.Equal(("false", "1"), (Str(Named(d, "networks", "ZZZQA-PP-Aus"), "enabled"), Str(Named(d, "networks", "ZZZQA-PP-Aus"), "vlan")));
        var ise = Named(d, "radius", "ZZZQA-ISE");
        Assert.Equal(("192.0.2.10:1812,192.0.2.11:1812", "192.0.2.10:1813"), (J(ise["servers"]), J(ise["accounting"])));
        // Konten: nur Name und Rolle, nie password oder secret.
        var admins = d["admins"]!.AsArray();
        Assert.Equal(2, admins.Count);
        Assert.All(admins, a => Assert.Equal(["name", "role"], a!.AsObject().Select(p => p.Key).Order()));
        Assert.Equal(("Privilege 15", "Privilege 1 (Standard)"), (Str(Named(d, "admins", "zzzqa-admin"), "role"), Str(Named(d, "admins", "zzzqa-ro"), "role")));

        var findings = J(d["findings"]);
        Assert.Contains("SSID „ZZZQA Gast“ ist offen", findings, StringComparison.Ordinal);
        Assert.Contains("SSID „ZZZQA Lager“ erlaubt WPA (Version 1)", findings, StringComparison.Ordinal);
        // Abgeschaltetes WLAN (WEP) ohne Hinweis; Gegenprobe über das eingeschaltete offene WLAN oben. WPA3/SAE ist unauffällig.
        Assert.DoesNotContain("ZZZQA Alt", findings, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA Neu", findings, StringComparison.Ordinal);

        var all = Everything(output, audit);
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{CiscoFake.User}:{CiscoFake.Password}"));
        foreach (var secret in CiscoFake.Secrets.Append(CiscoFake.Password).Append(basic))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Gegenprobe: Der Basic-Kopf ging tatsächlich hinaus.
        Assert.Contains(basic, fake.Requests.First().Raw, StringComparison.Ordinal);
        // Gegenprobe: Die Antworten enthielten die Geheimnisse.
        var responses = string.Join("\n", fake.Responses);
        Assert.All(CiscoFake.Secrets, x => Assert.Contains(x, responses, StringComparison.Ordinal));

        // Genau die Anfragen der Liste, jede einmal, nur GET, jede mit Basic und YANG-JSON.
        var requests = fake.Requests.ToList();
        Assert.Equal(WlanApiPolicy.CiscoRequests.Order(StringComparer.Ordinal),
            requests.Select(r => r.Path + (r.Query.Length > 0 ? "?" + r.Query : "")).Order(StringComparer.Ordinal));
        Assert.All(requests, r =>
        {
            Assert.Equal("GET", r.Method);
            Assert.Contains("Authorization: Basic ", r.Raw, StringComparison.Ordinal);
            Assert.Contains("Accept: application/yang-data+json", r.Raw, StringComparison.Ordinal);
        });
        Assert.Equal(WlanApiPolicy.CiscoHardware, requests[0].Path + "?" + requests[0].Query);
    }

    [Fact]
    public async Task Document_shows_the_controller_chapter()
    {
        var (output, error, _) = await Collect(new CiscoFake());
        Assert.Null(error);
        var text = string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections));
        Assert.Contains("Catalyst 9800 (C9800-40-K9)", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-ap-flur", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Büro", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_rejected_first_request_is_a_rejection_here_and_nothing_else_is_sent()
    {
        var fake = new CiscoFake();
        var accepted = 0;
        var (_, error, _) = await Collect(fake, Profile("ZZZQA-falsch"), () => accepted++);
        Assert.True(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.Equal(0, accepted);
        Assert.Single(fake.Requests);
        // Ebenso, wenn der Controller das richtige Konto ablehnt (kein RESTCONF-Recht).
        var denied = new CiscoFake { RejectFrom = 1 };
        var (_, error2, _) = await Collect(denied);
        Assert.True(Assert.IsType<AuthenticationFailedException>(error2).TargetOnly);
        Assert.Single(denied.Requests);
    }

    [Fact]
    public async Task A_401_after_an_accepted_request_stops_all_further_requests()
    {
        var fake = new CiscoFake { RejectFrom = 3 };
        var (output, error, audit) = await Collect(fake);
        Assert.Null(error);
        // Die dritte Anfrage wird abgelehnt, danach geht keine mehr hinaus (das Kennwort ginge sonst mit jeder erneut).
        Assert.Equal(3, fake.Requests.Count);
        Assert.Equal(CollectStatus.Partial, output.Status);
        // Ein Hinweis für den Abbruch, nicht noch einer je Abschnitt danach.
        Assert.Contains("weitere Anfragen nicht gesendet", Assert.Single(output.Warnings), StringComparison.Ordinal);
        Assert.DoesNotContain(CiscoFake.Password, Everything(output, audit), StringComparison.Ordinal);
        // Gegenprobe: ohne Ablehnung alle neun.
        var ok = new CiscoFake();
        await Collect(ok);
        Assert.Equal(9, ok.Requests.Count);
    }

    [Fact]
    public async Task Missing_rights_or_models_cost_only_that_section()
    {
        var fake = new CiscoFake
        {
            Override = last => last switch
            {
                "username" => CiscoFake.Json(403, """{"ietf-restconf:errors":{"error":[{"error-tag":"access-denied"}]}}"""),
                "aaa-radius-stats" => CiscoFake.Json(404, """{"ietf-restconf:errors":{"error":[{"error-tag":"invalid-value"}]}}"""),
                "radio-oper-data" => TestHttpServer.Response(204),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Null(d["admins"]);
        Assert.Empty(d["radius"]!.AsArray());
        // 204 heißt „keine Daten“: kein Hinweis, die APs stehen ohne Funkmodule da.
        Assert.Null(Str(Named(d, "devices", "zzzqa-ap-flur"), "radios"));
        Assert.Equal("Cisco: RADIUS-Server, Verwaltungskonten nicht lesbar (Konto ohne Leserecht über NACM oder in dieser Version nicht vorhanden)",
            Assert.Single(output.Warnings));
        Assert.Equal(5, d["ssids"]!.AsArray().Count);
    }

    [Fact]
    public async Task A_restconf_403_on_the_first_request_costs_only_the_version()
    {
        var fake = new CiscoFake { Override = last => last == "device-hardware" ? CiscoFake.Json(403, """{"ietf-restconf:errors":{"error":[{"error-tag":"access-denied"}]}}""") : null };
        var accepted = 0;
        var (output, error, _) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        // Eine RESTCONF-Fehlerantwort statt 401 heißt: Das Konto ist angenommen, nur dieser Teil ist ihm verborgen.
        Assert.Equal(1, accepted);
        Assert.Equal(9, fake.Requests.Count);
        Assert.Equal("Cisco: Version nicht lesbar (Konto ohne Leserecht über NACM oder in dieser Version nicht vorhanden)", Assert.Single(output.Warnings));
        var d = output.Data["wlan"]!;
        // Ohne Inventar trotzdem der Controller (Hostname, ohne Modell und Seriennummer), dazu die APs.
        var wlc = Named(d, "devices", "zzzqa-wlc01");
        Assert.Equal(("Controller", null, null), (Str(wlc, "type"), Str(wlc, "model"), Str(wlc, "serial")));
        Assert.Equal(3, d["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task Ha_pair_hostname_vlans_and_lists_with_gaps()
    {
        var fake = new CiscoFake
        {
            Override = last => last switch
            {
                "device-hardware" => CiscoFake.Json(200, """
                    {"Cisco-IOS-XE-device-hardware-oper:device-hardware":{"device-inventory":[
                      {"hw-type":"hw-type-chassis","part-number":"C9800-L-F-K9","serial-number":"ZZZQAHA1"},
                      {"hw-type":"hw-type-chassis","part-number":"C9800-L-C-K9","serial-number":"ZZZQAHA2"},
                      {"hw-type":"hw-type-pem","part-number":"ZZZQA-PEM","serial-number":"ZZZQAPEM"}]}}
                    """),
                "hostname" => CiscoFake.Json(404, """{"ietf-restconf:errors":{"error":[{"error-tag":"invalid-value"}]}}"""),
                "username" => CiscoFake.Json(200, """{"Cisco-IOS-XE-native:username":[{"privilege":15},{"name":""}]}"""),
                "policy-list-entries" => CiscoFake.Json(200, """
                    {"Cisco-IOS-XE-wireless-wlan-cfg:policy-list-entries":{"policy-list-entry":[{"tag-name":"t","wlan-policies":{"wlan-policy":[
                      {"wlan-profile-name":"ZZZQA-Corp","policy-profile-name":"ZZZQA-PP-Buero"},
                      {"wlan-profile-name":"ZZZQA-Corp","policy-profile-name":"ZZZQA-PP-Aus"},
                      {"wlan-profile-name":"ZZZQA-Gast","policy-profile-name":"ZZZQA-PP-Buero"},
                      {"wlan-profile-name":"ZZZQA-Psk","policy-profile-name":"ZZZQA-PP-Buero"},
                      {"wlan-profile-name":"ZZZQA-Psk","policy-profile-name":"ZZZQA-PP-Fehlt"}]}}]}}
                    """),
                "aaa-radius-stats" => CiscoFake.Json(200, """{"Cisco-IOS-XE-aaa-oper:aaa-radius-stats":[{"group-name":"","radius-server-ip":"192.0.2.10","auth-port":1812},{"radius-server-ip":"2001:db8::10","auth-port":1812}]}"""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        // Zwei Gehäuse, ohne Hostname „Controller“ mit Nummer; Modell aus dem ersten Gehäuse.
        Assert.Equal(("C9800-L-F-K9", "ZZZQAHA1"), (Str(Named(d, "devices", "Controller (1)"), "model"), Str(Named(d, "devices", "Controller (1)"), "serial")));
        Assert.Equal(("C9800-L-C-K9", "ZZZQAHA2"), (Str(Named(d, "devices", "Controller (2)"), "model"), Str(Named(d, "devices", "Controller (2)"), "serial")));
        Assert.Equal(2, d["devices"]!.AsArray().Count(x => Str(x, "type") == "Controller"));
        Assert.Equal("Catalyst 9800 (C9800-L-F-K9)", Str(d["system"], "controller"));
        // Mehrere Profile: alle VLANs (PP-Aus mit dem YANG-Standard 1); ein unbekanntes Profil neben PP-Buero: keins
        // (Gegenprobe: Gast nur mit PP-Buero).
        Assert.Equal("1, 10", Str(Named(d, "ssids", "ZZZQA Büro"), "vlan"));
        Assert.Null(Str(Named(d, "ssids", "ZZZQA Lager"), "vlan"));
        Assert.Equal("10", Str(Named(d, "ssids", "ZZZQA Gast"), "vlan"));
        Assert.Equal("192.0.2.10:1812,[2001:db8::10]:1812", J(Named(d, "radius", "RADIUS")["servers"]));
        // Konten ohne Namen zählen nicht; bleibt keins übrig, fehlt die Liste mit Hinweis.
        Assert.Null(d["admins"]);
        Assert.Equal("Cisco: Hostname, Verwaltungskonten nicht lesbar (Konto ohne Leserecht über NACM oder in dieser Version nicht vorhanden)", Assert.Single(output.Warnings));
    }

    [Fact]
    public async Task A_foreign_answer_to_a_later_request_costs_only_that_section()
    {
        var fake = new CiscoFake { Override = last => last == "hostname" ? TestHttpServer.Response(404, "<html>nicht hier</html>") : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(9, fake.Requests.Count);
        Assert.Contains("hostname: HTTP 404 ohne RESTCONF-Fehlerantwort", Assert.Single(output.Warnings), StringComparison.Ordinal);
        Assert.Equal(5, output.Data["wlan"]!["ssids"]!.AsArray().Count);
    }

    [Fact]
    public async Task An_empty_account_list_is_reported_as_unreadable()
    {
        var fake = new CiscoFake { Override = last => last == "username" ? TestHttpServer.Response(204) : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Null(output.Data["wlan"]!["admins"]);
        Assert.Contains("Verwaltungskonten", Assert.Single(output.Warnings), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(200, "<html>Login</html>", "kein JSON-Objekt")]
    [InlineData(200, "[1,2]", "kein JSON-Objekt")]
    [InlineData(500, """{"ietf-restconf:errors":{"error":[{"error-tag":"operation-failed","error-message":"ZZZQA-Cisco:\"Kennwort& \u001b[31m"}]}}""", "HTTP 500: operation-failed")]
    // Kein RESTCONF (anderer Webserver, RESTCONF aus): auch 403/404 sind dann kein „nur dieser Abschnitt fehlt“.
    [InlineData(404, "<html>nicht hier</html>", "HTTP 404 ohne RESTCONF-Fehlerantwort")]
    [InlineData(403, "", "HTTP 403 ohne RESTCONF-Fehlerantwort")]
    // Leere oder fremde Antwort: kein Beleg, dass hier ein 9800 das Konto angenommen hat.
    [InlineData(200, "{}", "ohne device-hardware")]
    [InlineData(200, """{"ietf-restconf:data":{}}""", "ohne device-hardware")]
    [InlineData(204, "", "ohne device-hardware")]
    // 404 bzw. ein anderer 403 als „access-denied“ belegen keine Anmeldung, auch mit RESTCONF-Rumpf.
    [InlineData(404, """{"ietf-restconf:errors":{"error":[{"error-tag":"invalid-value"}]}}""", "HTTP 404: invalid-value")]
    [InlineData(403, """{"ietf-restconf:errors":{"error":[{"error-tag":"lock-denied"}]}}""", "HTTP 403: lock-denied")]
    // Kein Wort aus RFC 8040 als error-tag (hier das gesendete Kennwort): keine RESTCONF-Fehlerantwort, der Text erscheint nicht.
    [InlineData(500, """{"ietf-restconf:errors":{"error":[{"error-tag":"ZZZQA-Cisco:\"Kennwort&"}]}}""", "HTTP 500 ohne RESTCONF-Fehlerantwort")]
    public async Task Other_answers_to_the_first_request_stop_without_reading(int status, string body, string hint)
    {
        var fake = new CiscoFake { Override = last => last == "device-hardware" ? CiscoFake.Json(status, body) : null };
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        var message = Assert.IsType<IOException>(error).Message;
        // Kein Beleg, dass das Konto hier gilt: Es zählt nicht als angenommen.
        Assert.Equal(0, accepted);
        Assert.Contains(hint, message, StringComparison.Ordinal);
        Assert.Single(fake.Requests);
        Assert.Empty(output.Data["wlan"]?["devices"]?.AsArray() ?? []);
        // Freie Texte des Geräts erscheinen nicht (sie könnten das Kennwort wiederholen).
        Assert.DoesNotContain(CiscoFake.Password, Everything(output, audit, error), StringComparison.Ordinal);
    }

    // ---------- Einzelteile ----------

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    [Theory]
    [InlineData("{}", "WPA2 802.1X", "enterprise", false)]
    [InlineData("""{"auth-key-mgmt-psk":true,"auth-key-mgmt-dot1x":false}""", "WPA2 PSK", "personal", false)]
    [InlineData("""{"auth-key-mgmt-ft-psk":true,"auth-key-mgmt-dot1x":false}""", "WPA2 PSK", "personal", false)]
    [InlineData("""{"wpa1-enabled":true,"wpa2-enabled":false}""", "WPA 802.1X", "enterprise", true)]
    [InlineData("""{"wpa1-tkip":true,"auth-key-mgmt-psk":true,"auth-key-mgmt-dot1x":false}""", "WPA2 PSK", "personal", false)]
    [InlineData("""{"wpa3-enabled":true,"auth-key-mgmt-sae":true,"auth-key-mgmt-dot1x":false}""", "WPA2 + WPA3 SAE", "personal", false)]
    [InlineData("""{"wpa2-enabled":false,"auth-key-mgmt-dot1x":false}""", "offen", "open", null)]
    [InlineData("""{"wpa2-enabled":false,"akm-owe":true,"auth-key-mgmt-dot1x":false}""", "OWE (Enhanced Open)", "enhanced-open", null)]
    [InlineData("""{"wep-enabled":true}""", "WEP", "wep", null)]
    [InlineData("""{"auth-key-mgmt-psk":true,"webauth-enabled":true}""", "WPA2 PSK/802.1X, Web-Anmeldung", "personal", false)]
    public void Wlan_security_uses_the_yang_defaults(string json, string security, string cls, bool? legacy)
    {
        var row = CiscoReader.Wlan(Parse(json));
        Assert.Equal((security, cls, legacy?.ToString().ToLowerInvariant()), (Str(row, "security"), Str(row, "securityClass"), Str(row, "legacyWpa")));
    }

    [Fact]
    public void Wlan_takes_only_named_fields()
    {
        var row = CiscoReader.Wlan(Parse("""{"profile-name":"p","psk":"ZZZQA-psk-geheim","wep-key":"ZZZQA-wep-geheim","apf-vap-id-data":{"ssid":"s","x":"ZZZQA"}}"""));
        Assert.DoesNotContain("ZZZQA", row.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal("s", Str(row, "name"));
        // Ohne SSID der Profilname.
        Assert.Equal("p", Str(CiscoReader.Wlan(Parse("""{"profile-name":"p"}""")), "name"));
    }

    [Theory]
    [InlineData("""{"current-active-band":"dot11-6-ghz-band","phy-ht-cfg":{"cfg-data":{"curr-freq":37,"chan-width":160}}}""", "6 GHz Kanal 37 (160 MHz)")]
    [InlineData("""{"radio-type":"radio-80211a","phy-ht-cfg":{"cfg-data":{"curr-freq":5180,"chan-width":3}}}""", "5 GHz")]
    [InlineData("""{"radio-type":"radio-80211bg","admin-state":"disabled","oper-state":"radio-down"}""", "2,4 GHz aus")]
    [InlineData("""{"radio-type":"radio-80211bg","admin-state":"enabled","oper-state":"radio-down"}""", "2,4 GHz außer Betrieb")]
    [InlineData("""{"radio-type":"radio-80211bg","admin-state":"enabled","oper-state":"radio-up"}""", "2,4 GHz")]
    [InlineData("""{"radio-type":"radio-uwb"}""", null)]
    public void Radio_text(string json, string? expected) => Assert.Equal(expected, CiscoReader.Radio(Parse(json)));

    [Theory]
    [InlineData("""{"ap-state":{"ap-operation-state":"ap-down"}}""", "nicht verbunden", "false")]
    [InlineData("""{"ap-state":{"ap-operation-state":"unregistered","ap-admin-state":"adminstate-disabled"}}""", "nicht verbunden, abgeschaltet", "false")]
    [InlineData("""{"ap-state":{"ap-admin-state":"adminstate-disabled"}}""", "abgeschaltet", null)]
    [InlineData("""{"ap-state":{"ap-operation-state":"downloading"}}""", "lädt Software", "true")]
    [InlineData("{}", null, null)]
    public void Ap_state(string json, string? state, string? connected)
    {
        var row = CiscoReader.Ap(Parse(json));
        Assert.Equal((state, connected), (Str(row, "state"), Str(row, "connected")));
    }

    [Fact]
    public void Top_level_names_with_or_without_module()
    {
        Assert.Equal("a", CiscoReader.Top(Parse("""{"Cisco-IOS-XE-native:hostname":"a"}"""), "hostname")!.Value.GetString());
        Assert.Equal("b", CiscoReader.Top(Parse("""{"hostname":"b"}"""), "hostname")!.Value.GetString());
        Assert.Null(CiscoReader.Top(Parse("""{"x-hostname":"c"}"""), "hostname"));
        Assert.Empty(CiscoReader.List(Parse("{}"), "capwap-data"));
    }

    // ---------- Geräteliste, Profile, Befehlszeile ----------

    [Fact]
    public void Listing_ports_and_profiles()
    {
        Assert.Equal(("cisco-9800", 443), (WlanPlatforms.Parse("cisco-9800")!.Value.Platform.Id, WlanPlatforms.Parse("cisco-9800")!.Value.Port));
        Assert.Equal(8443, WlanPlatforms.Parse("cisco-9800:8443")!.Value.Port);
        Assert.Null(WlanPlatforms.Parse("cisco-9800@abc"));
        // cisco-ios bleibt ein Switch für die SSH-CLI (Gegenprobe: kein WLAN-Controller).
        Assert.Null(WlanPlatforms.Find("cisco-ios"));
        var wlc = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.9", "cisco-9800")]).Single();
        var omada = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.7", "omada")]).Single();
        var collector = new WlanCollector();
        Assert.True(CollectorCatalog.Fits(collector, Profile(), wlc));
        Assert.False(CollectorCatalog.Fits(collector, UniFiTests.KeyProfile(), wlc));
        Assert.False(CollectorCatalog.Fits(collector, OmadaTests.KeyProfile(), wlc));
        Assert.False(CollectorCatalog.Fits(collector, Profile(), omada));
        // Einen Benutzer, den Basic nicht sauber überträgt, bekommt der 9800 gar nicht erst (die Omada-Gegenprobe oben nimmt ihn).
        Assert.False(collector.Accepts(Profile(user: "zzzqa:ro"), wlc));
        Assert.True(collector.Accepts(Profile(user: "zzzqa:ro"), DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.8", "aruba-os8")]).Single()));
        Assert.DoesNotContain(ApiKeyPlatforms.All, p => p.Id.StartsWith("cisco", StringComparison.Ordinal));
        var hint = Assert.Single(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.9=cisco-9800"), [], null));
        Assert.EndsWith("(--user mit --purpose wlan).", hint, StringComparison.Ordinal);
        Assert.Empty(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.9=cisco-9800"), [], CredentialPurpose.Wlan));
        // Ein Benutzer, den der 9800 nicht bekommt, fehlte sonst still im Dokument (Gegenprobe: derselbe an Aruba ohne Hinweis).
        Assert.Contains("Doppelpunkt", Assert.Single(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.9=cisco-9800"), [], CredentialPurpose.Wlan, "zzzqa:ro")), StringComparison.Ordinal);
        Assert.Empty(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.8=aruba-os8"), [], CredentialPurpose.Wlan, "zzzqa:ro"));
        Assert.Empty(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.9=cisco-9800"), [], CredentialPurpose.Wlan, CiscoFake.User));
    }

    [Fact]
    public void Only_password_profiles_with_checked_certificates_and_a_basic_user()
    {
        var settings = Settings(new MemoryAuditSink());
        Assert.Throws<ReadOnlyViolationException>(() => new SafeCiscoRestconfApi(settings.ForDiscovery(TimeSpan.FromSeconds(3)), Profile(), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeCiscoRestconfApi(settings, OmadaTests.KeyProfile(), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafeCiscoRestconfApi(settings, Profile(user: "zzzqa:ro"), "127.0.0.1", 443));
        foreach (var user in new[] { "zzzqa:ro", " zzzqa", "zzzqa ", "zzzqä", "zzzqa\u0001" })
            Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(user: user)));
        Assert.Null(SafeCiscoRestconfApi.SecretProblem(Profile(user: "zzzqa.ro-1@x")));
        // Dazu die allgemeinen Regeln: kein Steuerzeichen im Kennwort (es ginge sonst in den Basic-Kopf).
        Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(password: "ZZZQA\u0001")));
        Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(password: "ZZZQA-Kennwört")));
        // Allgemeine Regeln der WLAN-Controller gelten mit (leerer Benutzer; die Basic-Regeln allein ließen ihn durch).
        Assert.Null(SafeCiscoRestconfApi.UserProblem(""));
        Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(user: "")));
        // Gegenprobe: Das Kennwort des Fakes (mit „:“, Anführungszeichen und „&“) ist reines ASCII.
        Assert.Null(SafeCiscoRestconfApi.SecretProblem(Profile()));
        // Positivkontrolle: Doppelpunkt im Kennwort ist erlaubt (Basic trennt am ersten).
        using var api = new SafeCiscoRestconfApi(settings, Profile(), "127.0.0.1", 443);
        Assert.False(api.Accepted);
    }

    [Fact]
    public void Restconf_allows_get_only_while_other_controllers_may_log_in()
    {
        Assert.True(WlanApiPolicy.MethodAllowed(WlanApiKind.CiscoRestconf, HttpMethod.Get));
        Assert.False(WlanApiPolicy.MethodAllowed(WlanApiKind.CiscoRestconf, HttpMethod.Post));
        // Gegenprobe: Aruba AOS 8 meldet sich per POST an.
        Assert.True(WlanApiPolicy.MethodAllowed(WlanApiKind.ArubaOs8, HttpMethod.Post));
        Assert.False(WlanApiPolicy.MethodAllowed(WlanApiKind.ArubaOs8, HttpMethod.Put));
    }

    [Fact]
    public async Task After_a_401_the_api_itself_sends_nothing_more()
    {
        var fake = new CiscoFake { RejectFrom = 2 };
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        using var api = new SafeCiscoRestconfApi(Settings(new MemoryAuditSink()), Profile(), "127.0.0.1", server.Port);
        Assert.NotNull(await api.GetAsync(WlanApiPolicy.CiscoHardware, Ct));
        Assert.True(api.Accepted);
        Assert.False(api.Stopped);
        await Assert.ThrowsAsync<IOException>(() => api.GetAsync(WlanApiPolicy.CiscoHostname, Ct));
        Assert.True(api.Stopped);
        // Auch wer trotzdem weiter fragt, schickt das Kennwort nicht noch einmal.
        await Assert.ThrowsAsync<IOException>(() => api.GetAsync(WlanApiPolicy.CiscoUsers, Ct));
        Assert.Equal(2, fake.Requests.Count);
    }

    [Fact]
    public async Task Only_requests_on_the_list_can_be_asked_for()
    {
        using var api = new SafeCiscoRestconfApi(Settings(new MemoryAuditSink()), Profile(), "127.0.0.1", 443);
        await Assert.ThrowsAsync<ArgumentException>(() => api.GetAsync("/restconf/data/Cisco-IOS-XE-native:native", Ct));
    }
}
