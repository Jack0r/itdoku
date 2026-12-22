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
/// Cisco Catalyst 9800 via RESTCONF against a simulated controller: guard (only GET on the literal allow list),
/// mapping into the common Wi-Fi model, no secrets in data, notes, document and audit, behavior on rejection and
/// missing permissions. Not testable locally: a real controller (whether it honors fields, responses with NACM read rules, unit
/// of the channel width).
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

    // ---------- Guard ----------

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
        // The way the reader builds the address it stays literal (otherwise the list would contain something other than what
        // is sent).
        Assert.Equal(request, new Uri(new Uri("https://192.0.2.9:443"), request).PathAndQuery);
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Patch, HttpMethod.Delete, HttpMethod.Head })
            Assert.NotNull(await Check(method, request));
        Assert.NotNull(await Check(HttpMethod.Get, request, "{}"));
    }

    [Theory]
    // Entire configuration with passwords, keys and PSKs
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/username")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/username?fields=name;privilege;secret")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/username=zzzqa?fields=name;privilege")]
    [InlineData("/restconf/data/Cisco-IOS-XE-native:native/radius")]
    // WLANs without or with other fields (psk, wep-key)
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/wlan-cfg-entries")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/wlan-cfg-entries?fields=wlan-cfg-entry(profile-name;psk)")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/wlan-cfg-entries/wlan-cfg-entry=ZZZQA-Corp")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data")]
    // Management account of the APs, clients
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-site-cfg:site-cfg-data")]
    [InlineData("/restconf/data/Cisco-IOS-XE-wireless-client-oper:client-oper-data")]
    // Variations of an allowed request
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
        // .NET brings the address into its usual form before the guard; exactly this is checked and sent.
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
        // Counter-check: the path is in the reason.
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
        Assert.Equal(4, audit.Entries.Count(e => e.Outcome == "blocked"));

        // Positive control: a request on the list goes out.
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(b, WlanApiPolicy.CiscoHostname.TrimStart('/'))), Ct)).Dispose();
        Assert.Single(server.Requests);
    }

    // ---------- Reading ----------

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
        Assert.Equal("ZZZQA-Depot,ZZZQA-Headquarters", string.Join(",", d["sites"]!.AsArray().Select(x => Str(x, "name"))));

        var wlc = Named(d, "devices", "zzzqa-wlc01");
        Assert.Equal(("Controller", "C9800-40-K9", "ZZZQA9800SN", "17.12.3"), (Str(wlc, "type"), Str(wlc, "model"), Str(wlc, "serial"), Str(wlc, "firmware")));
        var ap = Named(d, "devices", "zzzqa-ap-hallway");
        Assert.Equal(("ZZZQA-Headquarters", "Access Point", "C9120AXI-E", "192.0.2.31", "02:00:00:00:00:31", "ZZZQAAP0031", "17.12.3.0", "connected", "true"),
            (Str(ap, "site"), Str(ap, "type"), Str(ap, "model"), Str(ap, "ip"), Str(ap, "mac"), Str(ap, "serial"), Str(ap, "firmware"), Str(ap, "state"), Str(ap, "connected")));
        Assert.Equal("2.4 GHz channel 6 (20 MHz); 5 GHz channel 36 (40 MHz)", Str(ap, "radios"));
        var depot = Named(d, "devices", "zzzqa-ap-depot");
        // Without an Ethernet MAC the radio MAC; disabled radio with "off", unclear width (7) omitted. The radio belongs to
        // the AP despite a MAC in uppercase.
        Assert.Equal(("Access Point (FlexConnect)", "02:00:00:00:10:0a", "downloading software, turned off", "2.4 GHz channel 1 off"),
            (Str(depot, "type"), Str(depot, "mac"), Str(depot, "state"), Str(depot, "radios")));

        var corp = Named(d, "ssids", "ZZZQA Café"); // non-ASCII name on purpose (UTF-8 decoding)
        // Without a switch in the response the YANG default applies: WPA2 with 802.1X.
        Assert.Equal(("WPA2 802.1X", "enterprise", "false", "10", "ZZZQA-PP-Bureau", "true", "false"),
            (Str(corp, "security"), Str(corp, "securityClass"), Str(corp, "legacyWpa"), Str(corp, "vlan"), Str(corp, "network"), Str(corp, "enabled"), Str(corp, "hidden")));
        var psk = Named(d, "ssids", "ZZZQA Warehouse");
        Assert.Equal(("WPA + WPA2 PSK", "personal", "true", "10, ZZZQA-GUEST", "ZZZQA-PP-Bureau, ZZZQA-PP-Guest"),
            (Str(psk, "security"), Str(psk, "securityClass"), Str(psk, "legacyWpa"), Str(psk, "vlan"), Str(psk, "network")));
        var guest = Named(d, "ssids", "ZZZQA Guest");
        Assert.Equal(("open with web logon", "open", "true", "ZZZQA-GUEST"), (Str(guest, "security"), Str(guest, "securityClass"), Str(guest, "hidden"), Str(guest, "vlan")));
        var wep = Named(d, "ssids", "ZZZQA Old");
        Assert.Equal(("WEP", "wep", "false"), (Str(wep, "security"), Str(wep, "securityClass"), Str(wep, "enabled")));
        var sae = Named(d, "ssids", "ZZZQA New");
        Assert.Equal(("WPA3 SAE", "personal", "false", null), (Str(sae, "security"), Str(sae, "securityClass"), Str(sae, "legacyWpa"), Str(sae, "enabled")));

        Assert.Equal(("10", "true"), (Str(Named(d, "networks", "ZZZQA-PP-Bureau"), "vlan"), Str(Named(d, "networks", "ZZZQA-PP-Bureau"), "enabled")));
        // Without interface-name the YANG default "1" applies.
        Assert.Equal(("false", "1"), (Str(Named(d, "networks", "ZZZQA-PP-Off"), "enabled"), Str(Named(d, "networks", "ZZZQA-PP-Off"), "vlan")));
        var ise = Named(d, "radius", "ZZZQA-ISE");
        Assert.Equal(("192.0.2.10:1812,192.0.2.11:1812", "192.0.2.10:1813"), (J(ise["servers"]), J(ise["accounting"])));
        // Accounts: only name and role, never password or secret.
        var admins = d["admins"]!.AsArray();
        Assert.Equal(2, admins.Count);
        Assert.All(admins, a => Assert.Equal(["name", "role"], a!.AsObject().Select(p => p.Key).Order()));
        Assert.Equal(("Privilege 15", "Privilege 1 (default)"), (Str(Named(d, "admins", "zzzqa-admin"), "role"), Str(Named(d, "admins", "zzzqa-ro"), "role")));

        var findings = J(d["findings"]);
        Assert.Contains("SSID \"ZZZQA Guest\" is open", findings, StringComparison.Ordinal);
        Assert.Contains("SSID \"ZZZQA Warehouse\" allows WPA (version 1)", findings, StringComparison.Ordinal);
        // Disabled WLAN (WEP) without a note; counter-check via the enabled open WLAN above. WPA3/SAE is unremarkable.
        Assert.DoesNotContain("ZZZQA Old", findings, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA New", findings, StringComparison.Ordinal);

        var all = Everything(output, audit);
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{CiscoFake.User}:{CiscoFake.Password}"));
        foreach (var secret in CiscoFake.Secrets.Append(CiscoFake.Password).Append(basic))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Counter-check: the Basic header actually went out.
        Assert.Contains(basic, fake.Requests.First().Raw, StringComparison.Ordinal);
        // Counter-check: the responses contained the secrets.
        var responses = string.Join("\n", fake.Responses);
        Assert.All(CiscoFake.Secrets, x => Assert.Contains(x, responses, StringComparison.Ordinal));

        // Exactly the requests on the list, each once, GET only, each with Basic and YANG JSON.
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
        Assert.Contains("zzzqa-ap-hallway", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Café", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_rejected_first_request_is_a_rejection_here_and_nothing_else_is_sent()
    {
        var fake = new CiscoFake();
        var accepted = 0;
        var (_, error, _) = await Collect(fake, Profile("ZZZQA-wrong"), () => accepted++);
        Assert.True(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.Equal(0, accepted);
        Assert.Single(fake.Requests);
        // Likewise if the controller rejects the correct account (no RESTCONF permission).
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
        // The third request is rejected, after that none goes out (otherwise the password would be sent again with each).
        Assert.Equal(3, fake.Requests.Count);
        Assert.Equal(CollectStatus.Partial, output.Status);
        // One note for the abort, not another one per section after it.
        Assert.Contains("no further requests sent", Assert.Single(output.Warnings), StringComparison.Ordinal);
        Assert.DoesNotContain(CiscoFake.Password, Everything(output, audit), StringComparison.Ordinal);
        // Counter-check: without rejection all nine.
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
        // 204 means "no data": no note, the APs are listed without radios.
        Assert.Null(Str(Named(d, "devices", "zzzqa-ap-hallway"), "radios"));
        Assert.Equal("Cisco: RADIUS server, Management accounts not readable (account without read permission via NACM, or not present in this version)",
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
        // A RESTCONF error response instead of 401 means: the account is accepted, only this part is hidden from it.
        Assert.Equal(1, accepted);
        Assert.Equal(9, fake.Requests.Count);
        Assert.Equal("Cisco: Version not readable (account without read permission via NACM, or not present in this version)", Assert.Single(output.Warnings));
        var d = output.Data["wlan"]!;
        // Without inventory still the controller (hostname, without model and serial number), plus the APs.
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
                      {"wlan-profile-name":"ZZZQA-Corp","policy-profile-name":"ZZZQA-PP-Bureau"},
                      {"wlan-profile-name":"ZZZQA-Corp","policy-profile-name":"ZZZQA-PP-Off"},
                      {"wlan-profile-name":"ZZZQA-Guest","policy-profile-name":"ZZZQA-PP-Bureau"},
                      {"wlan-profile-name":"ZZZQA-Psk","policy-profile-name":"ZZZQA-PP-Bureau"},
                      {"wlan-profile-name":"ZZZQA-Psk","policy-profile-name":"ZZZQA-PP-Missing"}]}}]}}
                    """),
                "aaa-radius-stats" => CiscoFake.Json(200, """{"Cisco-IOS-XE-aaa-oper:aaa-radius-stats":[{"group-name":"","radius-server-ip":"192.0.2.10","auth-port":1812},{"radius-server-ip":"2001:db8::10","auth-port":1812}]}"""),
                _ => null,
            },
        };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        // Two chassis, without hostname "Controller" with a number; model from the first chassis.
        Assert.Equal(("C9800-L-F-K9", "ZZZQAHA1"), (Str(Named(d, "devices", "Controller (1)"), "model"), Str(Named(d, "devices", "Controller (1)"), "serial")));
        Assert.Equal(("C9800-L-C-K9", "ZZZQAHA2"), (Str(Named(d, "devices", "Controller (2)"), "model"), Str(Named(d, "devices", "Controller (2)"), "serial")));
        Assert.Equal(2, d["devices"]!.AsArray().Count(x => Str(x, "type") == "Controller"));
        Assert.Equal("Catalyst 9800 (C9800-L-F-K9)", Str(d["system"], "controller"));
        // Several profiles: all VLANs (PP-Off with the YANG default 1); an unknown profile next to PP-Bureau: none
        // (counter-check: guest only with PP-Bureau).
        Assert.Equal("10, 1", Str(Named(d, "ssids", "ZZZQA Café"), "vlan"));
        Assert.Null(Str(Named(d, "ssids", "ZZZQA Warehouse"), "vlan"));
        Assert.Equal("10", Str(Named(d, "ssids", "ZZZQA Guest"), "vlan"));
        Assert.Equal("192.0.2.10:1812,[2001:db8::10]:1812", J(Named(d, "radius", "RADIUS")["servers"]));
        // Accounts without a name do not count; if none remains, the list is missing with a note.
        Assert.Null(d["admins"]);
        Assert.Equal("Cisco: Hostname, Management accounts not readable (account without read permission via NACM, or not present in this version)", Assert.Single(output.Warnings));
    }

    [Fact]
    public async Task A_foreign_answer_to_a_later_request_costs_only_that_section()
    {
        var fake = new CiscoFake { Override = last => last == "hostname" ? TestHttpServer.Response(404, "<html>not here</html>") : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(9, fake.Requests.Count);
        Assert.Contains("hostname: HTTP 404 without a RESTCONF error response", Assert.Single(output.Warnings), StringComparison.Ordinal);
        Assert.Equal(5, output.Data["wlan"]!["ssids"]!.AsArray().Count);
    }

    [Fact]
    public async Task An_empty_account_list_is_reported_as_unreadable()
    {
        var fake = new CiscoFake { Override = last => last == "username" ? TestHttpServer.Response(204) : null };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        Assert.Null(output.Data["wlan"]!["admins"]);
        Assert.Contains("Management accounts", Assert.Single(output.Warnings), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(200, "<html>Login</html>", "not a JSON object")]
    [InlineData(200, "[1,2]", "not a JSON object")]
    [InlineData(500, """{"ietf-restconf:errors":{"error":[{"error-tag":"operation-failed","error-message":"ZZZQA-Cisco:\"Passw0rd& \u001b[31m"}]}}""", "HTTP 500: operation-failed")]
    // No RESTCONF (different web server, RESTCONF off): then 403/404 are not "only this section is missing" either.
    [InlineData(404, "<html>not here</html>", "HTTP 404 without a RESTCONF error response")]
    [InlineData(403, "", "HTTP 403 without a RESTCONF error response")]
    // Empty or foreign response: no evidence that a 9800 has accepted the account here.
    [InlineData(200, "{}", "without device-hardware")]
    [InlineData(200, """{"ietf-restconf:data":{}}""", "without device-hardware")]
    [InlineData(204, "", "without device-hardware")]
    // 404, or a 403 other than "access-denied", do not prove a logon, even with a RESTCONF body.
    [InlineData(404, """{"ietf-restconf:errors":{"error":[{"error-tag":"invalid-value"}]}}""", "HTTP 404: invalid-value")]
    [InlineData(403, """{"ietf-restconf:errors":{"error":[{"error-tag":"lock-denied"}]}}""", "HTTP 403: lock-denied")]
    // No word from RFC 8040 as error-tag (here the sent password): not a RESTCONF error response, the text does not appear.
    [InlineData(500, """{"ietf-restconf:errors":{"error":[{"error-tag":"ZZZQA-Cisco:\"Passw0rd&"}]}}""", "HTTP 500 without a RESTCONF error response")]
    public async Task Other_answers_to_the_first_request_stop_without_reading(int status, string body, string hint)
    {
        var fake = new CiscoFake { Override = last => last == "device-hardware" ? CiscoFake.Json(status, body) : null };
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        var message = Assert.IsType<IOException>(error).Message;
        // No evidence that the account is valid here: it does not count as accepted.
        Assert.Equal(0, accepted);
        Assert.Contains(hint, message, StringComparison.Ordinal);
        Assert.Single(fake.Requests);
        Assert.Empty(output.Data["wlan"]?["devices"]?.AsArray() ?? []);
        // Free texts of the device do not appear (they could repeat the password).
        Assert.DoesNotContain(CiscoFake.Password, Everything(output, audit, error), StringComparison.Ordinal);
    }

    // ---------- Individual parts ----------

    private static JsonElement Parse(string json) => JsonDocument.Parse(json).RootElement.Clone();

    [Theory]
    [InlineData("{}", "WPA2 802.1X", "enterprise", false)]
    [InlineData("""{"auth-key-mgmt-psk":true,"auth-key-mgmt-dot1x":false}""", "WPA2 PSK", "personal", false)]
    [InlineData("""{"auth-key-mgmt-ft-psk":true,"auth-key-mgmt-dot1x":false}""", "WPA2 PSK", "personal", false)]
    [InlineData("""{"wpa1-enabled":true,"wpa2-enabled":false}""", "WPA 802.1X", "enterprise", true)]
    [InlineData("""{"wpa1-tkip":true,"auth-key-mgmt-psk":true,"auth-key-mgmt-dot1x":false}""", "WPA2 PSK", "personal", false)]
    [InlineData("""{"wpa3-enabled":true,"auth-key-mgmt-sae":true,"auth-key-mgmt-dot1x":false}""", "WPA2 + WPA3 SAE", "personal", false)]
    [InlineData("""{"wpa2-enabled":false,"auth-key-mgmt-dot1x":false}""", "open", "open", null)]
    [InlineData("""{"wpa2-enabled":false,"akm-owe":true,"auth-key-mgmt-dot1x":false}""", "OWE (Enhanced Open)", "enhanced-open", null)]
    [InlineData("""{"wep-enabled":true}""", "WEP", "wep", null)]
    [InlineData("""{"auth-key-mgmt-psk":true,"webauth-enabled":true}""", "WPA2 PSK/802.1X, web logon", "personal", false)]
    public void Wlan_security_uses_the_yang_defaults(string json, string security, string cls, bool? legacy)
    {
        var row = CiscoReader.Wlan(Parse(json));
        Assert.Equal((security, cls, legacy?.ToString().ToLowerInvariant()), (Str(row, "security"), Str(row, "securityClass"), Str(row, "legacyWpa")));
    }

    [Fact]
    public void Wlan_takes_only_named_fields()
    {
        var row = CiscoReader.Wlan(Parse("""{"profile-name":"p","psk":"ZZZQA-psk-s3cr3t","wep-key":"ZZZQA-wep-s3cr3t","apf-vap-id-data":{"ssid":"s","x":"ZZZQA"}}"""));
        Assert.DoesNotContain("ZZZQA", row.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal("s", Str(row, "name"));
        // Without SSID the profile name.
        Assert.Equal("p", Str(CiscoReader.Wlan(Parse("""{"profile-name":"p"}""")), "name"));
    }

    [Theory]
    [InlineData("""{"current-active-band":"dot11-6-ghz-band","phy-ht-cfg":{"cfg-data":{"curr-freq":37,"chan-width":160}}}""", "6 GHz channel 37 (160 MHz)")]
    [InlineData("""{"radio-type":"radio-80211a","phy-ht-cfg":{"cfg-data":{"curr-freq":5180,"chan-width":3}}}""", "5 GHz")]
    [InlineData("""{"radio-type":"radio-80211bg","admin-state":"disabled","oper-state":"radio-down"}""", "2.4 GHz off")]
    [InlineData("""{"radio-type":"radio-80211bg","admin-state":"enabled","oper-state":"radio-down"}""", "2.4 GHz out of service")]
    [InlineData("""{"radio-type":"radio-80211bg","admin-state":"enabled","oper-state":"radio-up"}""", "2.4 GHz")]
    [InlineData("""{"radio-type":"radio-uwb"}""", null)]
    public void Radio_text(string json, string? expected) => Assert.Equal(expected, CiscoReader.Radio(Parse(json)));

    [Theory]
    [InlineData("""{"ap-state":{"ap-operation-state":"ap-down"}}""", "not connected", "false")]
    [InlineData("""{"ap-state":{"ap-operation-state":"unregistered","ap-admin-state":"adminstate-disabled"}}""", "not connected, turned off", "false")]
    [InlineData("""{"ap-state":{"ap-admin-state":"adminstate-disabled"}}""", "turned off", null)]
    [InlineData("""{"ap-state":{"ap-operation-state":"downloading"}}""", "downloading software", "true")]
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

    // ---------- Device list, profiles, command line ----------

    [Fact]
    public void Listing_ports_and_profiles()
    {
        Assert.Equal(("cisco-9800", 443), (WlanPlatforms.Parse("cisco-9800")!.Value.Platform.Id, WlanPlatforms.Parse("cisco-9800")!.Value.Port));
        Assert.Equal(8443, WlanPlatforms.Parse("cisco-9800:8443")!.Value.Port);
        Assert.Null(WlanPlatforms.Parse("cisco-9800@abc"));
        // cisco-ios remains a switch for the SSH CLI (counter-check: not a Wi-Fi controller).
        Assert.Null(WlanPlatforms.Find("cisco-ios"));
        var wlc = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.9", "cisco-9800")]).Single();
        var omada = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.7", "omada")]).Single();
        var collector = new WlanCollector();
        Assert.True(CollectorCatalog.Fits(collector, Profile(), wlc));
        Assert.False(CollectorCatalog.Fits(collector, UniFiTests.KeyProfile(), wlc));
        Assert.False(CollectorCatalog.Fits(collector, OmadaTests.KeyProfile(), wlc));
        Assert.False(CollectorCatalog.Fits(collector, Profile(), omada));
        // A user that Basic cannot transmit cleanly is not sent to the 9800 at all (the Omada counter-check above accepts it).
        Assert.False(collector.Accepts(Profile(user: "zzzqa:ro"), wlc));
        Assert.True(collector.Accepts(Profile(user: "zzzqa:ro"), DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.8", "aruba-os8")]).Single()));
        Assert.DoesNotContain(ApiKeyPlatforms.All, p => p.Id.StartsWith("cisco", StringComparison.Ordinal));
        var hint = Assert.Single(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.9=cisco-9800"), [], null));
        Assert.EndsWith("(--user with --purpose wlan).", hint, StringComparison.Ordinal);
        Assert.Empty(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.9=cisco-9800"), [], CredentialPurpose.Wlan));
        // A user that the 9800 does not receive would otherwise be silently missing in the document (counter-check: the same
        // to Aruba without a note).
        Assert.Contains("colon", Assert.Single(RunPlanning.ListingsWithoutProfile(RunPlanning.ParseNetworkDevices("192.0.2.9=cisco-9800"), [], CredentialPurpose.Wlan, "zzzqa:ro")), StringComparison.Ordinal);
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
        foreach (var user in new[] { "zzzqa:ro", " zzzqa", "zzzqa ", "zzzqä" /* non-ASCII on purpose */, "zzzqa\u0001" })
            Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(user: user)));
        Assert.Null(SafeCiscoRestconfApi.SecretProblem(Profile(user: "zzzqa.ro-1@x")));
        // Plus the general rules: no control character in the password (it would otherwise go into the Basic header).
        Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(password: "ZZZQA\u0001")));
        Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(password: "ZZZQA-Passwört") /* non-ASCII on purpose */));
        // The general rules of the Wi-Fi controllers apply too (empty user; the Basic rules alone would let it through).
        Assert.Null(SafeCiscoRestconfApi.UserProblem(""));
        Assert.NotNull(SafeCiscoRestconfApi.SecretProblem(Profile(user: "")));
        // Counter-check: the password of the fake (with ":", quotes and "&") is pure ASCII.
        Assert.Null(SafeCiscoRestconfApi.SecretProblem(Profile()));
        // Positive control: a colon in the password is allowed (Basic splits at the first).
        using var api = new SafeCiscoRestconfApi(settings, Profile(), "127.0.0.1", 443);
        Assert.False(api.Accepted);
    }

    [Fact]
    public void Restconf_allows_get_only_while_other_controllers_may_log_in()
    {
        Assert.True(WlanApiPolicy.MethodAllowed(WlanApiKind.CiscoRestconf, HttpMethod.Get));
        Assert.False(WlanApiPolicy.MethodAllowed(WlanApiKind.CiscoRestconf, HttpMethod.Post));
        // Counter-check: Aruba AOS 8 logs in via POST.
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
        // Even a caller that keeps asking does not send the password again.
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
