using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Firewall;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// Palo Alto PAN-OS über die XML-API gegen einen Test-HTTPS-Server mit anonymisierten Antworten: Abbildung ins gemeinsame
/// Modell, Hinweise, keine Geheimnisse in Rohdaten und Dokument, nur freigegebene Formulare. Nicht lokal testbar: eine echte
/// Firewall (Rechte einer Leserolle, Antworten anderer PAN-OS-Versionen, mehrere vsys, Panorama, Advanced Routing).
/// </summary>
public sealed class PanOsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Key = "zzzqaPanKey0123456789==";

    private static CredentialProfile Profile() => new()
    {
        Name = "ZZZ QA Firewall", Kind = CredentialKind.ApiKey, UserName = FirewallPlatforms.PanOs, Secret = CredentialProfile.ToSecure(Key), Purpose = CredentialPurpose.Firewall,
    };

    /// <summary>Antwortet je Befehl bzw. xpath aus dem Formular; unbekannte Anfragen wie PAN-OS mit einem Fehler.</summary>
    private sealed class Fake(Dictionary<string, string> responses)
    {
        public ConcurrentQueue<string> Requests { get; } = new();
        /// <summary>Befehl bzw. xpath → ganze Antwort (z. B. ein Rechtefehler).</summary>
        public Dictionary<string, string> Raw { get; } = new(StringComparer.Ordinal);

        public static Dictionary<string, string> Form(string request) =>
            request[(request.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..].Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Select(p => p.Split('=', 2)).ToDictionary(p => WebUtility.UrlDecode(p[0]), p => WebUtility.UrlDecode(p.Length > 1 ? p[1] : ""), StringComparer.Ordinal);

        public string Respond(string request)
        {
            Requests.Enqueue(request);
            var form = Form(request);
            var key = form.GetValueOrDefault("cmd") ?? form.GetValueOrDefault("xpath") ?? "";
            if (Raw.TryGetValue(key, out var raw)) return raw;
            return responses.TryGetValue(key, out var body)
                ? TestHttpServer.Response(200, body, "Content-Type: application/xml")
                : TestHttpServer.Response(200, "<response status=\"error\" code=\"17\"><msg><line>unbekannt</line></msg></response>", "Content-Type: application/xml");
        }
    }

    private static async Task<(CollectorOutput Output, TestHttpServer Server)> Collect(Fake fake, MemoryAuditSink? audit = null)
    {
        var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"panos:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "firewall", Target = target.Address, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        var ctx = new CollectContext(target, Profile(), settings, output, _ => { }, Ct);
        try
        {
            await new FirewallCollector().CollectAsync(ctx, Ct);
        }
        catch
        {
            await server.DisposeAsync();
            throw;
        }
        return (output, server);
    }

    private static JsonObject Rule(JsonNode data, int position) =>
        data["rules"]!.AsArray().OfType<JsonObject>().Single(r => r["position"]!.GetValue<int>() == position);

    private static string[] Strings(JsonNode? node) => node!.AsArray().Select(x => x!.GetValue<string>()).ToArray();

    private static string J(JsonNode? node) => string.Join(",", Strings(node));

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string name) => d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, "name") == name);

    [Fact]
    public async Task Panos_is_read_into_the_common_model()
    {
        var (output, server) = await Collect(new Fake(PanOsFixtures.Responses()));
        await using var _ = server;
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        var d = output.Data["firewall"]!;

        Assert.Equal("panos", d["platform"]!.GetValue<string>());
        var sys = d["system"]!;
        Assert.Equal(("ZZZQA-PA1", "Palo Alto PA-440", PanOsFixtures.Serial, "PAN-OS 11.1.4-h7", "kein Cluster"),
            (Str(sys, "hostname"), Str(sys, "model"), Str(sys, "serial"), Str(sys, "version"), Str(sys, "ha")));

        // Regeln vollständig und in Reihenfolge; ohne „log-end“ protokolliert PAN-OS das Sitzungsende.
        Assert.Equal([1, 2, 3, 4, 5, 6, 7, 8], d["rules"]!.AsArray().Select(r => r!["position"]!.GetValue<int>()));
        var r1 = Rule(d, 1);
        Assert.Equal(("ZZZQA Alles", "allow", true, true), (Str(r1, "name"), Str(r1, "action"), r1["enabled"]!.GetValue<bool>(), r1["log"]!.GetValue<bool>()));
        Assert.Equal(("trust", "untrust", "any", "any", "any", "any"), (J(r1["from"]), J(r1["to"]), J(r1["source"]), J(r1["destination"]), J(r1["service"]), J(r1["application"])));
        Assert.Null(r1["users"]); // „any“ ist keine Einschränkung auf Benutzer
        Assert.Equal((1234L, "2025-11-29 07:06 UTC"), (r1["hits"]!.GetValue<long>(), Str(r1, "lastHit")));
        var r2 = Rule(d, 2);
        Assert.Equal(("application-default", "web-browsing,ssl", false), (J(r2["service"]), J(r2["application"]), r2["log"]!.GetValue<bool>()));
        Assert.Equal((0L, null), (r2["hits"]!.GetValue<long>(), Str(r2, "lastHit")));
        Assert.Contains("Ticket 4711", Str(r2, "comment"), StringComparison.Ordinal);
        var r3 = Rule(d, 3);
        Assert.Equal(("deny", false), (Str(r3, "action"), r3["enabled"]!.GetValue<bool>()));
        var r4 = Rule(d, 4);
        Assert.Equal("Kategorie social-networking", J(r4["application"]));
        Assert.Equal((true, "nur Sitzungsbeginn"), (r4["log"]!.GetValue<bool>(), Str(r4, "logMode")));
        Assert.Equal(("any", "nicht any"), (J(Rule(d, 5)["source"]), J(Rule(d, 5)["destination"])));
        Assert.Equal(@"zzzqa\vpn-gruppe", J(Rule(d, 6)["users"]));
        Assert.Equal("reject", Str(Rule(d, 7), "action"));
        Assert.Null(Rule(d, 8)["action"]); // keine Aktion: keine Annahme
        Assert.Null(Rule(d, 8)["hits"]); // kein Zähler geliefert
        Assert.True(d["hitCounts"]!.GetValue<bool>());

        // Schnittstellen und Zonen.
        Assert.Equal(("layer3", "203.0.113.2/29", "Profil ZZZQA-Ping", "ZZZQA WAN"),
            (Str(Named(d, "interfaces", "ethernet1/1"), "type"), Str(Named(d, "interfaces", "ethernet1/1"), "address"), J(Named(d, "interfaces", "ethernet1/1")["access"]),
             Str(Named(d, "interfaces", "ethernet1/1"), "description")));
        var vlan = Named(d, "interfaces", "ethernet1/2.10");
        Assert.Equal(("Subinterface", "198.51.100.1/24", "ethernet1/2", 10L), (Str(vlan, "type"), Str(vlan, "address"), Str(vlan, "parent"), vlan["vlan"]!.GetValue<long>()));
        Assert.StartsWith("ZZZQA Gäste", Str(vlan, "description"), StringComparison.Ordinal);
        Assert.Equal("DHCP", Str(Named(d, "interfaces", "ethernet1/3"), "address"));
        Assert.Equal("Teil von ae1", Str(Named(d, "interfaces", "ethernet1/4"), "type"));
        Assert.Equal(("layer2", "tunnel"), (Str(Named(d, "interfaces", "ae1"), "type"), Str(Named(d, "interfaces", "tunnel.1"), "type")));
        // Ohne das Verwaltungsprofil kein Urteil über Verwaltung von außen.
        Assert.DoesNotContain(d["interfaces"]!.AsArray(), i => i!["wanAccess"] is not null);
        Assert.Equal("ethernet1/2,ethernet1/2.10", J(Named(d, "zones", "trust")["interfaces"]));

        // NAT.
        var outbound = Named(d, "nat", "ZZZQA Outbound");
        Assert.Equal(("Quell-NAT", "Zone untrust", "any → any", "Quelle Adresse von ethernet1/1"),
            (Str(outbound, "type"), Str(outbound, "interface"), Str(outbound, "original"), Str(outbound, "translated")));
        var webIn = Named(d, "nat", "ZZZQA Web-In");
        Assert.Equal(("Ziel-NAT (deaktiviert)", "ethernet1/1", "any → 203.0.113.3 (service-https)", "Ziel 192.0.2.10:443"),
            (Str(webIn, "type"), Str(webIn, "interface"), Str(webIn, "original"), Str(webIn, "translated")));
        var fixedNat = Named(d, "nat", "ZZZQA Statisch");
        Assert.Equal(("Quell-NAT (bidirektional, auch eingehend)", "192.0.2.20 → any", "Quelle 203.0.113.6"),
            (Str(fixedNat, "type"), Str(fixedNat, "original"), Str(fixedNat, "translated")));
        Assert.Equal(("Quell-NAT", "Quelle 203.0.113.4, 203.0.113.5"), (Str(Named(d, "nat", "ZZZQA Pool"), "type"), Str(Named(d, "nat", "ZZZQA Pool"), "translated")));

        // VPN: Gateway-Daten am Tunnel, ohne Schlüssel; Status liest ITDoku bei PAN-OS nicht.
        var filiale = Named(d, "vpn", "ZZZQA-Filiale");
        Assert.Equal(("203.0.113.50", "IKEv2", "PSK", "tunnel.1", "default", null),
            (Str(filiale, "remote"), Str(filiale, "ike"), Str(filiale, "auth"), Str(filiale, "interface"), Str(filiale, "proposal"), Str(filiale, "status")));
        Assert.Equal(["192.0.2.0/24 ↔ 198.51.100.128/25"], Strings(filiale["networks"]));
        Assert.Equal(("dynamisch (Einwahl)", "IKEv1", "Zertifikat"), (Str(Named(d, "vpn", "ZZZQA-Einwahl"), "remote"), Str(Named(d, "vpn", "ZZZQA-Einwahl"), "ike"),
            Str(Named(d, "vpn", "ZZZQA-Einwahl"), "auth")));
        Assert.Equal("manuelle Schlüssel", Str(Named(d, "vpn", "ZZZQA-Manuell"), "auth"));

        // Einstellungen.
        var settings = d["settings"]!;
        Assert.Equal("GlobalProtect: Portal ZZZQA-Portal (ethernet1/1), Gateway ZZZQA-GPGW (ethernet1/1)", Str(settings, "remoteAccess"));
        Assert.Equal(("192.0.2.53", "192.0.2.123", "192.0.2.41"), (J(settings["dns"]), J(settings["ntp"]), J(settings["syslog"])));
        Assert.True(settings["snmpV2c"]!.GetValue<bool>());

        // Routen.
        var routes = d["routes"]!.AsArray();
        Assert.Equal(("0.0.0.0/0", "203.0.113.1", "ethernet1/1"), (Str(routes[0], "destination"), Str(routes[0], "gateway"), Str(routes[0], "interface")));
        Assert.Equal(("10.98.0.0/16", "verwerfen (discard)", 200L), (Str(routes[1], "destination"), Str(routes[1], "gateway"), routes[1]!["distance"]!.GetValue<long>()));
        Assert.Null(Str(routes[0], "comment")); // nur ein virtueller Router: kein Name nötig

        // Objekte aus vsys1 und „shared“.
        string? Value(string list, string name) => Str(Named(d, list, name), "value");
        Assert.Equal(("192.0.2.0/24", "192.0.2.100-192.0.2.120", "zzzqa.example", "192.0.2.53", "ZZZQA-LAN, ZZZQA-Range", "dynamisch: 'zzzqa-tag'"),
            (Value("addresses", "ZZZQA-LAN"), Value("addresses", "ZZZQA-Range"), Value("addresses", "ZZZQA-FQDN"), Value("addresses", "ZZZQA-DNS"),
             Value("addresses", "ZZZQA-Gruppe"), Value("addresses", "ZZZQA-Dyn")));
        Assert.Equal("ip-netmask, gemeinsam", Str(Named(d, "addresses", "ZZZQA-DNS"), "type"));
        Assert.Equal(("TCP 8443", "UDP 514", "UDP, gemeinsam", "ZZZQA-8443, ZZZQA-Syslog"),
            (Value("services", "ZZZQA-8443"), Value("services", "ZZZQA-Syslog"), Str(Named(d, "services", "ZZZQA-Syslog"), "type"), Value("services", "ZZZQA-Dienste")));

        // Administratoren: Name und Rolle; 2FA und Einschränkung kennt PAN-OS je Admin nicht.
        Assert.Equal(["superuser", "superreader", "eigene Rolle ZZZQA-Rolle"], d["admins"]!.AsArray().Select(a => Str(a, "profile")!).ToArray());
        Assert.All(d["admins"]!.AsArray(), a => Assert.Null(a!["twoFactor"]));
    }

    [Fact]
    public async Task Panos_findings_name_the_rules()
    {
        var (output, server) = await Collect(new Fake(PanOsFixtures.Responses()));
        await using var _ = server;
        var findings = Strings(output.Data["firewall"]!["findings"]);
        Assert.Contains("Regel „ZZZQA Alles“ (Nr. 1, trust → untrust) erlaubt jeden Verkehr (Quelle, Ziel und Dienst „any“).", findings);
        Assert.Contains("1 Regel ist deaktiviert: ZZZQA Alt.", findings);
        Assert.Contains("1 erlaubende Regel protokolliert keinen Verkehr: ZZZQA Web.", findings);
        Assert.Contains(findings, f => f.StartsWith("1 aktive Regel hat keine Treffer", StringComparison.Ordinal) && f.EndsWith(": ZZZQA Web.", StringComparison.Ordinal));
        Assert.Contains("SNMPv1/v2c-Community konfiguriert (unverschlüsselt).", findings);
        // Gegenproben: Regel 4 nur für eine URL-Kategorie, Regel 5 negiertes Ziel, Regel 6 nur für Benutzer, Regel 8 ohne Aktion:
        // kein „jeder Verkehr“; Regel 4 protokolliert den Sitzungsbeginn; NTP und Syslog gesetzt.
        Assert.Single(findings, f => f.Contains("erlaubt jeden Verkehr", StringComparison.Ordinal));
        Assert.DoesNotContain("Kein NTP-Server konfiguriert.", findings);
        Assert.DoesNotContain(findings, f => f.Contains("Protokollserver", StringComparison.Ordinal));
        Assert.Equal(5, findings.Length);
    }

    [Fact]
    public async Task Panos_secrets_never_reach_raw_data_or_document()
    {
        var responses = PanOsFixtures.Responses();
        // Gegenprobe zu den Testdaten: Jedes Geheimnis steht wirklich in den Antworten.
        foreach (var secret in PanOsFixtures.Secrets)
            Assert.Contains(responses.Values, v => v.Contains(secret, StringComparison.Ordinal));
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        var raw = JsonSerializer.Serialize(output, RunStore.Json);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var text = string.Join("\n", Texts(doc.Sections));
        foreach (var secret in PanOsFixtures.Secrets.Append(Key))
        {
            Assert.DoesNotContain(secret, raw, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
        }
        // Positivkontrolle: Kommentare und Beschreibungen stehen drin, nur das Geheimnis nicht.
        Assert.Contains("Ticket 4711", raw, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Gäste", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA internes Netz", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Panos_is_asked_only_allowed_forms_with_the_key_in_the_header()
    {
        var audit = new MemoryAuditSink();
        var fake = new Fake(PanOsFixtures.Responses());
        var (_, server) = await Collect(fake, audit);
        await using var _ = server;
        var requests = fake.Requests.ToArray();
        // Drei Befehle und alle 19 Zweige, jeder genau einmal.
        var asked = requests.Select(r => Fake.Form(r)).Select(f => f.GetValueOrDefault("cmd") ?? f["xpath"]).ToArray();
        Assert.Equal(FirewallApiPolicy.PanCommands.Concat(FirewallApiPolicy.PanXpaths).Order(StringComparer.Ordinal), asked.Order(StringComparer.Ordinal));
        foreach (var r in requests)
        {
            var head = r[..r.IndexOf("\r\n\r\n", StringComparison.Ordinal)];
            Assert.StartsWith("POST /api/ HTTP/1.1\r\n", r, StringComparison.Ordinal);
            Assert.Null(FirewallApiPolicy.CheckPanForm(r[(head.Length + 4)..]));
            Assert.Contains("X-PAN-KEY: " + Key, head, StringComparison.Ordinal);
            Assert.DoesNotContain(Uri.EscapeDataString(Key), r[(head.Length + 4)..], StringComparison.Ordinal);
            Assert.DoesNotContain(Key, r[(head.Length + 4)..], StringComparison.Ordinal);
        }
        Assert.DoesNotContain(Key, string.Join("\n", audit.Entries.Select(e => e.ToString())), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_branches_and_rights_only_cost_their_section()
    {
        var responses = PanOsFixtures.Responses();
        // Nicht konfiguriert: kein Fehler, sondern leer.
        foreach (var xpath in new[] { FirewallApiPolicy.PanVsys + "/rulebase/nat/rules", "/config/shared/log-settings/syslog" })
            responses[xpath] = PanOsFixtures.NotPresent;
        responses[FirewallApiPolicy.PanVsys + "/global-protect"] = PanOsFixtures.NotPresentError;
        var fake = new Fake(responses);
        // Rolle ohne Recht auf Admins und Trefferzähler; ein 403 nach angenommenem Schlüssel ist kein Anmeldefehler.
        fake.Raw["/config/mgt-config/users"] = TestHttpServer.Response(200, "<response status=\"error\" code=\"16\"><msg><line>Unauthorized request</line></msg></response>");
        fake.Raw[FirewallApiPolicy.PanRuleHits] = TestHttpServer.Response(403, "<response status=\"error\" code=\"403\"><result><msg>Invalid Credential</msg></result></response>");
        // Ohne IKE-Gateways stehen die Tunnel trotzdem da.
        fake.Raw[FirewallApiPolicy.PanDevice + "/network/ike/gateway"] = TestHttpServer.Response(200, "<response status=\"error\" code=\"15\"><msg><line>Operation denied</line></msg></response>");
        var (output, server) = await Collect(fake);
        await using var _ = server;
        var d = output.Data["firewall"]!;

        Assert.Equal(3, output.Warnings.Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("IKE-Gateways lesen", StringComparison.Ordinal) && w.Contains("keine Leserechte (Code 15", StringComparison.Ordinal));
        Assert.Equal(("tunnel.1", null), (Str(Named(d, "vpn", "ZZZQA-Filiale"), "interface"), Str(Named(d, "vpn", "ZZZQA-Filiale"), "remote")));
        Assert.Contains(output.Warnings, w => w.StartsWith("Administratoren lesen", StringComparison.Ordinal) && w.Contains("keine Leserechte (Code 16", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.StartsWith("Trefferzähler lesen", StringComparison.Ordinal) && w.Contains("keine Leserechte (HTTP 403", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Equal("GlobalProtect: nicht eingerichtet", Str(d["settings"], "remoteAccess"));
        Assert.Empty(d["nat"]!.AsArray());
        Assert.Empty(d["admins"]!.AsArray());
        Assert.False(d["hitCounts"]!.GetValue<bool>());
        var findings = Strings(d["findings"]);
        Assert.Contains("Kein externer Protokollserver (Syslog, FortiAnalyzer, Panorama o. Ä.) konfiguriert.", findings);
        Assert.DoesNotContain(findings, f => f.Contains("Treffer", StringComparison.Ordinal));
        // Positivkontrolle: die übrigen Abschnitte sind da.
        Assert.Equal(8, d["rules"]!.AsArray().Count);
        Assert.NotEmpty(d["vpn"]!.AsArray());
    }

    [Fact]
    public async Task Panorama_multi_vsys_and_advanced_routing_are_named()
    {
        var responses = PanOsFixtures.Responses();
        const string dev = FirewallApiPolicy.PanDevice;
        responses[FirewallApiPolicy.PanSystemInfo] = responses[FirewallApiPolicy.PanSystemInfo].Replace("<multi-vsys>off", "<multi-vsys>on", StringComparison.Ordinal);
        responses[dev + "/deviceconfig/system"] = responses[dev + "/deviceconfig/system"].Replace("<timezone>", "<panorama><local-panorama><panorama-server>192.0.2.60</panorama-server></local-panorama></panorama><timezone>", StringComparison.Ordinal);
        responses["/config/shared/log-settings/syslog"] = PanOsFixtures.NotPresent;
        responses[dev + "/network/virtual-router"] = PanOsFixtures.NotPresent;
        responses[FirewallApiPolicy.PanHaState] = PanOsFixtures.Ok("<enabled>yes</enabled><group><mode>Active-Passive</mode><local-info><state>passive</state></local-info></group>");
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        var d = output.Data["firewall"]!;

        Assert.Contains(output.Warnings, w => w.Contains("nur vsys1", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("Panorama", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("Advanced Routing", StringComparison.Ordinal));
        Assert.Equal("Active-Passive (dieses Gerät: passive)", Str(d["system"], "ha"));
        // Panorama ist ein externes Protokollziel: kein Hinweis „kein Protokollserver“.
        Assert.Equal("Panorama 192.0.2.60", J(d["settings"]!["syslog"]));
        Assert.DoesNotContain(Strings(d["findings"]), f => f.Contains("Protokollserver", StringComparison.Ordinal));
        Assert.Empty(d["routes"]!.AsArray());
    }

    [Theory]
    [InlineData("passive", false)]
    [InlineData("suspended", false)]
    [InlineData("active", true)]
    [InlineData("active-primary", true)]
    public async Task Hit_counts_of_a_passive_ha_unit_are_not_judged(string state, bool judged)
    {
        var responses = PanOsFixtures.Responses();
        responses[FirewallApiPolicy.PanHaState] = PanOsFixtures.Ok($"<enabled>yes</enabled><group><mode>Active-Passive</mode><local-info><state>{state}</state></local-info></group>");
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        var d = output.Data["firewall"]!;
        Assert.Equal(judged, d["hitCounts"]!.GetValue<bool>());
        Assert.Equal(judged, Strings(d["findings"]).Any(f => f.Contains("keine Treffer", StringComparison.Ordinal)));
        Assert.Equal(!judged, output.Warnings.Any(w => w.Contains("HA-Zustand", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Panos_chapter_shows_applications_and_findings()
    {
        var (output, server) = await Collect(new Fake(PanOsFixtures.Responses()));
        await using var _ = server;
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var device = Assert.Single(Assert.Single(doc.Sections, s => s.Title == "Firewalls").Subsections);
        Assert.Equal("ZZZQA-PA1", device.Title);
        var rules = device.Subsections.Single(s => s.Title == "Regeln").Blocks.OfType<TableBlock>().Single();
        Assert.Equal(["Nr.", "Name", "Aktion", "Von", "Nach", "Quelle", "Ziel", "Dienst / Anwendung", "Log", "Treffer", "Kommentar"], rules.Header);
        Assert.Equal(8, rules.Rows.Count);
        Assert.Equal("application-default / web-browsing, ssl", rules.Rows[1][7]);
        Assert.Equal("ablehnen", rules.Rows[6][2]);
        Assert.Equal("nur Sitzungsbeginn", rules.Rows[3][8]);
        Assert.Equal(5, device.Subsections.Single(s => s.Title == "Hinweise").Blocks.OfType<TableBlock>().Single().Rows.Count);
    }

    [Fact]
    public async Task A_wrong_key_ends_the_job_and_a_service_that_is_no_panos_after_one_request()
    {
        // Abgelehnter Schlüssel bei der ersten Anfrage: Anmeldefehler, nur für dieses Gerät.
        var rejected = new Fake(new Dictionary<string, string>(StringComparer.Ordinal));
        rejected.Raw[FirewallApiPolicy.PanSystemInfo] = TestHttpServer.Response(403, "<response status = 'error' code = '403'><result><msg>Invalid Credential</msg></result></response>");
        var auth = await Assert.ThrowsAsync<AuthenticationFailedException>(() => Collect(rejected));
        Assert.True(auth.TargetOnly);
        Assert.Single(rejected.Requests);

        await using var server = TestHttpServer.ForRequests(_ => TestHttpServer.Response(200, "<html><body>Anmeldung</body></html>", "Content-Type: text/html"), tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"panos:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "firewall", Target = target.Address, Category = CollectorCategory.Network };
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        var ctx = new CollectContext(target, Profile(), settings, output, _ => { }, Ct);
        var ex = await Assert.ThrowsAsync<IOException>(() => new FirewallCollector().CollectAsync(ctx, Ct));
        Assert.Contains("keine Antwort der PAN-OS-API", ex.Message, StringComparison.Ordinal);
        Assert.Single(server.Requests);
        Assert.Null(output.Data["firewall"]);
    }

    private static IEnumerable<string> Texts(IEnumerable<Section> sections)
    {
        foreach (var s in sections)
        {
            yield return s.Title;
            foreach (var b in s.Blocks)
                switch (b)
                {
                    case ParagraphBlock p: yield return p.Text; break;
                    case TableBlock t:
                        foreach (var row in (t.Header is null ? t.Rows : t.Rows.Prepend(t.Header))) yield return string.Join(" | ", row);
                        break;
                }
            foreach (var t in Texts(s.Subsections)) yield return t;
        }
    }
}
