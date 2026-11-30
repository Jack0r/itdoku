using System.Collections.Concurrent;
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
/// FortiGate über die REST-API gegen einen Test-HTTPS-Server mit anonymisierten Antworten: Abbildung ins gemeinsame Modell,
/// Hinweise, keine Geheimnisse in Rohdaten und Dokument, nur freigegebene GET-Anfragen. Nicht lokal testbar: eine echte
/// FortiGate (Rechte eines Leseprofils, Antworten anderer FortiOS-Versionen, mehrere VDOMs).
/// </summary>
public sealed class FortiGateTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string Key = "zzzqaFortiToken0123456789";

    private static CredentialProfile Profile() => new()
    {
        Name = "ZZZ QA Firewall", Kind = CredentialKind.ApiKey, UserName = FirewallPlatforms.FortiGate, Secret = CredentialProfile.ToSecure(Key), Purpose = CredentialPurpose.Firewall,
    };

    private sealed class Fake(Dictionary<string, string> responses)
    {
        public ConcurrentQueue<string> Paths { get; } = new();
        public Dictionary<string, int> Status { get; } = new(StringComparer.Ordinal);

        public string Respond(string requestLine)
        {
            var target = requestLine.Split(' ')[1];
            Paths.Enqueue(target);
            var path = target.Split('?')[0];
            path = path.StartsWith(FirewallApiPolicy.FortiBase, StringComparison.Ordinal) ? path[FirewallApiPolicy.FortiBase.Length..] : path;
            if (Status.TryGetValue(path, out var status)) return TestHttpServer.Response(status, """{"http_status":403,"status":"error"}""");
            return responses.TryGetValue(path, out var body)
                ? TestHttpServer.Response(200, body, "Content-Type: application/json")
                : TestHttpServer.Response(404, """{"http_status":404,"status":"error"}""");
        }
    }

    private static async Task<(CollectorOutput Output, TestHttpServer Server)> Collect(Fake fake, MemoryAuditSink? audit = null)
    {
        var server = new TestHttpServer(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"fortigate:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "firewall", Target = target.Address, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        var ctx = new CollectContext(target, Profile(), settings, output, _ => { }, Ct);
        await new FirewallCollector().CollectAsync(ctx, Ct);
        return (output, server);
    }

    private static JsonObject Rule(JsonNode data, int position) =>
        data["rules"]!.AsArray().OfType<JsonObject>().Single(r => r["position"]!.GetValue<int>() == position);

    private static string[] Strings(JsonNode? node) => node!.AsArray().Select(x => x!.GetValue<string>()).ToArray();

    private static string J(JsonNode? node) => string.Join(",", Strings(node));

    [Fact]
    public async Task Fortigate_is_read_into_the_common_model()
    {
        var (output, server) = await Collect(new Fake(FortiGateFixtures.Responses()));
        await using var _ = server;
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        var d = output.Data["firewall"]!;

        Assert.Equal("fortigate", d["platform"]!.GetValue<string>());
        var sys = d["system"]!;
        Assert.Equal(("ZZZQA-FW1", "FortiGate 60F", FortiGateFixtures.Serial, "v7.2.8 (Build 1639)", "kein Cluster", "FortiCare: registered"),
            (Str(sys, "hostname"), Str(sys, "model"), Str(sys, "serial"), Str(sys, "version"), Str(sys, "ha"), Str(sys, "license")));

        // Regeln vollständig und in Reihenfolge.
        Assert.Equal([1, 2, 3, 4, 5, 6, 7, 8], d["rules"]!.AsArray().Select(r => r!["position"]!.GetValue<int>()));
        var r1 = Rule(d, 1);
        Assert.Equal(("1", "ZZZQA LAN nach WAN", "allow", true, true, true), (Str(r1, "id"), Str(r1, "name"), Str(r1, "action"), r1["enabled"]!.GetValue<bool>(),
            r1["log"]!.GetValue<bool>(), r1["nat"]!.GetValue<bool>()));
        Assert.Equal(("internal", "wan1", "any", "any", "any"), (J(r1["from"]), J(r1["to"]), J(r1["source"]), J(r1["destination"]), J(r1["service"])));
        Assert.Equal((1234L, "2025-11-29 07:06 UTC"), (r1["hits"]!.GetValue<long>(), Str(r1, "lastHit")));
        var r2 = Rule(d, 2);
        Assert.False(r2["log"]!.GetValue<bool>());
        Assert.Equal(0L, r2["hits"]!.GetValue<long>());
        Assert.Contains("Ticket 4711", Str(r2, "comment"), StringComparison.Ordinal);
        var r3 = Rule(d, 3);
        Assert.Equal(("deny", false), (Str(r3, "action"), r3["enabled"]!.GetValue<bool>()));
        var r4 = Rule(d, 4);
        Assert.Null(r4["name"]);
        // „utm“ protokolliert nur Sicherheitsereignisse, keinen Verkehr.
        Assert.Equal((false, "nur Sicherheitsereignisse"), (r4["log"]!.GetValue<bool>(), Str(r4, "logMode")));
        Assert.Equal(("nicht any", "any"), (J(Rule(d, 5)["destination"]), J(Rule(d, 5)["source"])));
        Assert.Equal("ZZZQA-VPN-Gruppe", J(Rule(d, 6)["users"]));
        Assert.Equal("Internet-Service Microsoft-Update", J(Rule(d, 7)["destination"]));
        Assert.Null(Rule(d, 8)["action"]); // leer: keine Annahme
        Assert.Equal(["any"], Strings(r4["source"])); // „all“ für IPv4 und IPv6 nur einmal
        Assert.True(d["hitCounts"]!.GetValue<bool>());

        // Schnittstellen: Maske als Präfix, VLAN mit Träger, Verwaltung über WAN.
        var interfaces = d["interfaces"]!.AsArray().OfType<JsonObject>().ToDictionary(i => Str(i, "name")!);
        Assert.Equal("192.0.2.1/24", Str(interfaces["internal"], "address"));
        Assert.Equal((10L, "internal"), (interfaces["vlan10"]["vlan"]!.GetValue<long>(), Str(interfaces["vlan10"], "parent")));
        Assert.Equal(["https", "ssh"], Strings(interfaces["wan1"]["wanAccess"]));
        Assert.Null(interfaces["internal"]["wanAccess"]); // LAN: kein Hinweis, obwohl http erlaubt
        Assert.Null(interfaces["wan2"]["wanAccess"]); // WAN nur mit ping
        Assert.Equal(["internal", "vlan10"], Strings(d["zones"]![0]!["interfaces"]));
        // Freitext geschwärzt, aber nicht verworfen.
        Assert.StartsWith("ZZZQA Gäste", Str(interfaces["vlan10"], "description"), StringComparison.Ordinal);
        Assert.DoesNotContain(FortiGateFixtures.CommentSecret, Str(interfaces["vlan10"], "description"), StringComparison.Ordinal);

        // NAT, VPN, Routen, Dienste.
        var nat = d["nat"]!.AsArray();
        Assert.Equal(("203.0.113.3:443/tcp", "192.0.2.10:443"), (Str(nat[0], "original"), Str(nat[0], "translated")));
        Assert.Equal("203.0.113.4 - 203.0.113.5", Str(nat[1], "translated"));
        var vpn = d["vpn"]!.AsArray();
        Assert.Equal(("203.0.113.50", "IKEv2", "PSK", "verbunden"), (Str(vpn[0], "remote"), Str(vpn[0], "ike"), Str(vpn[0], "auth"), Str(vpn[0], "status")));
        Assert.Equal(["192.0.2.0/24 ↔ 198.51.100.128/25", "ZZZQA-Gruppe ↔ 198.51.100.10 - 198.51.100.20"], Strings(vpn[0]!["networks"]));
        Assert.Equal(("dynamisch (Einwahl)", "Zertifikat", "unbekannt"), (Str(vpn[1], "remote"), Str(vpn[1], "auth"), Str(vpn[1], "status")));
        Assert.Equal(("zzzqa-filiale.example", "PSK", null), (Str(vpn[2], "remote"), Str(vpn[2], "auth"), Str(vpn[2], "status")));
        var settings = d["settings"]!;
        Assert.Equal("SSL-VPN auf wan1, Port 10443", Str(settings, "remoteAccess"));
        Assert.Equal(("192.0.2.53", "FortiGuard", "FortiAnalyzer 192.0.2.41"), (J(settings["dns"]), J(settings["ntp"]), J(settings["syslog"])));
        Assert.True(settings["snmpV2c"]!.GetValue<bool>());
        var routes = d["routes"]!.AsArray();
        Assert.Equal(("0.0.0.0/0", "203.0.113.1", true), (Str(routes[0], "destination"), Str(routes[0], "gateway"), routes[0]!["enabled"]!.GetValue<bool>()));
        Assert.False(routes[1]!["enabled"]!.GetValue<bool>());
        // Route über ein Adressobjekt ist keine Standardroute; Blackhole ohne Gateway.
        Assert.Equal(("ZZZQA-WEB", "192.0.2.254"), (Str(routes[2], "destination"), Str(routes[2], "gateway")));
        Assert.Equal(("10.98.0.0/16", "verwerfen (Blackhole)", null), (Str(routes[3], "destination"), Str(routes[3], "gateway"), Str(routes[3], "interface")));
        Assert.Null(interfaces["wan2"]["address"]); // 0.0.0.0/0 heißt: keine Adresse
        string? Value(string name) => Str(d["addresses"]!.AsArray().Single(a => Str(a, "name") == name), "value");
        Assert.Equal(("00:00:5e:00:53:01", "dynamisch (zzzqa-sdn)", "192.0.2.0 255.255.0.255", null, "192.0.2.10/32", "0.0.0.0/0"),
            (Value("ZZZQA-MAC"), Value("ZZZQA-SDN"), Value("ZZZQA-WC"), Value("ZZZQA-Neu"), Value("ZZZQA-WEB"), Value("all")));
        Assert.Contains(d["addresses"]!.AsArray(), a => Str(a, "name") == "ZZZQA-Range" && Str(a, "value") == "192.0.2.100 - 192.0.2.120");
        Assert.Contains(d["addresses"]!.AsArray(), a => Str(a, "name") == "ZZZQA-Gruppe" && Str(a, "value") == "ZZZQA-WEB, ZZZQA-Range");
        Assert.Contains(d["services"]!.AsArray(), s => Str(s, "name") == "DNS" && Str(s, "value") == "TCP 53; UDP 53");

        // Admins: Name, Profil, 2FA, Trusted Hosts; nie der Hash.
        var admins = d["admins"]!.AsArray();
        Assert.Equal(("admin", "super_admin", false, false), (Str(admins[0], "name"), Str(admins[0], "profile"), admins[0]!["twoFactor"]!.GetValue<bool>(), admins[0]!["restricted"]!.GetValue<bool>()));
        Assert.Equal((true, true), (admins[1]!["twoFactor"]!.GetValue<bool>(), admins[1]!["restricted"]!.GetValue<bool>()));
    }

    [Fact]
    public async Task Fortigate_findings_name_the_rules()
    {
        var (output, server) = await Collect(new Fake(FortiGateFixtures.Responses()));
        await using var _ = server;
        var findings = Strings(output.Data["firewall"]!["findings"]);
        Assert.Contains("Regel „ZZZQA LAN nach WAN“ (Nr. 1, internal → wan1) erlaubt jeden Verkehr (Quelle, Ziel und Dienst „any“).", findings);
        Assert.Contains("1 Regel ist deaktiviert: ZZZQA Alt.", findings);
        Assert.Contains("2 erlaubende Regeln protokollieren keinen Verkehr: ZZZQA DMZ Web, 4.", findings);
        Assert.Contains(findings, f => f.StartsWith("1 aktive Regel hat keine Treffer", StringComparison.Ordinal) && f.EndsWith(": ZZZQA DMZ Web.", StringComparison.Ordinal));
        Assert.Contains("SNMPv1/v2c-Community konfiguriert (unverschlüsselt).", findings);
        Assert.Contains("Verwaltung über WAN-Schnittstelle wan1 erlaubt (https, ssh).", findings);
        // Gegenproben: NTP gesetzt, FortiAnalyzer aktiv; Regel 4 hat Dienst „Web Access“, Regel 5 ein negiertes Ziel, Regel 6 nur für Benutzer,
        // Regel 8 keine Aktion: kein „jeder Verkehr“; Regel 3 (verwerfen, Treffer 0) zählt nicht als ungenutzt.
        Assert.DoesNotContain("Kein NTP-Server konfiguriert.", findings);
        Assert.DoesNotContain(findings, f => f.Contains("Protokollserver", StringComparison.Ordinal));
        Assert.Single(findings, f => f.Contains("erlaubt jeden Verkehr", StringComparison.Ordinal));
        Assert.Equal(6, findings.Length);
    }

    [Fact]
    public async Task Fortigate_secrets_never_reach_raw_data_or_document()
    {
        var (output, server) = await Collect(new Fake(FortiGateFixtures.Responses()));
        await using var _ = server;
        var raw = JsonSerializer.Serialize(output, RunStore.Json);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var text = string.Join("\n", Texts(doc.Sections));
        foreach (var secret in new[] { FortiGateFixtures.Psk, "zzzqaPskGeheim", FortiGateFixtures.Community, "zzzqaHashGeheim", "zzzqaHaGeheim", FortiGateFixtures.CommentSecret, Key })
        {
            Assert.DoesNotContain(secret, raw, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
        }
        // Gegenprobe: Die Kommentare selbst stehen drin, nur das Geheimnis nicht.
        Assert.Contains("Ticket 4711", raw, StringComparison.Ordinal);
        Assert.Contains("ZZZQA LAN", raw, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Gäste", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Fortigate_is_asked_only_allowed_get_requests_with_the_token_in_the_header()
    {
        var audit = new MemoryAuditSink();
        var fake = new Fake(FortiGateFixtures.Responses());
        var (_, server) = await Collect(fake, audit);
        await using var _ = server;
        var paths = fake.Paths.ToArray();
        Assert.True(paths.Length >= 20, string.Join(", ", paths));
        foreach (var p in paths)
        {
            Assert.StartsWith(FirewallApiPolicy.FortiBase, p, StringComparison.Ordinal);
            Assert.DoesNotContain('?', p);
            Assert.Contains(p[FirewallApiPolicy.FortiBase.Length..], FirewallApiPolicy.FortiPaths);
        }
        Assert.All(server.RequestLines, l => Assert.StartsWith("GET ", l, StringComparison.Ordinal));
        Assert.All(server.Requests, r => Assert.Contains("Authorization: Bearer " + Key, r, StringComparison.Ordinal));
        Assert.DoesNotContain(Key, string.Join("\n", audit.Entries.Select(e => e.ToString())), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_rights_or_endpoints_only_cost_their_section()
    {
        var responses = FortiGateFixtures.Responses();
        responses.Remove("monitor/firewall/policy"); // ältere Firmware oder Profil ohne Monitor-Rechte: keine Zähler
        responses.Remove("cmdb/log.fortianalyzer/setting"); // nur Syslog 1, ausgeschaltet
        responses["cmdb/system/global"] = responses["cmdb/system/global"].Replace("\"no-vdom\"", "\"multi-vdom\"", StringComparison.Ordinal);
        var fake = new Fake(responses);
        fake.Status["cmdb/system/admin"] = 403;
        var (output, server) = await Collect(fake);
        await using var _ = server;
        var d = output.Data["firewall"]!;

        Assert.Contains(output.Warnings, w => w.Contains("Administratoren", StringComparison.Ordinal) && w.Contains("Leserechte", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.Contains("mehreren VDOMs (multi-vdom)", StringComparison.Ordinal));
        Assert.Contains("Kein externer Protokollserver (Syslog, FortiAnalyzer, Panorama o. Ä.) konfiguriert.", Strings(d["findings"]));
        Assert.Empty(d["admins"]!.AsArray());
        Assert.False(d["hitCounts"]!.GetValue<bool>());
        Assert.Null(Rule(d, 2)["hits"]);
        // Ohne Zähler kein Hinweis „keine Treffer“; die übrigen Abschnitte sind da (Positivkontrolle).
        Assert.DoesNotContain(Strings(d["findings"]), f => f.Contains("Treffer", StringComparison.Ordinal));
        Assert.Equal(8, d["rules"]!.AsArray().Count);
        Assert.NotEmpty(d["vpn"]!.AsArray());
    }

    [Fact]
    public async Task Fortigate_chapter_lists_rules_and_findings()
    {
        var (output, server) = await Collect(new Fake(FortiGateFixtures.Responses()));
        await using var _ = server;
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Firewalls");
        var device = Assert.Single(chapter.Subsections);
        Assert.Equal("ZZZQA-FW1", device.Title);
        var rules = device.Subsections.Single(s => s.Title == "Regeln").Blocks.OfType<TableBlock>().Single();
        Assert.Equal(["Nr.", "Name", "Aktion", "Von", "Nach", "Quelle", "Ziel", "Dienst", "Log", "Treffer", "Kommentar"], rules.Header);
        Assert.Equal(8, rules.Rows.Count);
        Assert.Equal(["1", "ZZZQA LAN nach WAN", "erlauben", "internal", "wan1", "any", "any", "any", "ja", "1234 (zuletzt 2025-11-29 07:06 UTC)", ""], rules.Rows[0]);
        Assert.Equal("verwerfen (deaktiviert)", rules.Rows[2][2]);
        Assert.Equal("4", rules.Rows[3][1]); // ohne Namen die ID
        var findings = device.Subsections.Single(s => s.Title == "Hinweise").Blocks.OfType<TableBlock>().Single();
        Assert.Equal(6, findings.Rows.Count);
        Assert.Equal("nur Sicherheitsereignisse", rules.Rows[3][8]);
        Assert.Equal("any (nur Benutzer: ZZZQA-VPN-Gruppe)", rules.Rows[5][5]);
        Assert.Contains(device.Subsections, s => s.Title == "VPN");
        Assert.Contains(device.Subsections, s => s.Title == "Administratoren");
    }

    [Fact]
    public async Task A_service_that_is_no_fortigate_ends_the_job_after_one_request()
    {
        var fake = new Fake(new Dictionary<string, string>(StringComparer.Ordinal));
        await using var server = new TestHttpServer(line =>
        {
            fake.Paths.Enqueue(line);
            return TestHttpServer.Response(200, "<html><body>Anmeldung</body></html>", "Content-Type: text/html");
        }, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"fortigate:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "firewall", Target = target.Address, Category = CollectorCategory.Network };
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        var ctx = new CollectContext(target, Profile(), settings, output, _ => { }, Ct);

        var ex = await Assert.ThrowsAsync<IOException>(() => new FirewallCollector().CollectAsync(ctx, Ct));
        Assert.Contains("kein JSON", ex.Message, StringComparison.Ordinal);
        Assert.Single(fake.Paths);
        Assert.Null(output.Data["firewall"]);
    }

    [Theory]
    [InlineData("10.0.0.0 255.255.255.0", "10.0.0.0/24")]
    [InlineData("192.0.2.10 255.255.255.255", "192.0.2.10/32")]
    [InlineData("0.0.0.0 0.0.0.0", "0.0.0.0/0")]
    [InlineData("10.0.0.0 255.0.255.0", "10.0.0.0 255.0.255.0")] // nicht zusammenhängend: unverändert
    [InlineData("192.0.2.1", "192.0.2.1")]
    [InlineData("2001:db8::/64", "2001:db8::/64")]
    [InlineData("  ", null)]
    public void Fortigate_masks_become_prefixes(string value, string? expected) => Assert.Equal(expected, FortiGateReader.Address(value));

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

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
