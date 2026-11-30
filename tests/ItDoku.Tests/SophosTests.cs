using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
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
/// Sophos Firewall (SFOS) über die XML-API gegen einen Test-HTTPS-Server mit anonymisierten Antworten: Abbildung ins
/// gemeinsame Modell, Hinweise, keine Geheimnisse und keine Daten gewöhnlicher Benutzer in Rohdaten und Dokument, nur
/// freigegebene Anfragen. Nicht lokal testbar: eine echte Firewall (Antworten anderer SFOS-Versionen, Rechte eines
/// Administrationsprofils nur mit Leserechten, Reihenfolge der Regeln, Regelgruppen).
/// </summary>
public sealed partial class SophosTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string User = "zzzqa-api";
    private const string Password = "zzzqaSophosPw<&>";

    private static CredentialProfile Profile() => new()
    {
        Name = "ZZZ QA Sophos", Kind = CredentialKind.UserPassword, UserName = User, Secret = CredentialProfile.ToSecure(Password), Purpose = CredentialPurpose.Firewall,
    };

    /// <summary>Antwortet je Entity aus reqxml; unbekannte Entities wie Sophos mit einem Fehler.</summary>
    private sealed class Fake(Dictionary<string, string> responses)
    {
        public ConcurrentQueue<string> Requests { get; } = new();
        /// <summary>Entity → ganze Antwort (z. B. ein Rechtefehler oder eine abgelehnte Anmeldung).</summary>
        public Dictionary<string, string> Raw { get; } = new(StringComparer.Ordinal);

        public static string ReqXml(string request) => RequestXml().Match(request).Value;

        public static string Entity(string request) => GetEntity().Match(request).Groups[1].Value;

        public string Respond(string request)
        {
            Requests.Enqueue(request);
            var entity = Entity(request);
            var body = Raw.TryGetValue(entity, out var raw) ? raw
                : SophosFixtures.Wrap(responses.TryGetValue(entity, out var records) ? records
                    : $"<{entity}><Status code=\"529\">Invalid XML request for entity</Status></{entity}>");
            return TestHttpServer.Response(200, body, "Content-Type: text/xml");
        }
    }

    [GeneratedRegex("<Request>.*?</Request>", RegexOptions.Singleline)]
    private static partial Regex RequestXml();

    [GeneratedRegex(@"<Get><(\w+)")]
    private static partial Regex GetEntity();

    private static async Task<(CollectorOutput Output, TestHttpServer Server)> Collect(Fake fake, MemoryAuditSink? audit = null)
    {
        var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"sophos:{server.Port}")]).Single();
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

    private static string[] Strings(JsonNode? node) => node!.AsArray().Select(x => x!.GetValue<string>()).ToArray();

    private static string J(JsonNode? node) => string.Join(",", Strings(node));

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string name) => d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, "name") == name);

    [Fact]
    public async Task Sophos_is_read_into_the_common_model()
    {
        var (output, server) = await Collect(new Fake(SophosFixtures.Responses()));
        await using var _ = server;
        Assert.Empty(output.Warnings);
        var d = output.Data["firewall"]!;
        Assert.Equal("sophos", Str(d, "platform"));
        Assert.Equal("ZZZQA-XGS1", Str(d["system"], "hostname"));
        // Modell, Seriennummer und Firmware liefert keine freigegebene Entity.
        Assert.Null(d["system"]!["model"]);
        Assert.Null(d["system"]!["version"]);

        // Schnittstellen: Adresse mit Präfix, PPPoE ohne Zugangsdaten, Zone als Rolle, Dienste der Zone als Verwaltung.
        var port1 = Named(d, "interfaces", "Port1");
        Assert.Equal(("192.0.2.1/24", "Zone LAN", "HTTPS,SSH,Ping,DNS,Benutzerportal"), (Str(port1, "address"), Str(port1, "role"), J(port1["access"])));
        Assert.Null(port1["wanAccess"]);
        var port2 = Named(d, "interfaces", "Port2");
        Assert.Equal(("PPPoE", "HTTPS"), (Str(port2, "address"), J(port2["wanAccess"])));
        Assert.Equal(("ZZZQA DMZ-Netz", null), (Str(Named(d, "interfaces", "Port3"), "description"), Named(d, "interfaces", "Port3")["access"]));
        Assert.Equal(("LAG (802.3ad(LACP); Port5, Port6)", "203.0.113.1/25"), (Str(Named(d, "interfaces", "lag1"), "type"), Str(Named(d, "interfaces", "lag1"), "address")));
        var vlan = Named(d, "interfaces", "Port1.10");
        Assert.Equal(("VLAN", "Port1", "10", "203.0.113.129/25"), (Str(vlan, "type"), Str(vlan, "parent"), Str(vlan, "vlan"), Str(vlan, "address")));
        Assert.Equal("HTTPS", J(Named(d, "interfaces", "Port2.20")["wanAccess"]));
        Assert.Equal(("Alias", "Port1", "192.0.2.2/24"), (Str(Named(d, "interfaces", "Port1:0"), "type"), Str(Named(d, "interfaces", "Port1:0"), "parent"), Str(Named(d, "interfaces", "Port1:0"), "address")));
        Assert.Equal("Port1,lag1,Port1.10", J(Named(d, "zones", "LAN")["interfaces"]));
        Assert.Equal("Port2,Port2.20", J(Named(d, "zones", "WAN")["interfaces"]));

        // Regeln in Reihenfolge; leere Listen heißen „any“, Ausnahmen „außer“.
        var rules = d["rules"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(["ZZZQA Alles", "ZZZQA Web", "ZZZQA Alt", "ZZZQA Ausnahme", "ZZZQA Benutzer", "ZZZQA Ablehnen", "ZZZQA WAF"], rules.Select(r => Str(r, "name")));
        Assert.Equal(("allow", "LAN", "WAN", "any", "any", "any", "true"), (Str(rules[0], "action"), J(rules[0]["from"]), J(rules[0]["to"]), J(rules[0]["source"]), J(rules[0]["destination"]), J(rules[0]["service"]), Str(rules[0], "log")));
        Assert.Equal(("ZZZQA Netz LAN", "HTTP,HTTPS", "false"), (J(rules[1]["source"]), J(rules[1]["service"]), Str(rules[1], "log")));
        Assert.StartsWith("Ticket 4711", Str(rules[1], "comment"), StringComparison.Ordinal);
        Assert.Equal(("drop", "false"), (Str(rules[2], "action"), Str(rules[2], "enabled")));
        Assert.Equal("any außer ZZZQA Gast", J(rules[3]["source"]));
        Assert.Equal("ZZZQA Gruppe Vertrieb", J(rules[4]["users"]));
        Assert.Equal(("reject", "any"), (Str(rules[5], "action"), J(rules[5]["destination"])));
        Assert.Equal((null, "Webserver-Schutz (WAF)"), (Str(rules[6], "action"), Str(rules[6], "comment")));
        Assert.Equal(Enumerable.Range(1, 7), rules.Select(r => r["position"]!.GetValue<int>()));
        Assert.False(d["hitCounts"]!.GetValue<bool>());

        // Objekte.
        Assert.Equal(("Netz", "192.0.2.0/24", "ZZZQA internes Netz"), (Str(Named(d, "addresses", "ZZZQA Netz LAN"), "type"), Str(Named(d, "addresses", "ZZZQA Netz LAN"), "value"), Str(Named(d, "addresses", "ZZZQA Netz LAN"), "comment")));
        Assert.Equal("192.0.2.100 – 192.0.2.199", Str(Named(d, "addresses", "ZZZQA Bereich"), "value"));
        Assert.Equal(("Gruppe", "ZZZQA Server, ZZZQA Bereich"), (Str(Named(d, "addresses", "ZZZQA Gruppe"), "type"), Str(Named(d, "addresses", "ZZZQA Gruppe"), "value")));
        Assert.Equal("update.example.invalid", Str(Named(d, "addresses", "ZZZQA Update"), "value"));
        Assert.Equal(("TCP/UDP", "TCP 8443"), (Str(Named(d, "services", "ZZZQA Web8443"), "type"), Str(Named(d, "services", "ZZZQA Web8443"), "value")));
        Assert.Equal("ICMP Echo", Str(Named(d, "services", "ZZZQA Ping"), "value"));
        Assert.Equal("GRE", Str(Named(d, "services", "ZZZQA GRE"), "value"));
        Assert.Equal("HTTP, HTTPS, ZZZQA Web8443", Str(Named(d, "services", "ZZZQA Webdienste"), "value"));

        // NAT.
        var outbound = Named(d, "nat", "ZZZQA Ausgehend");
        Assert.Equal(("Quell-NAT", "aus: Port2", "ZZZQA Netz LAN → any", "Quelle Adresse der Ausgangsschnittstelle (MASQ)", "zu Regel ZZZQA Alles"),
            (Str(outbound, "type"), Str(outbound, "interface"), Str(outbound, "original"), Str(outbound, "translated"), Str(outbound, "comment")));
        var web = Named(d, "nat", "ZZZQA Webserver");
        Assert.Equal(("Ziel-NAT (deaktiviert)", "ein: Port2", "any → #Port2 (HTTPS)", "Ziel ZZZQA Server", "ZZZQA Veröffentlichung"),
            (Str(web, "type"), Str(web, "interface"), Str(web, "original"), Str(web, "translated"), Str(web, "comment")));
        Assert.Equal("Ziel ZZZQA Server (ZZZQA Web8443)", Str(Named(d, "nat", "ZZZQA Port"), "translated"));

        // VPN ohne Schlüssel.
        var branch = Named(d, "vpn", "ZZZQA-Filiale");
        Assert.Equal(("IPsec (Standort)", "203.0.113.50", "Port2", "PSK", "IKEv2", "ZZZQA Netz LAN ↔ ZZZQA Netz Filiale", "aktiv"),
            (Str(branch, "type"), Str(branch, "remote"), Str(branch, "interface"), Str(branch, "auth"), Str(branch, "proposal"), J(branch["networks"]), Str(branch, "status")));
        var mobile = Named(d, "vpn", "ZZZQA-Mobil");
        Assert.Equal(("IPsec (Fernzugriff)", "Zertifikat", "deaktiviert"), (Str(mobile, "type"), Str(mobile, "auth"), Str(mobile, "status")));
        Assert.Equal("SSL-VPN-Richtlinien: ZZZQA Mitarbeiter", Str(d["settings"], "remoteAccess"));

        // Routen und Dienste: IPv6 auf DHCP ohne Server ergibt keinen DNS-Eintrag.
        var route = Assert.Single(d["routes"]!.AsArray());
        Assert.Equal(("198.51.100.0/24", "192.0.2.254", "Port1", "1"), (Str(route, "destination"), Str(route, "gateway"), Str(route, "interface"), Str(route, "distance")));
        Assert.Equal("192.0.2.53,192.0.2.54", J(d["settings"]!["dns"]));
        Assert.Equal("192.0.2.123,ntp.example.invalid", J(d["settings"]!["ntp"]));
        Assert.Equal("192.0.2.70:514", J(d["settings"]!["syslog"]));
        Assert.True(d["settings"]!["snmpV2c"]!.GetValue<bool>());

        // Nur Administratoren, nur Anmeldename und Profil.
        var admins = d["admins"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(["admin", "zzzqa-lesend"], admins.Select(a => Str(a, "name")));
        Assert.Equal(("Administrator", "false"), (Str(admins[0], "profile"), Str(admins[0], "restricted")));
        Assert.Equal(("ZZZQA Nur lesen (deaktiviert)", "true"), (Str(admins[1], "profile"), Str(admins[1], "restricted")));
        Assert.Equal(["name", "profile", "restricted"], admins[0].Select(p => p.Key).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Sophos_findings_name_the_rules_and_wan_management()
    {
        var (output, server) = await Collect(new Fake(SophosFixtures.Responses()));
        await using var _ = server;
        var findings = Strings(output.Data["firewall"]!["findings"]);
        Assert.Contains("Regel „ZZZQA Alles“ (Nr. 1, LAN → WAN) erlaubt jeden Verkehr (Quelle, Ziel und Dienst „any“).", findings);
        Assert.Contains("1 Regel ist deaktiviert: ZZZQA Alt.", findings);
        Assert.Contains("1 erlaubende Regel protokolliert keinen Verkehr: ZZZQA Web.", findings);
        Assert.Contains("SNMPv1/v2c-Community konfiguriert (unverschlüsselt).", findings);
        Assert.Contains("Verwaltung über WAN-Schnittstelle Port2 erlaubt (HTTPS).", findings);
        Assert.Contains("Verwaltung über WAN-Schnittstelle Port2.20 erlaubt (HTTPS).", findings);
        // Gegenproben: Regel mit Ausnahme, Regel nur für Benutzer, ablehnende Regel und WAF-Regel ohne Aktion sind kein
        // „jeder Verkehr“; Ping zählt nicht als Verwaltung; NTP und Syslog gesetzt; keine Trefferzähler.
        Assert.Single(findings, f => f.Contains("erlaubt jeden Verkehr", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, f => f.Contains("Ping", StringComparison.Ordinal) || f.Contains("Treffer", StringComparison.Ordinal));
        Assert.Equal(6, findings.Length);
    }

    [Fact]
    public async Task Sophos_secrets_and_user_data_never_reach_raw_data_or_document()
    {
        var responses = SophosFixtures.Responses();
        // Gegenprobe zu den Testdaten: Jedes Geheimnis und jede persönliche Angabe steht wirklich in den Antworten.
        foreach (var value in SophosFixtures.Secrets.Concat(SophosFixtures.PersonalData))
            Assert.Contains(responses.Values, v => v.Contains(value, StringComparison.Ordinal));
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        var raw = JsonSerializer.Serialize(output, RunStore.Json);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var text = string.Join("\n", Texts(doc.Sections));
        foreach (var value in SophosFixtures.Secrets.Concat(SophosFixtures.PersonalData).Append(Password))
        {
            Assert.DoesNotContain(value, raw, StringComparison.Ordinal);
            Assert.DoesNotContain(value, text, StringComparison.Ordinal);
        }
        // Positivkontrolle: Kommentare, Beschreibungen und Administratoren stehen drin, nur Geheimnisse und Personen nicht.
        Assert.Contains("Ticket 4711", raw, StringComparison.Ordinal);
        Assert.Contains("ZZZQA internes Netz", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-lesend", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sophos_is_asked_only_allowed_requests_with_the_password_in_the_body()
    {
        var audit = new MemoryAuditSink();
        var fake = new Fake(SophosFixtures.Responses());
        var (_, server) = await Collect(fake, audit);
        await using var _ = server;
        var requests = fake.Requests.ToArray();
        // Jede freigegebene Entity genau einmal.
        Assert.Equal(FirewallApiPolicy.SophosEntities.Order(StringComparer.Ordinal), requests.Select(Fake.Entity).Order(StringComparer.Ordinal));
        foreach (var r in requests)
        {
            var head = r[..r.IndexOf("\r\n\r\n", StringComparison.Ordinal)];
            Assert.StartsWith("POST /webconsole/APIController HTTP/1.1\r\n", r, StringComparison.Ordinal);
            Assert.Null(FirewallApiPolicy.CheckSophosXml(Fake.ReqXml(r)));
            // Kennwort maskiert im Rumpf, nie in Adresse oder Kopfzeilen.
            Assert.Contains("<Password>zzzqaSophosPw&lt;&amp;&gt;</Password>", r, StringComparison.Ordinal);
            Assert.DoesNotContain("zzzqaSophosPw", head, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("zzzqaSophosPw", string.Join("\n", audit.Entries.Select(e => e.ToString())), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_rights_and_empty_lists_only_cost_their_section()
    {
        var fake = new Fake(SophosFixtures.Responses());
        // Profil ohne Recht auf Benutzer und Grundeinstellungen: nur diese Abschnitte fallen aus, mit dem Text des Geräts.
        fake.Raw["User"] = SophosFixtures.Wrap("<User><Status code=\"599\">Not having privilege</Status></User>");
        fake.Raw["AdminSettings"] = SophosFixtures.Wrap("<AdminSettings><Status code=\"599\">Not having privilege</Status></AdminSettings>");
        // Leere Listen sind kein Fehler.
        foreach (var entity in new[] { "SyslogServers", "NATRule", "SNMPCommunity", "LAG" })
            fake.Raw[entity] = SophosFixtures.Wrap(SophosFixtures.Zero(entity));
        var (output, server) = await Collect(fake);
        await using var _ = server;
        var d = output.Data["firewall"]!;

        Assert.Equal(2, output.Warnings.Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("Administratoren lesen", StringComparison.Ordinal) && w.Contains("Status 599: Not having privilege", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.StartsWith("Grundeinstellungen lesen", StringComparison.Ordinal) && w.Contains("599", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Null(d["system"]!["hostname"]);
        Assert.Empty(d["admins"]!.AsArray());
        Assert.Empty(d["nat"]!.AsArray());
        Assert.False(d["settings"]!["snmpV2c"]!.GetValue<bool>());
        var findings = Strings(d["findings"]);
        Assert.Contains("Kein externer Protokollserver (Syslog, FortiAnalyzer, Panorama o. Ä.) konfiguriert.", findings);
        Assert.DoesNotContain(findings, f => f.Contains("SNMP", StringComparison.Ordinal));
        // Positivkontrolle: die übrigen Abschnitte sind da.
        Assert.Equal(7, d["rules"]!.AsArray().Count);
        Assert.NotEmpty(d["vpn"]!.AsArray());
    }

    [Theory]
    // Fehlende Rechte als Status der Entity oder direkt unter <Response>: nach bestätigter Anmeldung nur ein Hinweis.
    [InlineData("<AdminSettings><Status code=\"599\">Not having privilege</Status></AdminSettings>")]
    [InlineData("<Status code=\"599\">Not having privilege</Status>")]
    public async Task Missing_rights_on_the_first_request_are_a_partial_result(string records)
    {
        var fake = new Fake(SophosFixtures.Responses());
        fake.Raw["AdminSettings"] = SophosFixtures.Wrap(records);
        var (output, server) = await Collect(fake);
        await using var _ = server;
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.StartsWith("Grundeinstellungen lesen", Assert.Single(output.Warnings), StringComparison.Ordinal);
        Assert.Equal(7, output.Data["firewall"]!["rules"]!.AsArray().Count);
        // Gegenprobe: mit Recht ist das Ergebnis vollständig.
        var (full, server2) = await Collect(new Fake(SophosFixtures.Responses()));
        await using var __ = server2;
        Assert.NotEqual(CollectStatus.Partial, full.Status);
    }

    [Fact]
    public async Task Failed_or_unknown_sections_cause_no_negative_findings()
    {
        var fake = new Fake(SophosFixtures.Responses());
        // Ohne Rechte auf Zeit, Syslog und Zonen fehlen deren Angaben; daraus darf kein „kein NTP“, „kein Protokollserver“ werden.
        foreach (var entity in new[] { "Time", "SyslogServers", "Zone" })
            fake.Raw[entity] = SophosFixtures.Wrap($"<{entity}><Status code=\"599\">Not having privilege</Status></{entity}>");
        // SNMP in unbekanntem Format: keine Aussage statt „keine Community“.
        fake.Raw["SNMPCommunity"] = SophosFixtures.Wrap("<SNMPCommunity><Name>zzzqaCommunityGeheim</Name><Version>v2c</Version></SNMPCommunity>");
        var (output, server) = await Collect(fake);
        await using var _ = server;
        var d = output.Data["firewall"]!;
        Assert.Equal(4, output.Warnings.Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("SNMP: Format nicht erkannt", StringComparison.Ordinal));
        Assert.Null(d["settings"]!["ntp"]);
        Assert.Null(d["settings"]!["syslog"]);
        Assert.Null(d["settings"]!["snmpV2c"]);
        Assert.DoesNotContain(Strings(d["findings"]), f => f.Contains("NTP", StringComparison.Ordinal) || f.Contains("Protokollserver", StringComparison.Ordinal)
                                                         || f.Contains("Verwaltung über WAN", StringComparison.Ordinal) || f.Contains("SNMP", StringComparison.Ordinal));
        // Positivkontrolle: die Regelhinweise bleiben.
        Assert.Contains(Strings(d["findings"]), f => f.Contains("erlaubt jeden Verkehr", StringComparison.Ordinal));
    }

    [Theory]
    // Formate, die der Leser nicht kennt: Hinweis statt falscher Aussage.
    [InlineData("Time", "<Time><TimeZone>Europe/Berlin</TimeZone></Time>", "Zeit: Format nicht erkannt")]
    [InlineData("SyslogServers", "<SyslogServers><Name>ZZZQA Syslog</Name><Server>192.0.2.70</Server></SyslogServers>", "Syslog: Format nicht erkannt")]
    [InlineData("Zone", "<Zone><Name>WAN</Name></Zone>", "Zone WAN: keine Gerätedienste")]
    public async Task Unknown_formats_are_named(string entity, string records, string warning)
    {
        var responses = SophosFixtures.Responses();
        responses[entity] = records;
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        Assert.StartsWith(warning, Assert.Single(output.Warnings), StringComparison.Ordinal);
        Assert.Equal(CollectStatus.Partial, output.Status);
    }

    [Fact]
    public async Task Ssl_vpn_names_are_found_in_both_forms()
    {
        var responses = SophosFixtures.Responses();
        responses["SSLVPNPolicy"] = "<SSLVPNPolicy><Name>ZZZQA Direkt</Name></SSLVPNPolicy><SSLVPNPolicy><ClientlessPolicy><Name>ZZZQA Portal</Name></ClientlessPolicy></SSLVPNPolicy>";
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        Assert.Equal("SSL-VPN-Richtlinien: ZZZQA Direkt, ZZZQA Portal", Str(output.Data["firewall"]!["settings"], "remoteAccess"));
        // Gegenprobe: Einträge ohne erkennbaren Namen sind nicht „keine Richtlinie“.
        responses["SSLVPNPolicy"] = "<SSLVPNPolicy><Policy>x</Policy></SSLVPNPolicy>";
        var (other, server2) = await Collect(new Fake(responses));
        await using var __ = server2;
        Assert.Equal("SSL-VPN-Richtlinien: 1 (Namen nicht erkannt)", Str(other.Data["firewall"]!["settings"], "remoteAccess"));
    }

    [Theory]
    [InlineData("<PredefinedNTPServer>Enable</PredefinedNTPServer>", "vordefinierte Sophos-NTP-Server", false)]
    [InlineData("<PredefinedNTPServer>Disable</PredefinedNTPServer>", "", true)]
    public async Task Predefined_ntp_servers_count_as_ntp(string predefined, string ntp, bool finding)
    {
        var responses = SophosFixtures.Responses();
        responses["Time"] = $"<Time><TimeZone>Europe/Berlin</TimeZone>{predefined}<CustomNTPServer/></Time>";
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        var d = output.Data["firewall"]!;
        Assert.Equal(ntp, J(d["settings"]!["ntp"]));
        Assert.Equal(finding, Strings(d["findings"]).Contains("Kein NTP-Server konfiguriert."));
    }

    [Theory]
    // Community nur für Traps: kein v1/v2c-Zugriff (Gegenprobe zur Community mit v2c in den Testdaten).
    [InlineData("SNMPCommunity", "<SNMPCommunity><Name>zzzqaCommunityGeheim</Name><Supportv1ProtocolVersion>Disable</Supportv1ProtocolVersion>"
                                 + "<Supportv2cProtocolVersion>Disable</Supportv2cProtocolVersion><TrapSupportv2c>Enable</TrapSupportv2c></SNMPCommunity>", "snmpV2c", "false")]
    // DNS vom Anbieter ohne feste Server: kein leeres Feld, sondern die Herkunft.
    [InlineData("DNS", "<DNS><IPv4Settings><ObtainDNSFrom>DHCP</ObtainDNSFrom><DNSIPList><DNS1/><DNS2/><DNS3/></DNSIPList></IPv4Settings></DNS>", "dns", "vom Anbieter (DHCP)")]
    // Gegenprobe: feste Server neben DHCP stehen ohne Herkunftstext.
    [InlineData("DNS", "<DNS><IPv4Settings><ObtainDNSFrom>DHCP</ObtainDNSFrom><DNSIPList><DNS1>192.0.2.53</DNS1></DNSIPList></IPv4Settings></DNS>", "dns", "192.0.2.53")]
    public async Task Settings_are_read_from_their_flags(string entity, string records, string key, string expected)
    {
        var responses = SophosFixtures.Responses();
        responses[entity] = records;
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        var value = output.Data["firewall"]!["settings"]![key]!;
        Assert.Equal(expected, value is JsonArray ? J(value) : value.ToString());
    }

    [Fact]
    public async Task Sophos_chapter_shows_rules_and_management()
    {
        var (output, server) = await Collect(new Fake(SophosFixtures.Responses()));
        await using var _ = server;
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var device = Assert.Single(Assert.Single(doc.Sections, s => s.Title == "Firewalls").Subsections);
        Assert.Equal("ZZZQA-XGS1", device.Title);
        var rules = device.Subsections.Single(s => s.Title == "Regeln").Blocks.OfType<TableBlock>().Single();
        Assert.Equal(["Nr.", "Name", "Aktion", "Von", "Nach", "Quelle", "Ziel", "Dienst", "Log", "Kommentar"], rules.Header);
        Assert.Equal(7, rules.Rows.Count);
        Assert.Equal("verwerfen (deaktiviert)", rules.Rows[2][2]);
        Assert.Equal("any außer ZZZQA Gast", rules.Rows[3][5]);
        Assert.Equal("any (nur Benutzer: ZZZQA Gruppe Vertrieb)", rules.Rows[4][5]);
        Assert.Equal("ablehnen", rules.Rows[5][2]);
        var interfaces = device.Subsections.Single(s => s.Title == "Schnittstellen").Blocks.OfType<TableBlock>().Single();
        Assert.Contains(interfaces.Rows, r => r[0] == "Port2" && r[4] == "Zone WAN" && r[6].Contains("HTTPS", StringComparison.Ordinal));
        Assert.Equal(6, device.Subsections.Single(s => s.Title == "Hinweise").Blocks.OfType<TableBlock>().Single().Rows.Count);
    }

    [Fact]
    public async Task A_wrong_password_ends_the_job_and_a_service_that_is_no_sophos_after_one_request()
    {
        // Abgelehnte Anmeldung bei der ersten Anfrage: Anmeldefehler, nur für dieses Gerät.
        var rejected = new Fake(new Dictionary<string, string>(StringComparer.Ordinal));
        rejected.Raw["AdminSettings"] = "<Response APIVersion=\"2000.2\"><Login><status>Authentication Failure</status></Login></Response>";
        var auth = await Assert.ThrowsAsync<AuthenticationFailedException>(() => Collect(rejected));
        Assert.True(auth.TargetOnly);
        Assert.Single(rejected.Requests);

        // API aus oder Adresse nicht freigegeben: kein Anmeldefehler, aber der Auftrag endet mit dem Grund.
        var blocked = new Fake(new Dictionary<string, string>(StringComparer.Ordinal));
        blocked.Raw["AdminSettings"] = "<Response APIVersion=\"2000.2\"><Status code=\"534\">API operations are not allowed from the requester IP address.</Status></Response>";
        var io = await Assert.ThrowsAsync<IOException>(() => Collect(blocked));
        Assert.Contains("API-Freigabeliste", io.Message, StringComparison.Ordinal);
        Assert.Single(blocked.Requests);

        // Ein später abgelehnter Login (z. B. Kennwort zwischendurch geändert) ist kein Hinweis, sondern beendet den Auftrag.
        var later = new Fake(SophosFixtures.Responses());
        later.Raw["Interface"] = "<Response APIVersion=\"2000.2\"><Login><status>Authentication Failure</status></Login></Response>";
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Collect(later));
        Assert.DoesNotContain(later.Requests, r => Fake.Entity(r) == "FirewallRule");

        await using var server = TestHttpServer.ForRequests(_ => TestHttpServer.Response(200, "<html><body>Anmeldung</body></html>", "Content-Type: text/html"), tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"sophos:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "firewall", Target = target.Address, Category = CollectorCategory.Network };
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        var ctx = new CollectContext(target, Profile(), settings, output, _ => { }, Ct);
        var ex = await Assert.ThrowsAsync<IOException>(() => new FirewallCollector().CollectAsync(ctx, Ct));
        Assert.Contains("keine Antwort der Sophos-API", ex.Message, StringComparison.Ordinal);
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
