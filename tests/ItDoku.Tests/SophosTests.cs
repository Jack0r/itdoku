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
/// Sophos Firewall (SFOS) via the XML API against a test HTTPS server with anonymized responses: mapping into the common model,
/// notes, no secrets and no data of ordinary users in raw data and document, only approved requests. Not testable locally: a
/// real firewall (responses of other SFOS versions, permissions of an administration profile with read permissions only, order
/// of the rules, rule groups).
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

    /// <summary>Answers per entity from reqxml; unknown entities with an error like Sophos.</summary>
    private sealed class Fake(Dictionary<string, string> responses)
    {
        public ConcurrentQueue<string> Requests { get; } = new();
        /// <summary>Entity → whole response (e.g. a permission error or a rejected logon).</summary>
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
        // No approved entity delivers model, serial number and firmware.
        Assert.Null(d["system"]!["model"]);
        Assert.Null(d["system"]!["version"]);

        // Interfaces: address with prefix, PPPoE without credentials, zone as role, the zone's services as management.
        var port1 = Named(d, "interfaces", "Port1");
        Assert.Equal(("192.0.2.1/24", "Zone LAN", "HTTPS,SSH,Ping,DNS,User portal"), (Str(port1, "address"), Str(port1, "role"), J(port1["access"])));
        Assert.Null(port1["wanAccess"]);
        var port2 = Named(d, "interfaces", "Port2");
        Assert.Equal(("PPPoE", "HTTPS"), (Str(port2, "address"), J(port2["wanAccess"])));
        Assert.Equal(("ZZZQA DMZ Net", null), (Str(Named(d, "interfaces", "Port3"), "description"), Named(d, "interfaces", "Port3")["access"]));
        Assert.Equal(("LAG (802.3ad(LACP); Port5, Port6)", "203.0.113.1/25"), (Str(Named(d, "interfaces", "lag1"), "type"), Str(Named(d, "interfaces", "lag1"), "address")));
        var vlan = Named(d, "interfaces", "Port1.10");
        Assert.Equal(("VLAN", "Port1", "10", "203.0.113.129/25"), (Str(vlan, "type"), Str(vlan, "parent"), Str(vlan, "vlan"), Str(vlan, "address")));
        Assert.Equal("HTTPS", J(Named(d, "interfaces", "Port2.20")["wanAccess"]));
        Assert.Equal(("Alias", "Port1", "192.0.2.2/24"), (Str(Named(d, "interfaces", "Port1:0"), "type"), Str(Named(d, "interfaces", "Port1:0"), "parent"), Str(Named(d, "interfaces", "Port1:0"), "address")));
        Assert.Equal("Port1,lag1,Port1.10", J(Named(d, "zones", "LAN")["interfaces"]));
        Assert.Equal("Port2,Port2.20", J(Named(d, "zones", "WAN")["interfaces"]));

        // Rules in order; empty lists mean "any", exclusions "except".
        var rules = d["rules"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(["ZZZQA Allow All", "ZZZQA Web", "ZZZQA Old", "ZZZQA Exception", "ZZZQA Users", "ZZZQA Reject", "ZZZQA WAF"], rules.Select(r => Str(r, "name")));
        Assert.Equal(("allow", "LAN", "WAN", "any", "any", "any", "true"), (Str(rules[0], "action"), J(rules[0]["from"]), J(rules[0]["to"]), J(rules[0]["source"]), J(rules[0]["destination"]), J(rules[0]["service"]), Str(rules[0], "log")));
        Assert.Equal(("ZZZQA LAN Net", "HTTP,HTTPS", "false"), (J(rules[1]["source"]), J(rules[1]["service"]), Str(rules[1], "log")));
        Assert.StartsWith("Ticket 4711", Str(rules[1], "comment"), StringComparison.Ordinal);
        Assert.Equal(("drop", "false"), (Str(rules[2], "action"), Str(rules[2], "enabled")));
        Assert.Equal("any except ZZZQA Guest", J(rules[3]["source"]));
        Assert.Equal("ZZZQA Sales Group", J(rules[4]["users"]));
        Assert.Equal(("reject", "any"), (Str(rules[5], "action"), J(rules[5]["destination"])));
        Assert.Equal((null, "Web server protection (WAF)"), (Str(rules[6], "action"), Str(rules[6], "comment")));
        Assert.Equal(Enumerable.Range(1, 7), rules.Select(r => r["position"]!.GetValue<int>()));
        Assert.False(d["hitCounts"]!.GetValue<bool>());

        // Objects.
        Assert.Equal(("Network object", "192.0.2.0/24", "ZZZQA internal network"), (Str(Named(d, "addresses", "ZZZQA LAN Net"), "type"), Str(Named(d, "addresses", "ZZZQA LAN Net"), "value"), Str(Named(d, "addresses", "ZZZQA LAN Net"), "comment")));
        Assert.Equal("192.0.2.100 – 192.0.2.199", Str(Named(d, "addresses", "ZZZQA Range"), "value"));
        Assert.Equal(("Group", "ZZZQA Server, ZZZQA Range"), (Str(Named(d, "addresses", "ZZZQA Group"), "type"), Str(Named(d, "addresses", "ZZZQA Group"), "value")));
        Assert.Equal("update.example.invalid", Str(Named(d, "addresses", "ZZZQA Update"), "value"));
        Assert.Equal(("TCP/UDP", "TCP 8443"), (Str(Named(d, "services", "ZZZQA Web8443"), "type"), Str(Named(d, "services", "ZZZQA Web8443"), "value")));
        Assert.Equal("ICMP Echo", Str(Named(d, "services", "ZZZQA Ping"), "value"));
        Assert.Equal("GRE", Str(Named(d, "services", "ZZZQA GRE"), "value"));
        Assert.Equal("HTTP, HTTPS, ZZZQA Web8443", Str(Named(d, "services", "ZZZQA Web Services"), "value"));

        // NAT.
        var outbound = Named(d, "nat", "ZZZQA Outbound");
        Assert.Equal(("Source NAT", "out: Port2", "ZZZQA LAN Net → any", "Source address of the outgoing interface (MASQ)", "for rule ZZZQA Allow All"),
            (Str(outbound, "type"), Str(outbound, "interface"), Str(outbound, "original"), Str(outbound, "translated"), Str(outbound, "comment")));
        var web = Named(d, "nat", "ZZZQA Webserver");
        Assert.Equal(("Destination NAT (disabled)", "in: Port2", "any → #Port2 (HTTPS)", "Destination ZZZQA Server", "ZZZQA Publishing"),
            (Str(web, "type"), Str(web, "interface"), Str(web, "original"), Str(web, "translated"), Str(web, "comment")));
        Assert.Equal("Destination ZZZQA Server (ZZZQA Web8443)", Str(Named(d, "nat", "ZZZQA Port"), "translated"));

        // VPN without keys.
        var branch = Named(d, "vpn", "ZZZQA-Branch");
        Assert.Equal(("IPsec (site-to-site)", "203.0.113.50", "Port2", "PSK", "IKEv2", "ZZZQA LAN Net ↔ ZZZQA Branch Net", "active"),
            (Str(branch, "type"), Str(branch, "remote"), Str(branch, "interface"), Str(branch, "auth"), Str(branch, "proposal"), J(branch["networks"]), Str(branch, "status")));
        var mobile = Named(d, "vpn", "ZZZQA-Mobile");
        Assert.Equal(("IPsec (remote access)", "Certificate", "disabled"), (Str(mobile, "type"), Str(mobile, "auth"), Str(mobile, "status")));
        Assert.Equal("SSL VPN policies: ZZZQA Staff", Str(d["settings"], "remoteAccess"));

        // Routes and services: IPv6 on DHCP without a server yields no DNS entry.
        var route = Assert.Single(d["routes"]!.AsArray());
        Assert.Equal(("198.51.100.0/24", "192.0.2.254", "Port1", "1"), (Str(route, "destination"), Str(route, "gateway"), Str(route, "interface"), Str(route, "distance")));
        Assert.Equal("192.0.2.53,192.0.2.54", J(d["settings"]!["dns"]));
        Assert.Equal("192.0.2.123,ntp.example.invalid", J(d["settings"]!["ntp"]));
        Assert.Equal("192.0.2.70:514", J(d["settings"]!["syslog"]));
        Assert.True(d["settings"]!["snmpV2c"]!.GetValue<bool>());

        // Administrators only, logon name and profile only.
        var admins = d["admins"]!.AsArray().OfType<JsonObject>().ToList();
        Assert.Equal(["admin", "zzzqa-reader"], admins.Select(a => Str(a, "name")));
        Assert.Equal(("Administrator", "false"), (Str(admins[0], "profile"), Str(admins[0], "restricted")));
        Assert.Equal(("ZZZQA Read only (disabled)", "true"), (Str(admins[1], "profile"), Str(admins[1], "restricted")));
        Assert.Equal(["name", "profile", "restricted"], admins[0].Select(p => p.Key).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Sophos_findings_name_the_rules_and_wan_management()
    {
        var (output, server) = await Collect(new Fake(SophosFixtures.Responses()));
        await using var _ = server;
        var findings = Strings(output.Data["firewall"]!["findings"]);
        Assert.Contains("Rule \"ZZZQA Allow All\" (No. 1, LAN → WAN) allows all traffic (source, destination and service \"any\").", findings);
        Assert.Contains("1 rule is disabled: ZZZQA Old.", findings);
        Assert.Contains("1 allow rule logs no traffic: ZZZQA Web.", findings);
        Assert.Contains("SNMPv1/v2c community configured (unencrypted).", findings);
        Assert.Contains("Management over WAN interface Port2 allowed (HTTPS).", findings);
        Assert.Contains("Management over WAN interface Port2.20 allowed (HTTPS).", findings);
        // Counter-checks: a rule with exclusion, a rule only for users, a deny rule and a WAF rule without action are not "all
        // traffic"; ping does not count as management; NTP and syslog set; no hit counters.
        Assert.Single(findings, f => f.Contains("allows all traffic", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, f => f.Contains("Ping", StringComparison.Ordinal) || f.Contains("no hits", StringComparison.Ordinal));
        Assert.Equal(6, findings.Length);
    }

    [Fact]
    public async Task Sophos_secrets_and_user_data_never_reach_raw_data_or_document()
    {
        var responses = SophosFixtures.Responses();
        // Counter-check for the test data: every secret and every personal detail really is in the responses.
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
        // Positive control: comments, descriptions and administrators are in there, only secrets and persons are not.
        Assert.Contains("Ticket 4711", raw, StringComparison.Ordinal);
        Assert.Contains("ZZZQA internal network", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-reader", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sophos_is_asked_only_allowed_requests_with_the_password_in_the_body()
    {
        var audit = new MemoryAuditSink();
        var fake = new Fake(SophosFixtures.Responses());
        var (_, server) = await Collect(fake, audit);
        await using var _ = server;
        var requests = fake.Requests.ToArray();
        // Every approved entity exactly once.
        Assert.Equal(FirewallApiPolicy.SophosEntities.Order(StringComparer.Ordinal), requests.Select(Fake.Entity).Order(StringComparer.Ordinal));
        foreach (var r in requests)
        {
            var head = r[..r.IndexOf("\r\n\r\n", StringComparison.Ordinal)];
            Assert.StartsWith("POST /webconsole/APIController HTTP/1.1\r\n", r, StringComparison.Ordinal);
            Assert.Null(FirewallApiPolicy.CheckSophosXml(Fake.ReqXml(r)));
            // Password masked in the body, never in address or headers.
            Assert.Contains("<Password>zzzqaSophosPw&lt;&amp;&gt;</Password>", r, StringComparison.Ordinal);
            Assert.DoesNotContain("zzzqaSophosPw", head, StringComparison.Ordinal);
        }
        Assert.DoesNotContain("zzzqaSophosPw", string.Join("\n", audit.Entries.Select(e => e.ToString())), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Missing_rights_and_empty_lists_only_cost_their_section()
    {
        var fake = new Fake(SophosFixtures.Responses());
        // Profile without permission for users and basic settings: only these sections drop out, with the device's text.
        fake.Raw["User"] = SophosFixtures.Wrap("<User><Status code=\"599\">Not having privilege</Status></User>");
        fake.Raw["AdminSettings"] = SophosFixtures.Wrap("<AdminSettings><Status code=\"599\">Not having privilege</Status></AdminSettings>");
        // Empty lists are not an error.
        foreach (var entity in new[] { "SyslogServers", "NATRule", "SNMPCommunity", "LAG" })
            fake.Raw[entity] = SophosFixtures.Wrap(SophosFixtures.Zero(entity));
        var (output, server) = await Collect(fake);
        await using var _ = server;
        var d = output.Data["firewall"]!;

        Assert.Equal(2, output.Warnings.Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("Read administrators", StringComparison.Ordinal) && w.Contains("Status 599: Not having privilege", StringComparison.Ordinal));
        Assert.Contains(output.Warnings, w => w.StartsWith("Read basic settings", StringComparison.Ordinal) && w.Contains("599", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Null(d["system"]!["hostname"]);
        Assert.Empty(d["admins"]!.AsArray());
        Assert.Empty(d["nat"]!.AsArray());
        Assert.False(d["settings"]!["snmpV2c"]!.GetValue<bool>());
        var findings = Strings(d["findings"]);
        Assert.Contains("No external log server (syslog, FortiAnalyzer, Panorama or similar) configured.", findings);
        Assert.DoesNotContain(findings, f => f.Contains("SNMP", StringComparison.Ordinal));
        // Positive control: the other sections are there.
        Assert.Equal(7, d["rules"]!.AsArray().Count);
        Assert.NotEmpty(d["vpn"]!.AsArray());
    }

    [Theory]
    // Missing permissions as status of the entity or directly under <Response>: after a confirmed logon only a note.
    [InlineData("<AdminSettings><Status code=\"599\">Not having privilege</Status></AdminSettings>")]
    [InlineData("<Status code=\"599\">Not having privilege</Status>")]
    public async Task Missing_rights_on_the_first_request_are_a_partial_result(string records)
    {
        var fake = new Fake(SophosFixtures.Responses());
        fake.Raw["AdminSettings"] = SophosFixtures.Wrap(records);
        var (output, server) = await Collect(fake);
        await using var _ = server;
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.StartsWith("Read basic settings", Assert.Single(output.Warnings), StringComparison.Ordinal);
        Assert.Equal(7, output.Data["firewall"]!["rules"]!.AsArray().Count);
        // Counter-check: with the permission the result is complete.
        var (full, server2) = await Collect(new Fake(SophosFixtures.Responses()));
        await using var __ = server2;
        Assert.NotEqual(CollectStatus.Partial, full.Status);
    }

    [Fact]
    public async Task Failed_or_unknown_sections_cause_no_negative_findings()
    {
        var fake = new Fake(SophosFixtures.Responses());
        // Without permissions for time, syslog and zones their details are missing; this must not become "no NTP", "no log
        // server".
        foreach (var entity in new[] { "Time", "SyslogServers", "Zone" })
            fake.Raw[entity] = SophosFixtures.Wrap($"<{entity}><Status code=\"599\">Not having privilege</Status></{entity}>");
        // SNMP in an unknown format: no statement instead of "no community".
        fake.Raw["SNMPCommunity"] = SophosFixtures.Wrap("<SNMPCommunity><Name>zzzqaCommunityS3cr3t</Name><Version>v2c</Version></SNMPCommunity>");
        var (output, server) = await Collect(fake);
        await using var _ = server;
        var d = output.Data["firewall"]!;
        Assert.Equal(4, output.Warnings.Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("SNMP: format not recognized", StringComparison.Ordinal));
        Assert.Null(d["settings"]!["ntp"]);
        Assert.Null(d["settings"]!["syslog"]);
        Assert.Null(d["settings"]!["snmpV2c"]);
        Assert.DoesNotContain(Strings(d["findings"]), f => f.Contains("NTP", StringComparison.Ordinal) || f.Contains("external log server", StringComparison.Ordinal)
                                                         || f.Contains("Management over WAN", StringComparison.Ordinal) || f.Contains("SNMP", StringComparison.Ordinal));
        // Positive control: the rule notes remain.
        Assert.Contains(Strings(d["findings"]), f => f.Contains("allows all traffic", StringComparison.Ordinal));
    }

    [Theory]
    // Formats the reader does not know: note instead of a false statement.
    [InlineData("Time", "<Time><TimeZone>Europe/Berlin</TimeZone></Time>", "Time: format not recognized")]
    [InlineData("SyslogServers", "<SyslogServers><Name>ZZZQA Syslog</Name><Server>192.0.2.70</Server></SyslogServers>", "Syslog: format not recognized")]
    [InlineData("Zone", "<Zone><Name>WAN</Name></Zone>", "Zone WAN: no device services")]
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
        responses["SSLVPNPolicy"] = "<SSLVPNPolicy><Name>ZZZQA Direct</Name></SSLVPNPolicy><SSLVPNPolicy><ClientlessPolicy><Name>ZZZQA Portal</Name></ClientlessPolicy></SSLVPNPolicy>";
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        Assert.Equal("SSL VPN policies: ZZZQA Direct, ZZZQA Portal", Str(output.Data["firewall"]!["settings"], "remoteAccess"));
        // Counter-check: entries without a recognizable name are not "no policy".
        responses["SSLVPNPolicy"] = "<SSLVPNPolicy><Policy>x</Policy></SSLVPNPolicy>";
        var (other, server2) = await Collect(new Fake(responses));
        await using var __ = server2;
        Assert.Equal("SSL VPN policies: 1 (names not recognized)", Str(other.Data["firewall"]!["settings"], "remoteAccess"));
    }

    [Theory]
    [InlineData("<PredefinedNTPServer>Enable</PredefinedNTPServer>", "predefined Sophos NTP servers", false)]
    [InlineData("<PredefinedNTPServer>Disable</PredefinedNTPServer>", "", true)]
    public async Task Predefined_ntp_servers_count_as_ntp(string predefined, string ntp, bool finding)
    {
        var responses = SophosFixtures.Responses();
        responses["Time"] = $"<Time><TimeZone>Europe/Berlin</TimeZone>{predefined}<CustomNTPServer/></Time>";
        var (output, server) = await Collect(new Fake(responses));
        await using var _ = server;
        var d = output.Data["firewall"]!;
        Assert.Equal(ntp, J(d["settings"]!["ntp"]));
        Assert.Equal(finding, Strings(d["findings"]).Contains("No NTP server configured."));
    }

    [Theory]
    // Community for traps only: no v1/v2c access (counter-check to the community with v2c in the test data).
    [InlineData("SNMPCommunity", "<SNMPCommunity><Name>zzzqaCommunityS3cr3t</Name><Supportv1ProtocolVersion>Disable</Supportv1ProtocolVersion>"
                                 + "<Supportv2cProtocolVersion>Disable</Supportv2cProtocolVersion><TrapSupportv2c>Enable</TrapSupportv2c></SNMPCommunity>", "snmpV2c", "false")]
    // DNS from the provider without fixed servers: not an empty field but the origin.
    [InlineData("DNS", "<DNS><IPv4Settings><ObtainDNSFrom>DHCP</ObtainDNSFrom><DNSIPList><DNS1/><DNS2/><DNS3/></DNSIPList></IPv4Settings></DNS>", "dns", "from the provider (DHCP)")]
    // Counter-check: fixed servers alongside DHCP are shown without origin text.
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
        var rules = device.Subsections.Single(s => s.Title == "Rules").Blocks.OfType<TableBlock>().Single();
        Assert.Equal(["No.", "Name", "Action", "From", "To", "Source", "Target", "Service", "Log", "Comment"], rules.Header);
        Assert.Equal(7, rules.Rows.Count);
        Assert.Equal("discard (disabled)", rules.Rows[2][2]);
        Assert.Equal("any except ZZZQA Guest", rules.Rows[3][5]);
        Assert.Equal("any (users only: ZZZQA Sales Group)", rules.Rows[4][5]);
        Assert.Equal("reject", rules.Rows[5][2]);
        var interfaces = device.Subsections.Single(s => s.Title == "Interfaces").Blocks.OfType<TableBlock>().Single();
        Assert.Contains(interfaces.Rows, r => r[0] == "Port2" && r[4] == "Zone WAN" && r[6].Contains("HTTPS", StringComparison.Ordinal));
        Assert.Equal(6, device.Subsections.Single(s => s.Title == "Notes").Blocks.OfType<TableBlock>().Single().Rows.Count);
    }

    [Fact]
    public async Task A_wrong_password_ends_the_job_and_a_service_that_is_no_sophos_after_one_request()
    {
        // Rejected logon on the first request: logon error, only for this device.
        var rejected = new Fake(new Dictionary<string, string>(StringComparer.Ordinal));
        rejected.Raw["AdminSettings"] = "<Response APIVersion=\"2000.2\"><Login><status>Authentication Failure</status></Login></Response>";
        var auth = await Assert.ThrowsAsync<AuthenticationFailedException>(() => Collect(rejected));
        Assert.True(auth.TargetOnly);
        Assert.Single(rejected.Requests);

        // API off or address not approved: not a logon error, but the job ends with the reason.
        var blocked = new Fake(new Dictionary<string, string>(StringComparer.Ordinal));
        blocked.Raw["AdminSettings"] = "<Response APIVersion=\"2000.2\"><Status code=\"534\">API operations are not allowed from the requester IP address.</Status></Response>";
        var io = await Assert.ThrowsAsync<IOException>(() => Collect(blocked));
        Assert.Contains("API allow list", io.Message, StringComparison.Ordinal);
        Assert.Single(blocked.Requests);

        // A login rejected later (e.g. password changed in between) is not a note but ends the job.
        var later = new Fake(SophosFixtures.Responses());
        later.Raw["Interface"] = "<Response APIVersion=\"2000.2\"><Login><status>Authentication Failure</status></Login></Response>";
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Collect(later));
        Assert.DoesNotContain(later.Requests, r => Fake.Entity(r) == "FirewallRule");

        await using var server = TestHttpServer.ForRequests(_ => TestHttpServer.Response(200, "<html><body>Login</body></html>", "Content-Type: text/html"), tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"sophos:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "firewall", Target = target.Address, Category = CollectorCategory.Network };
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        var ctx = new CollectContext(target, Profile(), settings, output, _ => { }, Ct);
        var ex = await Assert.ThrowsAsync<IOException>(() => new FirewallCollector().CollectAsync(ctx, Ct));
        Assert.Contains("no response from the Sophos API", ex.Message, StringComparison.Ordinal);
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
