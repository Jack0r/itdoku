using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Linux;
using ItDoku.Collectors.NetCli;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Transports;
using ItDoku.Transports.Ssh;
using static ItDoku.Tests.NetCliFixtures;

namespace ItDoku.Tests;

/// <summary>Network devices via SSH CLI: redaction, parsers, detection, assignment of profiles, document and map.</summary>
public sealed class NetCliTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 10, 0, 0, TimeSpan.FromHours(1));

    public static TheoryData<string, string> Configs => new()
    {
        { NetPlatforms.CiscoIos, CiscoConfig },
        { NetPlatforms.ArubaCx, CxConfig },
        { NetPlatforms.ProCurve, ProCurveConfig },
        { NetPlatforms.Comware, ComwareConfig },
        { NetPlatforms.DellOs10, Os10Config },
        { "cisco-9800", C9800Config }, // the same redaction for cisco-ios and cisco-9800-cli
    };

    [Fact]
    public void C9800_redaction_keeps_wlan_structure()
    {
        var (text, _) = ConfigRedactor.Redact(C9800Config);
        // Every decoy individually (the collective test only checks the prefix).
        for (var i = 20; i <= 43; i++)
            Assert.DoesNotContain($"ZZZCANARY{i}", text, StringComparison.Ordinal);
        foreach (var line in new[]
                 {
                     "wlan ZZZQA-Corp 1 ZZZQA-Corp", " security wpa akm psk", " security wpa wpa3", " security wpa akm sae", " no shutdown",
                     "radius server ZZZQA-ISE", " address ipv4 198.51.100.5 auth-port 1812 acct-port 1813", "ap profile zzzqa-ap", " ssh",
                     "wireless mobility group member mac-address 0000.5e00.5301 ip 198.51.100.40 group zzzqa",
                     " mgmtuser username zzzqa-ap password " + ConfigRedactor.Mark,
                     " security wpa psk " + ConfigRedactor.Mark,
                 })
            Assert.Contains(line + "\n", text, StringComparison.Ordinal);
    }

    // ---------- Redaction ----------

    [Theory]
    [MemberData(nameof(Configs))]
    public void No_secret_survives_redaction(string platform, string config)
    {
        Assert.Contains(Canary, config, StringComparison.Ordinal); // Counter-check: the decoys are in it.
        var (text, count) = ConfigRedactor.Redact(config);
        Assert.DoesNotContain(Canary, text, StringComparison.Ordinal);
        Assert.True(count >= 4, $"{platform}: only {count} places redacted");
        Assert.Contains(ConfigRedactor.Mark, text, StringComparison.Ordinal);
        // None of it may get into the summary or the evaluation.
        Assert.DoesNotContain(Canary, NetCliParser.Summary(text).ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Redaction_keeps_the_harmless_structure()
    {
        var (text, _) = ConfigRedactor.Redact(CiscoConfig);
        foreach (var line in new[]
                 {
                     "hostname zzzqa-sw01", "service password-encryption", "aaa authentication login default group tacacs+ local",
                     "ntp server 198.51.100.123", "interface Vlan10", " ip address 192.0.2.10 255.255.255.0", "ip http server",
                     " transport input ssh telnet", "logging host 198.51.100.99", " address ipv4 198.51.100.5",
                     "interface FortyGigabitEthernet1/0/1", " standby 1 authentication " + ConfigRedactor.Mark,
                     " path scp://zzzqa:" + ConfigRedactor.Mark + "@198.51.100.9/$h-$t",
                 })
            Assert.Contains(line + "\n", text, StringComparison.Ordinal);
        Assert.Contains("enable secret " + ConfigRedactor.Mark, text, StringComparison.Ordinal);
        Assert.Contains("snmp-server host 198.51.100.77 " + ConfigRedactor.Mark, text, StringComparison.Ordinal);
        // The certificate block is gone up to "quit", after that it continues normally.
        Assert.DoesNotContain("A0030201", text, StringComparison.Ordinal);
        Assert.Contains("line vty 0 4", text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("description Server password policy", "description Server password " + ConfigRedactor.Mark)] // rather too much
    [InlineData(" key-string ZZZ", " key-string " + ConfigRedactor.Mark)]
    [InlineData("ip ospf message-digest-key 1 md5 ZZZ", "ip ospf message-digest-key " + ConfigRedactor.Mark)]
    [InlineData("foo $1$abc$def bar", "foo " + ConfigRedactor.Mark + " bar")] // only the hash word
    [InlineData("x AAAAB3NzaC1yc2EAAAADAQABAAABAQ== y", "x " + ConfigRedactor.Mark + " y")]
    [InlineData("vlan 10", "vlan 10")]
    [InlineData("service password-encryption", "service password-encryption")]
    [InlineData("interface GigabitEthernet1/0/1", "interface GigabitEthernet1/0/1")]
    [InlineData(" mac-address 0000.5e00.5301", " mac-address 0000.5e00.5301")]
    [InlineData("interface TenGigabitEthernet1/0/10", "interface TenGigabitEthernet1/0/10")]
    [InlineData("hostname CoreSwitchBuildingNorth01", "hostname CoreSwitchBuildingNorth01")]
    [InlineData("aaa authentication login default group tacacs+ local", "aaa authentication login default group tacacs+ local")]
    [InlineData(" standby 10 authentication md5 key-chain ZZZ", " standby 10 authentication " + ConfigRedactor.Mark)]
    [InlineData("boot system tftp://u:ZZZ@192.0.2.1/img.bin", "boot system tftp://u:" + ConfigRedactor.Mark + "@192.0.2.1/img.bin")]
    [InlineData("boot system tftp://192.0.2.1/img.bin", "boot system tftp://192.0.2.1/img.bin")]
    [InlineData("x \"$6$abc$def\" y", "x \"" + ConfigRedactor.Mark + "\" y")]
    [InlineData("user admin password sha-512 ZZZ", "user admin password " + ConfigRedactor.Mark)]
    [InlineData("x QWxhZGRp1bjpvcGVuIHNlc2FtZQ y", "x " + ConfigRedactor.Mark + " y")]
    public void Single_lines(string line, string expected)
    {
        var count = 0;
        Assert.Equal(expected, ConfigRedactor.RedactLine(line, ref count));
    }

    [Fact]
    public void Only_cisco_certificate_data_starts_a_certificate_block()
    {
        // Dell OS10 / Comware: "certificate NAME" without hex data after it is an ordinary line.
        foreach (var config in new[]
                 {
                     "crypto security-profile p\n certificate dev-cert\ninterface ethernet1/1/1\n",
                     "pki domain d\n certificate request entity e1\n#\ninterface ethernet1/1/1\n",
                 })
            Assert.Contains("interface ethernet1/1/1", ConfigRedactor.Redact(config).Text, StringComparison.Ordinal);
        // Counter-check: Cisco certificate data stays removed up to "quit".
        var cisco = ConfigRedactor.Redact("crypto pki certificate chain t\n certificate 01\n  3082022B ZZZCANARY 30820194\n  quit\nline vty 0 4\n").Text;
        Assert.DoesNotContain(Canary, cisco, StringComparison.Ordinal);
        Assert.Contains("line vty 0 4", cisco, StringComparison.Ordinal);
    }

    // German words on purpose: descriptions on switches of German customers.
    [Theory]
    [InlineData("description Uplink Kennwort ZZZCANARY")]
    [InlineData("description Uplink Administratorkennwort: ZZZCANARY")]
    [InlineData("description Wartungspasswort=ZZZCANARY")]
    [InlineData("description Geheimnis ZZZCANARY")]
    [InlineData("description pwd ZZZCANARY")]
    [InlineData("description Uplink password: ZZZCANARY")]
    [InlineData("description PSK=ZZZCANARY")]
    public void Secrets_in_descriptions_are_redacted_with_and_without_separator(string line)
    {
        var (text, count) = ConfigRedactor.Redact(line);
        Assert.DoesNotContain(Canary, text, StringComparison.Ordinal);
        Assert.Contains(ConfigRedactor.Mark, text, StringComparison.Ordinal);
        Assert.Equal(1, count);
    }

    [Theory]
    [InlineData("description Uplink Core ZZZQA")]
    [InlineData("description Kennwortrichtlinie aktiv")]
    [InlineData("service password-encryption")]
    public void Descriptions_without_a_secret_stay(string line) =>
        Assert.Equal((line, 0), (ConfigRedactor.Redact(line).Text.Trim(), ConfigRedactor.Redact(line).Count));

    [Fact]
    public void An_unterminated_key_block_drops_everything_after_it()
    {
        var (text, _) = ConfigRedactor.Redact("hostname a\n-----BEGIN RSA PRIVATE KEY-----\nMIIEZZZCANARY\nhostname b\n");
        Assert.DoesNotContain(Canary, text, StringComparison.Ordinal);
        Assert.DoesNotContain("hostname b", text, StringComparison.Ordinal);
        Assert.Contains("hostname a", text, StringComparison.Ordinal);
    }

    // ---------- Parsers ----------

    private static JsonObject Parse(string platform, Dictionary<string, string> outputs, string config, string prompt) =>
        NetCliParser.Parse(NetPlatforms.Find(platform)!, outputs, ConfigRedactor.Redact(config).Text, prompt);

    [Fact]
    public void Cisco_outputs()
    {
        var d = Parse(NetPlatforms.CiscoIos, new()
        {
            ["version"] = CiscoVersion, ["inventory"] = CiscoInventory, ["interfaces"] = CiscoInterfaces, ["addresses"] = CiscoIpBrief,
            ["vlans"] = CiscoVlans, ["lldp"] = CiscoLldp, ["cdp"] = CiscoCdp,
        }, CiscoConfig, "zzzqa-sw01#");
        var sys = d["system"]!;
        Assert.Equal(("zzzqa-sw01", "C9300-48P", "FOC2233ZZZQ", "17.09.04a"),
            ((string?)sys["hostname"], (string?)sys["model"], (string?)sys["serial"], (string?)sys["version"]));
        Assert.Equal("3 weeks, 2 days, 4 hours, 1 minute", (string?)sys["uptime"]);
        var ports = d["interfaces"]!.AsArray();
        Assert.Equal(3, ports.Count);
        Assert.Equal(("Gi1/0/1", "Uplink zzzqa-sw02", "connected", "trunk", "a-1000"),
            ((string?)ports[0]!["name"], (string?)ports[0]!["description"], (string?)ports[0]!["status"], (string?)ports[0]!["vlan"], (string?)ports[0]!["speed"]));
        Assert.Equal("10/100/1000BaseTX", (string?)ports[1]!["type"]);
        Assert.Equal(["Vlan10"], d["addresses"]!.AsArray().Select(a => (string?)a!["interface"]));
        Assert.Equal([1, 10, 20, 1002], d["vlans"]!.AsArray().Select(v => (int)v!["id"]!));
        var neighbors = d["neighbors"]!.AsArray();
        Assert.Equal(3, neighbors.Count);
        Assert.Equal(("LLDP", "Gi1/0/1", "zzzqa-sw02", "Gi1/0/48", "192.0.2.11"),
            ((string?)neighbors[0]!["protocol"], (string?)neighbors[0]!["localPort"], (string?)neighbors[0]!["name"], (string?)neighbors[0]!["port"], (string?)neighbors[0]!["address"]));
        Assert.Equal(("CDP", "GigabitEthernet1/0/1", "GigabitEthernet1/0/48", "cisco WS-C2960X-48FPD-L"),
            ((string?)neighbors[2]!["protocol"], (string?)neighbors[2]!["localPort"], (string?)neighbors[2]!["port"], (string?)neighbors[2]!["description"]));
        var s = d["summary"]!;
        Assert.Equal(["198.51.100.123"], s["ntp"]!.AsArray().Select(x => (string?)x));
        Assert.Equal(["198.51.100.99"], s["syslog"]!.AsArray().Select(x => (string?)x));
        Assert.Equal(["198.51.100.53", "198.51.100.54"], s["dns"]!.AsArray().Select(x => (string?)x));
        Assert.Equal(["198.51.100.5 (TACACS+)", "198.51.100.6 (RADIUS)"], s["aaa"]!.AsArray().Select(x => (string?)x));
        Assert.Equal(["v2c", "v3"], s["snmp"]!.AsArray().Select(x => (string?)x));
        Assert.Equal((2, true, true), ((int)s["localUsers"]!, (bool)s["telnet"]!, (bool)s["web"]!));
    }

    [Fact]
    public void Aruba_cx_outputs()
    {
        var d = Parse(NetPlatforms.ArubaCx, new()
        {
            ["version"] = CxVersion, ["system"] = CxSystem, ["interfaces"] = CxInterfaces, ["vlans"] = CxVlans, ["lldp"] = CxLldp,
        }, CxConfig, "zzzqa-cx01#");
        var sys = d["system"]!;
        Assert.Equal(("zzzqa-cx01", "JL658A 6300M 24SFP+ 4SFP56 Swch", "SG0ZZZQ001", "FL.10.13.1000", "00:00:5e:00:53:21"),
            ((string?)sys["hostname"], (string?)sys["model"], (string?)sys["serial"], (string?)sys["version"], (string?)sys["baseMac"]));
        var ports = d["interfaces"]!.AsArray();
        Assert.Equal(2, ports.Count);
        Assert.Equal(("1/1/1", "1", "up", "10000", "Uplink zzzqa-sw01"),
            ((string?)ports[0]!["name"], (string?)ports[0]!["vlan"], (string?)ports[0]!["status"], (string?)ports[0]!["speed"], (string?)ports[0]!["description"]));
        Assert.Equal([1, 10], d["vlans"]!.AsArray().Select(v => (int)v!["id"]!));
        var n = Assert.Single(d["neighbors"]!.AsArray())!;
        Assert.Equal(("1/1/1", "zzzqa-sw01", "Gi1/0/2", "192.0.2.10"), ((string?)n["localPort"], (string?)n["name"], (string?)n["port"], (string?)n["address"]));
        Assert.Equal(2, (int)d["summary"]!["localUsers"]!);
    }

    [Fact]
    public void ProCurve_outputs()
    {
        var d = Parse(NetPlatforms.ProCurve, new()
        {
            ["system"] = ProCurveSystem, ["modules"] = ProCurveModules, ["interfaces"] = ProCurveInterfaces, ["vlans"] = ProCurveVlans, ["lldp"] = ProCurveLldp,
        }, ProCurveConfig, "zzzqa-hp01#");
        var sys = d["system"]!;
        Assert.Equal(("zzzqa-hp01", "2930F-24G-PoE+-4SFP+ JL261A", "CN0ZZZQ0P1", "WC.16.10.0012", "00005e-005331", "30 days"),
            ((string?)sys["hostname"], (string?)sys["model"], (string?)sys["serial"], (string?)sys["version"], (string?)sys["baseMac"], (string?)sys["uptime"]));
        var ports = d["interfaces"]!.AsArray();
        Assert.Equal(["1", "2", "25"], ports.Select(p => (string?)p!["name"]));
        Assert.Equal(("Up", "1000FDx", "100/1000T"), ((string?)ports[0]!["status"], (string?)ports[0]!["speed"], (string?)ports[0]!["type"]));
        Assert.Equal([(1, "DEFAULT_VLAN"), (10, "Server")], d["vlans"]!.AsArray().Select(v => ((int)v!["id"]!, (string?)v["name"])));
        var n = Assert.Single(d["neighbors"]!.AsArray())!;
        Assert.Equal(("25", "zzzqa-cx01", "1/1/2", "192.0.2.21"), ((string?)n["localPort"], (string?)n["name"], (string?)n["port"], (string?)n["address"]));
        Assert.Equal(["198.51.100.123"], d["summary"]!["ntp"]!.AsArray().Select(x => (string?)x));
    }

    [Fact]
    public void Comware_outputs()
    {
        var d = Parse(NetPlatforms.Comware, new()
        {
            ["version"] = ComwareVersion, ["manuinfo"] = ComwareManuinfo, ["interfaces"] = ComwareInterfaces, ["vlans"] = ComwareVlans, ["lldp"] = ComwareLldp,
        }, ComwareConfig, "<zzzqa-h3c01>");
        var sys = d["system"]!;
        Assert.Equal(("zzzqa-h3c01", "5130-24G-4SFP+ EI JG932A", "CN0ZZZQ0C1", "7.1.070, Release 3208P08"),
            ((string?)sys["hostname"], (string?)sys["model"], (string?)sys["serial"], (string?)sys["version"]));
        var ports = d["interfaces"]!.AsArray();
        Assert.Equal(["GE1/0/1", "GE1/0/2"], ports.Select(p => (string?)p!["name"])); // bridge mode only, not "Vlan10"
        Assert.Equal(("UP", "1", "Uplink zzzqa-sw01"), ((string?)ports[0]!["status"], (string?)ports[0]!["vlan"], (string?)ports[0]!["description"]));
        Assert.Equal([(1, "VLAN 0001"), (10, "Server")], d["vlans"]!.AsArray().Select(v => ((int)v!["id"]!, (string?)v["name"])));
        var n = Assert.Single(d["neighbors"]!.AsArray())!;
        Assert.Equal(("GigabitEthernet1/0/1", "zzzqa-sw01", "Gi1/0/5", "192.0.2.10"), ((string?)n["localPort"], (string?)n["name"], (string?)n["port"], (string?)n["address"]));
        var s = d["summary"]!;
        Assert.Equal(["198.51.100.5 (TACACS+)", "198.51.100.6 (RADIUS)"], s["aaa"]!.AsArray().Select(x => (string?)x));
        Assert.True((bool)s["telnet"]!);
        Assert.Equal(1, (int)s["localUsers"]!);
    }

    [Fact]
    public void Dell_os10_outputs()
    {
        var d = Parse(NetPlatforms.DellOs10, new()
        {
            ["version"] = Os10Version, ["inventory"] = Os10Inventory, ["interfaces"] = Os10Interfaces, ["vlans"] = Os10Vlans, ["lldp"] = Os10Lldp,
        }, Os10Config, "zzzqa-os10#");
        var sys = d["system"]!;
        Assert.Equal(("zzzqa-os10", "S4148F-ON", "ZZZQ0D1", "10.5.4.0"),
            ((string?)sys["hostname"], (string?)sys["model"], (string?)sys["serial"], (string?)sys["version"]));
        var ports = d["interfaces"]!.AsArray();
        Assert.Equal(["Eth 1/1/1", "Eth 1/1/2"], ports.Select(p => (string?)p!["name"]));
        Assert.Equal(("Uplink", "up", "10G"), ((string?)ports[0]!["description"], (string?)ports[0]!["status"], (string?)ports[0]!["speed"]));
        Assert.Equal([1, 10], d["vlans"]!.AsArray().Select(v => (int)v!["id"]!));
        var n = Assert.Single(d["neighbors"]!.AsArray())!;
        Assert.Equal(("ethernet1/1/1", "zzzqa-sw01", "Gi1/0/6", "192.0.2.10"), ((string?)n["localPort"], (string?)n["name"], (string?)n["port"], (string?)n["address"]));
    }

    [Fact]
    public void Hostname_falls_back_to_the_prompt_and_empty_outputs_stay_empty()
    {
        var d = NetCliParser.Parse(NetPlatforms.Find(NetPlatforms.Comware)!, new Dictionary<string, string>(), null, "<zzzqa-h3c02>");
        Assert.Equal("zzzqa-h3c02", (string?)d["system"]!["hostname"]);
        Assert.Empty(d["interfaces"]!.AsArray());
        Assert.Null(d["summary"]);
    }

    private static string[] Values(JsonObject summary, string key) => summary[key]!.AsArray().Select(v => v!.GetValue<string>()).ToArray();

    [Fact]
    public void Summary_takes_names_and_ipv6_and_skips_option_values()
    {
        var s = NetCliParser.Summary(
            "ntp server vrf mgmt ntp1.example.com prefer\nlogging host 2001:db8::5 transport udp port 514\nlogging buffered 4096\n"
            + "logging source-interface Vlan10.5\nlogging 192.0.2.99\nip name-server 192.0.2.53 2001:db8::53\n");
        Assert.Equal(["ntp1.example.com"], Values(s, "ntp"));
        Assert.Equal(["192.0.2.99", "2001:db8::5"], Values(s, "syslog"));
        Assert.Equal(["192.0.2.53", "2001:db8::53"], Values(s, "dns"));

        // Server without a recognizable address: do not claim "no server". Counter-check: with no line at all it stays empty.
        Assert.Equal(["(not detected)"], Values(NetCliParser.Summary("ntp server ntp1\n"), "ntp"));
        Assert.Empty(Values(NetCliParser.Summary("hostname zzzqa\nlogging buffered 4096\n"), "ntp"));
        Assert.Empty(Values(NetCliParser.Summary("hostname zzzqa\nlogging buffered 4096\n"), "syslog"));
    }

    [Fact]
    public void Summary_counts_only_real_aaa_servers()
    {
        Assert.Empty(Values(NetCliParser.Summary("ip access-list extended RADIUS\n permit udp host 192.0.2.9 any eq 1812\n"), "aaa"));
        Assert.Empty(Values(NetCliParser.Summary("radius scheme zzzqa\n nas-ip 192.0.2.1\n"), "aaa"));
        // Counter-check: real server lines.
        Assert.Equal(["192.0.2.6 (RADIUS)"], Values(NetCliParser.Summary("radius-server host 192.0.2.6 key x\n"), "aaa"));
        Assert.Equal(["192.0.2.6 (RADIUS)"], Values(NetCliParser.Summary("radius scheme zzzqa\n primary authentication 192.0.2.6\n"), "aaa"));
        Assert.Equal(["192.0.2.5 (TACACS+)"], Values(NetCliParser.Summary("tacacs server zzzqa\n address ipv4 192.0.2.5\n"), "aaa"));
    }

    [Theory]
    [InlineData("ip telnet server enable", null, true, false)] // Dell OS10
    [InlineData("ip http enable", null, false, true)] // Comware
    [InlineData("https-server vrf mgmt", null, false, true)] // Aruba-CX
    [InlineData("hostname zzzqa", null, false, false)] // Counter-check
    [InlineData("hostname zzzqa", NetPlatforms.ProCurve, true, true)] // ProCurve: on by factory default
    [InlineData("no telnet-server\nno web-management", NetPlatforms.ProCurve, false, false)]
    public void Summary_flags_telnet_and_web_per_platform(string config, string? platform, bool telnet, bool web)
    {
        var s = NetCliParser.Summary(config + "\n", platform);
        Assert.Equal((telnet, web), (s["telnet"]!.GetValue<bool>(), s["web"]!.GetValue<bool>()));
    }

    [Fact]
    public void Quoted_hostnames_are_taken_whole()
    {
        var d = NetCliParser.Parse(NetPlatforms.Find(NetPlatforms.ProCurve)!, new Dictionary<string, string>(), "hostname \"Core Switch\"\n", "Core Switch#");
        Assert.Equal("Core Switch", (string?)d["system"]!["hostname"]);
    }

    [Theory]
    [InlineData("% Invalid input detected at '^' marker.", true)]
    [InlineData("% Authorization failed.", true)]
    [InlineData("Invalid input: running-config", true)]
    [InlineData("% Unrecognized command found at '^' position.", true)]
    [InlineData("Building configuration...\nhostname x\n", false)]
    public void Rejected_outputs(string output, bool rejected) => Assert.Equal(rejected, NetCliCollector.IsRejected(output));

    // ---------- Commands ----------

    [Fact]
    public void Every_platform_command_is_a_fixed_read_command_that_passes_the_policy()
    {
        var reads = new[] { "show ", "display " };
        var setup = new[] { "terminal length 0", "terminal width 0", "no page", "screen-length disable" };
        foreach (var p in NetPlatforms.All)
        {
            var allowed = SshCommandPolicy.Compile(p.AllowPatterns);
            foreach (var c in p.Commands)
            {
                Assert.True(reads.Any(r => c.StartsWith(r, StringComparison.Ordinal)) || setup.Contains(c), $"{p.Id}: {c}");
                Assert.Equal(c, SshCommandPolicy.Validate(c, allowed));
            }
            // Counter-checks: writing commands, redirections and variations do not get through.
            foreach (var bad in new[] { "configure terminal", "system-view", "write memory", "reload", "copy running-config tftp://192.0.2.1/x",
                         p.ConfigCommand + " | redirect flash:x", p.ConfigCommand + " > flash:x", "show tech-support", p.ConfigCommand + " all" })
                Assert.Throws<ReadOnlyViolationException>(() => SshCommandPolicy.Validate(bad, allowed));
        }
    }

    // ---------- Detection ----------

    [Theory]
    [InlineData("1.3.6.1.4.1.9.1.2494", "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software", NetPlatforms.CiscoIos)]
    [InlineData(".1.3.6.1.4.1.9.1.1208", "Cisco IOS Software, C2960X Software", NetPlatforms.CiscoIos)]
    [InlineData("1.3.6.1.4.1.9.12.3.1.3.1812", "Cisco NX-OS(tm) n9000, Software (n9000-dk9)", null)]
    [InlineData("1.3.6.1.4.1.9.1.2131", "Cisco Adaptive Security Appliance Version 9.16", null)]
    [InlineData("1.3.6.1.4.1.47196.4.1.1.1.300", "Aruba JL658A 6300M FL.10.13.1000", NetPlatforms.ArubaCx)]
    [InlineData("1.3.6.1.4.1.11.2.3.7.11.181", "Aruba JL261A 2930F-24G-PoE+-4SFP+ Switch, revision WC.16.10.0012", NetPlatforms.ProCurve)]
    [InlineData("1.3.6.1.4.1.25506.11.1.239", "HPE Comware Platform Software", NetPlatforms.Comware)]
    [InlineData("1.3.6.1.4.1.674.11000.5000.100.2.1.7", "Dell EMC Networking OS10 Enterprise", NetPlatforms.DellOs10)]
    [InlineData("1.3.6.1.4.1.6027.1.3.21", "Dell Networking OS (OS9)", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux zzzqa 6.1.0", null)]
    [InlineData(null, "Cisco IOS Software", null)]
    public void Platform_from_snmp(string? objectId, string description, string? expected) =>
        Assert.Equal(expected, NetPlatforms.FromSnmp(objectId, description));

    [Theory]
    [InlineData("SSH-2.0-Cisco-1.25", NetPlatforms.CiscoIos)]
    [InlineData("SSH-1.99-Cisco-1.25", NetPlatforms.CiscoIos)]
    [InlineData("SSH-2.0-Comware-7.1.064", NetPlatforms.Comware)]
    [InlineData("SSH-2.0-OpenSSH_8.9", null)] // Aruba-CX, Dell OS10, Linux: indistinguishable
    [InlineData("SSH-2.0-dropbear_2022.83", null)]
    [InlineData("SSH-2.0-Mocana SSH 6.3", null)]
    public void Platform_from_banner(string banner, string? expected) => Assert.Equal(expected, NetPlatforms.FromBanner(banner));

    private static Target SshTarget(string address, string banner = "SSH-2.0-OpenSSH_8.9")
    {
        var t = new Target { Address = address, OpenPorts = [22] };
        t.Fingerprints["ssh.banner"] = banner;
        return t;
    }

    [Fact]
    public void Detection_order_is_list_then_snmp_then_banner()
    {
        var shared = new RunShared();
        shared.Publish(NetPlatforms.SnmpPublishedKey, "192.0.2.21|" + NetPlatforms.ArubaCx, "snmp");
        var cx = SshTarget("192.0.2.21");
        Assert.Equal((NetPlatforms.ArubaCx, "SNMP"), Pick(cx));
        // The list beats SNMP.
        cx.Fingerprints[NetPlatforms.ListedFingerprint] = NetPlatforms.DellOs10;
        Assert.Equal((NetPlatforms.DellOs10, "listed"), Pick(cx));
        Assert.Equal((NetPlatforms.CiscoIos, "SSH banner"), Pick(SshTarget("192.0.2.10", "SSH-2.0-Cisco-1.25")));
        // Counter-checks: another address (even with only the same beginning) and a Linux server without anything.
        Assert.Null(NetPlatforms.Detect(SshTarget("192.0.2.2"), shared.Published(NetPlatforms.SnmpPublishedKey)));
        Assert.Null(NetPlatforms.Detect(SshTarget("192.0.2.210"), shared.Published(NetPlatforms.SnmpPublishedKey)));

        (string, string) Pick(Target t) =>
            NetPlatforms.Detect(t, shared.Published(NetPlatforms.SnmpPublishedKey)) is { } r ? (r.Platform.Id, r.Source) : ("", "");
    }

    [Fact]
    public void Linux_and_netcli_exclude_each_other_on_one_target()
    {
        var shared = new RunShared();
        shared.Publish(NetPlatforms.SnmpPublishedKey, "192.0.2.21|" + NetPlatforms.ArubaCx, "snmp");
        var linux = new LinuxCollector();
        var cli = new NetCliCollector();
        var switchTarget = SshTarget("192.0.2.21");
        var server = SshTarget("192.0.2.70");

        // Both wait for SNMP, otherwise the identification would not be there yet.
        Assert.Equal(("snmp", "snmp"), (((ICollector)linux).RunsAfter, ((ICollector)cli).RunsAfter));
        Assert.Contains("Network device", ((ICollector)linux).SkipReason(switchTarget, shared), StringComparison.Ordinal);
        Assert.Null(((ICollector)cli).SkipReason(switchTarget, shared));
        // Counter-check: the Linux server.
        Assert.Null(((ICollector)linux).SkipReason(server, shared));
        Assert.NotNull(((ICollector)cli).SkipReason(server, shared));
        // An entered device is not one for Linux already at planning time.
        var listed = DeviceList.Apply([SshTarget("192.0.2.22")], [new NetworkDeviceEntry("192.0.2.22", NetPlatforms.ArubaCx)]);
        Assert.False(linux.AppliesTo(listed[0]));
        Assert.True(cli.AppliesTo(listed[0]));
    }

    // ---------- Profiles ----------

    private static CredentialProfile Profile(CredentialPurpose purpose, CredentialKind kind = CredentialKind.UserPassword, string? enable = null) => new()
    {
        Name = "ZZZ QA " + purpose + kind, Kind = kind, UserName = "zzzqa-doku", Secret = CredentialProfile.ToSecure("zzzqa"), Purpose = purpose,
        EnableSecret = enable is null ? null : CredentialProfile.ToSecure(enable),
    };

    [Fact]
    public void Only_network_profiles_go_to_network_devices_and_nowhere_else()
    {
        var users = CredentialPurposes.Values.Select(p => Profile(p)).ToList();
        var network = users.Single(u => u.Purpose == CredentialPurpose.Network);

        var jobs = CollectorCatalog.Plan([SshTarget("192.0.2.10", "SSH-2.0-Cisco-1.25")], users);

        Assert.Equal([network], Assert.Single(jobs, j => j.Collector.Name == "netcli").Credentials);
        Assert.Equal(["netcli"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, network)).Select(c => c.Name));
        // Neither "all systems" nor Linux go to switches; a network key only there.
        Assert.False(CollectorCatalog.Fits(new NetCliCollector(), users.Single(u => u.Purpose == CredentialPurpose.All)));
        Assert.False(CollectorCatalog.Fits(new NetCliCollector(), users.Single(u => u.Purpose == CredentialPurpose.Linux)));
        Assert.Equal(["netcli"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, Profile(CredentialPurpose.Network, CredentialKind.SshKey))).Select(c => c.Name));
        Assert.True(new NetCliCollector().StopAfterRejection);
        // Counter-check: a Windows target gets no CLI job.
        Assert.DoesNotContain(CollectorCatalog.Plan([SshTarget("192.0.2.80", "SSH-2.0-OpenSSH_for_Windows_9.5")], users), j => j.Collector.Name == "netcli");
    }

    [Fact]
    public void Enable_secret_only_on_network_profiles_and_ssh_keys_for_both_purposes()
    {
        Assert.Null(CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.Network, enable: "zzzqa-en")));
        Assert.Contains("enable", CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.Windows, enable: "zzzqa-en")), StringComparison.Ordinal);
        Assert.Contains("ASCII", CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.Network, enable: "zzzqa-Kennwört")), StringComparison.Ordinal); // umlaut on purpose: non-ASCII is rejected
        var key = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(key, "zzzqa not a real key");
        try
        {
            CredentialProfile Key(CredentialPurpose p) => new() { Name = "ZZZ QA Key " + p, Kind = CredentialKind.SshKey, UserName = "zzzqa", Purpose = p, KeyFile = key };
            Assert.Null(CollectorCatalog.ProfileProblem(Key(CredentialPurpose.Network)));
            Assert.Null(CollectorCatalog.ProfileProblem(Key(CredentialPurpose.Linux)));
            Assert.NotNull(CollectorCatalog.ProfileProblem(Key(CredentialPurpose.Windows)));
            // With the key profile too: enable only for network devices.
            var linuxWithEnable = new CredentialProfile
            {
                Name = "ZZZ QA Key enable", Kind = CredentialKind.SshKey, UserName = "zzzqa", Purpose = CredentialPurpose.Linux, KeyFile = key,
                EnableSecret = CredentialProfile.ToSecure("zzzqa-en"),
            };
            Assert.Contains("enable", CollectorCatalog.ProfileProblem(linuxWithEnable), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(key);
        }
    }

    [Theory]
    [InlineData("network", CredentialPurpose.Network)]
    [InlineData(" Network ", CredentialPurpose.Network)]
    [InlineData("net", null)]
    public void Purpose_network_on_the_command_line(string text, CredentialPurpose? expected) =>
        Assert.Equal(expected, CredentialPurposes.Parse(text));

    // ---------- Project list ----------

    [Fact]
    public void Device_list_parsing_validation_and_targets()
    {
        var entries = RunPlanning.ParseNetworkDevices("192.0.2.21=Aruba-CX\n192.0.2.30 = dell-os10, zzzqa-sw9=cisco-ios");
        Assert.Equal([new NetworkDeviceEntry("192.0.2.21", "aruba-cx"), new NetworkDeviceEntry("192.0.2.30", "dell-os10"), new NetworkDeviceEntry("zzzqa-sw9", "cisco-ios")], entries);

        ProjectDefinition Project(List<NetworkDeviceEntry> list) => new() { Customer = "ZZZ QA", OutputDirectory = "x", Ranges = ["192.0.2.0/24"], NetworkDevices = list };
        Assert.Empty(RunPlanning.Validate(Project(entries), []));
        Assert.Contains(RunPlanning.Validate(Project(RunPlanning.ParseNetworkDevices("192.0.2.21=juniper")), []), e => e.Contains("Unknown platform", StringComparison.Ordinal));
        Assert.Contains(RunPlanning.Validate(Project(RunPlanning.ParseNetworkDevices("192.0.2.21")), []), e => e.Contains("format is address=platform", StringComparison.Ordinal));
        Assert.Contains(RunPlanning.Validate(Project(RunPlanning.ParseNetworkDevices("192.0.2.21=aruba-cx 192.0.2.21=dell-os10")), []), e => e.Contains("listed twice", StringComparison.Ordinal));

        var excluded = SshTarget("192.0.2.30");
        excluded.Excluded = true;
        var targets = DeviceList.Apply([SshTarget("192.0.2.21"), excluded, SshTarget("192.0.2.70")], entries);
        Assert.Equal(4, targets.Count); // zzzqa-sw9 added
        Assert.Equal(TargetKind.NetworkDevice, targets[0].Kind);
        Assert.True(targets[1].Excluded);
        Assert.Equal(NetPlatforms.CiscoIos, targets[3].Fingerprint(NetPlatforms.ListedFingerprint));
        Assert.Null(targets[2].Fingerprint(NetPlatforms.ListedFingerprint)); // Counter-check
    }

    [Fact]
    public void Device_list_leaves_the_given_targets_alone_and_keeps_deselected_ones_out()
    {
        var entries = RunPlanning.ParseNetworkDevices("192.0.2.21=aruba-cx\n192.0.2.22=dell-os10");
        var original = SshTarget("192.0.2.21");
        var targets = DeviceList.Apply([original], entries, deselected: ["192.0.2.22 "]);

        // The wizard's target remains unchanged; the next run without the entry no longer sees "entered".
        Assert.Null(original.Fingerprint(NetPlatforms.ListedFingerprint));
        Assert.NotEqual(TargetKind.NetworkDevice, original.Kind);
        Assert.Equal(NetPlatforms.ArubaCx, targets.Single(t => t.Address == "192.0.2.21").Fingerprint(NetPlatforms.ListedFingerprint));
        // Deselected: not added again. Counter-check: without deselection it is added.
        Assert.DoesNotContain(targets, t => t.Address == "192.0.2.22");
        Assert.Contains(DeviceList.Apply([original], entries), t => t.Address == "192.0.2.22");
    }

    // ---------- Document and map ----------

    internal static CollectorOutput Output(string target, JsonObject data) => new()
    {
        Collector = "netcli", Target = target, Category = CollectorCategory.Network, CollectedAt = Now, Data = { ["netcli"] = data },
    };

    private static JsonObject CiscoData()
    {
        var redacted = ConfigRedactor.Redact(CiscoConfig);
        var d = NetCliParser.Parse(NetPlatforms.Find(NetPlatforms.CiscoIos)!, new Dictionary<string, string>
        {
            ["version"] = CiscoVersion, ["inventory"] = CiscoInventory, ["interfaces"] = CiscoInterfaces, ["vlans"] = CiscoVlans, ["lldp"] = CiscoLldp,
        }, redacted.Text, "zzzqa-sw01#");
        d["vendor"] = "Cisco";
        d["family"] = "IOS / IOS-XE";
        d["detectedBy"] = "SSH banner";
        d["privileged"] = true;
        d["config"] = new JsonObject { ["text"] = redacted.Text, ["lines"] = 40, ["redactions"] = redacted.Count };
        return d;
    }

    [Fact]
    public void Document_has_a_chapter_with_hints_and_the_config_file_name()
    {
        var o = Output("192.0.2.10", CiscoData());
        var doc = DocumentBuilder.Build("ZZZ QA Customer", [o], Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Network devices (SSH CLI)");
        var device = Assert.Single(chapter.Subsections, s => s.Title == "zzzqa-sw01");
        var text = string.Join("\n", Texts(chapter));
        Assert.Contains("Telnet is allowed", text, StringComparison.Ordinal);
        Assert.Contains("SNMPv2c community", text, StringComparison.Ordinal);
        Assert.Contains("Configurations/zzzqa-sw01_192.0.2.10.txt", text, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, text, StringComparison.Ordinal);
        Assert.Equal("zzzqa-sw01_192.0.2.10.txt", DocumentBuilder.ConfigFileName(o));
        Assert.NotNull(device);
        // Counter-check: without CLI output no chapter.
        Assert.DoesNotContain(DocumentBuilder.Build("ZZZ QA Customer", [], Now).Sections, s => s.Title == "Network devices (SSH CLI)");
    }

    [Fact]
    public void Config_file_names_cannot_leave_the_folder()
    {
        var d = CiscoData();
        d["system"]!["hostname"] = @"..\..\zzzqa:evil/x";
        var name = DocumentBuilder.ConfigFileName(Output("192.0.2.10", d));
        Assert.Equal(name, Path.GetFileName(name));
        Assert.DoesNotContain('\\', name);
        Assert.DoesNotContain('/', name);
        Assert.DoesNotContain(':', name);
        var folder = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "zzzqa-configs")) + Path.DirectorySeparatorChar;
        Assert.StartsWith(folder, Path.GetFullPath(Path.Combine(folder, name)), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Report_writes_the_redacted_configs_next_to_the_document()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var store = RunStore.Create(dir, "ZZZ QA Customer", Now))
            {
                store.WriteRaw(Output("192.0.2.10", CiscoData()));
                var run = store.Directory;
                ReportWriter.WriteAll(run, "ZZZ QA Customer", Now);
                var file = Path.Combine(run, DocumentBuilder.ConfigFolder, "zzzqa-sw01_192.0.2.10.txt");
                Assert.True(File.Exists(file));
                var content = File.ReadAllText(file);
                Assert.Contains("hostname zzzqa-sw01", content, StringComparison.Ordinal);
                Assert.DoesNotContain(Canary, content, StringComparison.Ordinal);
            }
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Report_does_not_write_configs_into_a_folder_that_is_a_junction()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        var outside = Path.Combine(dir, "foreign");
        try
        {
            Directory.CreateDirectory(outside);
            using var store = RunStore.Create(dir, "ZZZ QA Customer", Now);
            store.WriteRaw(Output("192.0.2.10", CiscoData()));
            // A "Configurations" folder created in advance that points elsewhere: rather nothing than writing outside.
            TestJunction.Create(Path.Combine(store.Directory, DocumentBuilder.ConfigFolder), outside);
            Assert.Throws<IOException>(() => ReportWriter.WriteAll(store.Directory, "ZZZ QA Customer", Now));
            Assert.Empty(Directory.GetFileSystemEntries(outside));
            // Positive control: without the junction the configurations end up in the run folder.
            Directory.Delete(Path.Combine(store.Directory, DocumentBuilder.ConfigFolder));
            ReportWriter.WriteAll(store.Directory, "ZZZ QA Customer", Now);
            var config = Path.Combine(store.Directory, DocumentBuilder.ConfigFolder, "zzzqa-sw01_192.0.2.10.txt");
            Assert.True(File.Exists(config));
            // A single configuration file as a hard link to outside: replaced, not written through.
            var outsideFile = Path.Combine(outside, "foreign.txt");
            File.WriteAllText(outsideFile, "ZZZ QA outside");
            File.Delete(config);
            TestJunction.HardLink(config, outsideFile);
            ReportWriter.WriteAll(store.Directory, "ZZZ QA Customer", Now);
            Assert.Equal("ZZZ QA outside", File.ReadAllText(outsideFile));
            Assert.Contains("hostname zzzqa-sw01", File.ReadAllText(config), StringComparison.Ordinal);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void A_cli_only_switch_is_on_the_map_with_its_lldp_neighbor()
    {
        var g = NetworkMap.Build([Output("192.0.2.10", CiscoData())]);
        var node = Assert.Single(g.Nodes, n => n.Label == "zzzqa-sw01");
        Assert.Equal(MapNodeKind.Network, node.Kind);
        var neighbor = Assert.Single(g.Nodes, n => n.Label.StartsWith("zzzqa-sw02", StringComparison.Ordinal));
        Assert.Contains(g.Links, l => (l.A == node.Id && l.B == neighbor.Id || l.B == node.Id && l.A == neighbor.Id) && (l.PortA == "Gi1/0/1" || l.PortB == "Gi1/0/1"));
        // Counter-check: without neighbors no connection.
        var lonely = CiscoData();
        lonely["neighbors"] = new JsonArray();
        Assert.Empty(NetworkMap.Build([Output("192.0.2.10", lonely)]).Links);
    }

    private static IEnumerable<Section> All(IEnumerable<Section> sections) => sections.SelectMany(s => All(s.Subsections).Prepend(s));

    private static IEnumerable<string> Texts(Section s) => All([s]).SelectMany(x => x.Blocks).SelectMany(b => b switch
    {
        ParagraphBlock p => [p.Text],
        TableBlock t => (t.Header ?? []).Concat(t.Rows.SelectMany(r => r)),
        _ => [],
    });
}
