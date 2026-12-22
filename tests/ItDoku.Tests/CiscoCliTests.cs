using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.Wlan;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Transports.Ssh;
using static ItDoku.Tests.CiscoCliFixtures;

namespace ItDoku.Tests;

/// <summary>
/// Cisco Catalyst 9800 via the SSH CLI: platform and detection, reading against a replayed device into the common
/// Wi-Fi model (no keys from the configuration), behavior without a readable configuration and one source per controller in the
/// document. Not testable locally: a real controller (column widths and values per version, run time of "show ap summary").
/// </summary>
public sealed class CiscoCliTests
{
    private const string EnableSecret = "zzzqa-enable";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly NetPlatform Platform = NetPlatforms.Find(NetPlatforms.Cisco9800Cli)!;

    private static Dictionary<string, string> Answers() => new(StringComparer.Ordinal)
    {
        ["terminal length 0"] = "", ["terminal width 0"] = "",
        ["show version"] = CiscoCliFixtures.Version, ["show inventory"] = Inventory, ["show ip interface brief"] = IpBrief, ["show vlan brief"] = Rejected,
        ["show lldp neighbors detail"] = "", ["show cdp neighbors detail"] = "",
        ["show wlan summary"] = WlanSummary, ["show ap summary"] = ApSummary, ["show ap tag summary"] = ApTags,
        ["show ap dot11 24ghz summary"] = Radio24, ["show ap dot11 5ghz summary"] = Radio5, ["show ap dot11 6ghz summary"] = Rejected,
        ["show running-config"] = Config,
    };

    /// <summary>A 9800 at level 1; with the enable password level 15, only there is the configuration readable.</summary>
    private sealed class Device(Dictionary<string, string> answers, NetPlatform? platform = null)
    {
        public List<DeviceShellTests.FakeDevice> Sessions { get; } = [];
        public IEnumerable<string> Received => Sessions.SelectMany(s => s.Received);

        public Task<DeviceShell> OpenAsync(CancellationToken ct)
        {
            var fake = new DeviceShellTests.FakeDevice();
            var privileged = false;
            var askedPassword = false;
            string Prompt() => privileged ? "zzzqa-wlc01#" : "zzzqa-wlc01>";
            fake.Respond = line =>
            {
                if (line == "enable" && !privileged)
                {
                    askedPassword = true;
                    return "enable\r\nPassword: ";
                }
                if (askedPassword)
                {
                    askedPassword = false;
                    privileged = line == EnableSecret;
                    return "\r\n" + Prompt();
                }
                if (!answers.TryGetValue(line, out var text)) return null;
                if (line == "show running-config" && !privileged) text = Rejected;
                return line + "\r\n" + text.Replace("\n", "\r\n", StringComparison.Ordinal) + "\r\n" + Prompt();
            };
            Sessions.Add(fake);
            fake.Emit(Prompt());
            var shell = new DeviceShell(fake, new MemoryAuditSink(), "192.0.2.9", SshCommandPolicy.Compile((platform ?? Platform).AllowPatterns), TimeSpan.FromSeconds(5))
            {
                SettleTime = TimeSpan.FromMilliseconds(30),
            };
            return Start(shell, ct);
        }

        private static async Task<DeviceShell> Start(DeviceShell shell, CancellationToken ct)
        {
            await shell.StartAsync(ct);
            return shell;
        }
    }

    private static async Task<CollectorOutput> Collect(Device device, bool trusted = true, NetPlatform? platform = null)
    {
        var output = new CollectorOutput { Collector = "netcli", Target = "192.0.2.9", Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        var profile = new CredentialProfile
        {
            Name = "ZZZ QA Network", Kind = CredentialKind.UserPassword, Purpose = CredentialPurpose.Network, UserName = "zzzqa",
            Secret = CredentialProfile.ToSecure("zzzqa"), EnableSecret = CredentialProfile.ToSecure(EnableSecret),
        };
        var ctx = new CollectContext(new Target { Address = "192.0.2.9" }, profile, SnmpCollectorTests.Transport(), output, _ => { }, Ct, shared: new RunShared());
        await NetCliCollector.ReadAsync(ctx, platform ?? Platform, NetPlatforms.SourceListed, profile, trusted, "ssh-ed25519 SHA256:zzzqa9800", device.OpenAsync, Ct);
        return output;
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string name) => d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, "name") == name);

    private static string J(JsonNode? node) => node is null ? "" : string.Join(",", node.AsArray().Select(x => x!.ToString()));

    // ---------- Platform and detection ----------

    [Fact]
    public void Platform_sends_only_fixed_show_commands()
    {
        Assert.Equal("Cisco Catalyst 9800 (SSH-CLI)", Platform.Name);
        Assert.All(Platform.Commands, c => Assert.True(c.StartsWith("show ", StringComparison.Ordinal) || c.StartsWith("terminal ", StringComparison.Ordinal), c));
        // No pipes, no arguments from the device, no command that shows keys (the configuration is redacted).
        Assert.DoesNotContain(Platform.Commands, c => c.Contains('|', StringComparison.Ordinal) || c.Contains("detail", StringComparison.Ordinal) && !c.Contains("neighbors", StringComparison.Ordinal));
        Assert.Equal("show running-config", Platform.ConfigCommand);
        Assert.True(Platform.SupportsEnable);
        // Only 6 GHz (only from 17.7) and VLANs (9800-CL) may be missing without a note.
        Assert.Equal(["show vlan brief", "show ap dot11 6ghz summary"], Platform.Reads.Where(r => r.Optional).Select(r => r.Command));
        Assert.Contains(NetPlatforms.Cisco9800Cli, NetPlatforms.Ids);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.9.1.2530", "Cisco IOS Software [Cupertino], C9800 Software (C9800_IOSXE-K9), Version 17.9.5", NetPlatforms.Cisco9800Cli)]
    [InlineData(".1.3.6.1.4.1.9.1.2391", "", NetPlatforms.Cisco9800Cli)]
    [InlineData("1.3.6.1.4.1.9.1.2861", null, NetPlatforms.Cisco9800Cli)]
    // Unknown Cisco identifier (e.g. newer CW9800), but an unambiguous software line
    [InlineData("1.3.6.1.4.1.9.1.9999", "Cisco IOS Software [Dublin], C9800 Software (C9800_IOSXE-K9), Version 17.12.4", NetPlatforms.Cisco9800Cli)]
    [InlineData("1.3.6.1.4.1.9.1.9998", "Cisco IOS Software [Dublin], C9800-CL Software (C9800-CL-K9_IOSXE), Version 17.12.4", NetPlatforms.Cisco9800Cli)]
    // Counter-checks: Catalyst switch, EWC on an AP, other vendor with matching text
    [InlineData("1.3.6.1.4.1.9.1.2694", "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a", NetPlatforms.CiscoIos)]
    [InlineData("1.3.6.1.4.1.9.1.2825", "Cisco IOS Software, Embedded Wireless Controller", NetPlatforms.CiscoIos)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "C9800 Software", null)]
    public void Detected_by_snmp(string oid, string? descr, string? expected) => Assert.Equal(expected, NetPlatforms.FromSnmp(oid, descr));

    [Fact]
    public void Listing_and_banner()
    {
        var listed = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.9", "cisco-9800-cli")]).Single();
        Assert.Equal(NetPlatforms.Cisco9800Cli, NetPlatforms.Detect(listed, new Dictionary<string, string>())!.Value.Platform.Id);
        // By the banner alone it stays an IOS device (counter-check to the SNMP detection above).
        Assert.Equal(NetPlatforms.CiscoIos, NetPlatforms.FromBanner("SSH-2.0-Cisco-1.25"));
        // The RESTCONF platform has a different name and is not an SSH device.
        Assert.Null(NetPlatforms.Find(WlanPlatforms.Cisco9800));
    }

    // ---------- Reading ----------

    [Fact]
    public async Task Reads_aps_radios_and_wlans_into_the_common_model()
    {
        var device = new Device(Answers());
        var output = await Collect(device);
        Assert.Empty(output.Errors);
        // 6 GHz and VLANs rejected: without a note; only the redaction of "ZZZQA-Psk" (see below) is reported.
        Assert.StartsWith("Parts of the WLAN configuration are redacted", Assert.Single(output.Warnings), StringComparison.Ordinal);
        var d = output.Data["wlan"]!;
        Assert.Equal(("cisco-9800-cli", "Cisco", "Catalyst 9800 (SSH-CLI)", "22"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family"), Str(d, "port")));
        var s = d["system"];
        Assert.Equal(("Catalyst 9800 (C9800-40-K9)", "17.09.05", "zzzqa-wlc01", "SSH CLI (show commands and redacted configuration)"),
            (Str(s, "controller"), Str(s, "version"), Str(s, "hostname"), Str(s, "api")));
        var wlc = Named(d, "devices", "zzzqa-wlc01");
        Assert.Equal(("Controller", "C9800-40-K9", "ZZZQA9840SN"), (Str(wlc, "type"), Str(wlc, "model"), Str(wlc, "serial")));

        // APs: long name, empty and multi-word location, radios by band and slot.
        var hall = Named(d, "devices", "zzzqa-ap-hall-fl2-very-long");
        Assert.Equal(("ZZZQA-Main", "Access Point", "C9130AXI-E", "192.0.2.31", "02:00:00:00:00:31", "connected", "true"),
            (Str(hall, "site"), Str(hall, "type"), Str(hall, "model"), Str(hall, "ip"), Str(hall, "mac"), Str(hall, "state"), Str(hall, "connected")));
        Assert.Equal("2.4 GHz channel 6 (20 MHz); 5 GHz channel 36 (40 MHz); 5 GHz channel 100 (20 MHz) out of service", Str(hall, "radios"));
        var depot = Named(d, "devices", "zzzqa-ap-depot");
        Assert.Equal(("Access Point (FlexConnect)", "ZZZQA-Depot", "2.4 GHz channel 1 (20 MHz) off; 5 GHz channel 52 (80 MHz)"),
            (Str(depot, "type"), Str(depot, "site"), Str(depot, "radios")));
        var downloading = Named(d, "devices", "zzzqa-ap-new");
        Assert.Equal(("downloading software", "true", "192.0.2.33", null), (Str(downloading, "state"), Str(downloading, "connected"), Str(downloading, "ip"), Str(downloading, "radios")));
        Assert.Equal("default-site-tag,ZZZQA-Depot,ZZZQA-Main", string.Join(",", d["sites"]!.AsArray().Select(x => Str(x, "name"))));

        // WLANs: security from the configuration (YANG default WPA2 + 802.1X), state from "show wlan summary".
        var corp = Named(d, "ssids", "ZZZQA Office");
        Assert.Equal(("WPA2 802.1X", "enterprise", "true", "10", "ZZZQA-PP-Office"),
            (Str(corp, "security"), Str(corp, "securityClass"), Str(corp, "enabled"), Str(corp, "vlan"), Str(corp, "network")));
        var psk = Named(d, "ssids", "ZZZQA Depot");
        // "psk" in the profile name: the redaction cuts header and tag lines ("wlan ZZZQA-Psk <redacted>"). The security still
        // comes from the block, the SSID from the device; the policy profiles are unknown, so no VLAN rather than a guessed one.
        Assert.Equal(("WPA + WPA2 PSK", "personal", "true", null, "<redacted>"),
            (Str(psk, "security"), Str(psk, "securityClass"), Str(psk, "legacyWpa"), Str(psk, "vlan"), Str(psk, "network")));
        var guest = Named(d, "ssids", "ZZZQA Guest");
        Assert.Equal(("open with web logon", "open", "true", "ZZZQA-GUEST"), (Str(guest, "security"), Str(guest, "securityClass"), Str(guest, "hidden"), Str(guest, "vlan")));
        // "shutdown" in the configuration and DOWN in the device
        Assert.Equal(("WEP", "wep", "false"), (Str(Named(d, "ssids", "ZZZQA Old"), "security"), Str(Named(d, "ssids", "ZZZQA Old"), "securityClass"), Str(Named(d, "ssids", "ZZZQA Old"), "enabled")));
        Assert.Equal(("WPA3 SAE", "personal"), (Str(Named(d, "ssids", "ZZZQA New"), "security"), Str(Named(d, "ssids", "ZZZQA New"), "securityClass")));
        // Only in "show wlan summary": text without rating; only in the configuration: rated, state open.
        var only = Named(d, "ssids", "ZZZQA Only");
        Assert.Equal(("[WPA2][PSK][AES]", null, "false"), (Str(only, "security"), Str(only, "securityClass"), Str(only, "enabled")));
        var extra = Named(d, "ssids", "ZZZQA Extra");
        Assert.Equal(("WPA2 PSK", "personal", null), (Str(extra, "security"), Str(extra, "securityClass"), Str(extra, "enabled")));
        Assert.Equal(7, d["ssids"]!.AsArray().Count);

        // Policy profiles: without vlan the YANG default 1, without "no shutdown" off.
        Assert.Equal(("10", "true"), (Str(Named(d, "networks", "ZZZQA-PP-Office"), "vlan"), Str(Named(d, "networks", "ZZZQA-PP-Office"), "enabled")));
        Assert.Equal(("1", "false"), (Str(Named(d, "networks", "ZZZQA-PP-Off"), "vlan"), Str(Named(d, "networks", "ZZZQA-PP-Off"), "enabled")));
        // RADIUS: group with its servers (accounting port 0 does not count), servers without a group under "RADIUS".
        var ise = Named(d, "radius", "ZZZQA-ISE");
        Assert.Equal(("192.0.2.10:1812,192.0.2.11:1812", "192.0.2.10:1813"), (J(ise["servers"]), J(ise["accounting"])));
        Assert.Equal("[2001:db8::10]:1645", J(Named(d, "radius", "RADIUS")["servers"]));
        // Accounts: only name and role.
        Assert.Equal(("Privilege 15", "Privilege 1 (default)"), (Str(Named(d, "admins", "zzzqa-admin"), "role"), Str(Named(d, "admins", "zzzqa-ro"), "role")));
        Assert.All(d["admins"]!.AsArray(), a => Assert.Equal(["name", "role"], a!.AsObject().Select(p => p.Key).Order()));

        var findings = J(d["findings"]);
        Assert.Contains("SSID \"ZZZQA Guest\" is open", findings, StringComparison.Ordinal);
        Assert.Contains("SSID \"ZZZQA Depot\" allows WPA (version 1)", findings, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA Old", findings, StringComparison.Ordinal); // disabled

        // No key in the Wi-Fi model, in the data or notes (counter-check: the configuration contained them).
        Assert.DoesNotContain(Canary, output.Data.ToJsonString(), StringComparison.Ordinal);
        Assert.Contains(Canary, Config, StringComparison.Ordinal);
        // The switch part remains: network device with redacted configuration.
        Assert.Equal("cisco-9800-cli", Str(output.Data["netcli"], "platform"));
        Assert.NotNull(output.Data["netcli"]!["config"]);
        Assert.DoesNotContain("show interfaces status", device.Received);
    }

    [Fact]
    public async Task Without_the_configuration_security_is_only_the_summary_text()
    {
        var output = await Collect(new Device(Answers()), trusted: false);
        var d = output.Data["wlan"]!;
        Assert.Equal("SSH CLI (show commands, configuration not readable)", Str(d["system"], "api"));
        var corp = Named(d, "ssids", "ZZZQA Office");
        Assert.Equal(("[WPA2][802.1x][AES]", null, "true", null), (Str(corp, "security"), Str(corp, "securityClass"), Str(corp, "enabled"), Str(corp, "vlan")));
        Assert.Equal(6, d["ssids"]!.AsArray().Count);
        Assert.Empty(d["radius"]!.AsArray());
        Assert.Empty(d["networks"]!.AsArray());
        Assert.Null(d["admins"]);
        Assert.Contains(output.Warnings, w => w.StartsWith("WLAN security only as text", StringComparison.Ordinal));
        // Without a rating no security notes, but the APs are there.
        Assert.DoesNotContain("open", J(d["findings"]), StringComparison.Ordinal);
        Assert.Equal(4, d["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task A_rejected_required_command_is_reported()
    {
        var answers = Answers();
        answers["show ap summary"] = Rejected;
        var output = await Collect(new Device(answers));
        Assert.Contains("\"show ap summary\" not executed (permissions or unknown command).", output.Warnings);
        Assert.Equal(2, output.Warnings.Count); // plus only the redaction note from the configuration
        Assert.Single(output.Data["wlan"]!["devices"]!.AsArray()); // only the controller
    }

    // ---------- Individual parts ----------

    [Fact]
    public void Summary_lines_with_spaces_and_split_security_columns()
    {
        var list = CiscoCliReader.WlanSummary("""
            ID    Profile Name    SSID        Status        2.4GHz/5GHz Security       6GHz Security
            1     ZZZQA-A         With  spaces   UP    [WPA2][PSK][AES]           [WPA3][SAE][AES]
            12    ZZZQA-B         ZZZQA-B     DOWN
            x     broken          y           UP            z
            """);
        Assert.Equal(2, list.Count);
        Assert.Equal(new CiscoCliReader.SummaryWlan("ZZZQA-A", "With  spaces", true, "[WPA2][PSK][AES]           [WPA3][SAE][AES]"), list[0]);
        Assert.Equal(new CiscoCliReader.SummaryWlan("ZZZQA-B", "ZZZQA-B", false, null), list[1]);
    }

    [Fact]
    public void Mac_addresses_in_the_common_form() => Assert.Equal("04:eb:40:9e:14:c0", CiscoCliReader.Mac("04EB.409e.14c0"));

    [Fact]
    public void Config_blocks_end_at_the_next_top_level_line()
    {
        var c = CiscoCliReader.Parse("""
            wlan ZZZQA-A 1 ZZZQA-A
             no security wpa akm dot1x
            interface Vlan10
             shutdown
            wireless profile policy ZZZQA-P
            !
             vlan 99
            """);
        // "shutdown" belongs to the interface, "vlan 99" after "!" to no block.
        Assert.False(c.Wlans["ZZZQA-A"]["apf-vap-id-data"]!.AsObject().ContainsKey("wlan-status"));
        Assert.Equal(("1", false), c.Policies["ZZZQA-P"]);
        Assert.False(c.Redacted); // Counter-check to the truncated lines below

        // Overlong lines: not evaluated, and the block ends (nothing is attributed to the previous header).
        var longSsid = new string('x', 5000);
        var l = CiscoCliReader.Parse($"wlan ZZZQA-L 1 \"{longSsid}\"\n no security wpa akm dot1x\nwlan ZZZQA-K 2 ZZZQA-K\n shutdown\n description {longSsid}\n no shutdown\n");
        Assert.Equal(["ZZZQA-K"], l.Wlans.Keys);
        Assert.False(l.Wlans["ZZZQA-K"]["apf-vap-id-data"]!["wlan-status"]!.GetValue<bool>());
        Assert.Empty(CiscoCliReader.WlanSummary($"1     ZZZQA-L      {longSsid}    UP          [open]"));
    }

    [Fact]
    public void Radios_are_ordered_by_band_before_slot()
    {
        // XOR radio: 5 GHz in slot 0, 2.4 GHz in slot 1; still 2.4 GHz first in the document.
        var data = new WlanData();
        CiscoCliReader.ReadAps("""
            zzzqa-ap-x  2  C9120AXI-E  0200.0000.0041  0200.0000.1041  ZZZQA  DE  192.0.2.41  Registered
            """, "",
            [("2.4 GHz", "zzzqa-ap-x  0200.0000.1041  1  Enabled  Up  20  *1/8 (20 dBm)  (11)*  Local"),
             ("5 GHz", "zzzqa-ap-x  0200.0000.1041  0  Enabled  Up  40  *1/8 (20 dBm)  (44)*  Local")], data, []);
        Assert.Equal("2.4 GHz channel 11 (20 MHz); 5 GHz channel 44 (40 MHz)", Str(Assert.Single(data.Devices), "radios"));
    }

    [Fact]
    public void Device_state_wins_and_odd_config_parts_add_nothing()
    {
        // State: "show wlan summary" takes precedence over the configuration (even without a shutdown line). The SSID,
        // however, from the configuration (complete there; the overview may cut it off), from the overview only if the
        // redaction has truncated it.
        var config = """
            username zzzqa-solo privilege 15 secret 9 $9$ZZZCANARY92abc
            wlan ZZZQA-S1 1 "ZZZQA S1"
             shutdown
            wlan ZZZQA-S2 2 "ZZZQA S2"
            wlan ZZZQA-C-Key 3 "ZZZQA C"
            radius server ZZZQA-NOADDR
             description "without address"
            """;
        var (redacted, _) = ConfigRedactor.Redact(config);
        var summary = """
            1     ZZZQA-S1      ZZZQA S1-TRUNCATED    UP          [WPA2][802.1x][AES]
            2     ZZZQA-S2      ZZZQA S2    DOWN        [WPA2][802.1x][AES]
            """;
        var d = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, redacted, new JsonObject { ["hostname"] = "zzzqa-wlc" }, []);
        Assert.Equal(("true", "false"), (Str(Named(d, "ssids", "ZZZQA S1"), "enabled"), Str(Named(d, "ssids", "ZZZQA S2"), "enabled")));
        // Only in the configuration and SSID redacted: the profile as the name instead of an empty row.
        Assert.Equal("WPA2 802.1X", Str(Named(d, "ssids", "ZZZQA-C-Key (profile, SSID redacted)"), "security"));
        Assert.Equal(3, d["ssids"]!.AsArray().Count);
        // An account on its own is listed; a RADIUS server without an address yields no (empty) row.
        Assert.Equal("Privilege 15", Str(Named(d, "admins", "zzzqa-solo"), "role"));
        Assert.Empty(d["radius"]?.AsArray() ?? []);
    }

    [Fact]
    public void Cli_warnings_of_the_wlan_part_appear_in_the_wlan_chapter()
    {
        var output = Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1");
        output.Warnings.Add("ZZZQA switch note");
        output.Data["wlan"]!["warnings"] = new JsonArray("ZZZQA WLAN note");
        var text = WlanChapter(output);
        Assert.Contains("ZZZQA WLAN note", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA switch note", text, StringComparison.Ordinal); // is under Network devices
    }

    [Fact]
    public async Task Wlan_notes_are_part_of_the_model_and_only_cisco_9800_cli_gets_one()
    {
        var output = await Collect(new Device(Answers()));
        Assert.StartsWith("Parts of the WLAN configuration", J(output.Data["wlan"]!["warnings"]), StringComparison.Ordinal);
        Assert.Contains(output.Warnings, w => w.StartsWith("Parts of the WLAN configuration", StringComparison.Ordinal));
        // Counter-check to the format notes: the sample device yields none.
        Assert.DoesNotContain(output.Warnings, w => w.Contains("not recognized", StringComparison.Ordinal) || w.Contains(" reports ", StringComparison.Ordinal));
        // Counter-check: the same device as cisco-ios yields no Wi-Fi model.
        var iosPlatform = NetPlatforms.Find(NetPlatforms.CiscoIos)!;
        var iosAnswers = Answers();
        foreach (var command in iosPlatform.Commands) iosAnswers.TryAdd(command, Rejected);
        var ios = await Collect(new Device(iosAnswers, iosPlatform), platform: iosPlatform);
        Assert.NotNull(ios.Data["netcli"]);
        Assert.Null(ios.Data["wlan"]);
    }

    [Fact]
    public void Status_words_inside_an_ssid_and_unknown_formats()
    {
        var list = CiscoCliReader.WlanSummary("""
            7     ZZZQA-W       Wake Up Guest   DOWN        [open]
            8     ZZZQA-X       Up              UP          [WPA2][PSK][AES]
            """);
        Assert.Equal(new CiscoCliReader.SummaryWlan("ZZZQA-W", "Wake Up Guest", false, "[open]"), list[0]);
        Assert.Equal(new CiscoCliReader.SummaryWlan("ZZZQA-X", "Up", true, "[WPA2][PSK][AES]"), list[1]);

        // Reported number ≠ recognized lines, or lines with a MAC without a match: a note instead of a silently empty list;
        // overlong numbers and multiple channels do not lead to an abort or to a guessed channel.
        var warnings = new List<string>();
        var d = CiscoCliReader.Read(new Dictionary<string, string>
        {
            ["wlans"] = "Number of WLANs: 2\n1     ZZZQA-A      ZZZQA A    UP          [open]\n2 ZZZQA-B ZZZQA B ACTIVE [open]",
            ["aps"] = "zzzqa-ap-y  2  C9120AXI-E  0200.0000.0051  0200.0000.1051  ZZZQA  DE  192.0.2.51  Registered\n"
                + "zzzqa-ap-z  99999999999999999999  C9120AXI-E  0200.0000.0052  0200.0000.1052  ZZZQA  DE  192.0.2.52  Registered",
            ["radio5"] = "zzzqa-ap-y  0200.0000.1051  1  Enabled  Up  40  *1/8 (20 dBm)  (36,40)*  Local\n"
                + "zzzqa-ap-y  0200.0000.1051  2  Enabled  Up  99999999999999999999  *1/8 (20 dBm)  (44)*  Local",
        }, null, new JsonObject { ["hostname"] = "zzzqa-wlc" }, warnings);
        Assert.Contains(warnings, w => w.StartsWith("\"show wlan summary\" reports 2 WLANs, 1 were recognized", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.StartsWith("\"show ap summary\": 1 of 2 rows not recognized", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.StartsWith("\"show ap dot11 5ghz summary\": 1 of 2 rows not recognized", StringComparison.Ordinal));
        Assert.Equal("5 GHz (40 MHz)", Str(Named(d, "devices", "zzzqa-ap-y"), "radios"));
    }

    [Fact]
    public void Replaced_block_names_never_lend_their_values()
    {
        // The redaction replaces long names with digits between letters completely: "wireless profile policy <redacted>".
        var config = """
            wireless profile policy ZZZQApp2024office4wlan01x
             vlan 99
            wireless profile policy ZZZQA-P1
             vlan 10
            wireless profile policy ZZZQA-P2
             vlan ZZZQAvlan2024guest4name01x
            wireless tag policy ZZZQA-T1
             description "Office key tag"
             wlan ZZZQA-Key policy ZZZQA-P1
             wlan ZZZQA-A policy ZZZQA-P1
             wlan ZZZQA-B policy ZZZQA-P2
            radius server ZZZQAsrv2024aaa1radius01x
             address ipv4 192.0.2.61 auth-port 1812
            radius server ZZZQAsrv2024bbb2radius02x
             address ipv4 192.0.2.62 auth-port 1812
            radius server ZZZQA-R3
             address ipv4 192.0.2.63 auth-port 1812
            aaa group server radius ZZZQA-GA
             server name ZZZQAsrv2024aaa1radius01x
             server name ZZZQA-R3
            """;
        var (redacted, _) = ConfigRedactor.Redact(config);
        Assert.Contains("wireless profile policy " + ConfigRedactor.Mark, redacted, StringComparison.Ordinal); // Precondition
        var c = CiscoCliReader.Parse(redacted);
        Assert.True(c.Redacted);
        Assert.False(c.TagsIncomplete); // the description with "key" does not disturb the assignment
        Assert.Equal(["ZZZQA-P1", "ZZZQA-P2"], c.Policies.Keys);
        Assert.Equal(["ZZZQA-R3"], c.RadiusServers.Keys);
        Assert.Equal(["ZZZQA-R3"], c.RadiusGroups["ZZZQA-GA"]);

        var summary = """
            1     ZZZQA-Key      ZZZQA One    UP          [WPA2][PSK][AES]
            2     ZZZQA-A        ZZZQA Two    UP          [WPA2][802.1x][AES]
            3     ZZZQA-B        ZZZQA Three    UP          [WPA2][802.1x][AES]
            """;
        var d = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, redacted, new JsonObject { ["hostname"] = "zzzqa-wlc" }, []);
        // No VLAN 99 via the placeholder; VLAN name replaced: no VLAN; the others as configured.
        Assert.Null(Str(Named(d, "ssids", "ZZZQA One"), "vlan"));
        Assert.Equal("10", Str(Named(d, "ssids", "ZZZQA Two"), "vlan"));
        Assert.Null(Str(Named(d, "ssids", "ZZZQA Three"), "vlan"));
        Assert.Null(Str(Named(d, "networks", "ZZZQA-P2"), "vlan"));
        Assert.DoesNotContain("99", J(d["ssids"]), StringComparison.Ordinal);
        // RADIUS: only the readable server in its group; the replaced servers are missing entirely.
        Assert.Equal("192.0.2.63:1812", J(Assert.Single(d["radius"]!.AsArray())!["servers"]));
    }

    // Names with keywords or long character strings: the real redaction truncates or replaces them.
    private const string CutConfig = """
        username key privilege 15 secret 9 $9$ZZZCANARY90abc
        username zzzqa-ok privilege 15 secret 9 $9$ZZZCANARY91abc
        wlan ZZZQA-Key 1 "ZZZQA One"
         no security wpa akm dot1x
         security wpa akm psk
        wlan ZZZQA-B 2 "ZZZQA Guest Key Net"
         no shutdown
        wlan ZZZQAcorp2024wlanprofile01 3 "ZZZQA Three"
         no security wpa
        wireless profile policy ZZZQA-P1
         vlan 10
        wireless tag policy ZZZQA-T1
         wlan ZZZQA-Key policy ZZZQA-P1
         wlan ZZZQA-B policy ZZZQA-P1
        """;

    private const string CutTag = """
        wireless tag policy ZZZQA-T2
         wlan ZZZQAcorp2024wlanprofile01 policy ZZZQA-P1
        """;

    [Fact]
    public void Lines_cut_by_the_redaction_are_not_guessed()
    {
        var (redacted, _) = ConfigRedactor.Redact(CutConfig);
        Assert.Contains("wlan ZZZQA-Key " + ConfigRedactor.Mark, redacted, StringComparison.Ordinal); // Precondition: really truncated
        var c = CiscoCliReader.Parse(redacted);
        Assert.True(c.Redacted);
        Assert.False(c.TagsIncomplete);
        // Header cut: the block still applies, SSID open; SSID cut: open instead of "ZZZQA Guest Key <redacted>".
        Assert.Equal(["ZZZQA-B", "ZZZQA-Key"], c.Wlans.Keys.Order(StringComparer.Ordinal));
        Assert.Null(c.Wlans["ZZZQA-Key"]["apf-vap-id-data"]!["ssid"]);
        Assert.Equal(true, (bool?)c.Wlans["ZZZQA-Key"]["auth-key-mgmt-psk"]);
        Assert.Null(c.Wlans["ZZZQA-B"]["apf-vap-id-data"]!["ssid"]);
        // Tag line truncated: placeholder instead of policy profile; untruncated line normal.
        Assert.Equal([ConfigRedactor.Mark], c.WlanPolicies["ZZZQA-Key"]);
        Assert.Equal(["ZZZQA-P1"], c.WlanPolicies["ZZZQA-B"]);
        // "username key <redacted>": level unknown, not "default"; the normal case stays known.
        Assert.Equal([("key", null, false), ("zzzqa-ok", 15, true)], c.Users);

        var warnings = new List<string>();
        var summary = """
            1     ZZZQA-Key      ZZZQA One    UP          [WPA2][PSK][AES]
            2     ZZZQA-B        ZZZQA Two    UP          [WPA2][802.1x][AES]
            """;
        var system = new System.Text.Json.Nodes.JsonObject { ["hostname"] = "zzzqa-wlc" };
        var d = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, redacted, system, warnings);
        Assert.Equal(("WPA2 PSK", null, "<redacted>"), (Str(Named(d, "ssids", "ZZZQA One"), "security"), Str(Named(d, "ssids", "ZZZQA One"), "vlan"),
            Str(Named(d, "ssids", "ZZZQA One"), "network")));
        Assert.Equal(("10", "ZZZQA-P1"), (Str(Named(d, "ssids", "ZZZQA Two"), "vlan"), Str(Named(d, "ssids", "ZZZQA Two"), "network")));
        Assert.Equal("unknown (line redacted)", Str(Named(d, "admins", "key"), "role"));
        Assert.Contains(warnings, w => w.StartsWith("Parts of the WLAN configuration are redacted", StringComparison.Ordinal));

        // A profile name in a tag line replaced entirely: no assignment is certain, so no VLAN at all.
        var (withTag, _) = ConfigRedactor.Redact(CutConfig + "\n" + CutTag);
        Assert.True(CiscoCliReader.Parse(withTag).TagsIncomplete);
        var d2 = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, withTag, system, []);
        Assert.Equal((null, null), (Str(Named(d2, "ssids", "ZZZQA Two"), "vlan"), Str(Named(d2, "ssids", "ZZZQA Two"), "network")));
    }

    // ---------- Document: one source per controller ----------

    private static CollectorOutput Output(string collector, string target, string platform, string serial)
    {
        var output = new CollectorOutput { Collector = collector, Target = target, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        var data = new WlanData();
        WlanData.SetText(data.System, "hostname", $"zzzqa-{platform}-{target}");
        var row = new JsonObject();
        WlanData.SetText(row, "type", "Controller");
        WlanData.SetText(row, "serial", serial);
        WlanData.Add(data.Devices, row);
        output.Data["wlan"] = data.ToJson(platform, "Cisco", platform, 1);
        return output;
    }

    private static string WlanChapter(params CollectorOutput[] outputs)
    {
        var section = DocumentBuilder.Build("ZZZ QA", outputs, DateTimeOffset.Now).Sections.Single(s => s.Title == "WLAN controllers");
        return string.Join("\n", UniFiTests.Texts([section]));
    }

    [Fact]
    public void The_wlan_chapter_shows_restconf_before_cli_for_the_same_controller()
    {
        // Same address, or same serial number under a different address: RESTCONF only.
        var text = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1"),
            Output("netcli", "192.0.2.19", "cisco-9800-cli", "ZZZQASN1"));
        Assert.Contains("One WLAN controller was", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-cisco-9800-192.0.2.9", text, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-cisco-9800-cli", text, StringComparison.Ordinal);
        // The same address alone is enough (e.g. serial number not readable via one of the sources).
        var sameAddress = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN9"));
        Assert.Contains("One WLAN controller was", sameAddress, StringComparison.Ordinal);

        // RESTCONF of the same address without a result (e.g. 401): the CLI is shown.
        var failed = new CollectorOutput { Collector = "wlan", Target = "192.0.2.9", Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        failed.Errors.Add("ZZZQA rejected");
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.9", WlanChapter(failed, Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);
        // RESTCONF without SSIDs, CLI with: the CLI applies (otherwise the notes on the SSIDs would be lost); with SSIDs
        // RESTCONF applies.
        var withSsid = Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1");
        withSsid.Data["wlan"]!["ssids"]!.AsArray().Add(new JsonObject { ["name"] = "ZZZQA Open" });
        var cliWins = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), withSsid);
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.9", cliWins, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-cisco-9800-192.0.2.9", cliWins, StringComparison.Ordinal);
        var apiSsid = Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1");
        apiSsid.Data["wlan"]!["ssids"]!.AsArray().Add(new JsonObject { ["name"] = "ZZZQA Api" });
        Assert.DoesNotContain("zzzqa-cisco-9800-cli", WlanChapter(apiSsid, Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);
        // A different controller type with the same serial number or address never displaces the 9800.
        Assert.Contains("2 WLAN controllers were",
            WlanChapter(Output("wlan", "192.0.2.9", "unifi", "ZZZQASN1"), Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);

        // Counter-check: a different controller via the CLI is shown additionally; without RESTCONF the CLI stands alone.
        var both = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), Output("netcli", "192.0.2.20", "cisco-9800-cli", "ZZZQASN2"));
        Assert.Contains("2 WLAN controllers were", both, StringComparison.Ordinal);
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.20", both, StringComparison.Ordinal);
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.9", WlanChapter(Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);
    }
}
