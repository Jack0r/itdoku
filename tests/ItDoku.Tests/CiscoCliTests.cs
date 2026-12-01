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
/// Cisco Catalyst 9800 über die SSH-CLI: Plattform und Erkennung, Lesen gegen ein nachgespieltes Gerät ins gemeinsame
/// WLAN-Modell (keine Schlüssel aus der Konfiguration), Verhalten ohne lesbare Konfiguration und eine Quelle je Controller im
/// Dokument. Nicht lokal testbar: ein echter Controller (Spaltenbreiten und Werte je Version, Laufzeit von „show ap summary“).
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

    /// <summary>Ein 9800 auf Stufe 1; mit dem enable-Kennwort Stufe 15, nur dort ist die Konfiguration lesbar.</summary>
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
            Name = "ZZZ QA Netz", Kind = CredentialKind.UserPassword, Purpose = CredentialPurpose.Network, UserName = "zzzqa",
            Secret = CredentialProfile.ToSecure("zzzqa"), EnableSecret = CredentialProfile.ToSecure(EnableSecret),
        };
        var ctx = new CollectContext(new Target { Address = "192.0.2.9" }, profile, SnmpCollectorTests.Transport(), output, _ => { }, Ct, shared: new RunShared());
        await NetCliCollector.ReadAsync(ctx, platform ?? Platform, NetPlatforms.SourceListed, profile, trusted, "ssh-ed25519 SHA256:zzzqa9800", device.OpenAsync, Ct);
        return output;
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string name) => d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, "name") == name);

    private static string J(JsonNode? node) => node is null ? "" : string.Join(",", node.AsArray().Select(x => x!.ToString()));

    // ---------- Plattform und Erkennung ----------

    [Fact]
    public void Platform_sends_only_fixed_show_commands()
    {
        Assert.Equal("Cisco Catalyst 9800 (SSH-CLI)", Platform.Name);
        Assert.All(Platform.Commands, c => Assert.True(c.StartsWith("show ", StringComparison.Ordinal) || c.StartsWith("terminal ", StringComparison.Ordinal), c));
        // Keine Pipes, keine Argumente aus dem Gerät, kein Befehl, der Schlüssel zeigt (die Konfiguration wird geschwärzt).
        Assert.DoesNotContain(Platform.Commands, c => c.Contains('|', StringComparison.Ordinal) || c.Contains("detail", StringComparison.Ordinal) && !c.Contains("neighbors", StringComparison.Ordinal));
        Assert.Equal("show running-config", Platform.ConfigCommand);
        Assert.True(Platform.SupportsEnable);
        // Nur 6 GHz (erst ab 17.7) und VLANs (9800-CL) dürfen ohne Hinweis fehlen.
        Assert.Equal(["show vlan brief", "show ap dot11 6ghz summary"], Platform.Reads.Where(r => r.Optional).Select(r => r.Command));
        Assert.Contains(NetPlatforms.Cisco9800Cli, NetPlatforms.Ids);
    }

    [Theory]
    [InlineData("1.3.6.1.4.1.9.1.2530", "Cisco IOS Software [Cupertino], C9800 Software (C9800_IOSXE-K9), Version 17.9.5", NetPlatforms.Cisco9800Cli)]
    [InlineData(".1.3.6.1.4.1.9.1.2391", "", NetPlatforms.Cisco9800Cli)]
    [InlineData("1.3.6.1.4.1.9.1.2861", null, NetPlatforms.Cisco9800Cli)]
    // Unbekannte Cisco-Kennung (z. B. neuere CW9800), aber eindeutige Software-Zeile
    [InlineData("1.3.6.1.4.1.9.1.9999", "Cisco IOS Software [Dublin], C9800 Software (C9800_IOSXE-K9), Version 17.12.4", NetPlatforms.Cisco9800Cli)]
    [InlineData("1.3.6.1.4.1.9.1.9998", "Cisco IOS Software [Dublin], C9800-CL Software (C9800-CL-K9_IOSXE), Version 17.12.4", NetPlatforms.Cisco9800Cli)]
    // Gegenproben: Catalyst-Switch, EWC auf einem AP, fremder Hersteller mit passendem Text
    [InlineData("1.3.6.1.4.1.9.1.2694", "Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a", NetPlatforms.CiscoIos)]
    [InlineData("1.3.6.1.4.1.9.1.2825", "Cisco IOS Software, Embedded Wireless Controller", NetPlatforms.CiscoIos)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "C9800 Software", null)]
    public void Detected_by_snmp(string oid, string? descr, string? expected) => Assert.Equal(expected, NetPlatforms.FromSnmp(oid, descr));

    [Fact]
    public void Listing_and_banner()
    {
        var listed = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.9", "cisco-9800-cli")]).Single();
        Assert.Equal(NetPlatforms.Cisco9800Cli, NetPlatforms.Detect(listed, new Dictionary<string, string>())!.Value.Platform.Id);
        // Am Banner allein bleibt es ein IOS-Gerät (Gegenprobe zur SNMP-Erkennung oben).
        Assert.Equal(NetPlatforms.CiscoIos, NetPlatforms.FromBanner("SSH-2.0-Cisco-1.25"));
        // Die RESTCONF-Plattform heißt anders und ist kein SSH-Gerät.
        Assert.Null(NetPlatforms.Find(WlanPlatforms.Cisco9800));
    }

    // ---------- Lesen ----------

    [Fact]
    public async Task Reads_aps_radios_and_wlans_into_the_common_model()
    {
        var device = new Device(Answers());
        var output = await Collect(device);
        Assert.Empty(output.Errors);
        // 6 GHz und VLANs abgelehnt: ohne Hinweis; nur die Schwärzung von „ZZZQA-Psk“ (siehe unten) wird gemeldet.
        Assert.StartsWith("Teile der WLAN-Konfiguration sind geschwärzt", Assert.Single(output.Warnings), StringComparison.Ordinal);
        var d = output.Data["wlan"]!;
        Assert.Equal(("cisco-9800-cli", "Cisco", "Catalyst 9800 (SSH-CLI)", "22"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family"), Str(d, "port")));
        var s = d["system"];
        Assert.Equal(("Catalyst 9800 (C9800-40-K9)", "17.09.05", "zzzqa-wlc01", "SSH-CLI (show-Befehle und geschwärzte Konfiguration)"),
            (Str(s, "controller"), Str(s, "version"), Str(s, "hostname"), Str(s, "api")));
        var wlc = Named(d, "devices", "zzzqa-wlc01");
        Assert.Equal(("Controller", "C9800-40-K9", "ZZZQA9840SN"), (Str(wlc, "type"), Str(wlc, "model"), Str(wlc, "serial")));

        // APs: langer Name, leerer und mehrteiliger Ort, Funkmodule nach Band und Slot.
        var flur = Named(d, "devices", "zzzqa-ap-flur-og2-sehr-lang");
        Assert.Equal(("ZZZQA-Zentrale", "Access Point", "C9130AXI-E", "192.0.2.31", "02:00:00:00:00:31", "verbunden", "true"),
            (Str(flur, "site"), Str(flur, "type"), Str(flur, "model"), Str(flur, "ip"), Str(flur, "mac"), Str(flur, "state"), Str(flur, "connected")));
        Assert.Equal("2,4 GHz Kanal 6 (20 MHz); 5 GHz Kanal 36 (40 MHz); 5 GHz Kanal 100 (20 MHz) außer Betrieb", Str(flur, "radios"));
        var lager = Named(d, "devices", "zzzqa-ap-lager");
        Assert.Equal(("Access Point (FlexConnect)", "ZZZQA-Lager", "2,4 GHz Kanal 1 (20 MHz) aus; 5 GHz Kanal 52 (80 MHz)"),
            (Str(lager, "type"), Str(lager, "site"), Str(lager, "radios")));
        var neu = Named(d, "devices", "zzzqa-ap-neu");
        Assert.Equal(("lädt Software", "true", "192.0.2.33", null), (Str(neu, "state"), Str(neu, "connected"), Str(neu, "ip"), Str(neu, "radios")));
        Assert.Equal("default-site-tag,ZZZQA-Lager,ZZZQA-Zentrale", string.Join(",", d["sites"]!.AsArray().Select(x => Str(x, "name"))));

        // WLANs: Sicherheit aus der Konfiguration (YANG-Standard WPA2 + 802.1X), Zustand aus „show wlan summary“.
        var corp = Named(d, "ssids", "ZZZQA Büro");
        Assert.Equal(("WPA2 802.1X", "enterprise", "true", "10", "ZZZQA-PP-Buero"),
            (Str(corp, "security"), Str(corp, "securityClass"), Str(corp, "enabled"), Str(corp, "vlan"), Str(corp, "network")));
        var psk = Named(d, "ssids", "ZZZQA Lager");
        // „psk“ im Profilnamen: Die Schwärzung kürzt Kopf- und Tag-Zeilen („wlan ZZZQA-Psk <geschwärzt>“). Die Sicherheit kommt
        // trotzdem aus dem Block, die SSID aus dem Gerät; die Policy-Profile sind unbekannt, also kein VLAN statt eines geratenen.
        Assert.Equal(("WPA + WPA2 PSK", "personal", "true", null, "<geschwärzt>"),
            (Str(psk, "security"), Str(psk, "securityClass"), Str(psk, "legacyWpa"), Str(psk, "vlan"), Str(psk, "network")));
        var gast = Named(d, "ssids", "ZZZQA Gast");
        Assert.Equal(("offen mit Web-Anmeldung", "open", "true", "ZZZQA-GAST"), (Str(gast, "security"), Str(gast, "securityClass"), Str(gast, "hidden"), Str(gast, "vlan")));
        // „shutdown“ in der Konfiguration und DOWN im Gerät
        Assert.Equal(("WEP", "wep", "false"), (Str(Named(d, "ssids", "ZZZQA Alt"), "security"), Str(Named(d, "ssids", "ZZZQA Alt"), "securityClass"), Str(Named(d, "ssids", "ZZZQA Alt"), "enabled")));
        Assert.Equal(("WPA3 SAE", "personal"), (Str(Named(d, "ssids", "ZZZQA Neu"), "security"), Str(Named(d, "ssids", "ZZZQA Neu"), "securityClass")));
        // Nur in „show wlan summary“: Text ohne Bewertung; nur in der Konfiguration: bewertet, Zustand offen.
        var nur = Named(d, "ssids", "ZZZQA Nur");
        Assert.Equal(("[WPA2][PSK][AES]", null, "false"), (Str(nur, "security"), Str(nur, "securityClass"), Str(nur, "enabled")));
        var extra = Named(d, "ssids", "ZZZQA Extra");
        Assert.Equal(("WPA2 PSK", "personal", null), (Str(extra, "security"), Str(extra, "securityClass"), Str(extra, "enabled")));
        Assert.Equal(7, d["ssids"]!.AsArray().Count);

        // Policy-Profile: ohne vlan der YANG-Standard 1, ohne „no shutdown“ aus.
        Assert.Equal(("10", "true"), (Str(Named(d, "networks", "ZZZQA-PP-Buero"), "vlan"), Str(Named(d, "networks", "ZZZQA-PP-Buero"), "enabled")));
        Assert.Equal(("1", "false"), (Str(Named(d, "networks", "ZZZQA-PP-Aus"), "vlan"), Str(Named(d, "networks", "ZZZQA-PP-Aus"), "enabled")));
        // RADIUS: Gruppe mit ihren Servern (Accounting-Port 0 zählt nicht), Server ohne Gruppe unter „RADIUS“.
        var ise = Named(d, "radius", "ZZZQA-ISE");
        Assert.Equal(("192.0.2.10:1812,192.0.2.11:1812", "192.0.2.10:1813"), (J(ise["servers"]), J(ise["accounting"])));
        Assert.Equal("[2001:db8::10]:1645", J(Named(d, "radius", "RADIUS")["servers"]));
        // Konten: nur Name und Rolle.
        Assert.Equal(("Privilege 15", "Privilege 1 (Standard)"), (Str(Named(d, "admins", "zzzqa-admin"), "role"), Str(Named(d, "admins", "zzzqa-ro"), "role")));
        Assert.All(d["admins"]!.AsArray(), a => Assert.Equal(["name", "role"], a!.AsObject().Select(p => p.Key).Order()));

        var findings = J(d["findings"]);
        Assert.Contains("SSID „ZZZQA Gast“ ist offen", findings, StringComparison.Ordinal);
        Assert.Contains("SSID „ZZZQA Lager“ erlaubt WPA (Version 1)", findings, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA Alt", findings, StringComparison.Ordinal); // abgeschaltet

        // Kein Schlüssel im WLAN-Modell, in den Daten oder Hinweisen (Gegenprobe: die Konfiguration enthielt sie).
        Assert.DoesNotContain(Canary, output.Data.ToJsonString(), StringComparison.Ordinal);
        Assert.Contains(Canary, Config, StringComparison.Ordinal);
        // Der Switch-Teil bleibt: Netzwerkgerät mit geschwärzter Konfiguration.
        Assert.Equal("cisco-9800-cli", Str(output.Data["netcli"], "platform"));
        Assert.NotNull(output.Data["netcli"]!["config"]);
        Assert.DoesNotContain("show interfaces status", device.Received);
    }

    [Fact]
    public async Task Without_the_configuration_security_is_only_the_summary_text()
    {
        var output = await Collect(new Device(Answers()), trusted: false);
        var d = output.Data["wlan"]!;
        Assert.Equal("SSH-CLI (show-Befehle, Konfiguration nicht lesbar)", Str(d["system"], "api"));
        var corp = Named(d, "ssids", "ZZZQA Büro");
        Assert.Equal(("[WPA2][802.1x][AES]", null, "true", null), (Str(corp, "security"), Str(corp, "securityClass"), Str(corp, "enabled"), Str(corp, "vlan")));
        Assert.Equal(6, d["ssids"]!.AsArray().Count);
        Assert.Empty(d["radius"]!.AsArray());
        Assert.Empty(d["networks"]!.AsArray());
        Assert.Null(d["admins"]);
        Assert.Contains(output.Warnings, w => w.StartsWith("WLAN-Sicherheit nur als Text", StringComparison.Ordinal));
        // Ohne Bewertung keine Hinweise zur Sicherheit, aber die APs sind da.
        Assert.DoesNotContain("offen", J(d["findings"]), StringComparison.Ordinal);
        Assert.Equal(4, d["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task A_rejected_required_command_is_reported()
    {
        var answers = Answers();
        answers["show ap summary"] = Rejected;
        var output = await Collect(new Device(answers));
        Assert.Contains("„show ap summary“ nicht ausgeführt (Rechte oder Befehl unbekannt).", output.Warnings);
        Assert.Equal(2, output.Warnings.Count); // dazu nur der Schwärzungshinweis aus der Konfiguration
        Assert.Single(output.Data["wlan"]!["devices"]!.AsArray()); // nur der Controller
    }

    // ---------- Einzelteile ----------

    [Fact]
    public void Summary_lines_with_spaces_and_split_security_columns()
    {
        var list = CiscoCliReader.WlanSummary("""
            ID    Profile Name    SSID        Status        2.4GHz/5GHz Security       6GHz Security
            1     ZZZQA-A         Mit  Leerzeichen   UP    [WPA2][PSK][AES]           [WPA3][SAE][AES]
            12    ZZZQA-B         ZZZQA-B     DOWN
            x     kaputt          y           UP            z
            """);
        Assert.Equal(2, list.Count);
        Assert.Equal(new CiscoCliReader.SummaryWlan("ZZZQA-A", "Mit  Leerzeichen", true, "[WPA2][PSK][AES]           [WPA3][SAE][AES]"), list[0]);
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
        // „shutdown“ gehört zum Interface, „vlan 99“ nach „!“ zu keinem Block.
        Assert.False(c.Wlans["ZZZQA-A"]["apf-vap-id-data"]!.AsObject().ContainsKey("wlan-status"));
        Assert.Equal(("1", false), c.Policies["ZZZQA-P"]);
        Assert.False(c.Redacted); // Gegenprobe zu den gekürzten Zeilen unten

        // Überlange Zeilen: nicht ausgewertet, und der Block endet (nichts wird dem vorigen Kopf zugeordnet).
        var longSsid = new string('x', 5000);
        var l = CiscoCliReader.Parse($"wlan ZZZQA-L 1 \"{longSsid}\"\n no security wpa akm dot1x\nwlan ZZZQA-K 2 ZZZQA-K\n shutdown\n description {longSsid}\n no shutdown\n");
        Assert.Equal(["ZZZQA-K"], l.Wlans.Keys);
        Assert.False(l.Wlans["ZZZQA-K"]["apf-vap-id-data"]!["wlan-status"]!.GetValue<bool>());
        Assert.Empty(CiscoCliReader.WlanSummary($"1     ZZZQA-L      {longSsid}    UP          [open]"));
    }

    [Fact]
    public void Radios_are_ordered_by_band_before_slot()
    {
        // XOR-Funkmodul: 5 GHz in Slot 0, 2,4 GHz in Slot 1; im Dokument trotzdem 2,4 GHz zuerst.
        var data = new WlanData();
        CiscoCliReader.ReadAps("""
            zzzqa-ap-x  2  C9120AXI-E  0200.0000.0041  0200.0000.1041  ZZZQA  DE  192.0.2.41  Registered
            """, "",
            [("2,4 GHz", "zzzqa-ap-x  0200.0000.1041  1  Enabled  Up  20  *1/8 (20 dBm)  (11)*  Local"),
             ("5 GHz", "zzzqa-ap-x  0200.0000.1041  0  Enabled  Up  40  *1/8 (20 dBm)  (44)*  Local")], data, []);
        Assert.Equal("2,4 GHz Kanal 11 (20 MHz); 5 GHz Kanal 44 (40 MHz)", Str(Assert.Single(data.Devices), "radios"));
    }

    [Fact]
    public void Device_state_wins_and_odd_config_parts_add_nothing()
    {
        // Zustand: „show wlan summary“ gilt vor der Konfiguration (auch ohne shutdown-Zeile). Die SSID dagegen aus der Konfiguration
        // (dort vollständig; die Übersicht kann sie abschneiden), aus der Übersicht nur, wenn die Schwärzung sie gekürzt hat.
        var config = """
            username zzzqa-solo privilege 15 secret 9 $9$ZZZCANARY92abc
            wlan ZZZQA-S1 1 "ZZZQA S1"
             shutdown
            wlan ZZZQA-S2 2 "ZZZQA S2"
            wlan ZZZQA-C-Key 3 "ZZZQA C"
            radius server ZZZQA-OHNE
             description "ohne Adresse"
            """;
        var (redacted, _) = ConfigRedactor.Redact(config);
        var summary = """
            1     ZZZQA-S1      ZZZQA S1-ABGESCHNITTEN    UP          [WPA2][802.1x][AES]
            2     ZZZQA-S2      ZZZQA S2    DOWN        [WPA2][802.1x][AES]
            """;
        var d = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, redacted, new JsonObject { ["hostname"] = "zzzqa-wlc" }, []);
        Assert.Equal(("true", "false"), (Str(Named(d, "ssids", "ZZZQA S1"), "enabled"), Str(Named(d, "ssids", "ZZZQA S2"), "enabled")));
        // Nur in der Konfiguration und SSID geschwärzt: das Profil als Name statt einer leeren Zeile.
        Assert.Equal("WPA2 802.1X", Str(Named(d, "ssids", "ZZZQA-C-Key (Profil, SSID geschwärzt)"), "security"));
        Assert.Equal(3, d["ssids"]!.AsArray().Count);
        // Ein Konto allein steht da; ein RADIUS-Server ohne Adresse ergibt keine (leere) Zeile.
        Assert.Equal("Privilege 15", Str(Named(d, "admins", "zzzqa-solo"), "role"));
        Assert.Empty(d["radius"]?.AsArray() ?? []);
    }

    [Fact]
    public void Cli_warnings_of_the_wlan_part_appear_in_the_wlan_chapter()
    {
        var output = Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1");
        output.Warnings.Add("ZZZQA Switch-Hinweis");
        output.Data["wlan"]!["warnings"] = new JsonArray("ZZZQA WLAN-Hinweis");
        var text = WlanChapter(output);
        Assert.Contains("ZZZQA WLAN-Hinweis", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA Switch-Hinweis", text, StringComparison.Ordinal); // steht unter Netzwerkgeräte
    }

    [Fact]
    public async Task Wlan_notes_are_part_of_the_model_and_only_cisco_9800_cli_gets_one()
    {
        var output = await Collect(new Device(Answers()));
        Assert.StartsWith("Teile der WLAN-Konfiguration", J(output.Data["wlan"]!["warnings"]), StringComparison.Ordinal);
        Assert.Contains(output.Warnings, w => w.StartsWith("Teile der WLAN-Konfiguration", StringComparison.Ordinal));
        // Gegenprobe zu den Formathinweisen: Das Beispielgerät ergibt keinen.
        Assert.DoesNotContain(output.Warnings, w => w.Contains("nicht erkannt", StringComparison.Ordinal) || w.Contains(" meldet ", StringComparison.Ordinal));
        // Gegenprobe: Dasselbe Gerät als cisco-ios ergibt kein WLAN-Modell.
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

        // Gemeldete Zahl ≠ erkannte Zeilen bzw. Zeilen mit MAC ohne Treffer: Hinweis statt still leerer Liste; zu lange Zahlen
        // und mehrere Kanäle führen nicht zum Abbruch bzw. zu keinem geratenen Kanal.
        var warnings = new List<string>();
        var d = CiscoCliReader.Read(new Dictionary<string, string>
        {
            ["wlans"] = "Number of WLANs: 2\n1     ZZZQA-A      ZZZQA A    UP          [open]\n2 ZZZQA-B ZZZQA B AKTIV [open]",
            ["aps"] = "zzzqa-ap-y  2  C9120AXI-E  0200.0000.0051  0200.0000.1051  ZZZQA  DE  192.0.2.51  Registered\n"
                + "zzzqa-ap-z  99999999999999999999  C9120AXI-E  0200.0000.0052  0200.0000.1052  ZZZQA  DE  192.0.2.52  Registered",
            ["radio5"] = "zzzqa-ap-y  0200.0000.1051  1  Enabled  Up  40  *1/8 (20 dBm)  (36,40)*  Local\n"
                + "zzzqa-ap-y  0200.0000.1051  2  Enabled  Up  99999999999999999999  *1/8 (20 dBm)  (44)*  Local",
        }, null, new JsonObject { ["hostname"] = "zzzqa-wlc" }, warnings);
        Assert.Contains(warnings, w => w.StartsWith("„show wlan summary“ meldet 2 WLANs, erkannt wurden 1", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.StartsWith("„show ap summary“: 1 von 2 Zeilen nicht erkannt", StringComparison.Ordinal));
        Assert.Contains(warnings, w => w.StartsWith("„show ap dot11 5ghz summary“: 1 von 2 Zeilen nicht erkannt", StringComparison.Ordinal));
        Assert.Equal("5 GHz (40 MHz)", Str(Named(d, "devices", "zzzqa-ap-y"), "radios"));
    }

    [Fact]
    public void Replaced_block_names_never_lend_their_values()
    {
        // Lange Namen mit Ziffern zwischen Buchstaben ersetzt die Schwärzung ganz: „wireless profile policy <geschwärzt>“.
        var config = """
            wireless profile policy ZZZQApp2024buero4wlan01x
             vlan 99
            wireless profile policy ZZZQA-P1
             vlan 10
            wireless profile policy ZZZQA-P2
             vlan ZZZQAvlan2024gast4name01x
            wireless tag policy ZZZQA-T1
             description "Buero key tag"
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
        Assert.Contains("wireless profile policy " + ConfigRedactor.Mark, redacted, StringComparison.Ordinal); // Voraussetzung
        var c = CiscoCliReader.Parse(redacted);
        Assert.True(c.Redacted);
        Assert.False(c.TagsIncomplete); // die Beschreibung mit „key“ stört die Zuordnung nicht
        Assert.Equal(["ZZZQA-P1", "ZZZQA-P2"], c.Policies.Keys);
        Assert.Equal(["ZZZQA-R3"], c.RadiusServers.Keys);
        Assert.Equal(["ZZZQA-R3"], c.RadiusGroups["ZZZQA-GA"]);

        var summary = """
            1     ZZZQA-Key      ZZZQA Eins    UP          [WPA2][PSK][AES]
            2     ZZZQA-A        ZZZQA Zwei    UP          [WPA2][802.1x][AES]
            3     ZZZQA-B        ZZZQA Drei    UP          [WPA2][802.1x][AES]
            """;
        var d = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, redacted, new JsonObject { ["hostname"] = "zzzqa-wlc" }, []);
        // Kein VLAN 99 über den Platzhalter; VLAN-Name ersetzt: kein VLAN; die übrigen wie konfiguriert.
        Assert.Null(Str(Named(d, "ssids", "ZZZQA Eins"), "vlan"));
        Assert.Equal("10", Str(Named(d, "ssids", "ZZZQA Zwei"), "vlan"));
        Assert.Null(Str(Named(d, "ssids", "ZZZQA Drei"), "vlan"));
        Assert.Null(Str(Named(d, "networks", "ZZZQA-P2"), "vlan"));
        Assert.DoesNotContain("99", J(d["ssids"]), StringComparison.Ordinal);
        // RADIUS: nur der lesbare Server in seiner Gruppe; die ersetzten Server fehlen ganz.
        Assert.Equal("192.0.2.63:1812", J(Assert.Single(d["radius"]!.AsArray())!["servers"]));
    }

    // Namen mit Schlüsselwörtern bzw. lange Zeichenfolgen: Die echte Schwärzung kürzt bzw. ersetzt sie.
    private const string CutConfig = """
        username key privilege 15 secret 9 $9$ZZZCANARY90abc
        username zzzqa-ok privilege 15 secret 9 $9$ZZZCANARY91abc
        wlan ZZZQA-Key 1 "ZZZQA Eins"
         no security wpa akm dot1x
         security wpa akm psk
        wlan ZZZQA-B 2 "ZZZQA Guest Key Net"
         no shutdown
        wlan ZZZQAcorp2024wlanprofile01 3 "ZZZQA Drei"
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
        Assert.Contains("wlan ZZZQA-Key " + ConfigRedactor.Mark, redacted, StringComparison.Ordinal); // Voraussetzung: wirklich gekürzt
        var c = CiscoCliReader.Parse(redacted);
        Assert.True(c.Redacted);
        Assert.False(c.TagsIncomplete);
        // Kopf gekürzt: Block gilt trotzdem, SSID offen; SSID gekürzt: offen statt „ZZZQA Guest Key <geschwärzt>“.
        Assert.Equal(["ZZZQA-B", "ZZZQA-Key"], c.Wlans.Keys.Order(StringComparer.Ordinal));
        Assert.Null(c.Wlans["ZZZQA-Key"]["apf-vap-id-data"]!["ssid"]);
        Assert.Equal(true, (bool?)c.Wlans["ZZZQA-Key"]["auth-key-mgmt-psk"]);
        Assert.Null(c.Wlans["ZZZQA-B"]["apf-vap-id-data"]!["ssid"]);
        // Tag-Zeile gekürzt: Platzhalter statt Policy-Profil; ungekürzte Zeile normal.
        Assert.Equal([ConfigRedactor.Mark], c.WlanPolicies["ZZZQA-Key"]);
        Assert.Equal(["ZZZQA-P1"], c.WlanPolicies["ZZZQA-B"]);
        // „username key <geschwärzt>“: Stufe unbekannt, nicht „Standard“; der normale Fall bleibt bekannt.
        Assert.Equal([("key", null, false), ("zzzqa-ok", 15, true)], c.Users);

        var warnings = new List<string>();
        var summary = """
            1     ZZZQA-Key      ZZZQA Eins    UP          [WPA2][PSK][AES]
            2     ZZZQA-B        ZZZQA Zwei    UP          [WPA2][802.1x][AES]
            """;
        var system = new System.Text.Json.Nodes.JsonObject { ["hostname"] = "zzzqa-wlc" };
        var d = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, redacted, system, warnings);
        Assert.Equal(("WPA2 PSK", null, "<geschwärzt>"), (Str(Named(d, "ssids", "ZZZQA Eins"), "security"), Str(Named(d, "ssids", "ZZZQA Eins"), "vlan"),
            Str(Named(d, "ssids", "ZZZQA Eins"), "network")));
        Assert.Equal(("10", "ZZZQA-P1"), (Str(Named(d, "ssids", "ZZZQA Zwei"), "vlan"), Str(Named(d, "ssids", "ZZZQA Zwei"), "network")));
        Assert.Equal("unbekannt (Zeile geschwärzt)", Str(Named(d, "admins", "key"), "role"));
        Assert.Contains(warnings, w => w.StartsWith("Teile der WLAN-Konfiguration sind geschwärzt", StringComparison.Ordinal));

        // Ein Profilname in einer Tag-Zeile ganz ersetzt: keine Zuordnung ist sicher, also gar kein VLAN mehr.
        var (withTag, _) = ConfigRedactor.Redact(CutConfig + "\n" + CutTag);
        Assert.True(CiscoCliReader.Parse(withTag).TagsIncomplete);
        var d2 = CiscoCliReader.Read(new Dictionary<string, string> { ["wlans"] = summary }, withTag, system, []);
        Assert.Equal((null, null), (Str(Named(d2, "ssids", "ZZZQA Zwei"), "vlan"), Str(Named(d2, "ssids", "ZZZQA Zwei"), "network")));
    }

    // ---------- Dokument: eine Quelle je Controller ----------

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
        var section = DocumentBuilder.Build("ZZZ QA", outputs, DateTimeOffset.Now).Sections.Single(s => s.Title == "WLAN-Controller");
        return string.Join("\n", UniFiTests.Texts([section]));
    }

    [Fact]
    public void The_wlan_chapter_shows_restconf_before_cli_for_the_same_controller()
    {
        // Gleiche Adresse bzw. gleiche Seriennummer unter anderer Adresse: nur RESTCONF.
        var text = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1"),
            Output("netcli", "192.0.2.19", "cisco-9800-cli", "ZZZQASN1"));
        Assert.Contains("Ein WLAN-Controller wurde", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-cisco-9800-192.0.2.9", text, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-cisco-9800-cli", text, StringComparison.Ordinal);
        // Gleiche Adresse allein genügt (z. B. Seriennummer über eine der Quellen nicht lesbar).
        var sameAddress = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN9"));
        Assert.Contains("Ein WLAN-Controller wurde", sameAddress, StringComparison.Ordinal);

        // RESTCONF derselben Adresse ohne Ergebnis (z. B. 401): Die CLI steht da.
        var failed = new CollectorOutput { Collector = "wlan", Target = "192.0.2.9", Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        failed.Errors.Add("ZZZQA abgelehnt");
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.9", WlanChapter(failed, Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);
        // RESTCONF ohne SSIDs, CLI mit: Die CLI gilt (sonst gingen die Hinweise zu den SSIDs verloren); mit SSIDs gilt RESTCONF.
        var withSsid = Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1");
        withSsid.Data["wlan"]!["ssids"]!.AsArray().Add(new JsonObject { ["name"] = "ZZZQA Offen" });
        var cliWins = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), withSsid);
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.9", cliWins, StringComparison.Ordinal);
        Assert.DoesNotContain("zzzqa-cisco-9800-192.0.2.9", cliWins, StringComparison.Ordinal);
        var apiSsid = Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1");
        apiSsid.Data["wlan"]!["ssids"]!.AsArray().Add(new JsonObject { ["name"] = "ZZZQA Api" });
        Assert.DoesNotContain("zzzqa-cisco-9800-cli", WlanChapter(apiSsid, Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);
        // Ein anderer Controller-Typ mit gleicher Seriennummer bzw. Adresse verdrängt den 9800 nie.
        Assert.Contains("2 WLAN-Controller wurden",
            WlanChapter(Output("wlan", "192.0.2.9", "unifi", "ZZZQASN1"), Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);

        // Gegenprobe: ein anderer Controller über die CLI steht zusätzlich da; ohne RESTCONF steht die CLI allein.
        var both = WlanChapter(Output("wlan", "192.0.2.9", "cisco-9800", "ZZZQASN1"), Output("netcli", "192.0.2.20", "cisco-9800-cli", "ZZZQASN2"));
        Assert.Contains("2 WLAN-Controller wurden", both, StringComparison.Ordinal);
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.20", both, StringComparison.Ordinal);
        Assert.Contains("zzzqa-cisco-9800-cli-192.0.2.9", WlanChapter(Output("netcli", "192.0.2.9", "cisco-9800-cli", "ZZZQASN1")), StringComparison.Ordinal);
    }
}
