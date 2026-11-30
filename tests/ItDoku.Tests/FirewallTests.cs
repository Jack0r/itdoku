using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.Linux;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>Firewalls über die API: Geräteliste mit Port, Zuordnung der Profile, Profilprüfung und SNMP-Hinweis.</summary>
public sealed class FirewallTests
{
    // ---------- Geräteliste ----------

    [Fact]
    public void Device_list_takes_firewalls_with_optional_port()
    {
        var entries = RunPlanning.ParseNetworkDevices("192.0.2.1=fortigate, 192.0.2.2=Sophos\n192.0.2.3=panos:8443, 192.0.2.21=aruba-cx");
        var targets = DeviceList.Apply([], entries);

        var forti = targets.Single(t => t.Address == "192.0.2.1");
        Assert.Equal(TargetKind.NetworkDevice, forti.Kind);
        Assert.Equal((FirewallPlatforms.FortiGate, 443), Listed(forti));
        Assert.Equal((FirewallPlatforms.Sophos, 4444), Listed(targets.Single(t => t.Address == "192.0.2.2")));
        Assert.Equal((FirewallPlatforms.PanOs, 8443), Listed(targets.Single(t => t.Address == "192.0.2.3")));
        // Gegenprobe: Ein Switch ist keine Firewall.
        Assert.Null(FirewallPlatforms.Listed(targets.Single(t => t.Address == "192.0.2.21")));

        // Umtragen entfernt Plattform und Port der Firewall.
        var moved = DeviceList.Apply(targets, [new NetworkDeviceEntry("192.0.2.3", NetPlatforms.ArubaCx)]).Single(t => t.Address == "192.0.2.3");
        Assert.Null(FirewallPlatforms.Listed(moved));
        Assert.Null(moved.Fingerprint(FirewallPlatforms.PortFingerprint));
        Assert.Equal(NetPlatforms.ArubaCx, moved.Fingerprint(NetPlatforms.ListedFingerprint));
        // Und umgekehrt: Aus dem Switch wird eine Firewall, ohne dass er Switch bleibt.
        var back = DeviceList.Apply([moved], [new NetworkDeviceEntry("192.0.2.3", "fortigate:10443")]).Single();
        Assert.Equal((FirewallPlatforms.FortiGate, 10443), Listed(back));
        Assert.Null(back.Fingerprint(NetPlatforms.ListedFingerprint));
    }

    [Theory]
    [InlineData("fortigate", true)]
    [InlineData("sophos:4444", true)]
    [InlineData("panos:65535", true)]
    [InlineData("fortigate:0", false)]
    [InlineData("fortigate:65536", false)]
    [InlineData("fortigate:abc", false)]
    [InlineData("fortigate:", false)]
    [InlineData("fortigate:+443", false)]
    [InlineData("aruba-cx:22", false)]
    [InlineData("hpe-msa:443", false)]
    [InlineData("opnsense", false)]
    public void Device_list_checks_firewall_ports(string platform, bool valid)
    {
        var problem = DeviceList.EntryProblem("192.0.2.1", platform);
        Assert.Equal(valid, problem is null);
        if (!valid && platform.StartsWith("aruba", StringComparison.Ordinal))
            Assert.Contains("nur bei Firewalls", problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("192.0.2.1", true)]
    [InlineData("zzzqa-fw1.zzzqa.local", true)]
    [InlineData("2001:db8::1", true)]
    [InlineData("192.0.2.1@zzzqa-anders", false)]
    [InlineData("zzzqa-fw1/pfad", false)]
    [InlineData("zzzqa-fw1:8443", false)]
    [InlineData("zzzqa_fw?x", false)]
    public void Device_list_takes_only_addresses_and_host_names(string address, bool valid) =>
        Assert.Equal(valid, DeviceList.EntryProblem(address, FirewallPlatforms.FortiGate) is null);

    [Theory]
    [InlineData("VPN PSK Sommer2024 zzzqa", "Sommer2024")]
    [InlineData("Kennwort: Sommer2024", "Sommer2024")]
    [InlineData("kennwort=Sommer2024;", "Sommer2024")]
    [InlineData("Pre-Shared-Key Sommer2024", "Sommer2024")]
    [InlineData("Schlüssel Sommer2024", "Sommer2024")]
    [InlineData("password: Sommer2024", "Sommer2024")]
    public void Firewall_free_text_hides_secrets_without_separator(string text, string secret)
    {
        var redacted = FirewallData.Free(text);
        Assert.DoesNotContain(secret, redacted, StringComparison.Ordinal);
        Assert.Contains("<geschwärzt>", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Firewall_free_text_keeps_ordinary_comments()
    {
        // Gegenprobe: ohne Schlüsselwort bleibt der Text, wie er ist.
        Assert.Equal("Ticket 4711 Webserver DMZ", FirewallData.Free(" Ticket 4711 Webserver DMZ "));
        Assert.Null(FirewallData.Free("   "));
    }

    [Fact]
    public void Truncated_lists_are_named()
    {
        var data = new FirewallData();
        for (var i = 0; i < FirewallData.MaxRows + 3; i++) FirewallData.Add(data.Rules, new System.Text.Json.Nodes.JsonObject { ["position"] = i + 1 });
        FirewallData.Add(data.Nat, new System.Text.Json.Nodes.JsonObject { ["name"] = "zzzqa" });
        Assert.Equal(FirewallData.MaxRows, data.Rules.Count);
        Assert.Equal(["Regeln"], data.Truncated()); // Gegenprobe: NAT mit einem Eintrag nicht
    }

    // ---------- Plattformen mit Leser, Linux ----------

    [Fact]
    public void Every_listed_platform_has_a_reader_and_others_would_be_skipped()
    {
        // Seit Sophos gelesen wird, hat jede eintragbare Plattform einen Leser: keine wird ausgelassen.
        var shared = new RunShared();
        var collector = (ICollector)new FirewallCollector();
        foreach (var platform in FirewallPlatforms.All)
        {
            Assert.True(FirewallCollector.Reads(platform), platform.Id);
            Assert.Null(collector.SkipReason(DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.1", platform.Id)]).Single(), shared));
        }
        // Gegenprobe: Eine Plattform ohne Leser (z. B. eine künftige) würde ausgelassen, ohne Zugang zu versuchen.
        Assert.False(FirewallCollector.Reads(FirewallPlatforms.All[0] with { Api = (FirewallApiKind)99 }));
    }

    [Fact]
    public void Linux_leaves_out_firewalls_detected_by_snmp()
    {
        var shared = new RunShared();
        shared.Publish(FirewallPlatforms.SnmpPublishedKey, "192.0.2.5|" + FirewallPlatforms.Sophos, "snmp");
        var linux = (ICollector)new LinuxCollector();
        Assert.Contains("Firewall", linux.SkipReason(new Target { Address = "192.0.2.5" }, shared), StringComparison.Ordinal);
        // Gegenprobe: eine andere Adresse (auch mit gleichem Anfang) ist ein Linux-Server.
        Assert.Null(linux.SkipReason(new Target { Address = "192.0.2.50" }, shared));
    }

    // ---------- Hinweise (reine Funktion) ----------

    private static JsonObject Rule(string name, string action = "allow", bool enabled = true, string any = "any", bool log = true, long? hits = null)
    {
        var r = new JsonObject
        {
            ["name"] = name, ["action"] = action, ["enabled"] = enabled, ["source"] = new JsonArray(any), ["destination"] = new JsonArray("any"),
            ["service"] = new JsonArray("any"), ["log"] = log,
        };
        if (hits is { } h) r["hits"] = h;
        return r;
    }

    private static string[] Findings(JsonObject data) => FirewallFindings.Evaluate(data).Select(f => f!.GetValue<string>()).ToArray();

    [Fact]
    public void Findings_only_for_active_allowing_rules()
    {
        var data = new JsonObject
        {
            ["rules"] = new JsonArray(Rule("verwerfen", action: "deny"), Rule("aus", enabled: false), Rule("negiert", any: "nicht any"), Rule("erlaubt")),
        };
        var findings = Findings(data);
        Assert.Equal(["Regel „erlaubt“ erlaubt jeden Verkehr (Quelle, Ziel und Dienst „any“).", "1 Regel ist deaktiviert: aus."], findings);
    }

    [Fact]
    public void Findings_need_the_lists_and_counters_the_device_delivered()
    {
        // Ohne Einstellungen und ohne Zähler: kein Hinweis auf NTP, Syslog oder Treffer.
        var unknown = new JsonObject { ["rules"] = new JsonArray(Rule("x", any: "lan", hits: 0)), ["settings"] = new JsonObject(), ["hitCounts"] = false };
        Assert.Empty(Findings(unknown));
        // Gegenprobe: leere Listen und Zähler vorhanden.
        var known = new JsonObject
        {
            ["rules"] = new JsonArray(Rule("x", any: "lan", hits: 0)), ["hitCounts"] = true,
            ["settings"] = new JsonObject { ["ntp"] = new JsonArray(), ["syslog"] = new JsonArray() },
        };
        var findings = Findings(known);
        Assert.Contains("Kein NTP-Server konfiguriert.", findings);
        Assert.Contains("Kein externer Protokollserver (Syslog, FortiAnalyzer, Panorama o. Ä.) konfiguriert.", findings);
        Assert.Contains(findings, f => f.StartsWith("1 aktive Regel hat keine Treffer", StringComparison.Ordinal));
    }

    [Fact]
    public void Findings_name_at_most_ten_rules()
    {
        var rules = new JsonArray(Enumerable.Range(1, 13).Select(i => (JsonNode)Rule($"r{i}", any: "lan", log: false)).ToArray());
        var finding = Assert.Single(Findings(new JsonObject { ["rules"] = rules }));
        Assert.Equal("13 erlaubende Regeln protokollieren keinen Verkehr: r1, r2, r3, r4, r5, r6, r7, r8, r9, r10 und 3 weitere.", finding);
    }

    private static (string, int)? Listed(Target t) => FirewallPlatforms.Listed(t) is { } l ? (l.Platform.Id, l.Port) : null;

    // ---------- Profile ----------

    private static CredentialProfile User(CredentialPurpose purpose) => new()
    {
        Name = "ZZZ QA " + purpose, Kind = CredentialKind.UserPassword, UserName = "zzzqa-doku", Secret = CredentialProfile.ToSecure("zzzqa"), Purpose = purpose,
    };

    private static CredentialProfile ApiKey(CredentialPurpose purpose = CredentialPurpose.Firewall, string secret = "zzzqaKey0123456789",
        string? platform = FirewallPlatforms.FortiGate) => new()
    {
        Name = $"ZZZ QA Key {purpose} {platform}", Kind = CredentialKind.ApiKey, UserName = platform, Secret = CredentialProfile.ToSecure(secret), Purpose = purpose,
    };

    [Fact]
    public void Firewall_profiles_go_only_to_listed_firewalls_of_their_kind()
    {
        var users = CredentialPurposes.Values.Select(User).ToList();
        var sophosUser = users.Single(u => u.Purpose == CredentialPurpose.Firewall);
        var key = ApiKey();
        var panKey = ApiKey(platform: FirewallPlatforms.PanOs);
        var targets = DeviceList.Apply([], RunPlanning.ParseNetworkDevices("192.0.2.1=fortigate, 192.0.2.2=sophos, 192.0.2.3=panos"));

        var jobs = CollectorCatalog.Plan(targets, [.. users, key, panKey]).Where(j => j.Collector.Name == "firewall").ToList();

        // Ein Schlüssel geht nur an Firewalls seiner Plattform: kein Palo-Alto-Schlüssel an eine FortiGate und umgekehrt.
        Assert.Equal([key], jobs.Single(j => j.Target.Address == "192.0.2.1").Credentials);
        Assert.Equal([panKey], jobs.Single(j => j.Target.Address == "192.0.2.3").Credentials);
        Assert.Equal([sophosUser], jobs.Single(j => j.Target.Address == "192.0.2.2").Credentials);
        // Weder der Schlüssel noch das Sophos-Konto gehen an einen anderen Collector.
        Assert.Equal(["firewall"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, key)).Select(c => c.Name));
        Assert.Equal(["firewall"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, sophosUser)).Select(c => c.Name));
        // „Alle Systeme“ und jeder andere Zweck gehen nie an eine Firewall (Positivkontrolle oben: das Firewall-Profil).
        var firewall = new FirewallCollector();
        foreach (var other in users.Where(u => u.Purpose != CredentialPurpose.Firewall))
            Assert.False(CollectorCatalog.Fits(firewall, other), other.Name);
        Assert.False(CollectorCatalog.Fits(firewall, ApiKey(CredentialPurpose.All)));
        Assert.Equal("Nur Firewalls (API)", CredentialPurposes.Label(CredentialPurpose.Firewall));
        Assert.Equal(CredentialPurpose.Firewall, CredentialPurposes.Parse(" Firewall "));
    }

    [Fact]
    public void Firewalls_are_read_only_when_listed()
    {
        var key = ApiKey();
        // Per SNMP erkannt, aber nicht eingetragen: kein Auftrag, der Schlüssel geht nicht hinaus.
        var detected = new Target { Address = "192.0.2.9", Kind = TargetKind.NetworkDevice, Fingerprints = { ["snmp.sysObjectID"] = "1.3.6.1.4.1.12356.101.1.1" } };
        Assert.DoesNotContain(CollectorCatalog.Plan([detected], [key]), j => j.Collector.Name == "firewall");
        // Gegenprobe: dasselbe Gerät eingetragen.
        var listed = DeviceList.Apply([detected], [new NetworkDeviceEntry("192.0.2.9", FirewallPlatforms.FortiGate)]);
        Assert.Contains(CollectorCatalog.Plan(listed, [key]), j => j.Collector.Name == "firewall");
    }

    [Fact]
    public void Ssh_clis_skip_listed_firewalls()
    {
        var shared = new RunShared();
        var firewall = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.1", FirewallPlatforms.FortiGate)]).Single();
        var aruba = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.21", NetPlatforms.ArubaCx)]).Single();
        Assert.Contains("Firewall", ((ICollector)new NetCliCollector()).SkipReason(firewall, shared), StringComparison.Ordinal);
        Assert.NotNull(((ICollector)new StorageCliCollector()).SkipReason(firewall, shared));
        Assert.Null(((ICollector)new NetCliCollector()).SkipReason(aruba, shared)); // Gegenprobe
    }

    [Fact]
    public void Profile_check_for_firewalls()
    {
        Assert.Null(CollectorCatalog.ProfileProblem(ApiKey()));
        Assert.Contains("Nur Firewalls", CollectorCatalog.ProfileProblem(ApiKey(CredentialPurpose.All)), StringComparison.Ordinal);
        Assert.NotNull(CollectorCatalog.ProfileProblem(ApiKey(CredentialPurpose.Network)));
        Assert.Contains("ASCII", CollectorCatalog.ProfileProblem(ApiKey(secret: "schlüssel")), StringComparison.Ordinal);
        Assert.NotNull(CollectorCatalog.ProfileProblem(ApiKey(secret: "zeile\nzwei")));
        Assert.NotNull(CollectorCatalog.ProfileProblem(ApiKey(secret: new string('a', 1025))));
        Assert.Null(CollectorCatalog.ProfileProblem(ApiKey(secret: new string('a', 1024))));
        // Ohne Geheimnis (Befehlszeile vor der Abfrage) nur Art und Zweck.
        Assert.Null(CollectorCatalog.ProfileProblem(new CredentialProfile { Name = "k", Kind = CredentialKind.ApiKey, UserName = "panos", Purpose = CredentialPurpose.Firewall }));
        // Ohne oder mit falscher Plattform: abgelehnt (Sophos nutzt Benutzer und Kennwort, keinen Schlüssel).
        foreach (var platform in new[] { null, "", "sophos", "opnsense", "fortigate:443" })
            Assert.Contains("fortigate, panos", CollectorCatalog.ProfileProblem(ApiKey(platform: platform)), StringComparison.Ordinal);

        Assert.Null(CollectorCatalog.ProfileProblem(User(CredentialPurpose.Firewall)));
        Assert.NotNull(CollectorCatalog.ProfileProblem(new CredentialProfile
        {
            Name = "s", Kind = CredentialKind.UserPassword, UserName = "zzzqa", Secret = CredentialProfile.ToSecure("kennwort€"), Purpose = CredentialPurpose.Firewall,
        }));
        Assert.NotNull(CollectorCatalog.ProfileProblem(new CredentialProfile { Name = "s", Kind = CredentialKind.UserPassword, UserName = " ", Purpose = CredentialPurpose.Firewall }));
        Assert.NotNull(CollectorCatalog.ProfileProblem(new CredentialProfile
        {
            Name = "s", Kind = CredentialKind.SnmpCommunity, Secret = CredentialProfile.ToSecure("zzzqa"), Purpose = CredentialPurpose.Firewall,
        }));
        // Gegenprobe: dasselbe Sonderzeichen-Kennwort ist für Windows erlaubt.
        Assert.Null(CollectorCatalog.ProfileProblem(new CredentialProfile
        {
            Name = "w", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\doku", Secret = CredentialProfile.ToSecure("kennwort€"), Purpose = CredentialPurpose.Windows,
        }));
    }

    // ---------- SNMP-Hinweis ----------

    [Theory]
    [InlineData("1.3.6.1.4.1.12356.101.1.10004", null, FirewallPlatforms.FortiGate)]
    [InlineData(".1.3.6.1.4.1.25461.2.3.38", null, FirewallPlatforms.PanOs)]
    [InlineData("1.3.6.1.4.1.2604.5", null, null)]
    [InlineData("1.3.6.1.4.1.2604.5.1", null, FirewallPlatforms.Sophos)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "FortiGate-60F", FirewallPlatforms.FortiGate)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Palo Alto Networks PA-440 series firewall", FirewallPlatforms.PanOs)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Sophos XGS 2100 SFOS 20.0", FirewallPlatforms.Sophos)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux zzzqa-fortigatex 5.15", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux ZZZQA-FortiGateBackup", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Monitoring für Palo Alto Networks", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux sophos-av 5.15", null)]
    [InlineData("1.3.6.1.4.1.12356.103.1", null, null)]
    public void Snmp_detects_firewalls_for_the_hint(string oid, string? descr, string? expected)
    {
        Assert.Equal(expected, FirewallPlatforms.FromSnmp(oid, descr)?.Id);
    }

    [Fact]
    public void Snmp_hint_names_the_entry_to_add()
    {
        var hint = FirewallPlatforms.ListHint(FirewallPlatforms.Find("sophos")!, "192.0.2.2");
        Assert.Contains("192.0.2.2=sophos", hint, StringComparison.Ordinal);
        Assert.Contains("Nur Firewalls (API)", hint, StringComparison.Ordinal);
    }
}
