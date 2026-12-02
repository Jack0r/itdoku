using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Linux;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Transports;
using ItDoku.Transports.Ssh;
using static ItDoku.Tests.StorageCliFixtures;

namespace ItDoku.Tests;

/// <summary>Speichersysteme per SSH-CLI: Auswertung je Plattform, Erkennung, Liste, Zuordnung der Profile und Dokument.</summary>
public sealed class StorageCliTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 29, 10, 0, 0, TimeSpan.FromHours(1));

    internal static readonly Dictionary<string, string> MsaOutputs = new(StringComparer.Ordinal)
    {
        ["system"] = MsaSystem, ["versions"] = MsaVersions, ["controllers"] = MsaControllers, ["disks"] = MsaDisks, ["pools"] = MsaPools,
        ["diskGroups"] = MsaDiskGroups, ["volumes"] = MsaVolumes, ["initiators"] = MsaInitiators, ["maps"] = MsaMaps, ["events"] = MsaEvents,
    };

    internal static readonly Dictionary<string, string> NimbleOutputs = new(StringComparer.Ordinal)
    {
        ["group"] = NimbleGroup, ["arrays"] = NimbleArrays, ["controllers"] = NimbleControllers, ["disks"] = NimbleDisks, ["pools"] = NimblePools,
        ["volumes"] = NimbleVolumes, ["initiatorGroups"] = NimbleInitiatorGroups, ["volumeCollections"] = NimbleVolumeCollections,
        ["partners"] = NimblePartners,
    };

    internal static readonly Dictionary<string, string> EternusOutputs = new(StringComparer.Ordinal)
    {
        ["status"] = EternusStatus, ["name"] = EternusName, ["enclosure"] = EternusEnclosure, ["disks"] = EternusDisks,
        ["raidGroups"] = EternusRaidGroups, ["pools"] = EternusPools, ["volumes"] = EternusVolumes, ["hostAffinity"] = EternusHostAffinity,
    };

    private static JsonObject Parse(string platform, Dictionary<string, string> outputs) =>
        StorageCliParser.Parse(StoragePlatforms.Find(platform)!, outputs);

    private static string? S(JsonNode? node, string key) => node?[key]?.GetValue<string>();

    private static string[] Column(JsonObject d, string array, string key) =>
        d[array]!.AsArray().Select(x => S(x, key) ?? "").ToArray();

    private static string[] Problems(JsonObject d) => d["problems"]!.AsArray().Select(p => p!.GetValue<string>()).ToArray();

    // ---------- Auswertung ----------

    [Fact]
    public void A_huge_line_does_not_stop_the_parser()
    {
        // Eine riesige Zeile (Gerät ohne Zeilenumbrüche, hier mit vielen Doppel-Leerzeichen für das Feldmuster) stört die
        // Auswertung nicht: Die übrigen Felder werden gelesen, nichts läuft in ein Zeitlimit.
        var outputs = new Dictionary<string, string>(MsaOutputs);
        outputs["system"] = "System Name: " + string.Concat(Enumerable.Repeat("x  ", 300_000)) + "\n" + outputs["system"];
        var d = Parse(StoragePlatforms.HpeMsa, outputs);
        Assert.StartsWith("x", S(d["system"], "name"), StringComparison.Ordinal);
        Assert.Equal("ZZZQA00MSA0001", S(d["system"], "serial"));
        Assert.Equal(["Controller A", "Controller B"], Column(d, "controllers", "name"));
    }

    [Fact]
    public void A_column_with_exactly_the_header_wins_over_one_that_only_contains_it()
    {
        var row = new StorageCliParser.TableRow([("Pool Name", "zzzqa-pool"), ("Name", "zzzqa-vol"), ("Size (MiB)", "2048")]);
        Assert.Equal("zzzqa-vol", row.Get("Name"));
        // Gegenproben: ohne genaue Spalte gilt die erste, die den Text enthält; die Einheit kommt aus der Überschrift.
        Assert.Equal("zzzqa-pool", row.Get("Pool"));
        Assert.Equal("2048 MiB", row.Sized("Size"));
    }

    [Fact]
    public void Msa_outputs()
    {
        var d = Parse(StoragePlatforms.HpeMsa, MsaOutputs);
        var sys = d["system"];
        Assert.Equal(("ZZZ-QA-MSA01", "MSA 2060 SAS", "ZZZQA00MSA0001", "IN100R003"), (S(sys, "name"), S(sys, "model"), S(sys, "serial"), S(sys, "firmware")));
        Assert.Equal(("Degraded", "A disk is degraded."), (S(sys, "health"), S(sys, "healthReason")));

        Assert.Equal(["Controller A", "Controller B"], Column(d, "controllers", "name"));
        Assert.Equal(["ZZZQA0CTRLA01", "ZZZQA0CTRLB01"], Column(d, "controllers", "serial"));
        Assert.Equal(["1.1", "1.2", "1.3", "1.4"], Column(d, "disks", "location"));
        Assert.Equal(["VIRTUAL POOL", "VIRTUAL POOL", "VIRTUAL POOL", "GLOBAL SPARE"], Column(d, "disks", "usage"));
        Assert.Equal("ZZZQADISK0003", S(d["disks"]![2], "serial"));
        Assert.Equal(["1798.6GB"], Column(d, "pools", "size"));
        Assert.Equal(["798.6GB"], Column(d, "pools", "free"));
        Assert.Equal(["RAID5"], Column(d, "groups", "raid"));
        // „Health“ ist nicht „Health Reason“ und nicht „Health Recommendation“ (eigene Spalten mit gefüllten Werten).
        Assert.Equal(["Degraded"], Column(d, "groups", "status"));
        Assert.Equal(["OK", "OK"], Column(d, "volumes", "status"));
        Assert.Equal(["ZZZQA-Vol01", "ZZZQA-Vol02"], Column(d, "volumes", "name"));
        Assert.Equal(["600.0GB", "400.0GB"], Column(d, "volumes", "size"));
        // Ein nur entdeckter Initiator ohne Namen fehlt nicht, er heißt nach seiner Kennung.
        Assert.Equal(["zzzqa-esx01-p1", "zzzqa-esx02-p1", "500605b000000003"], Column(d, "hosts", "name"));
        Assert.Equal(["500605b000000001", "500605b000000002", "500605b000000003"], Column(d, "hosts", "ids"));
        // Die Fußzeile „Info: …“ ist kein Laufwerk.
        Assert.DoesNotContain("Info:", Column(d, "disks", "location"));
        Assert.Equal(["ZZZQA-Vol01", "ZZZQA-Vol02"], Column(d, "mappings", "volume"));
        Assert.Equal(["zzzqa-esx01-p1", "zzzqa-esx02-p1"], Column(d, "mappings", "host"));
        Assert.Equal(["1", "2"], Column(d, "mappings", "lun"));
        Assert.Equal(["read-write", "read-only"], Column(d, "mappings", "access"));
        // Nur Warnungen und Fehler, keine Informationen.
        Assert.Equal(["WARNING", "ERROR"], Column(d, "events", "severity"));

        var problems = Problems(d);
        Assert.Contains(problems, p => p.Contains("Degraded", StringComparison.Ordinal) && p.Contains("A disk is degraded", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("1 Laufwerk", StringComparison.Ordinal) && p.Contains("1.3", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.Contains("RAID-/Disk-Gruppe", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("2 Warnungen", StringComparison.Ordinal));
        // Gegenprobe: Controller, Pools und Volumes sind in Ordnung und tauchen nicht auf.
        Assert.DoesNotContain(problems, p => p.Contains("Controller", StringComparison.Ordinal) || p.Contains("Volume", StringComparison.Ordinal)
                                             || p.Contains("Pool(s)", StringComparison.Ordinal));
        // Die Statuszeile der CLI ist keine Ausgabe.
        Assert.DoesNotContain("Success", d.ToJsonString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Nimble_outputs()
    {
        var d = Parse(StoragePlatforms.Nimble, NimbleOutputs);
        var sys = d["system"];
        Assert.Equal(("zzzqa-nimble01", "AF40", "AF-ZZZQA0001", "6.1.2.100-1009998-opt"), (S(sys, "name"), S(sys, "model"), S(sys, "serial"), S(sys, "firmware")));
        Assert.Equal(["A", "B"], Column(d, "controllers", "name"));
        Assert.Equal(["active", "standby"], Column(d, "controllers", "status"));
        // Zweizeilige Überschrift („Disk / Size(GB)“) und rechtsbündige Zahlen.
        Assert.Equal(["1920.38 GB", "1920.38 GB", "1920.38 GB"], Column(d, "disks", "size"));
        Assert.Equal(["in use", "in use", "failed"], Column(d, "disks", "status"));
        Assert.Equal(["ZZZQASSD0001", "ZZZQASSD0002", "ZZZQASSD0003"], Column(d, "disks", "serial"));
        Assert.Equal(["9437184 MiB"], Column(d, "pools", "size"));
        Assert.Equal(["6291456 MiB"], Column(d, "pools", "free"));
        Assert.Equal(["2097152 MiB", "102400 MiB"], Column(d, "volumes", "size"));
        Assert.Equal(["zzzqa-ds01", "zzzqa-old"], Column(d, "volumes", "name"));
        Assert.Equal(["online", "offline"], Column(d, "volumes", "status"));
        Assert.Equal(["default", "default"], Column(d, "volumes", "pool"));
        Assert.Equal(["zzzqa-esx01", "zzzqa-esx02"], Column(d, "hosts", "name"));
        // Replikation: Partner und nur die Volume-Sammlung mit Partner.
        Assert.Equal(["zzzqa-dr01", "zzzqa-vc1"], Column(d, "replication", "name"));
        Assert.Equal(["198.51.100.60", "zzzqa-dr01"], Column(d, "replication", "partner"));

        var problems = Problems(d);
        Assert.Contains(problems, p => p.StartsWith("1 Laufwerk", StringComparison.Ordinal) && p.Contains("3 (failed)", StringComparison.Ordinal));
        Assert.Contains(problems, p => p.StartsWith("1 Volume", StringComparison.Ordinal) && p.Contains("zzzqa-old", StringComparison.Ordinal));
        // Gegenprobe: „standby“, „in use“ und „connected“ sind keine Probleme.
        Assert.DoesNotContain(problems, p => p.Contains("Controller", StringComparison.Ordinal) || p.Contains("Replikation", StringComparison.Ordinal));
    }

    [Fact]
    public void Eternus_outputs()
    {
        var d = Parse(StoragePlatforms.Eternus, EternusOutputs);
        var sys = d["system"];
        Assert.Equal(("ZZZ-QA-DX01", "ET103ACU", "ZZZQA46010", "V10L87-0000", "Normal"),
            (S(sys, "name"), S(sys, "model"), S(sys, "serial"), S(sys, "firmware"), S(sys, "health")));
        Assert.Equal(["CE-Disk#0", "CE-Disk#1", "CE-Disk#2"], Column(d, "disks", "location"));
        Assert.Equal(["2.5 SSD-M", "2.5 SSD-M", "2.5 SSD-M"], Column(d, "disks", "type"));
        Assert.Equal(["RG00"], Column(d, "groups", "name"));
        Assert.Equal(["RAID5"], Column(d, "groups", "raid"));
        Assert.Equal(["3434496 MB"], Column(d, "groups", "size"));
        Assert.Equal(["1048576 MB", "524288 MB"], Column(d, "volumes", "size"));
        Assert.Equal(["TPP01"], Column(d, "pools", "name"));
        Assert.Equal(["ZZZQA-VOL01", "ZZZQA-VOL02"], Column(d, "volumes", "name"));
        // Zweite „Name“-Spalte ist der Pool, nicht das Volume.
        Assert.Equal(["TPP01", "TPP01"], Column(d, "volumes", "pool"));
        Assert.Equal(["Available", "Not Ready"], Column(d, "volumes", "status"));
        Assert.Equal(["PG_ZZZQA"], Column(d, "mappings", "ports"));
        Assert.Equal(["HG_ZZZQA_ESX"], Column(d, "mappings", "host"));
        Assert.Equal(["LUN-Gruppe LG_ZZZQA"], Column(d, "mappings", "volume"));

        var problems = Problems(d);
        Assert.Equal(["1 Volume(s) nicht in Ordnung: ZZZQA-VOL02 (Not Ready)"], problems);
    }

    [Fact]
    public void Brackets_take_several_pairs_per_line_and_skip_empty_values()
    {
        var b = StorageCliParser.Brackets("Name [ZZZ-QA] Site [Lager]\nDescription []\n Status [Normal] ");
        Assert.Equal("ZZZ-QA", b["Name"]);
        Assert.Equal("Lager", b["Site"]);
        Assert.Equal("Normal", b["status"]);
        Assert.False(b.ContainsKey("Description"));
    }

    [Fact]
    public void Empty_and_unknown_outputs_stay_empty_without_problems()
    {
        foreach (var p in StoragePlatforms.All)
        {
            var d = StorageCliParser.Parse(p, new Dictionary<string, string> { ["system"] = "Success: Command completed successfully.", ["disks"] = "zzzqa\n--------\n" });
            Assert.DoesNotContain(d["system"]!.AsObject(), kv => kv.Key != "vendor");
            Assert.Empty(d["disks"]!.AsArray());
            Assert.Empty(Problems(d));
        }
    }

    [Fact]
    public void Dash_tables_need_two_column_groups_and_stop_at_a_blank_line()
    {
        var rows = StorageCliParser.DashTable("Name  Wert\n----  ----\nzzzqa 1\nzzzqb 2\n\nnachher  9").ToList();
        Assert.Equal(["zzzqa", "zzzqb"], rows.Select(r => r.Get("Name")));
        Assert.Equal(["1", "2"], rows.Select(r => r.Get("Wert")));
        // Gegenprobe: eine durchgehende Strichzeile (MSA-Stil) ist keine Spaltenvorgabe.
        Assert.Empty(StorageCliParser.DashTable("Name Wert\n----------\nzzzqa 1"));
    }

    [Theory]
    [InlineData("Error: The command is not recognized. (2026-11-29 10:00:00)", true)]
    [InlineData("ERROR: Not authorized to perform this operation.", true)]
    [InlineData("Error: E0019 Inconsistent parameter.", true)]
    [InlineData("rbash: show: command not found", true)]
    [InlineData("Permission denied", true)]
    [InlineData("System Name: ZZZ-QA\nHealth: OK", false)]
    [InlineData("Name   Status\n----   ------\nzzzqa  Error: disk missing", false)]
    public void Rejected_outputs(string output, bool rejected) => Assert.Equal(rejected, StorageCliCollector.IsRejected(output));

    // ---------- Befehle ----------

    [Fact]
    public void Every_platform_command_is_a_fixed_read_command_that_passes_the_policy()
    {
        foreach (var p in StoragePlatforms.All)
        {
            var allowed = SshCommandPolicy.Compile(p.AllowPatterns);
            foreach (var c in p.Commands)
            {
                Assert.True(c.StartsWith("show ", StringComparison.Ordinal) || c.EndsWith(" --list", StringComparison.Ordinal) || c == "group --info", $"{p.Id}: {c}");
                Assert.Equal(c, SshCommandPolicy.Validate(c, allowed));
            }
            Assert.Equal(p.Access == StorageAccess.Shell, p.PromptRegex is not null);
            // Gegenproben: Einstellungen (auch für die Sitzung), Löschen, Abwandlungen und Verkettung gehen nicht durch.
            foreach (var bad in new[] { "set cli-parameters pager disabled", "delete volumes zzzqa", "vol --delete zzzqa", "group --edit --name x",
                         "show disks; restart sc a", "show disks && reboot", "show disks extra", "clearlog", "shutdown" })
                Assert.Throws<ReadOnlyViolationException>(() => SshCommandPolicy.Validate(bad, allowed));
        }
    }

    // ---------- Erkennung ----------

    [Theory]
    [InlineData("1.3.6.1.4.1.11.2.51", "HPE MSA 2060 SAS", StoragePlatforms.HpeMsa)]
    [InlineData("1.3.6.1.4.1.11.2.51", "HPE MSA Storage 2050 SAN", StoragePlatforms.HpeMsa)]
    [InlineData("1.3.6.1.4.1.674.10893.2.102", "Dell EMC PowerVault ME5024", StoragePlatforms.DellMe)]
    [InlineData("1.3.6.1.4.1.674.10893.2.102", "ME4084", StoragePlatforms.DellMe)]
    [InlineData(".1.3.6.1.4.1.37447.3.1", "Linux zzzqa-af01 4.19", StoragePlatforms.Nimble)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "HPE Alletra 6010", StoragePlatforms.Nimble)]
    [InlineData("1.3.6.1.4.1.211.1.21.1.150", "ETERNUS DX100 S5", StoragePlatforms.Eternus)]
    [InlineData("1.3.6.1.4.1.211.1.21.1.153", "FUJITSU ETERNUS AF250 S3", StoragePlatforms.Eternus)]
    // Gegenproben: Switches, Linux, andere Fujitsu-Geräte, ein Server-Name mit „ME4“ als Teil.
    [InlineData("1.3.6.1.4.1.9.1.2494", "Cisco IOS Software, Catalyst L3 Switch Software", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux zzzqa-web01 5.15.0", null)]
    [InlineData("1.3.6.1.4.1.211.1.21.1.9", "Fujitsu PRIMERGY iRMC", null)]
    [InlineData("1.3.6.1.4.1.311.1.1.3.1.2", "Windows Server ZZZQA-ME4012X", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux msa2040-mgmt 5.15.0", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux MSA2040-MGMT 5.15.0", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux ZZZQA-MSA2040 5.15.0", null)]
    [InlineData("1.3.6.1.4.1.8072.3.2.10", "Linux nimblestorage-bkp 5.15.0", null)]
    [InlineData("1.3.6.1.4.1.211.1.21.1.60", "ETERNUS LT40 S2", null)]
    [InlineData("1.3.6.1.4.1.211.1.21.1.70", "ETERNUS CS800 S7", null)]
    public void Platform_from_snmp(string? objectId, string description, string? expected) =>
        Assert.Equal(expected, StoragePlatforms.FromSnmp(objectId, description));

    private static Target SshTarget(string address, string banner = "SSH-2.0-OpenSSH_8.9")
    {
        var t = new Target { Address = address, OpenPorts = [22] };
        t.Fingerprints["ssh.banner"] = banner;
        return t;
    }

    [Fact]
    public void Detection_order_is_list_then_snmp()
    {
        var shared = new RunShared();
        shared.Publish(StoragePlatforms.SnmpPublishedKey, "192.0.2.50|" + StoragePlatforms.Nimble, "snmp");
        var target = SshTarget("192.0.2.50");
        Assert.Equal((StoragePlatforms.Nimble, "SNMP"), Pick(target));
        target.Fingerprints[StoragePlatforms.ListedFingerprint] = StoragePlatforms.Eternus;
        Assert.Equal((StoragePlatforms.Eternus, "eingetragen"), Pick(target));
        // Gegenproben: andere Adresse (auch mit gleichem Anfang), und ein Banner allein reicht nie.
        Assert.Null(StoragePlatforms.Detect(SshTarget("192.0.2.5"), shared.Published(StoragePlatforms.SnmpPublishedKey)));
        Assert.Null(StoragePlatforms.Detect(SshTarget("192.0.2.500"), shared.Published(StoragePlatforms.SnmpPublishedKey)));
        Assert.Null(StoragePlatforms.Detect(SshTarget("192.0.2.51", "SSH-2.0-OpenSSH_7.4 Nimble"), shared.Published(StoragePlatforms.SnmpPublishedKey)));

        (string, string) Pick(Target t) =>
            StoragePlatforms.Detect(t, shared.Published(StoragePlatforms.SnmpPublishedKey)) is { } r ? (r.Platform.Id, r.Source) : ("", "");
    }

    [Fact]
    public void Linux_netcli_and_storagecli_exclude_each_other_on_one_target()
    {
        var shared = new RunShared();
        shared.Publish(StoragePlatforms.SnmpPublishedKey, "192.0.2.60|" + StoragePlatforms.Nimble, "snmp");
        shared.Publish(NetPlatforms.SnmpPublishedKey, "192.0.2.21|" + NetPlatforms.ArubaCx, "snmp");
        ICollector linux = new LinuxCollector(), net = new NetCliCollector(), storage = new StorageCliCollector();
        var nimble = SshTarget("192.0.2.60");
        var cx = SshTarget("192.0.2.21");
        var server = SshTarget("192.0.2.70");

        Assert.Equal("snmp", storage.RunsAfter);
        // Nimble (OpenSSH-Banner wie ein Linux-Server): nur die Speicher-CLI.
        Assert.Contains("Speichersystem", linux.SkipReason(nimble, shared), StringComparison.Ordinal);
        Assert.Contains("Speichersystem", net.SkipReason(nimble, shared), StringComparison.Ordinal);
        Assert.Null(storage.SkipReason(nimble, shared));
        // Switch: nur die Netzwerk-CLI.
        Assert.NotNull(storage.SkipReason(cx, shared));
        Assert.Null(net.SkipReason(cx, shared));
        // Gegenprobe: der Linux-Server bleibt Linux.
        Assert.Null(linux.SkipReason(server, shared));
        Assert.NotNull(storage.SkipReason(server, shared));
        // Ausdrücklich als Netzwerkgerät eingetragen schlägt die SNMP-Kennung als Speicher (und umgekehrt).
        var listedNet = DeviceList.Apply([nimble], [new NetworkDeviceEntry("192.0.2.60", NetPlatforms.ArubaCx)])[0];
        Assert.Null(net.SkipReason(listedNet, shared));
        Assert.Equal("als Netzwerkgerät eingetragen", storage.SkipReason(listedNet, shared));
        var listedStorage = DeviceList.Apply([cx], [new NetworkDeviceEntry("192.0.2.21", StoragePlatforms.HpeMsa)])[0];
        Assert.Null(storage.SkipReason(listedStorage, shared));
        Assert.Contains("Speichersystem", net.SkipReason(listedStorage, shared), StringComparison.Ordinal);
        Assert.False(((LinuxCollector)linux).AppliesTo(listedStorage));
        Assert.True(storage.AppliesTo(listedStorage));
    }

    [Fact]
    public void Storage_with_redfish_is_no_bmc_when_listed_and_still_reaches_the_storage_cli()
    {
        // Die Suche stuft ein System mit Redfish als BMC ein (z. B. PowerVault ME5).
        var me5 = SshTarget("192.0.2.55");
        me5.Fingerprints["redfish.version"] = "1.11.0";
        me5.Kind = TargetKind.Bmc;
        var redfish = new ItDoku.Collectors.Redfish.RedfishCollector();
        Assert.True(redfish.AppliesTo(me5)); // Gegenprobe: ohne Eintrag bleibt es ein BMC
        var listed = DeviceList.Apply([me5], [new NetworkDeviceEntry("192.0.2.55", StoragePlatforms.DellMe)])[0];
        Assert.False(redfish.AppliesTo(listed));
        // Per SNMP erkannt, aber als BMC eingestuft: die Speicher-CLI gilt trotzdem.
        var shared = new RunShared();
        shared.Publish(StoragePlatforms.SnmpPublishedKey, "192.0.2.55|" + StoragePlatforms.DellMe, "snmp");
        ICollector storage = new StorageCliCollector();
        Assert.True(storage.AppliesTo(me5));
        Assert.Null(storage.SkipReason(me5, shared));
        // Gegenprobe: ein echtes BMC ohne Speicher-Erkennung wird nicht angefragt.
        Assert.NotNull(storage.SkipReason(me5, new RunShared()));
    }

    // ---------- Profile und Liste ----------

    private static CredentialProfile Profile(CredentialPurpose purpose) => new()
    {
        Name = "ZZZ QA " + purpose, Kind = CredentialKind.UserPassword, UserName = "zzzqa-doku", Secret = CredentialProfile.ToSecure("zzzqa"), Purpose = purpose,
    };

    [Fact]
    public void Only_storage_profiles_go_to_storage_systems_and_nowhere_else()
    {
        var users = CredentialPurposes.Values.Select(Profile).ToList();
        var storageProfile = users.Single(u => u.Purpose == CredentialPurpose.Storage);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.50", StoragePlatforms.HpeMsa)]);

        var jobs = CollectorCatalog.Plan(target, users);

        Assert.Equal([storageProfile], Assert.Single(jobs, j => j.Collector.Name == "storagecli").Credentials);
        // Seit Etappe 5c auch an die Speicher-API (nur eingetragene ONTAP-Systeme): bewusst geändert. Am MSA kein Auftrag dafür.
        Assert.Equal(["storagecli", "storageapi"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, storageProfile)).Select(c => c.Name));
        Assert.DoesNotContain(jobs, j => j.Collector.Name == "storageapi");
        foreach (var other in users.Where(u => u.Purpose != CredentialPurpose.Storage))
            Assert.False(CollectorCatalog.Fits(new StorageCliCollector(), other), other.Name);
        Assert.True(new StorageCliCollector().StopAfterRejection);
        Assert.Equal(CredentialPurpose.Storage, CredentialPurposes.Parse("speicher"));
        Assert.Equal(CredentialPurpose.Storage, CredentialPurposes.Parse(" Storage "));
        Assert.Null(CredentialPurposes.Parse("speichersystem"));
        // Seit Etappe 5c auch für die API (NetApp ONTAP): bewusst geänderter Text.
        Assert.Equal("Nur Speichersysteme (SSH, API)", CredentialPurposes.Label(CredentialPurpose.Storage));
    }

    [Fact]
    public void Ssh_keys_are_allowed_for_storage_profiles()
    {
        var key = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(key, "zzzqa kein echter Schlüssel");
        try
        {
            CredentialProfile Key(CredentialPurpose p) => new() { Name = "ZZZ QA Key " + p, Kind = CredentialKind.SshKey, UserName = "zzzqa", Purpose = p, KeyFile = key };
            Assert.Null(CollectorCatalog.ProfileProblem(Key(CredentialPurpose.Storage)));
            Assert.Equal(["storagecli"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, Key(CredentialPurpose.Storage))).Select(c => c.Name));
            Assert.NotNull(CollectorCatalog.ProfileProblem(Key(CredentialPurpose.All))); // Gegenprobe
        }
        finally
        {
            File.Delete(key);
        }
    }

    [Fact]
    public void Device_list_takes_storage_entries_and_one_platform_per_address()
    {
        var entries = RunPlanning.ParseNetworkDevices("192.0.2.50=hpe-msa, 192.0.2.60=HPE-Nimble\n192.0.2.21=aruba-cx");
        var targets = DeviceList.Apply([SshTarget("192.0.2.70")], entries);
        var msa = targets.Single(t => t.Address == "192.0.2.50");
        Assert.Equal(TargetKind.Storage, msa.Kind);
        Assert.Equal(StoragePlatforms.HpeMsa, msa.Fingerprint(StoragePlatforms.ListedFingerprint));
        Assert.Equal(StoragePlatforms.Nimble, targets.Single(t => t.Address == "192.0.2.60").Fingerprint(StoragePlatforms.ListedFingerprint));
        var cx = targets.Single(t => t.Address == "192.0.2.21");
        Assert.Equal(TargetKind.NetworkDevice, cx.Kind);
        Assert.Null(cx.Fingerprint(StoragePlatforms.ListedFingerprint));
        Assert.Null(targets.Single(t => t.Address == "192.0.2.70").Fingerprint(StoragePlatforms.ListedFingerprint)); // Gegenprobe

        // Ein Ziel, das schon als Netzwerkgerät eingetragen ist, behält nicht beide Plattformen.
        var both = DeviceList.Apply(DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.80", NetPlatforms.ArubaCx)]),
            [new NetworkDeviceEntry("192.0.2.80", StoragePlatforms.Eternus)]).Single();
        Assert.Null(both.Fingerprint(NetPlatforms.ListedFingerprint));
        Assert.Equal(StoragePlatforms.Eternus, both.Fingerprint(StoragePlatforms.ListedFingerprint));

        Assert.Null(DeviceList.EntryProblem("192.0.2.50", "fujitsu-eternus"));
        Assert.Contains("hpe-msa", DeviceList.EntryProblem("192.0.2.50", "netapp"), StringComparison.Ordinal);
    }

    // ---------- Dokument ----------

    internal static CollectorOutput Output(string target, JsonObject data) => new()
    {
        Collector = "storagecli", Target = target, Category = CollectorCategory.Storage, CollectedAt = Now, Data = { ["storagecli"] = data },
    };

    internal static JsonObject MsaData()
    {
        var d = Parse(StoragePlatforms.HpeMsa, MsaOutputs);
        d["vendor"] = "HPE";
        d["family"] = "MSA";
        d["detectedBy"] = "eingetragen";
        d["outputs"] = new JsonArray(new JsonObject { ["command"] = "show system", ["text"] = MsaSystem });
        return d;
    }

    [Fact]
    public void Document_has_a_chapter_with_problems_tables_and_the_output_file()
    {
        var o = Output("192.0.2.50", MsaData());
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [o], Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Speichersysteme (SSH-CLI)");
        var system = Assert.Single(chapter.Subsections, s => s.Title == "ZZZ-QA-MSA01");
        Assert.Contains(system.Subsections, s => s.Title == "Zuordnungen (LUN-Mapping)");
        var text = string.Join("\n", Texts(chapter));
        Assert.Contains("Vom System gemeldet", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQADISK0003", text, StringComparison.Ordinal);
        Assert.Contains("Speichersysteme-Ausgaben/ZZZ-QA-MSA01_192.0.2.50.txt", text, StringComparison.Ordinal);
        Assert.Equal("ZZZ-QA-MSA01_192.0.2.50.txt", DocumentBuilder.StorageOutputFileName(o));

        // Gegenproben: ohne Probleme kein Hinweis; ohne Ausgabe kein Kapitel; ein abgedecktes System erscheint nicht doppelt.
        var healthy = MsaData();
        healthy["problems"] = new JsonArray();
        Assert.DoesNotContain("Vom System gemeldet", string.Join("\n", Texts(DocumentBuilder.Build("ZZZ QA", [Output("192.0.2.50", healthy)], Now).Sections
            .Single(s => s.Title == "Speichersysteme (SSH-CLI)"))), StringComparison.Ordinal);
        Assert.DoesNotContain(DocumentBuilder.Build("ZZZ QA Kunde", [], Now).Sections, s => s.Title == "Speichersysteme (SSH-CLI)");
        var covered = new CollectorOutput { Collector = "storagecli", Target = "192.0.2.51", Status = CollectStatus.Covered, CollectedAt = Now };
        Assert.Single(Assert.Single(DocumentBuilder.Build("ZZZ QA", [o, covered], Now).Sections, s => s.Title == "Speichersysteme (SSH-CLI)").Subsections);
    }

    [Fact]
    public void Output_file_names_cannot_leave_the_folder()
    {
        var d = MsaData();
        d["system"]!["name"] = @"..\..\zzzqa:evil/x";
        var name = DocumentBuilder.StorageOutputFileName(Output("192.0.2.50", d));
        Assert.Equal(name, Path.GetFileName(name));
        Assert.DoesNotContain('\\', name);
        Assert.DoesNotContain('/', name);
        Assert.DoesNotContain(':', name);
    }

    [Fact]
    public void Report_writes_the_outputs_next_to_the_document()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var store = RunStore.Create(dir, "ZZZ QA Kunde", Now);
            store.WriteRaw(Output("192.0.2.50", MsaData()));
            var noOutputs = MsaData();
            noOutputs.Remove("outputs");
            noOutputs["system"]!["name"] = "ZZZ-QA-MSA02";
            store.WriteRaw(Output("192.0.2.52", noOutputs));
            ReportWriter.WriteAll(store.Directory, "ZZZ QA Kunde", Now);
            var folder = Path.Combine(store.Directory, DocumentBuilder.StorageOutputFolder);
            var content = File.ReadAllText(Path.Combine(folder, "ZZZ-QA-MSA01_192.0.2.50.txt"));
            Assert.Contains("### show system", content, StringComparison.Ordinal);
            Assert.Contains("Midplane Serial Number: ZZZQA00MSA0001", content, StringComparison.Ordinal);
            // Gegenprobe: ohne Rohausgaben keine (leere) Datei.
            Assert.Equal(["ZZZ-QA-MSA01_192.0.2.50.txt"], Directory.GetFiles(folder).Select(Path.GetFileName));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    private static IEnumerable<Section> All(IEnumerable<Section> sections) => sections.SelectMany(s => All(s.Subsections).Prepend(s));

    private static IEnumerable<string> Texts(Section s) => All([s]).SelectMany(x => x.Blocks).SelectMany(b => b switch
    {
        ParagraphBlock p => [p.Text],
        TableBlock t => (t.Header ?? []).Concat(t.Rows.SelectMany(r => r)),
        _ => [],
    });
}
