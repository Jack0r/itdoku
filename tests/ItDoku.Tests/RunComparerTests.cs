using System.Text;
using System.Text.Json.Nodes;
using DocumentFormat.OpenXml.Packaging;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Laufvergleich: Ein Lauf mit sich selbst ergibt keine Änderung; jede Art von Änderung wird gefunden; was nicht gelesen wurde,
/// erscheint nie als „entfernt“. Alle Daten anonymisiert (ZZZQA, 192.0.2.x, example.invalid, 00-00-5E-00-53-xx).
/// </summary>
public sealed partial class RunComparerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-compare-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly DateTimeOffset OldStart = new(2026, 3, 2, 9, 0, 0, TimeSpan.FromHours(1));
    private static readonly DateTimeOffset NewStart = new(2026, 3, 9, 9, 0, 0, TimeSpan.FromHours(1));

    // ---------- Testdaten ----------

    private static CollectorOutput Win(string target, string name, string build, string serial, CollectStatus status = CollectStatus.Ok) => new()
    {
        Collector = "windows", Target = target, HostName = name + ".zzzqa.example.invalid", Status = status,
        Data = status == CollectStatus.Failed ? [] : new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["BuildNumber"] = build },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = name, ["Manufacturer"] = "Contoso", ["Model"] = "QA Server" },
            ["bios"] = new JsonObject { ["SMBIOSBIOSVersion"] = "2.1.0", ["SerialNumber"] = serial },
        },
        Errors = status == CollectStatus.Failed ? ["Zugriff verweigert (ZZZQA)"] : [],
    };

    private static JsonObject Rule(int id, string name, string action = "allow", long hits = 0) => new()
    {
        ["position"] = 0, ["id"] = id, ["name"] = name, ["enabled"] = true, ["action"] = action,
        ["from"] = new JsonArray("lan"), ["to"] = new JsonArray("wan"), ["source"] = new JsonArray("any"),
        ["destination"] = new JsonArray("any"), ["service"] = new JsonArray("HTTPS"), ["hits"] = hits,
    };

    private static CollectorOutput Firewall(params JsonObject[] rules)
    {
        // Positionen wie vom Leser vergeben (1, 2, …): Sie verschieben sich bei jeder neuen Regel und zählen nicht.
        for (var i = 0; i < rules.Length; i++) rules[i]["position"] = i + 1;
        return new CollectorOutput
        {
            Collector = "firewall", Target = "192.0.2.1", HostName = "zzzqa-fw",
            Data = new JsonObject
            {
                ["firewall"] = new JsonObject
                {
                    ["vendor"] = "Fortinet", ["family"] = "FortiGate",
                    ["system"] = new JsonObject { ["hostname"] = "ZZZQA-FW", ["serial"] = "FGTZZZQA0001", ["version"] = "7.4.3", ["model"] = "FortiGate 60F" },
                    ["rules"] = new JsonArray(rules.Select(r => (JsonNode)r).ToArray()),
                },
            },
        };
    }

    private static CollectorOutput FirewallFailed() => new()
    {
        Collector = "firewall", Target = "192.0.2.1", HostName = "zzzqa-fw", Status = CollectStatus.Failed, Errors = ["HTTP 401 (ZZZQA)"],
    };

    private static JsonObject Domain(string[] admins, int gpoVersion = 1, int total = 40) => new()
    {
        ["dnsName"] = "zzzqa.example.invalid", ["netbios"] = "ZZZQA", ["functionalLevel"] = 7,
        ["passwordPolicy"] = new JsonObject { ["minLength"] = 12, ["complexity"] = true },
        ["privilegedGroups"] = new JsonArray(new JsonObject
        {
            ["name"] = "Domain Admins", ["sid"] = "S-1-5-21-0-0-0-512",
            ["members"] = new JsonArray(admins.Select(a => (JsonNode)new JsonObject
                { ["name"] = a, ["type"] = "Benutzer", ["enabled"] = true, ["lastLogon"] = "2026-03-01T08:00:00Z" }).ToArray()),
        }),
        ["gpos"] = new JsonArray(new JsonObject
        {
            ["guid"] = "{00000000-0000-0000-0000-00000000ZZZQ}", ["name"] = "ZZZQA Basis", ["flags"] = 0,
            ["userVersion"] = gpoVersion, ["computerVersion"] = gpoVersion, ["changed"] = "2026-03-01T08:00:00Z",
        }),
        ["organizationalUnits"] = new JsonArray(new JsonObject { ["path"] = "ZZZQA / Server", ["name"] = "Server", ["blockInheritance"] = false }),
        ["trusts"] = new JsonArray(),
        ["users"] = new JsonObject
        {
            ["total"] = total, ["enabled"] = 30, ["disabled"] = total - 30, ["inactiveDays"] = 90, ["neverLoggedOn"] = 2, ["passwordNotRequired"] = 0,
            ["inactive"] = new JsonArray(), ["passwordNeverExpires"] = new JsonArray(new JsonObject { ["name"] = "zzzqa-svc", ["displayName"] = "ZZZQA Dienst" }),
        },
        ["computers"] = new JsonObject { ["total"] = 12, ["enabled"] = 12, ["disabled"] = 0 },
    };

    private static CollectorOutput Ad(JsonObject? domain, int schema = 1) => new()
    {
        Collector = "activedirectory", Target = "192.0.2.10", HostName = "zzzqa-dc01", Schema = schema,
        Data = domain is null
            ? new JsonObject { ["dc"] = new JsonObject { ["dnsHostName"] = "zzzqa-dc01.zzzqa.example.invalid", ["domainDns"] = "zzzqa.example.invalid" } }
            : new JsonObject { ["dc"] = new JsonObject { ["dnsHostName"] = "zzzqa-dc01.zzzqa.example.invalid", ["domainDns"] = "zzzqa.example.invalid" }, ["domain"] = domain },
    };

    private const string Config = "! Last configuration change at 09:00:00 UTC Mon Mar 2 2026\nhostname ZZZQA-SW1\ninterface Gi1/0/1\n description Server\n switchport access vlan 10\n!\nsnmp-server community <geschwärzt> RO\nend\n";

    private static CollectorOutput Switch(string? config) => new()
    {
        Collector = "netcli", Target = "192.0.2.2", HostName = "zzzqa-sw1",
        Data = new JsonObject
        {
            ["netcli"] = new JsonObject
            {
                ["vendor"] = "Cisco", ["family"] = "IOS",
                ["system"] = new JsonObject { ["hostname"] = "ZZZQA-SW1", ["serial"] = "FOCZZZQA0001", ["version"] = "17.9.4", ["model"] = "C9200L" },
                ["config"] = config is null ? null : new JsonObject { ["text"] = config },
            },
        },
    };

    private static Target T(string address, string? name = null, string? mac = null)
    {
        var t = new Target { Address = address, HostName = name };
        if (mac is not null) t.Fingerprints[TargetFacts.Mac] = mac;
        return t;
    }

    private static RunData Run(string folder, DateTimeOffset start, IEnumerable<CollectorOutput> outputs, IEnumerable<Target> targets, string[]? ranges = null) =>
        new(new RunSide(folder, "ZZZQA Kunde", start, ranges ?? ["192.0.2.0/24"], []), outputs.ToList(), targets.ToList());

    private static RunData OldRun() => Run("2026-03-02_090000", OldStart,
        [
            Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001"),
            Win("192.0.2.11", "ZZZQA-APP01", "20348", "ZZZQA-SN-0002"),
            Firewall(Rule(1, "lan-out"), Rule(2, "dmz-web"), Rule(3, "alt-vpn"), Rule(5, "deny-all", "deny", hits: 10)),
            Ad(Domain(["Administrator"])),
            Switch(Config),
        ],
        [
            T("192.0.2.1", "zzzqa-fw"), T("192.0.2.2", "zzzqa-sw1"), T("192.0.2.10", "zzzqa-dc01.zzzqa.example.invalid"),
            T("192.0.2.11", "zzzqa-app01.zzzqa.example.invalid"), T("192.0.2.50", mac: "00-00-5E-00-53-50"),
        ]);

    /// <summary>Neuer Lauf mit genau einer Änderung je Art (siehe <see cref="ChangesOfEveryKindAreFound"/>).</summary>
    private static RunData ChangedRun() => Run("2026-03-09_090000", NewStart,
        [
            Win("192.0.2.10", "ZZZQA-DC01", "20348.2340", "ZZZQA-SN-0001"),
            // dmz-web: Aktion geändert und an die Spitze gerückt; alt-vpn entfernt; neue Regel 4; Trefferzähler ändert sich (zählt nicht).
            Firewall(Rule(2, "dmz-web", "deny"), Rule(1, "lan-out"), Rule(5, "deny-all", "deny", hits: 999), Rule(4, "neu-rdp")),
            Ad(Domain(["Administrator", "zzzqa-admin2"], gpoVersion: 2)),
            Switch(Config.Replace("09:00:00 UTC Mon Mar 2", "11:30:00 UTC Mon Mar 9").Replace("vlan 10", "vlan 20")),
        ],
        [
            T("192.0.2.1", "zzzqa-fw"), T("192.0.2.2", "zzzqa-sw1"), T("192.0.2.10", "zzzqa-dc01.zzzqa.example.invalid"),
            T("192.0.2.50", mac: "00-00-5E-00-53-50"), T("192.0.2.60", "zzzqa-neu"),
        ]);

    /// <summary>Kanonische Textform aller Änderungen (Golden Master; bleibt bitgleich, außer eine Regel wird bewusst geändert).</summary>
    private static string Dump(RunComparison c)
    {
        var sb = new StringBuilder();
        foreach (var x in c.Changes)
            sb.Append($"{x.Area}|{x.Group}|{x.Topic}|{x.Kind}|{x.Item}|{x.Field}|{x.Before}|{x.After}|{x.Note}\n");
        foreach (var cfg in c.Configs)
        {
            sb.Append($"Config|{cfg.Device}|{cfg.Total}\n");
            foreach (var l in cfg.Lines) sb.Append($"  {(l.Removed ? "-" : "+")}{l.Number}: {l.Text}\n");
        }
        return sb.ToString();
    }

    // ---------- Vergleich ----------

    [Fact]
    public void RunComparedWithItselfHasNoChanges()
    {
        var run = OldRun();
        var c = RunComparer.Compare(run, run, ct: Ct);
        Assert.Equal("", Dump(c));
        Assert.Equal(0, c.ChangeCount);

        // Gegenprobe: Derselbe Vergleich gegen den geänderten Lauf findet etwas; der leere Vergleich ist also kein Zufall.
        Assert.NotEqual(0, RunComparer.Compare(run, ChangedRun(), ct: Ct).ChangeCount);
    }

    [Fact]
    public void ChangesOfEveryKindAreFound()
    {
        var c = RunComparer.Compare(OldRun(), ChangedRun(), ct: Ct);

        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Changed, Field: "Build", Before: "20348", After: "20348.2340" }
                                         && x.Note == "wiedererkannt über Seriennummer");
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Added, Item: "zzzqa-neu" });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed, Item: "ZZZQA-APP01" });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.Changed, Item: "dmz-web", Field: "Aktion", Before: "allow", After: "deny" });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.Added, Item: "neu-rdp" });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.Removed, Item: "alt-vpn" });
        Assert.Single(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.Moved });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.ActiveDirectory, Topic: "Privilegierte Gruppen", Kind: ChangeKind.Added, Item: "zzzqa-admin2 in Domain Admins" });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.ActiveDirectory, Topic: "Gruppenrichtlinien", Kind: ChangeKind.Changed, Before: "1 / 1", After: "2 / 2" });
        var cfg = Assert.Single(c.Configs);
        Assert.Equal([new DiffLine(true, 5, " switchport access vlan 10"), new DiffLine(false, 5, " switchport access vlan 20")], cfg.Lines);

        // Laufende Werte zählen nicht: Trefferzähler, Positionen, letzte Anmeldung, Zeitstempel der Konfiguration.
        Assert.DoesNotContain(c.Changes, x => x.Field is "hits" or "Treffer" or "position" or "lastLogon");
        Assert.DoesNotContain(c.Changes, x => x is { Area: CompareArea.Firewall, Item: "deny-all" });
        Assert.Equal(10, c.ChangeCount);
    }

    [Fact]
    public void GoldenMaster()
    {
        var expected = string.Join("\n",
            "Devices|ZZZQA-DC01||Changed|ZZZQA-DC01|Build|20348|20348.2340|wiedererkannt über Seriennummer",
            "Devices|zzzqa-neu||Added|zzzqa-neu||||192.0.2.60",
            "Devices|ZZZQA-APP01||Removed|ZZZQA-APP01||||192.0.2.11",
            "ActiveDirectory|Domäne zzzqa.example.invalid|Privilegierte Gruppen|Added|zzzqa-admin2 in Domain Admins||||Art: Benutzer; aktiviert: ja",
            "ActiveDirectory|Domäne zzzqa.example.invalid|Gruppenrichtlinien|Changed|ZZZQA Basis|Version (Benutzer / Computer)|1 / 1|2 / 2|",
            "Firewall|ZZZQA-FW (192.0.2.1)|Regeln|Changed|dmz-web|Aktion|allow|deny|",
            "Firewall|ZZZQA-FW (192.0.2.1)|Regeln|Added|neu-rdp||||Aktion: allow; Dienst: HTTPS; ID: 4; Nach: wan; Name: neu-rdp; Quelle: any; Von: lan; Ziel: any; aktiv: ja",
            "Firewall|ZZZQA-FW (192.0.2.1)|Regeln|Removed|alt-vpn||||Aktion: allow; Dienst: HTTPS; ID: 3; Nach: wan; Name: alt-vpn; Quelle: any; Von: lan; Ziel: any; aktiv: ja",
            "Firewall|ZZZQA-FW (192.0.2.1)|Regeln|Moved|lan-out|Position|1|2|",
            "Config|ZZZQA-SW1 (192.0.2.2)|2",
            "  -5:  switchport access vlan 10",
            "  +5:  switchport access vlan 20",
            "");
        Assert.Equal(expected, Dump(RunComparer.Compare(OldRun(), ChangedRun(), ct: Ct)));
    }

    [Fact]
    public void WhatWasNotReadIsNeverRemoved()
    {
        var old = OldRun();
        var failed = Run("2026-03-09_090000", NewStart,
            [
                Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001"),
                Win("192.0.2.11", "ZZZQA-APP01", "", "", CollectStatus.Failed),
                FirewallFailed(),
                Ad(null),
                Switch(null),
            ],
            [T("192.0.2.1"), T("192.0.2.2"), T("192.0.2.10"), T("192.0.2.11"), T("192.0.2.50", mac: "00-00-5E-00-53-50")]);
        var c = RunComparer.Compare(old, failed, ct: Ct);

        Assert.DoesNotContain(c.Changes, x => x.Kind == ChangeKind.Removed);
        Assert.Empty(c.Configs);
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.NotComparable, Item: "ZZZQA-APP01" }
                                         && x.Note!.Contains("Zugriff verweigert (ZZZQA)"));
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.NotComparable } && x.Note!.Contains("HTTP 401"));
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.ActiveDirectory, Topic: "Privilegierte Gruppen", Kind: ChangeKind.NotComparable });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Config, Kind: ChangeKind.NotComparable });

        // Andersherum (früher nicht gelesen, jetzt gelesen) ebenfalls nichts „neu“ außer als „erstmals erfasst“.
        var back = RunComparer.Compare(failed with { Side = failed.Side with { Started = OldStart } }, old with { Side = old.Side with { Started = NewStart } }, ct: Ct);
        Assert.DoesNotContain(back.Changes, x => x.Kind is ChangeKind.Added or ChangeKind.Removed);
        Assert.Contains(back.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.FirstRead, Item: "ZZZQA-APP01" });
    }

    [Fact]
    public void MissingAreaAndForeignSchemaAreNotComparable()
    {
        var old = OldRun();
        // Neuer Lauf ganz ohne AD-, Firewall- und Switch-Abfrage: nicht abgefragt, nicht entfernt.
        var without = Run("b", NewStart, [Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var c = RunComparer.Compare(old, without, ct: Ct);
        Assert.DoesNotContain(c.Changes, x => x.Area != CompareArea.Devices && x.Kind != ChangeKind.NotComparable);
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.NotComparable, Note: "im neuen Lauf nicht abgefragt" });

        // Anderes Datenformat: nicht vergleichen. Gegenprobe: gleiches Format mit derselben Änderung wird verglichen.
        var outputs = ChangedRun().Outputs.Select(o => o.Collector == "activedirectory" ? Ad(Domain(["Administrator", "zzzqa-admin2"]), schema: 2) : o).ToList();
        var schema = RunComparer.Compare(old, ChangedRun() with { Outputs = outputs }, ct: Ct);
        Assert.DoesNotContain(schema.Changes, x => x is { Area: CompareArea.ActiveDirectory } && x.Kind != ChangeKind.NotComparable);
        Assert.Contains(schema.Changes, x => x is { Area: CompareArea.ActiveDirectory, Kind: ChangeKind.NotComparable } && x.Note!.Contains("Datenformat"));
        Assert.Contains(RunComparer.Compare(old, ChangedRun(), ct: Ct).Changes, x => x is { Area: CompareArea.ActiveDirectory, Kind: ChangeKind.Added });
    }

    [Fact]
    public void DeviceOutsideTheNewScopeIsNotRemoved()
    {
        var old = OldRun();
        var narrow = ChangedRun() with { Side = ChangedRun().Side with { Ranges = ["192.0.2.0/24"], Exclusions = ["192.0.2.11"] } };
        var c = RunComparer.Compare(old, narrow, ct: Ct);
        Assert.DoesNotContain(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed, Item: "ZZZQA-APP01" });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.NotComparable, Item: "ZZZQA-APP01", Note: "liegt außerhalb des Suchbereichs des neuen Laufs" });

        // Unbekannter Suchbereich (alter Laufordner ohne project.json): ebenfalls nicht „entfernt“.
        var unknown = ChangedRun() with { Side = ChangedRun().Side with { Ranges = null } };
        Assert.DoesNotContain(RunComparer.Compare(old, unknown, ct: Ct).Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed });
    }

    [Fact]
    public void DeviceIsRecognizedBySerialAfterAddressChange()
    {
        var old = Run("a", OldStart, [Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var moved = Run("b", NewStart, [Win("192.0.2.20", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001")], [T("192.0.2.20")]);
        var c = RunComparer.Compare(old, moved, ct: Ct);
        var change = Assert.Single(c.Changes);
        Assert.Equal(("Adresse", "192.0.2.10", "192.0.2.20", "wiedererkannt über Seriennummer"), (change.Field, change.Before, change.After, change.Note));

        // Gegenprobe: Platzhalter statt Seriennummer und ein anderer Name: zwei verschiedene Geräte (neu und nicht mehr gefunden).
        var oldNoSerial = Run("a", OldStart, [Win("192.0.2.10", "ZZZQA-DC01", "20348", "To Be Filled By O.E.M.")], [T("192.0.2.10")]);
        var newNoSerial = Run("b", NewStart, [Win("192.0.2.20", "ZZZQA-DC02", "20348", "To Be Filled By O.E.M.")], [T("192.0.2.20")]);
        var kinds = RunComparer.Compare(oldNoSerial, newNoSerial, ct: Ct).Changes.Select(x => x.Kind).Order().ToList();
        Assert.Equal([ChangeKind.Added, ChangeKind.Removed], kinds);
    }

    [Fact]
    public void DeviceIsRecognizedByMacAndBmcMergesWithItsServer()
    {
        // Ein Gerät ohne Namen wechselt die Adresse: wiedererkannt an der MAC.
        var old = Run("a", OldStart, [], [T("192.0.2.50", mac: "00-00-5E-00-53-50")]);
        var @new = Run("b", NewStart, [], [T("192.0.2.51", mac: "00:00:5e:00:53:50")]);
        // Ungelesen in beiden Läufen: keine Angaben zum Vergleichen, aber auch nicht „neu“ und „nicht mehr gefunden“.
        Assert.Empty(RunComparer.Compare(old, @new, ct: Ct).Changes);
        Assert.Equal("MAC-Adresse", Assert.Single(RunComparer.Match(DeviceFacts.Build(old.Targets, []), DeviceFacts.Build(@new.Targets, []))).By);
        // Gegenprobe: andere MAC, dann zwei verschiedene Geräte.
        var otherMac = Run("b", NewStart, [], [T("192.0.2.51", mac: "00-00-5E-00-53-51")]);
        Assert.Equal([ChangeKind.Added, ChangeKind.Removed], RunComparer.Compare(old, otherMac, ct: Ct).Changes.Select(x => x.Kind).Order().ToList());

        // Server über Windows und über sein BMC (gleiche Seriennummer): ein Gerät, die BIOS-Angabe beider Quellen zusammen.
        var bmc = new CollectorOutput
        {
            Collector = "redfish", Target = "192.0.2.110",
            Data = new JsonObject
            {
                ["redfish"] = new JsonObject
                {
                    ["systems"] = new JsonArray(new JsonObject { ["manufacturer"] = "Contoso", ["model"] = "QA Server", ["serialNumber"] = "ZZZQA-SN-0001", ["biosVersion"] = "2.1.0" }),
                    ["managers"] = new JsonArray(new JsonObject { ["firmwareVersion"] = "7.00" }),
                },
            },
        };
        var devices = DeviceFacts.Build([T("192.0.2.10"), T("192.0.2.110")], [Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001"), bmc]);
        var server = Assert.Single(devices);
        Assert.Equal("ZZZQA-DC01", server.DisplayName);
        Assert.Equal(["192.0.2.10", "192.0.2.110"], server.Addresses);
        Assert.Equal("7.00", Assert.Single(Assert.Single(server.Attributes["BMC-Firmware"]).Value));
        // Gegenprobe: ohne gemeinsame Seriennummer bleiben es zwei Geräte.
        var other = bmc.Data["redfish"]!["systems"]![0]!;
        other["serialNumber"] = "ZZZQA-SN-0099";
        Assert.Equal(2, DeviceFacts.Build([T("192.0.2.10"), T("192.0.2.110")], [Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001"), bmc]).Count);
    }

    // ---------- Befunde aus dem Review: nichts als „entfernt“, was nicht (vollständig) gelesen wurde ----------

    [Fact]
    public void ExcludedTargetIsNotComparable()
    {
        var old = OldRun();
        // Im Assistenten abgewählt: gefunden, aber bewusst nicht gelesen.
        var excluded = T("192.0.2.11", "zzzqa-app01.zzzqa.example.invalid");
        excluded.Excluded = true;
        var @new = ChangedRun() with { Targets = [.. ChangedRun().Targets, excluded] };
        var c = RunComparer.Compare(old, @new, ct: Ct);
        Assert.DoesNotContain(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.NotComparable, Item: "ZZZQA-APP01" }
                                         && x.Note!.Contains("abgewählt"));
        // Positivkontrolle: ohne die Abwahl (Gerät gar nicht mehr gefunden) ist es „nicht mehr gefunden“.
        Assert.Contains(RunComparer.Compare(old, ChangedRun(), ct: Ct).Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed, Item: "ZZZQA-APP01" });
    }

    private static CollectorOutput VCenter(CollectStatus status = CollectStatus.Ok, bool truncated = false, params string[] hosts) => new()
    {
        Collector = "vsphere", Target = "192.0.2.30", HostName = "zzzqa-vc", Status = status,
        Data = new JsonObject
        {
            ["vsphere"] = new JsonObject
            {
                ["about"] = new JsonObject { ["apiType"] = "VirtualCenter", ["version"] = "8.0.3", ["build"] = "24022515" },
                ["truncated"] = truncated ? true : null,
                ["hosts"] = new JsonArray(hosts.Select(h => (JsonNode)new JsonObject
                {
                    ["name"] = h + ".zzzqa.example.invalid", ["version"] = "8.0.3", ["build"] = "24022515",
                    ["vendor"] = "Contoso", ["model"] = "QA Host", ["serialNumber"] = "ZZZQA-SN-" + h.ToUpperInvariant(),
                }).ToArray()),
            },
        },
        Warnings = status == CollectStatus.Partial ? ["Hosts lesen: Zeitüberschreitung (ZZZQA)"] : [],
    };

    [Theory]
    [InlineData(CollectStatus.Partial, false)]
    [InlineData(CollectStatus.Ok, true)]
    public void HostMissingFromIncompleteListIsNotRemoved(CollectStatus status, bool truncated)
    {
        var old = Run("a", OldStart, [VCenter(hosts: ["esx1", "esx2"])], [T("192.0.2.30")]);
        var incomplete = Run("b", NewStart, [VCenter(status, truncated, "esx1")], [T("192.0.2.30")]);
        var c = RunComparer.Compare(old, incomplete, ct: Ct);
        Assert.DoesNotContain(c.Changes, x => x.Kind == ChangeKind.Removed);
        Assert.Contains(c.Changes, x => x is { Kind: ChangeKind.NotComparable, Item: "esx2.zzzqa.example.invalid" });

        // Positivkontrolle: vollständige Liste ohne esx2, dann ist er nicht mehr gefunden.
        var complete = Run("b", NewStart, [VCenter(hosts: "esx1")], [T("192.0.2.30")]);
        Assert.Contains(RunComparer.Compare(old, complete, ct: Ct).Changes, x => x is { Kind: ChangeKind.Removed, Item: "esx2.zzzqa.example.invalid" });
    }

    [Theory]
    [InlineData("Regeln lesen: Zeitüberschreitung (ZZZQA)")]
    [InlineData("Regeln: mehr als 2000 Einträge, nur die ersten übernommen (Hinweise gelten nur für diese)")]
    public void PartlyReadRulesAreNotComparable(string warning)
    {
        var old = OldRun();
        // Abschnitt abgebrochen oder Liste gekürzt: Die Regeln stehen nur zum Teil in den Rohdaten.
        var partial = Firewall(Rule(1, "lan-out"));
        partial.Status = CollectStatus.Partial;
        partial.Warnings.Add(warning);
        var c = RunComparer.Compare(old, ChangedRun() with { Outputs = [.. ChangedRun().Outputs.Where(o => o.Collector != "firewall"), partial] }, ct: Ct);
        Assert.DoesNotContain(c.Changes, x => x is { Area: CompareArea.Firewall } && x.Kind != ChangeKind.NotComparable);
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.NotComparable } && x.Note!.Contains(warning[..12], StringComparison.Ordinal));

        // Positivkontrolle: dieselbe Regelliste ohne Meldung wird verglichen (drei Regeln entfernt).
        var full = Firewall(Rule(1, "lan-out"));
        var ok = RunComparer.Compare(old, ChangedRun() with { Outputs = [.. ChangedRun().Outputs.Where(o => o.Collector != "firewall"), full] }, ct: Ct);
        Assert.Equal(3, ok.Changes.Count(x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.Removed }));
    }

    private static CollectorOutput Bmc(string target, string serial) => new()
    {
        Collector = "redfish", Target = target,
        Data = new JsonObject
        {
            ["redfish"] = new JsonObject
            {
                ["systems"] = new JsonArray(new JsonObject { ["manufacturer"] = "Contoso", ["model"] = "QA Server", ["serialNumber"] = serial, ["biosVersion"] = "2.1.0" }),
                ["managers"] = new JsonArray(new JsonObject { ["firmwareVersion"] = "7.00" }),
            },
        },
    };

    [Fact]
    public void TwoBmcsOfTheSameModelStayTwoDevices()
    {
        // Das Modell ist nur Anzeige: Gleiche Modelle dürfen weder zusammengeführt noch übereinander wiedererkannt werden.
        Assert.Equal(2, DeviceFacts.Build([T("192.0.2.110"), T("192.0.2.111")], [Bmc("192.0.2.110", "ZZZQA-SN-0110"), Bmc("192.0.2.111", "ZZZQA-SN-0111")]).Count);
        var old = Run("a", OldStart, [Bmc("192.0.2.110", "ZZZQA-SN-0110")], [T("192.0.2.110")]);
        var other = Run("b", NewStart, [Bmc("192.0.2.111", "ZZZQA-SN-0111")], [T("192.0.2.111")]);
        Assert.Equal([ChangeKind.Added, ChangeKind.Removed], RunComparer.Compare(old, other, ct: Ct).Changes.Select(x => x.Kind).Order().ToList());
        // Gegenprobe: dieselbe Seriennummer unter neuer Adresse ist dasselbe Gerät.
        var moved = Run("b", NewStart, [Bmc("192.0.2.111", "ZZZQA-SN-0110")], [T("192.0.2.111")]);
        Assert.DoesNotContain(RunComparer.Compare(old, moved, ct: Ct).Changes, x => x.Kind is ChangeKind.Added or ChangeKind.Removed);
    }

    private static CollectorOutput Snmp(string target, string name, string software) => new()
    {
        Collector = "snmp", Target = target, HostName = "zzzqa-sw1",
        Data = new JsonObject
        {
            ["snmp"] = new JsonObject
            {
                ["system"] = new JsonObject { ["name"] = name },
                ["profile"] = new JsonObject { ["model"] = "C9200L", ["firmware"] = software },
            },
        },
    };

    [Fact]
    public void SourceDroppingOutIsNoChange()
    {
        // Früher über CLI und SNMP gelesen, jetzt nur über SNMP (anderer Name, andere Rangstufe): keine Änderung an Name,
        // Adresse oder Software, denn verglichen wird nur, was dieselbe Quelle in beiden Läufen geliefert hat.
        var old = Run("a", OldStart, [Switch(Config), Snmp("192.0.2.2", "sw1-snmp", "17.9.4a")], [T("192.0.2.2")]);
        var snmpOnly = Run("b", NewStart, [Snmp("192.0.2.2", "sw1-snmp", "17.9.4a")], [T("192.0.2.2")]);
        var c = RunComparer.Compare(old, snmpOnly, ct: Ct);
        Assert.DoesNotContain(c.Changes, x => x.Area == CompareArea.Devices);

        // Positivkontrolle: Ändert SNMP selbst seine Angabe, wird das gemeldet.
        var updated = Run("b", NewStart, [Snmp("192.0.2.2", "sw1-snmp", "17.12.1")], [T("192.0.2.2")]);
        var change = Assert.Single(RunComparer.Compare(old, updated, ct: Ct).Changes, x => x.Area == CompareArea.Devices);
        Assert.Equal(("Software", "17.9.4a", "17.12.1"), (change.Field, change.Before, change.After));
    }

    [Fact]
    public void PlaceholderOrCopiedSerialsDoNotMergeDevices()
    {
        // Platzhalter: zwei Rechner mit „To Be Filled By O.E.M.“ bzw. lauter Nullen bleiben zwei Geräte.
        Assert.Equal(2, DeviceFacts.Build([], [Win("192.0.2.20", "ZZZQA-PC1", "1", "To Be Filled By O.E.M."), Win("192.0.2.21", "ZZZQA-PC2", "1", "To Be Filled By O.E.M.")]).Count);
        Assert.Equal(2, DeviceFacts.Build([], [Win("192.0.2.20", "ZZZQA-PC1", "1", "00000000"), Win("192.0.2.21", "ZZZQA-PC2", "1", "00000000")]).Count);
        // Kopierte VMs: echte, gleiche Seriennummer, aber verschiedene eigene Namen.
        Assert.Equal(2, DeviceFacts.Build([], [Win("192.0.2.20", "ZZZQA-VM1", "1", "ZZZQA-SN-VM"), Win("192.0.2.21", "ZZZQA-VM2", "1", "ZZZQA-SN-VM")]).Count);
        // Gegenprobe: gleiche Seriennummer und derselbe Name (zweite Adresse desselben Rechners) ist ein Gerät.
        Assert.Single(DeviceFacts.Build([], [Win("192.0.2.20", "ZZZQA-VM1", "1", "ZZZQA-SN-VM"), Win("192.0.2.21", "ZZZQA-VM1", "1", "ZZZQA-SN-VM")]));
    }

    [Fact]
    public void LoopbackTargetMergesWithItsOwnOutputOnly()
    {
        // 127.0.0.1 taugt nicht zum Wiedererkennen über Läufe, Suchziel und eigene Abfrage sind aber dasselbe Gerät.
        var one = Assert.Single(DeviceFacts.Build([T("127.0.0.1")], [Win("127.0.0.1", "ZZZQA-LOKAL", "1", "ZZZQA-SN-LOKAL")]));
        Assert.Empty(one.Addresses);
        Assert.True(one.Read);
        // Gegenprobe: Die Abfrage eines anderen Ziels bleibt ein eigenes Gerät.
        Assert.Equal(2, DeviceFacts.Build([T("127.0.0.1")], [Win("192.0.2.20", "ZZZQA-PC1", "1", "ZZZQA-SN-PC1")]).Count);
        // Über Läufe: wiedererkannt am Namen, nicht an 127.0.0.1 (anderer Rechner unter Loopback ist kein „geändert“).
        var old = Run("a", OldStart, [Win("127.0.0.1", "ZZZQA-LOKAL", "1", "")], [T("127.0.0.1")]);
        Assert.Empty(RunComparer.Compare(old, Run("b", NewStart, [Win("127.0.0.1", "ZZZQA-LOKAL", "1", "")], [T("127.0.0.1")]), ct: Ct).Changes);
        var other = RunComparer.Compare(old, Run("b", NewStart, [Win("127.0.0.1", "ZZZQA-ANDERER", "1", "")], [T("127.0.0.1")]), ct: Ct).Changes;
        Assert.Equal([ChangeKind.NotComparable, ChangeKind.FirstRead], other.Select(x => x.Kind).Order().ToList());
        Assert.Contains("lokalen Adresse", other.Single(x => x.Kind == ChangeKind.NotComparable).Note);
    }

    [Fact]
    public void ReusedDhcpAddressIsNotTheSameDevice()
    {
        // Neuer Rechner unter der alten Adresse (DHCP): andere Seriennummer, also nicht über die Adresse zuordnen.
        var old = Run("a", OldStart, [Win("192.0.2.20", "ZZZQA-PC1", "1", "ZZZQA-SN-PC1")], [T("192.0.2.20")]);
        var other = Run("b", NewStart, [Win("192.0.2.20", "ZZZQA-PC2", "1", "ZZZQA-SN-PC2")], [T("192.0.2.20")]);
        Assert.Equal([ChangeKind.Added, ChangeKind.Removed], RunComparer.Compare(old, other, ct: Ct).Changes.Select(x => x.Kind).Order().ToList());
        // Gegenprobe: gleiche Seriennummer, nur umbenannt: ein Gerät mit geändertem Namen.
        var renamed = Run("b", NewStart, [Win("192.0.2.20", "ZZZQA-PC2", "1", "ZZZQA-SN-PC1")], [T("192.0.2.20")]);
        var change = Assert.Single(RunComparer.Compare(old, renamed, ct: Ct).Changes);
        Assert.Equal(("Name", "ZZZQA-PC1", "ZZZQA-PC2"), (change.Field, change.Before, change.After));
    }

    [Fact]
    public void TooManyMovesAreNamedNotHidden()
    {
        // Mehr Verschiebungen als der Zeilenvergleich auflöst: ausdrücklich „Reihenfolge nicht verglichen“ statt still nichts.
        var rules = Enumerable.Range(1, 1500).Select(i => Rule(i, $"r{i}")).ToArray();
        var old = Run("a", OldStart, [Firewall(rules)], [T("192.0.2.1")]);
        var reversed = Run("b", NewStart, [Firewall([.. Enumerable.Range(1, 1500).Reverse().Select(i => Rule(i, $"r{i}"))])], [T("192.0.2.1")]);
        var c = RunComparer.Compare(old, reversed, ct: Ct);
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Firewall, Kind: ChangeKind.NotComparable, Item: "Reihenfolge" });
        Assert.DoesNotContain(c.Changes, x => x.Kind == ChangeKind.Moved);
        // Gegenprobe: eine einzelne Verschiebung in derselben Liste wird als solche erkannt.
        var one = Enumerable.Range(1, 1500).Select(i => Rule(i, $"r{i}")).ToList();
        (one[0], one[1]) = (one[1], one[0]);
        var single = RunComparer.Compare(old, Run("b", NewStart, [Firewall([.. one])], [T("192.0.2.1")]), ct: Ct);
        Assert.Single(single.Changes, x => x.Kind == ChangeKind.Moved);
        Assert.DoesNotContain(single.Changes, x => x.Kind == ChangeKind.NotComparable);
    }

    // ---------- Zeilenvergleich ----------

    [Fact]
    public void ScriptIsMinimalAgainstLcs()
    {
        // Zufallsfolgen mit festem Startwert über kleinem Alphabet (viele Wiederholungen): Länge der Folge = n + m − 2·LCS.
        var rnd = new Random(20260302);
        for (var round = 0; round < 300; round++)
        {
            var a = Enumerable.Range(0, rnd.Next(0, 25)).Select(_ => ((char)('a' + rnd.Next(4))).ToString()).ToArray();
            var b = Enumerable.Range(0, rnd.Next(0, 25)).Select(_ => ((char)('a' + rnd.Next(4))).ToString()).ToArray();
            var edits = ConfigDiff.Script(a, b, ct: Ct)!;
            Assert.Equal(a.Length + b.Length - 2 * Lcs(a, b), edits.Count);
            Assert.Equal(b, Apply(a, b, edits));
        }
    }

    private static int Lcs(string[] a, string[] b)
    {
        var dp = new int[a.Length + 1, b.Length + 1];
        for (var i = 1; i <= a.Length; i++)
            for (var j = 1; j <= b.Length; j++)
                dp[i, j] = a[i - 1] == b[j - 1] ? dp[i - 1, j - 1] + 1 : Math.Max(dp[i - 1, j], dp[i, j - 1]);
        return dp[a.Length, b.Length];
    }

    [Fact]
    public void ScriptLimitIsExact()
    {
        // Genau 10 Unterschiede (5 Zeilen ersetzt): Grenze 10 reicht, 9 nicht.
        var a = Enumerable.Range(0, 20).Select(i => "z" + i).ToArray();
        var b = a.Select((l, i) => i % 4 == 0 ? l + "-neu" : l).ToArray();
        Assert.Equal(10, ConfigDiff.Script(a, b, maxEdits: 10, ct: Ct)!.Count);
        Assert.Null(ConfigDiff.Script(a, b, maxEdits: 9, ct: Ct));
    }

    [Fact]
    public void UnorderedCountsDuplicates()
    {
        // Als Mengen mit Anzahl: aus „x x y“ wird „x y y“ durch ein entferntes x und ein neues y.
        string[] a = ["x", "x", "y"], b = ["x", "y", "y"];
        var edits = ConfigDiff.Unordered(a, b);
        Assert.Equal([new ConfigDiff.Edit(true, 1), new ConfigDiff.Edit(false, 2)], edits);
        // Gegenprobe: gleiche Mengen in anderer Reihenfolge ergeben keine Änderung.
        Assert.Empty(ConfigDiff.Unordered(["y", "x", "x"], ["x", "y", "x"]));
    }

    [Fact]
    public void UnorderedFallbackIsMarkedInReport()
    {
        // Mehr Unterschiede als MaxEdits: Rückfall ohne Reihenfolge, im Bericht ausdrücklich vermerkt.
        var before = string.Join("\n", Enumerable.Range(0, 1500).Select(i => $"vlan {i}"));
        var after = string.Join("\n", Enumerable.Range(0, 1500).Select(i => $"vlan {i + 5000}"));
        var change = ConfigDiff.Compare("sw", before, after, ct: Ct)!;
        Assert.True(change.Unordered);
        Assert.Equal(3000, change.Total);
        // Gekürzt: beide Seiten sichtbar, nicht nur Entfernungen.
        Assert.Equal(ConfigDiff.MaxLines / 2, change.Lines.Count(l => l.Removed));
        Assert.Equal(ConfigDiff.MaxLines / 2, change.Lines.Count(l => !l.Removed));
        var c = new RunComparison { Old = OldRun().Side, New = ChangedRun().Side };
        c.Configs.Add(change);
        c.AreasRead.Add(CompareArea.Config);
        Assert.Contains("nicht an welcher Stelle", System.Net.WebUtility.HtmlDecode(HtmlRenderer.Render(ComparisonReport.Build(c))));
        // Gegenprobe: wenige Unterschiede, dann mit Reihenfolge und ohne Vermerk.
        Assert.False(ConfigDiff.Compare("sw", Config, Config.Replace("vlan 10", "vlan 20"), ct: Ct)!.Unordered);
    }

    [Fact]
    public void SelfCompareWithIndependentlyBuiltAndReorderedData()
    {
        // Zwei unabhängig gebaute Läufe mit gleichem Inhalt: Ziele und Abfragen in anderer Reihenfolge, andere Trefferzähler und
        // Zeitstempel der Konfiguration, MAC in anderer Schreibweise. Ergebnis: keine Änderung.
        var a = OldRun();
        var reordered = a.Outputs.Reverse().Select(o => o.Collector switch
        {
            "firewall" => Firewall(Rule(1, "lan-out", hits: 5), Rule(2, "dmz-web", hits: 6), Rule(3, "alt-vpn", hits: 7), Rule(5, "deny-all", "deny", hits: 8)),
            "netcli" => Switch(Config.Replace("09:00:00 UTC Mon Mar 2", "23:59:59 UTC Sun Mar 8")),
            _ => o,
        }).ToList();
        var targets = a.Targets.Reverse().Select(t => t.Address == "192.0.2.50" ? T("192.0.2.50", mac: "00:00:5e:00:53:50") : t).ToList();
        var b = Run("b", NewStart, reordered, targets);
        Assert.Equal("", Dump(RunComparer.Compare(a, b, ct: Ct)));
        // Gegenprobe: eine geänderte Regel in denselben umsortierten Daten wird gefunden.
        var changedRule = reordered.Select(o => o.Collector == "firewall" ? Firewall(Rule(1, "lan-out"), Rule(2, "dmz-web", "deny"), Rule(3, "alt-vpn"), Rule(5, "deny-all", "deny")) : o).ToList();
        Assert.Equal(1, RunComparer.Compare(a, Run("b", NewStart, changedRule, targets), ct: Ct).ChangeCount);
    }


    [Theory]
    [InlineData("a b c d", "a b c d")]
    [InlineData("a b c d", "a x c d")]
    [InlineData("", "a b")]
    [InlineData("a b", "")]
    [InlineData("a b c a b b a", "c b a b a c")]
    [InlineData("x y z", "z y x")]
    [InlineData("a a a b", "b a a a")]
    public void ScriptTurnsOldIntoNew(string before, string after)
    {
        var a = before.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var b = after.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var edits = ConfigDiff.Script(a, b, ct: Ct)!;
        Assert.Equal(b, Apply(a, b, edits));
        // Kürzeste Folge: höchstens so viele Änderungen wie bei „alles weg, alles neu“, und genau 0 bei Gleichheit.
        Assert.True(edits.Count <= a.Length + b.Length);
        if (before == after) Assert.Empty(edits);
    }

    /// <summary>Wendet die Änderungen an: alte Zeilen ohne Entfernung und die eingefügten neuen Zeilen, nach Position im neuen Text.</summary>
    private static List<string> Apply(string[] a, string[] b, List<ConfigDiff.Edit> edits)
    {
        var removed = edits.Where(e => e.Removed).Select(e => e.Index).ToHashSet();
        var inserted = edits.Where(e => !e.Removed).Select(e => e.Index).ToHashSet();
        var kept = a.Where((_, i) => !removed.Contains(i)).ToList();
        var result = new List<string>();
        var k = 0;
        for (var j = 0; j < b.Length; j++)
            result.Add(inserted.Contains(j) ? b[j] : kept[k++]);
        Assert.Equal(kept.Count, k);
        return result;
    }

    [Fact]
    public void ScriptGivesUpAboveTheLimitAndFallbackStillFindsAllLines()
    {
        var a = Enumerable.Range(0, 50).Select(i => "alt" + i).ToArray();
        var b = Enumerable.Range(0, 50).Select(i => "neu" + i).ToArray();
        Assert.Null(ConfigDiff.Script(a, b, maxEdits: 10, ct: Ct));
        Assert.NotNull(ConfigDiff.Script(a, b, maxEdits: 100, ct: Ct));
        var unordered = ConfigDiff.Unordered(a, b);
        Assert.Equal(100, unordered.Count);
    }

    [Fact]
    public void VolatileConfigLinesAreIgnored()
    {
        Assert.Null(ConfigDiff.Compare("sw", Config, Config.Replace("09:00:00 UTC Mon Mar 2", "10:00:00 UTC Tue Mar 3").Replace("hostname ZZZQA-SW1", "hostname ZZZQA-SW1  "), ct: Ct));
        // Gegenprobe: eine echte Zeile mehr wird gefunden.
        var change = ConfigDiff.Compare("sw", Config, Config.Replace("end\n", "ip ssh version 2\nend\n"), ct: Ct);
        Assert.Equal([new DiffLine(false, 8, "ip ssh version 2")], change!.Lines);
    }

    [Fact]
    public void LongDiffIsCutButCounted()
    {
        var before = string.Join("\n", Enumerable.Range(0, 400).Select(i => $"vlan {i}"));
        var after = string.Join("\n", Enumerable.Range(0, 400).Select(i => $"vlan {i + 1000}"));
        var change = ConfigDiff.Compare("sw", before, after, ct: Ct)!;
        Assert.Equal(ConfigDiff.MaxLines, change.Lines.Count);
        Assert.Equal(800, change.Total);
    }


    // ---------- Zweites Review: Suche, Abwahl und „neu“ ----------

    [Fact]
    public void NewDeviceThatTheEarlierRunDidNotSearchIsNotNew()
    {
        // Früher nur 192.0.2.0/25 durchsucht; das neue Gerät liegt in der oberen Hälfte: erstmals erfasst, nicht „neu“.
        var narrowOld = OldRun() with { Side = OldRun().Side with { Ranges = ["192.0.2.0/25"] } };
        var @new = ChangedRun() with { Targets = [.. ChangedRun().Targets, T("192.0.2.200", "zzzqa-oben")] };
        var c = RunComparer.Compare(narrowOld, @new, ct: Ct);
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.FirstRead, Item: "zzzqa-oben" }
                                         && x.Note!.Contains("außerhalb des Suchbereichs des früheren Laufs"));
        // Positivkontrolle: im früheren Bereich ist ein unbekanntes Gerät „neu“.
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Added, Item: "zzzqa-neu" });

        // Früher keine vollständige Suche (Ranges null) oder keine Geräteliste: ebenfalls nicht „neu“.
        var unsearched = OldRun() with { Side = OldRun().Side with { Ranges = null } };
        Assert.DoesNotContain(RunComparer.Compare(unsearched, @new, ct: Ct).Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Added });
        Assert.DoesNotContain(RunComparer.Compare(OldRun() with { TargetsKnown = false }, @new, ct: Ct).Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Added });
    }

    [Fact]
    public void AddressIsOnlyComparedBetweenIpAddresses()
    {
        // Derselbe Server einmal per Name, einmal per IP eingegeben: keine Adressänderung.
        var byName = Run("a", OldStart, [Win("srv01.zzzqa.example.invalid", "ZZZQA-SRV01", "1", "ZZZQA-SN-SRV01")], [T("srv01.zzzqa.example.invalid")]);
        var byIp = Run("b", NewStart, [Win("192.0.2.10", "ZZZQA-SRV01", "1", "ZZZQA-SN-SRV01")], [T("192.0.2.10")]);
        Assert.DoesNotContain(RunComparer.Compare(byName, byIp, ct: Ct).Changes, x => x.Field == "Adresse");
        // Gegenprobe: zwischen zwei IP-Adressen schon.
        var otherIp = Run("b", NewStart, [Win("192.0.2.11", "ZZZQA-SRV01", "1", "ZZZQA-SN-SRV01")], [T("192.0.2.11")]);
        Assert.Contains(RunComparer.Compare(Run("a", OldStart, byIp.Outputs, byIp.Targets), otherIp, ct: Ct).Changes, x => x.Field == "Adresse");
    }

    [Fact]
    public void DhcpHintOnlyForMatchesByAddress()
    {
        static string Text(RunComparison c) => System.Net.WebUtility.HtmlDecode(HtmlRenderer.Render(ComparisonReport.Build(c)));
        // Über die MAC wiedererkannt (Adresse geändert): kein Hinweis auf unsichere Zuordnung.
        var old = Run("a", OldStart, [Win("192.0.2.20", "ZZZQA-PC1", "1", "")], [T("192.0.2.20", mac: "00-00-5E-00-53-20")]);
        var moved = Run("b", NewStart, [Win("192.0.2.21", "ZZZQA-PC1", "1", "")], [T("192.0.2.21", mac: "00-00-5E-00-53-20")]);
        var byMac = RunComparer.Compare(old, moved, ct: Ct);
        Assert.Contains(byMac.Changes, x => x.Note == "wiedererkannt über MAC-Adresse");
        Assert.DoesNotContain("DHCP", Text(byMac));
        // Gegenprobe: nur über die Adresse zugeordnet (anderer Name, keine Seriennummer, keine MAC): mit Hinweis.
        var renamed = Run("b", NewStart, [Win("192.0.2.20", "ZZZQA-PC9", "2", "")], [T("192.0.2.20")]);
        var byAddress = RunComparer.Compare(Run("a", OldStart, old.Outputs, [T("192.0.2.20")]), renamed, ct: Ct);
        Assert.Contains(byAddress.Changes, x => x.Note == "wiedererkannt über Adresse");
        Assert.Contains("DHCP", Text(byAddress));
    }

    [Fact]
    public void ActivityCountsInDirectoryAreNoChange()
    {
        // Gleiche Konten, nur jemand ist inzwischen inaktiv bzw. hat sich erstmals angemeldet: keine Änderung.
        var before = Domain(["Administrator"]);
        var after = Domain(["Administrator"]);
        after["users"]!["inactive"] = new JsonArray(new JsonObject { ["name"] = "zzzqa-alt" });
        after["users"]!["neverLoggedOn"] = 1;
        var old = Run("a", OldStart, [Ad(before)], [T("192.0.2.10")]);
        Assert.DoesNotContain(RunComparer.Compare(old, Run("b", NewStart, [Ad(after)], [T("192.0.2.10")]), ct: Ct).Changes, x => x.Area == CompareArea.ActiveDirectory);
        // Gegenprobe: mehr Konten insgesamt ist eine Änderung.
        Assert.Contains(RunComparer.Compare(old, Run("b", NewStart, [Ad(Domain(["Administrator"], total: 41))], [T("192.0.2.10")]), ct: Ct).Changes,
            x => x is { Area: CompareArea.ActiveDirectory, Field: "gesamt", Before: "40", After: "41" });
    }

    [Fact]
    public void UnreadableRawFileIsNoDevice()
    {
        // Das „Ziel“ einer unlesbaren Rohdatei ist nur ihr Ordnername: kein zusätzliches Gerät.
        var broken = new CollectorOutput { Collector = "windows", Target = "srv01_192.0.2.10", Status = CollectStatus.Failed, Errors = [RunStore.UnreadableRaw + " (srv01_192.0.2.10\\windows.json): kaputt"] };
        Assert.Single(DeviceFacts.Build([T("192.0.2.10")], [broken]));
        // Gegenprobe: eine gewöhnlich gescheiterte Abfrage eines anderen Ziels ist ein eigenes (ungelesenes) Gerät.
        var failed = new CollectorOutput { Collector = "windows", Target = "192.0.2.11", Status = CollectStatus.Failed, Errors = ["Zugriff verweigert (ZZZQA)"] };
        Assert.Equal(2, DeviceFacts.Build([T("192.0.2.10")], [failed]).Count);
    }

    [Fact]
    public void RunFolderWithoutCompleteSearchRemovesNothing()
    {
        // Laufordner ohne suche.json (Suche abgebrochen oder ausgeschaltet): nichts ist „nicht mehr gefunden“.
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun(), search: false);
        var c = CompareWriter.Write(oldDir, newDir, ct: Ct).Comparison;
        Assert.DoesNotContain(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed });
        Assert.Contains(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.NotComparable, Item: "ZZZQA-APP01" }
                                         && x.Note!.Contains("keine vollständige Gerätesuche"));
        // Positivkontrolle: mit Vermerk der vollständigen Suche ist APP01 nicht mehr gefunden.
        var searched = WriteRun("2026-03-10_090000", NewStart.AddDays(1), ChangedRun());
        Assert.Contains(CompareWriter.Write(oldDir, searched, ct: Ct).Comparison.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed, Item: "ZZZQA-APP01" });
    }

    [Fact]
    public void DeselectedAndUnreadableTargetListsRemoveNothing()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        // Abgewählt (abgewaehlt.json wie von RunSession geschrieben): nicht vergleichbar statt entfernt.
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        File.WriteAllText(Path.Combine(newDir, DeselectedTargets.FileName), "[\"192.0.2.11\"]");
        var c = CompareWriter.Write(oldDir, newDir, ct: Ct).Comparison;
        Assert.DoesNotContain(c.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed });
        Assert.Contains(c.Changes, x => x is { Kind: ChangeKind.NotComparable, Item: "ZZZQA-APP01" } && x.Note!.Contains("abgewählt"));
        // Unlesbare targets.json: ebenfalls nichts entfernt.
        var brokenDir = WriteRun("2026-03-10_090000", NewStart.AddDays(1), ChangedRun());
        File.WriteAllText(Path.Combine(brokenDir, "targets.json"), "{ kaputt");
        Assert.DoesNotContain(CompareWriter.Write(oldDir, brokenDir, ct: Ct).Comparison.Changes, x => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed });
        // Positivkontrolle: dieselben Läufe ohne Abwahl und mit lesbarer Liste melden APP01 als nicht mehr gefunden.
        var plainDir = WriteRun("2026-03-11_090000", NewStart.AddDays(2), ChangedRun());
        Assert.Contains(CompareWriter.Write(oldDir, plainDir, ct: Ct).Comparison.Changes, x => x is { Kind: ChangeKind.Removed, Item: "ZZZQA-APP01" });
    }

    // ---------- Laufordner, Bericht und Hinweis im Hauptdokument ----------

    /// <param name="search">Vermerk einer vollständigen Suche schreiben (wie RunSession nach einer zu Ende gelaufenen Suche).</param>
    private string WriteRun(string folder, DateTimeOffset start, RunData data, string customer = "ZZZQA Kunde", bool search = true)
    {
        var dir = Path.Combine(_dir, RunStore.SafeName(customer), folder);
        Directory.CreateDirectory(dir);
        using (var store = RunStore.Open(dir))
        {
            foreach (var o in data.Outputs) store.WriteRaw(o);
            store.WriteJson("run.json", new RunInfo(customer, start));
            store.WriteJson("targets.json", data.Targets);
            store.WriteJson("project.json", new ProjectDefinition { Customer = customer, Ranges = [.. data.Side.Ranges ?? []] });
            if (search && data.Side.Ranges is { } ranges)
                store.WriteJson(SearchRecord.FileName, new SearchRecord(ranges, data.Side.Exclusions ?? [], start));
        }
        ReportWriter.WriteAll(dir, customer, start);
        return dir;
    }

    /// <summary>HTML-Datei als Text (der Renderer kodiert Umlaute als Entitäten).</summary>
    private static string Html(string path) => System.Net.WebUtility.HtmlDecode(File.ReadAllText(path));

    [Fact]
    public void WriterDoesNotWriteTheIndexThroughAHardLink()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var outside = Path.Combine(_dir, "fremd.json");
        File.WriteAllText(outside, "ZZZ QA außerhalb");
        TestJunction.HardLink(Path.Combine(newDir, CompareWriter.IndexFile), outside);

        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);

        Assert.Equal("ZZZ QA außerhalb", File.ReadAllText(outside));
        // Positivkontrolle: Der Index im Laufordner ist geschrieben und nennt den Bericht.
        Assert.Single(CompareWriter.ReadIndex(newDir));

        // Ebenso der Änderungsbericht selbst (HTML; Word geht über denselben Weg wie das Hauptdokument).
        var htmlOutside = Path.Combine(_dir, "fremd.html");
        File.WriteAllText(htmlOutside, "ZZZ QA außerhalb");
        File.Delete(files.Html);
        TestJunction.HardLink(files.Html, htmlOutside);
        CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.Equal("ZZZ QA außerhalb", File.ReadAllText(htmlOutside));
        Assert.Contains("zzzqa-admin2 in Domain Admins", Html(files.Html));
    }

    [Fact]
    public void WriterCreatesReportAndHintInMainDocument()
    {
        // Ordnernamen absichtlich umgekehrt zur Startzeit: Die Auswahl richtet sich nach run.json, nicht nach dem Namen.
        var oldDir = WriteRun("b-frueher", OldStart, OldRun());
        var newDir = WriteRun("a-neuer", NewStart, ChangedRun());

        var earlier = CompareWriter.EarlierRuns(newDir);
        Assert.Equal(oldDir, Assert.Single(earlier).Directory);
        Assert.Empty(CompareWriter.EarlierRuns(oldDir));

        var main = ReportWriter.MainFiles(newDir, "ZZZQA Kunde", NewStart);
        Assert.DoesNotContain("Änderungen gegenüber früheren Läufen", Html(main.Html));

        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.Null(files.MainNote);
        Assert.True(File.Exists(files.Word));
        Assert.StartsWith(newDir, files.Word);
        var html = Html(files.Html);
        Assert.Contains("zzzqa-admin2 in Domain Admins", html);
        Assert.Contains("switchport access vlan 20", html);
        Assert.Contains("Änderungen gegenüber früheren Läufen", Html(main.Html));
        Assert.Contains(Path.GetFileName(files.Word), Html(main.Html));
        Assert.Single(CompareWriter.ReadIndex(newDir));

        // Zweiter Vergleich mit demselben Lauf ersetzt den Eintrag, statt ihn zu verdoppeln.
        CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.Single(CompareWriter.ReadIndex(newDir));
    }

    [Fact]
    public void EditedMainDocumentIsNotOverwritten()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var main = ReportWriter.MainFiles(newDir, "ZZZQA Kunde", NewStart);
        // In Word bearbeitet: Word-Datei deutlich jünger als die HTML-Datei.
        File.SetLastWriteTimeUtc(main.Word, File.GetLastWriteTimeUtc(main.Html) + TimeSpan.FromMinutes(10));
        var edited = File.ReadAllBytes(main.Word);

        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.NotNull(files.MainNote);
        Assert.Equal(edited, File.ReadAllBytes(main.Word));
        Assert.DoesNotContain("Änderungen gegenüber früheren Läufen", Html(main.Html));

        // Gegenprobe: nicht bearbeitet, dann wird das Hauptdokument mit dem Hinweis neu geschrieben.
        File.SetLastWriteTimeUtc(main.Word, File.GetLastWriteTimeUtc(main.Html));
        Assert.Null(CompareWriter.Write(oldDir, newDir, ct: Ct).MainNote);
        Assert.Contains("Änderungen gegenüber früheren Läufen", Html(main.Html));
    }

    [Fact]
    public void WriterRejectsWrongPairs()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var foreign = WriteRun("2026-03-10_090000", NewStart.AddDays(1), ChangedRun(), customer: "ZZZQA Anderer");

        Assert.Throws<ArgumentException>(() => CompareWriter.Write(newDir, oldDir, ct: Ct));
        Assert.Throws<ArgumentException>(() => CompareWriter.Write(newDir, newDir, ct: Ct));
        Assert.Throws<ArgumentException>(() => CompareWriter.Write(oldDir, foreign, ct: Ct));
        Assert.Empty(CompareWriter.ReadIndex(newDir));
        // Gegenprobe: das richtige Paar geht.
        Assert.NotNull(CompareWriter.Write(oldDir, newDir, ct: Ct));
    }

    [Fact]
    public void ReportDistinguishesNoChangesFromNotRead()
    {
        static string Text(RunComparison c) => System.Net.WebUtility.HtmlDecode(HtmlRenderer.Render(ComparisonReport.Build(c)));
        // Gelesen, aber gleich: „Keine Änderungen.“; in keinem Lauf gelesen: das wird gesagt, nicht „keine Änderungen“.
        var same = Text(RunComparer.Compare(OldRun(), OldRun() with { Side = OldRun().Side with { Started = NewStart } }, ct: Ct));
        Assert.Contains("Keine Änderungen.", same);
        Assert.DoesNotContain("wurde Active Directory gelesen", same);
        var devicesOnly = Run("a", OldStart, [Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var none = Text(RunComparer.Compare(devicesOnly, devicesOnly with { Side = devicesOnly.Side with { Started = NewStart } }, ct: Ct));
        Assert.Contains("In keinem der beiden Läufe wurde Active Directory gelesen.", none);
        Assert.Contains("In keinem der beiden Läufe wurden Firewall-Regeln gelesen.", none);
        Assert.Contains("In keinem der beiden Läufe wurde eine Konfiguration von Switches oder Routern gelesen.", none);
    }

    [Fact]
    public void OpenMainDocumentKeepsReportAndSaysWhy()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var main = ReportWriter.MainFiles(newDir, "ZZZQA Kunde", NewStart);
        CompareFiles files;
        // Word hält ein geöffnetes Dokument gegen Schreiben gesperrt.
        using (new FileStream(main.Word, FileMode.Open, FileAccess.Read, FileShare.Read))
            files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.Contains("geöffnet", files.MainNote);
        Assert.Empty(Directory.GetFiles(newDir, "*.tmp"));
        Assert.Contains("zzzqa-admin2 in Domain Admins", Html(files.Html));
        Assert.Single(CompareWriter.ReadIndex(newDir));
        // Gegenprobe: geschlossen, dann wird es neu geschrieben.
        Assert.Null(CompareWriter.Write(oldDir, newDir, ct: Ct).MainNote);
        Assert.Contains("Änderungen gegenüber früheren Läufen", Html(main.Html));
    }

    [Fact]
    public void AbortedRunsAndDeletedReportsAreNotOffered()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        // Abgebrochener Lauf: nur run.json, weder Rohdaten noch Dokument.
        var aborted = Path.Combine(Path.GetDirectoryName(newDir)!, "2026-03-05_090000");
        Directory.CreateDirectory(aborted);
        File.WriteAllText(Path.Combine(aborted, "run.json"), System.Text.Json.JsonSerializer.Serialize(new RunInfo("ZZZQA Kunde", OldStart.AddDays(3)), RunStore.Json));
        Assert.Equal([oldDir], CompareWriter.EarlierRuns(newDir).Select(r => r.Directory));
        // Gegenprobe: mit Rohdaten wird er angeboten (der jüngere zuerst).
        Directory.CreateDirectory(Path.Combine(aborted, "raw"));
        File.WriteAllText(Path.Combine(aborted, "raw", "x.json"), "{}");
        Assert.Equal([aborted, oldDir], CompareWriter.EarlierRuns(newDir).Select(r => r.Directory));

        // Gelöschter Bericht: kein Verweis mehr darauf im Hauptdokument.
        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.Single(CompareWriter.ReadIndex(newDir));
        File.Delete(files.Html);
        Assert.Empty(CompareWriter.ReadIndex(newDir));
    }

    // ---------- Redaktion ----------

    [Fact]
    public void HiddenDevicesAreLeftOutOnBothSidesByTheRedactionOfTheNewerRun()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        // Positivkontrolle ohne Redaktion: DC01 geändert, APP01 nicht mehr gefunden.
        var plain = CompareWriter.Write(oldDir, newDir, ct: Ct).Comparison;
        Assert.Contains(plain.Changes, x => x is { Area: CompareArea.Devices, Item: "ZZZQA-DC01" });
        Assert.Contains(plain.Changes, x => x is { Kind: ChangeKind.Removed, Item: "ZZZQA-APP01" });

        // DC01 ausgeblendet (gibt es in beiden Läufen), APP01 ausgeblendet (gibt es nur im älteren): beide fehlen im Bericht.
        var redaction = new CustomerRedaction
        {
            Customer = "ZZZQA Kunde",
            HiddenDevices =
            [
                new HiddenDevice { Label = "ZZZQA-DC01", Serials = ["ZZZQA-SN-0001"] },
                new HiddenDevice { Label = "ZZZQA-APP01", Serials = ["ZZZQA-SN-0002"] },
            ],
        };
        ReportWriter.WriteAll(newDir, "ZZZQA Kunde", NewStart, redaction: new RedactionInput(redaction));
        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.DoesNotContain(files.Comparison.Changes, x => x.Item.Contains("DC01", StringComparison.OrdinalIgnoreCase)
                                                          || x.Item.Contains("APP01", StringComparison.OrdinalIgnoreCase));
        var html = Html(files.Html);
        Assert.DoesNotContain("ZZZQA-APP01", html, StringComparison.OrdinalIgnoreCase);
        // Die Umgebungs-Abfrage über den ausgeblendeten DC (AD) und andere Geräte bleiben.
        Assert.Contains(files.Comparison.Changes, x => x.Area == CompareArea.ActiveDirectory);
        Assert.Contains(files.Comparison.Changes, x => x.Area == CompareArea.Firewall);

        // Eine unlesbare Kopie im Laufordner: lieber kein Bericht als einer mit Ausgeblendetem.
        File.WriteAllText(Path.Combine(newDir, CustomerRedaction.FileName), "{ kaputt");
        var ex = Assert.Throws<IOException>(() => CompareWriter.Write(oldDir, newDir, ct: Ct));
        Assert.Contains("Redaktion", ex.Message, StringComparison.Ordinal);
        // Die Redaktion des älteren Laufs zählt nicht: Ohne Kopie im neueren ist der Bericht ungefiltert.
        File.Delete(Path.Combine(newDir, CustomerRedaction.FileName));
        ReportWriter.WriteAll(oldDir, "ZZZQA Kunde", OldStart, redaction: new RedactionInput(redaction));
        Assert.Contains(CompareWriter.Write(oldDir, newDir, ct: Ct).Comparison.Changes, x => x is { Kind: ChangeKind.Removed, Item: "ZZZQA-APP01" });
    }

    // ---------- Ausgeblendete Kapitel ----------

    private const string OmittedHint = "Abweichend davon laut Redaktion ausgeblendet und deshalb nicht verglichen: ";

    private const string ComparedAll = "Verglichen werden die Geräte mit ihren Versionen (Betriebssystem, Build, BIOS, Firmware, Software), Active Directory "
        + "(privilegierte Gruppen, Gruppenrichtlinien, Organisationseinheiten, Vertrauensstellungen, Kennwortrichtlinie, Konten), "
        + "die Regeln der Firewalls und die Konfigurationen der Switches und Router.";

    private static string WordText(string docx)
    {
        using var word = WordprocessingDocument.Open(docx, false);
        return string.Join("\n", word.MainDocumentPart!.Document!.Body!.Descendants<DocumentFormat.OpenXml.Wordprocessing.Paragraph>().Select(p => p.InnerText));
    }

    /// <summary>Redaktions-Kopie im neueren Laufordner (wie nach dem Speichern der Redaktion), mit diesen Kapiteln.</summary>
    private static void HideChapters(string newDir, params ChapterRedaction[] chapters)
    {
        var r = new CustomerRedaction { Customer = "ZZZQA Kunde" };
        r.Chapters.AddRange(chapters);
        ReportWriter.WriteAll(newDir, "ZZZQA Kunde", NewStart, redaction: new RedactionInput(r));
    }

    private static int Real(IEnumerable<Change> changes) => changes.Count(c => c.Kind is not (ChangeKind.NotComparable or ChangeKind.FirstRead));

    /// <summary>Kapitel-ID, Bereich, Überschrift im Bericht, Inhalte, die mit dem Kapitel verschwinden müssen, Rest des Absatzes „Verglichen werden“.</summary>
    public static TheoryData<string, CompareArea, string, string[], string> HiddenChapters => new()
    {
        { DocumentBuilder.Chapters.ActiveDirectory, CompareArea.ActiveDirectory, "Active Directory", ["zzzqa-admin2", "Domain Admins", "ZZZQA Basis"],
          "Verglichen werden die Geräte mit ihren Versionen (Betriebssystem, Build, BIOS, Firmware, Software), die Regeln der Firewalls und die Konfigurationen der Switches und Router." },
        { DocumentBuilder.Chapters.Firewall, CompareArea.Firewall, "Firewall-Regeln", ["neu-rdp", "alt-vpn", "dmz-web"],
          "Verglichen werden die Geräte mit ihren Versionen (Betriebssystem, Build, BIOS, Firmware, Software), Active Directory (privilegierte Gruppen, Gruppenrichtlinien, Organisationseinheiten, Vertrauensstellungen, Kennwortrichtlinie, Konten) und die Konfigurationen der Switches und Router." },
        { DocumentBuilder.Chapters.NetCli, CompareArea.Config, "Gerätekonfigurationen", ["switchport access vlan 20", "switchport access vlan 10"],
          "Verglichen werden die Geräte mit ihren Versionen (Betriebssystem, Build, BIOS, Firmware, Software), Active Directory (privilegierte Gruppen, Gruppenrichtlinien, Organisationseinheiten, Vertrauensstellungen, Kennwortrichtlinie, Konten) und die Regeln der Firewalls." },
    };

    [Theory]
    [MemberData(nameof(HiddenChapters))]
    public void HiddenChapterLeavesItsAreaOutOfTheComparisonReport(string chapter, CompareArea area, string title, string[] contents, string compared)
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());

        // Gegenprobe ohne Redaktion: Abschnitt, Inhalte und Zähler des Bereichs sind da, kein Hinweis, Absatz wie bisher.
        var plain = CompareWriter.Write(oldDir, newDir, ct: Ct);
        var p = plain.Comparison;
        var (plainHtml, plainWord) = (Html(plain.Html), WordText(plain.Word));
        foreach (var text in contents)
        {
            Assert.Contains(text, plainHtml, StringComparison.Ordinal);
            Assert.Contains(text, plainWord, StringComparison.Ordinal);
        }
        Assert.Contains(">" + title + "<", plainHtml, StringComparison.Ordinal);
        Assert.Contains(title, ComparisonReport.Build(p).Sections.Select(s => s.Title));
        Assert.Contains(ComparedAll, plainHtml, StringComparison.Ordinal);
        Assert.Contains(ComparedAll, plainWord, StringComparison.Ordinal);
        Assert.DoesNotContain("laut Redaktion ausgeblendet", plainHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("ausgeblendet", p.SummaryText, StringComparison.Ordinal);
        var areaChanges = p.Changes.Where(c => c.Area == area).ToList();
        var areaConfigs = area == CompareArea.Config ? p.Configs.Count : 0;
        Assert.True(Real(areaChanges) + areaConfigs > 0, "Testdaten ohne Änderung im Bereich");
        Assert.Contains(area, p.AreasRead);

        HideChapters(newDir, new ChapterRedaction { Id = chapter, Hidden = true });
        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        var c = files.Comparison;
        var (html, word) = (Html(files.Html), WordText(files.Word));

        Assert.Equal([area], c.OmittedAreas);
        Assert.DoesNotContain(c.Changes, x => x.Area == area);
        if (area == CompareArea.Config) Assert.Empty(c.Configs);
        Assert.DoesNotContain(area, c.AreasRead);
        // Zähler ohne den Bereich, die übrigen unverändert.
        Assert.Equal(p.ChangeCount - Real(areaChanges) - areaConfigs, c.ChangeCount);
        Assert.Equal(p.FirstReadCount - areaChanges.Count(x => x.Kind == ChangeKind.FirstRead), c.FirstReadCount);
        Assert.Equal(p.NotComparableCount - areaChanges.Count(x => x.Kind == ChangeKind.NotComparable), c.NotComparableCount);
        Assert.EndsWith(", 1 Bereich laut Redaktion ausgeblendet", c.SummaryText, StringComparison.Ordinal);

        // Kein Abschnitt, keine Inhalte, in HTML und Word.
        Assert.DoesNotContain(title, ComparisonReport.Build(c).Sections.Select(s => s.Title));
        Assert.DoesNotContain(">" + title + "<", html, StringComparison.Ordinal);
        foreach (var text in contents)
        {
            Assert.DoesNotContain(text, html, StringComparison.Ordinal);
            Assert.DoesNotContain(text, word, StringComparison.Ordinal);
        }
        // Hinweis in der Vergleichsgrundlage; der Absatz nennt den Bereich nicht mehr.
        Assert.Contains(OmittedHint + title + ".", html, StringComparison.Ordinal);
        Assert.Contains(OmittedHint + title + ".", word, StringComparison.Ordinal);
        Assert.Contains(compared, html, StringComparison.Ordinal);
        Assert.Contains(compared, word, StringComparison.Ordinal);
        Assert.DoesNotContain(ComparedAll, html, StringComparison.Ordinal);
        Assert.DoesNotContain(ComparedAll, word, StringComparison.Ordinal);
        if (area == CompareArea.ActiveDirectory)
        {
            Assert.DoesNotContain("Active Directory (privilegierte", html, StringComparison.Ordinal);
            Assert.DoesNotContain("Active Directory (privilegierte", word, StringComparison.Ordinal);
        }
        else Assert.Contains("Active Directory (privilegierte", html, StringComparison.Ordinal); // Gegenprobe

        // Die Geräte bleiben (DC01 hat einen neuen Build), ebenso die anderen Bereiche.
        Assert.Contains(c.Changes, x => x.Area == CompareArea.Devices && x.Item.Contains("DC01", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("ZZZQA-DC01", html, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(Real(p.Changes.Where(x => x.Area == CompareArea.Devices)), Real(c.Changes.Where(x => x.Area == CompareArea.Devices)));
        foreach (var other in new[] { CompareArea.ActiveDirectory, CompareArea.Firewall }.Where(a => a != area))
            Assert.Equal(p.Changes.Count(x => x.Area == other), c.Changes.Count(x => x.Area == other));
        if (area != CompareArea.Config) Assert.Equal(p.Configs.Count, c.Configs.Count);
    }

    [Fact]
    public void AllMappedChaptersHiddenLeaveOnlyDevicesAndNameAllThreeInOrder()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        // Umgekehrte Reihenfolge, dazu ein Kapitel ohne Bereich (windows) und eines nur mit Einleitung: zählen nicht.
        HideChapters(newDir,
            new ChapterRedaction { Id = DocumentBuilder.Chapters.NetCli, Hidden = true },
            new ChapterRedaction { Id = DocumentBuilder.Chapters.Firewall, Hidden = true },
            new ChapterRedaction { Id = DocumentBuilder.Chapters.ActiveDirectory, Hidden = true },
            new ChapterRedaction { Id = DocumentBuilder.Chapters.Windows, Hidden = true },
            new ChapterRedaction { Id = DocumentBuilder.Chapters.Linux, Introduction = "ZZZ QA Einleitung" });
        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        var c = files.Comparison;

        Assert.Equal([CompareArea.ActiveDirectory, CompareArea.Firewall, CompareArea.Config], c.OmittedAreas.Order());
        Assert.Equal(["Vergleichsgrundlage", "Geräte und Versionen"], ComparisonReport.Build(c).Sections.Select(s => s.Title));
        Assert.All(c.Changes, x => Assert.Equal(CompareArea.Devices, x.Area));
        Assert.Empty(c.Configs);
        Assert.EndsWith(", 3 Bereiche laut Redaktion ausgeblendet", c.SummaryText, StringComparison.Ordinal);
        var html = Html(files.Html);
        Assert.Contains(OmittedHint + "Active Directory, Firewall-Regeln, Gerätekonfigurationen.", html, StringComparison.Ordinal);
        Assert.Contains("Verglichen werden die Geräte mit ihren Versionen (Betriebssystem, Build, BIOS, Firmware, Software).", html, StringComparison.Ordinal);
        Assert.Contains(OmittedHint + "Active Directory, Firewall-Regeln, Gerätekonfigurationen.", WordText(files.Word), StringComparison.Ordinal);
        Assert.Contains(c.Changes, x => x.Item.Contains("DC01", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void ChaptersWithoutAComparisonAreaOmitNothing()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var plain = CompareWriter.Write(oldDir, newDir, ct: Ct).Comparison;
        // Windows ausgeblendet, AD nur mit Einleitung und Bewertung (nicht ausgeblendet): Bericht wie ohne Redaktion.
        HideChapters(newDir,
            new ChapterRedaction { Id = DocumentBuilder.Chapters.Windows, Hidden = true },
            new ChapterRedaction { Id = DocumentBuilder.Chapters.ActiveDirectory, Introduction = "ZZZ QA Einleitung", Assessment = "ZZZ QA Bewertung" });
        var files = CompareWriter.Write(oldDir, newDir, ct: Ct);
        Assert.Empty(files.Comparison.OmittedAreas);
        Assert.Equal(Dump(plain), Dump(files.Comparison));
        Assert.Equal(plain.SummaryText, files.Comparison.SummaryText);
        var html = Html(files.Html);
        Assert.DoesNotContain("laut Redaktion ausgeblendet", html, StringComparison.Ordinal);
        Assert.Contains(ComparedAll, html, StringComparison.Ordinal);
        Assert.Contains("zzzqa-admin2", html, StringComparison.Ordinal);
    }

    [Fact]
    public void OmitIsIdempotentAndKeepsOtherAreas()
    {
        var c = RunComparer.Compare(OldRun(), ChangedRun(), Ct);
        var before = Dump(c);
        var firewall = c.Changes.Count(x => x.Area == CompareArea.Firewall);
        Assert.True(firewall > 0);
        c.Omit(CompareArea.ActiveDirectory);
        var once = Dump(c);
        Assert.NotEqual(before, once); // Gegenprobe: das Weglassen hat etwas entfernt
        c.Omit(CompareArea.ActiveDirectory);
        Assert.Equal([CompareArea.ActiveDirectory], c.OmittedAreas);
        Assert.Equal(once, Dump(c));
        Assert.Equal(firewall, c.Changes.Count(x => x.Area == CompareArea.Firewall));
        Assert.NotEmpty(c.Configs);
        Assert.EndsWith(", 1 Bereich laut Redaktion ausgeblendet", c.SummaryText, StringComparison.Ordinal);
    }
}
