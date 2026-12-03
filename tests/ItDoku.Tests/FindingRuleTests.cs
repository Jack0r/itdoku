using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Befundregeln (<see cref="DocumentBuilder.SuggestFindings"/>): je Regel ein Treffer und eine Gegenprobe genau an der Grenze,
/// die der Code zieht (Tage abgerundet; Alter ab N Tagen, Ablauf bis N Tage, freier Platz unter N %).
/// Alle Zeiten relativ zum festen Abfragezeitpunkt, nie zu „jetzt“.
/// </summary>
public sealed class FindingRuleTests
{
    private static readonly DateTimeOffset At = new(2026, 6, 15, 10, 0, 0, TimeSpan.FromHours(2));

    private const string WinHost = "ZZZ QA SRV01.example.invalid";
    private const string LinuxHost = "ZZZ QA LNX01.example.invalid";
    private const string VeeamHost = "ZZZ QA VBR01.example.invalid";
    private const string DcHost = "ZZZ QA DC01.example.invalid";

    // ---------- Hilfen ----------

    private static string Iso(DateTimeOffset d) => d.ToString("o", CultureInfo.InvariantCulture);

    private static CollectorOutput Out(string collector, JsonObject data, DateTimeOffset? at = null, CollectStatus status = CollectStatus.Ok,
        string? host = null, string target = "192.0.2.10") =>
        new() { Collector = collector, Target = target, HostName = host, CollectedAt = at ?? At, Status = status, Data = data };

    private static IReadOnlyList<FindingSuggestion> Run(params CollectorOutput[] outputs) => DocumentBuilder.SuggestFindings(outputs, new FindingThresholds());

    private static IReadOnlyList<FindingSuggestion> RunWith(FindingThresholds t, params CollectorOutput[] outputs) => DocumentBuilder.SuggestFindings(outputs, t);

    /// <summary>Windows-Ausgabe; ohne „os“ übergeht die Regel das ganze Gerät.</summary>
    private static CollectorOutput Windows(DateTimeOffset at, params (string Key, JsonNode? Value)[] parts)
    {
        var data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard" },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = WinHost },
        };
        foreach (var (k, v) in parts) data[k] = v;
        return Out("windows", data, at, host: WinHost);
    }

    private static CollectorOutput Windows(params (string Key, JsonNode? Value)[] parts) => Windows(At, parts);

    private static CollectorOutput Linux(JsonObject linux, DateTimeOffset? at = null)
    {
        linux["host"] = new JsonObject { ["fqdn"] = LinuxHost };
        return Out("linux", new JsonObject { ["linux"] = linux }, at, host: LinuxHost, target: "10.0.0.21");
    }

    private static CollectorOutput Veeam(JsonObject veeam, DateTimeOffset? at = null) =>
        Out("veeam", new JsonObject { ["veeam"] = veeam }, at, host: VeeamHost, target: "10.0.0.30");

    /// <summary>vSphere-Quelle; „hosts“ steht dabei, weil nur Quellen mit Inventar als gelesen gelten (VsphereSources).</summary>
    private static CollectorOutput Vsphere(string collector, JsonObject vsphere, DateTimeOffset? at = null,
        string host = "ZZZ QA VC01.example.invalid", string target = "10.0.0.40")
    {
        vsphere["hosts"] ??= new JsonArray();
        return Out(collector, new JsonObject { ["vsphere"] = vsphere }, at, host: host, target: target);
    }

    private static CollectorOutput Proxmox(JsonObject proxmox, DateTimeOffset? at = null) =>
        Out("proxmox", new JsonObject { ["proxmox"] = proxmox }, at, host: "ZZZ QA PVE01.example.invalid", target: "10.0.0.50");

    private static CollectorOutput Snmp(JsonObject snmp, string name = "ZZZ QA USV01", DateTimeOffset? at = null)
    {
        snmp["system"] = new JsonObject { ["name"] = name };
        return Out("snmp", new JsonObject { ["snmp"] = snmp }, at, target: "192.0.2.60");
    }

    private static CollectorOutput Ad(JsonObject data, DateTimeOffset? at = null)
    {
        data["dc"] = new JsonObject { ["dnsHostName"] = DcHost };
        return Out("activedirectory", data, at, host: DcHost, target: "10.0.0.10");
    }

    private static CollectorOutput Redfish(JsonObject redfish) => Out("redfish", new JsonObject { ["redfish"] = redfish }, target: "192.0.2.70");

    // ---------- Snapshots und Checkpoints ----------

    /// <summary>Ein Snapshot je Quelle; alle Quellen laufen über dieselbe Altersregel.</summary>
    private static CollectorOutput SnapshotOutput(string source, DateTimeOffset created, DateTimeOffset? at = null)
    {
        var snap = new JsonObject { ["name"] = "ZZZ QA vor Update", ["created"] = Iso(created) };
        return source switch
        {
            "hyperv" => Windows(at ?? At, ("hyperV", new JsonObject
            {
                ["vms"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA VM01", ["checkpoints"] = new JsonArray(snap) }),
            })),
            "proxmox" => Proxmox(new JsonObject
            {
                ["guests"] = new JsonArray(new JsonObject { ["vmid"] = 101, ["name"] = "ZZZ QA VM01", ["snapshots"] = new JsonArray(snap) }),
            }, at),
            _ => Vsphere(source, new JsonObject
            {
                ["vms"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA VM01", ["snapshots"] = new JsonArray(snap) }),
            }, at),
        };
    }

    [Theory]
    [InlineData("vcenter")]
    [InlineData("esxi")]
    [InlineData("rvtools")]
    [InlineData("hyperv")]
    [InlineData("proxmox")]
    public void Snapshot_ab_Schwelle_Befund_einen_Tag_darunter_nicht(string source)
    {
        var hit = Assert.Single(Run(SnapshotOutput(source, At.AddDays(-FindingThresholds.DefaultSnapshotDays))));
        Assert.Equal("snapshot", hit.Rule);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Contains("ZZZ QA VM01", hit.Subject, StringComparison.Ordinal);
        Assert.EndsWith("|zzz qa vor update", hit.Key, StringComparison.Ordinal);
        if (source == "rvtools") Assert.Contains("RVTools-Export", hit.Text, StringComparison.Ordinal);

        // Eine Minute jünger: abgerundet 29 Tage.
        Assert.Empty(Run(SnapshotOutput(source, At.AddDays(-FindingThresholds.DefaultSnapshotDays).AddMinutes(1))));
    }

    [Fact]
    public void Snapshot_Proxmox_Subjekt_mit_VMID()
    {
        var hit = Assert.Single(Run(SnapshotOutput("proxmox", At.AddDays(-40))));
        Assert.Equal("101 ZZZ QA VM01", hit.Subject);
    }

    [Fact]
    public void Snapshot_Schwelle_einstellbar()
    {
        var tenDays = SnapshotOutput("vcenter", At.AddDays(-10));
        Assert.Empty(Run(tenDays));
        Assert.Single(RunWith(new FindingThresholds { SnapshotDays = 10 }, SnapshotOutput("vcenter", At.AddDays(-10))));
        // Höhere Schwelle: der Standard-Treffer entfällt.
        Assert.Empty(RunWith(new FindingThresholds { SnapshotDays = 40 }, SnapshotOutput("vcenter", At.AddDays(-30))));
    }

    [Fact]
    public void Snapshot_ueber_vCenter_und_ESXi_einmal()
    {
        var found = Run(SnapshotOutput("vcenter", At.AddDays(-50)), SnapshotOutput("esxi", At.AddDays(-50)));
        Assert.Single(found);
    }

    [Fact]
    public void Snapshot_RVTools_neben_Live_derselben_Umgebung_kein_Befund()
    {
        // Export (gleicher Server-Name) mit einem alten Snapshot, den es live nicht mehr gibt.
        var export = SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-5));
        var live = Vsphere("vcenter", new JsonObject { ["vms"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA VM01" }) });
        Assert.Empty(Run(live, export));
        // Gegenprobe: Export allein liefert den Befund.
        Assert.Single(Run(SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-5))));
    }

    [Fact]
    public void Snapshot_aelterer_RVTools_Export_derselben_Umgebung_kein_Befund()
    {
        var older = SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-20));
        var newer = Vsphere("rvtools", new JsonObject { ["vms"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA VM01" }) }, At);
        Assert.Empty(Run(older, newer));
        // Gegenprobe: Export einer anderen Umgebung bleibt.
        var other = Vsphere("rvtools", new JsonObject { ["vms"] = new JsonArray() }, At, host: "ZZZ QA VC02.example.invalid", target: "10.0.0.45");
        Assert.Single(Run(SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-20)), other));
    }

    [Fact]
    public void Snapshot_ohne_Inventar_kein_Befund()
    {
        // Nur Dienstbeschreibung, keine „hosts“: gilt nicht als gelesen.
        var output = SnapshotOutput("vcenter", At.AddDays(-60));
        output.Data["vsphere"]!.AsObject().Remove("hosts");
        Assert.Empty(Run(output));
    }

    [Fact]
    public void Snapshot_Trenner_im_Namen_ergibt_keine_Verwechslung()
    {
        CollectorOutput Vm(string vm, string snapshot) => Vsphere("vcenter", new JsonObject
        {
            ["vms"] = new JsonArray(new JsonObject
            {
                ["name"] = vm, ["snapshots"] = new JsonArray(new JsonObject { ["name"] = snapshot, ["created"] = Iso(At.AddDays(-40)) }),
            }),
        });
        var found = Run(Vm("ZZZ QA a|b", "c"), Vm("ZZZ QA a", "b|c"));
        Assert.Equal(2, found.Count);
        Assert.Equal(2, found.Select(f => f.Key).Distinct().Count());
        // Gegenprobe: dieselbe VM mit demselben Snapshot zweimal ergibt einen Befund.
        Assert.Single(Run(Vm("ZZZ QA a|b", "c"), Vm("ZZZ QA a|b", "c")));
    }

    // ---------- USV ----------

    [Fact]
    public void Usv_Batterietausch_gemeldet_hoch()
    {
        var hit = Assert.Single(Run(Snmp(new JsonObject { ["version"] = "v3", ["ups"] = new JsonObject { ["replaceBattery"] = true } })));
        Assert.Equal("usv-batterie", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("usv-batterie|zzz qa usv01|tausch", hit.Key);

        Assert.Empty(Run(Snmp(new JsonObject { ["version"] = "v3", ["ups"] = new JsonObject { ["replaceBattery"] = false } })));
    }

    private static CollectorOutput UpsAge(int days, int? runYears = null, string? cls = null)
    {
        var ups = new JsonObject { ["batteryAge"] = new JsonObject { ["days"] = days, ["basis"] = "Tausch der Batterie" } };
        if (runYears is { } y) ups["thresholds"] = new JsonObject { ["batteryAgeYears"] = y };
        return Snmp(new JsonObject { ["version"] = "v3", ["class"] = cls, ["ups"] = ups });
    }

    [Fact]
    public void Usv_Batteriealter_Standard_vier_Jahre()
    {
        // 4 × 365,25 = 1461 Tage.
        var hit = Assert.Single(Run(UpsAge(1461)));
        Assert.Equal("usv-batterie|zzz qa usv01|alter", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(UpsAge(1460)));
    }

    [Fact]
    public void Usv_Batteriealter_Schwelle_des_Laufs_gilt()
    {
        // 3 × 365,25 = 1095,75: ab 1096 Tagen.
        Assert.Single(Run(UpsAge(1096, runYears: 3)));
        Assert.Empty(Run(UpsAge(1095, runYears: 3)));
    }

    [Fact]
    public void Usv_Batteriealter_Kundenschwelle_vor_Schwelle_des_Laufs()
    {
        var t = new FindingThresholds { UpsBatteryYears = 6 };
        Assert.Empty(RunWith(t, UpsAge(1461, runYears: 3)));
        // 6 × 365,25 = 2191,5: ab 2192 Tagen.
        Assert.Single(RunWith(t, UpsAge(2192, runYears: 3)));
        Assert.Empty(RunWith(t, UpsAge(2191, runYears: 3)));
        Assert.Single(RunWith(new FindingThresholds { UpsBatteryYears = 2 }, UpsAge(731)));
    }

    // ---------- Zertifikate ----------

    private static CollectorOutput Cert(DateTimeOffset notAfter, string? error = null, string? thumbprint = null, params string[] dnsNames)
    {
        var cert = new JsonObject { ["subject"] = "CN=ZZZ QA Web", ["store"] = "LocalMachine\\My", ["notAfter"] = Iso(notAfter) };
        if (error is not null) cert["error"] = error;
        if (thumbprint is not null) cert["thumbprint"] = thumbprint;
        if (dnsNames.Length > 0) cert["dnsNames"] = new JsonArray(dnsNames.Select(n => (JsonNode?)n).ToArray());
        return Windows(("certificates", new JsonArray(cert)));
    }

    [Theory]
    [InlineData(0, -1, "zertifikat-abgelaufen", FindingPriority.High)]   // eine Minute abgelaufen
    [InlineData(0, 0, "zertifikat", FindingPriority.Medium)]             // läuft genau jetzt ab
    [InlineData(31, -1, "zertifikat", FindingPriority.Medium)]           // abgerundet 30 Tage
    [InlineData(31, 0, null, null)]                                      // 31 Tage: kein Befund
    public void Zertifikat_Grenzen(int days, int minutes, string? rule, FindingPriority? expected)
    {
        var found = Run(Cert(At.AddDays(days).AddMinutes(minutes)));
        if (expected is null)
        {
            Assert.Empty(found);
            return;
        }
        var hit = Assert.Single(found);
        Assert.Equal(rule, hit.Rule);
        Assert.Equal(expected, hit.Priority);
        Assert.Equal(WinHost, hit.Subject);
        Assert.Equal(DocumentBuilder.Chapters.Windows, hit.Chapter);
    }

    [Theory]
    [InlineData(0, 60, "(heute)")]
    [InlineData(1, 60, "(morgen)")]
    [InlineData(2, 60, "(in 2 Tagen)")]
    public void Zertifikat_Ablauftext(int days, int minutes, string expected)
    {
        var hit = Assert.Single(Run(Cert(At.AddDays(days).AddMinutes(minutes))));
        Assert.Contains(expected, hit.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Zertifikat_bald_und_abgelaufen_verschiedene_Schluessel()
    {
        var soon = Assert.Single(Run(Cert(At.AddDays(5)))).Key;
        var expired = Assert.Single(Run(Cert(At.AddDays(-5)))).Key;
        Assert.NotEqual(soon, expired);
        // Gegenprobe: zwei Stände „läuft bald ab“ mit anderem Datum teilen den Schlüssel.
        Assert.Equal(soon, Assert.Single(Run(Cert(At.AddDays(20)))).Key);
        Assert.Equal(expired, Assert.Single(Run(Cert(At.AddDays(-50)))).Key);
    }

    [Fact]
    public void Zertifikat_Schluessel_aus_Kennung()
    {
        // Mit Fingerabdruck: nur dieser zählt.
        var a = Assert.Single(Run(Cert(At.AddDays(5), thumbprint: "AB12CD"))).Key;
        Assert.Equal("zertifikat|zzz qa srv01.example.invalid|ab12cd", a);
        Assert.NotEqual(a, Assert.Single(Run(Cert(At.AddDays(5), thumbprint: "EF34AB"))).Key);
        // Ohne Fingerabdruck: Reihenfolge der DNS-Namen zählt nicht, die Namen selbst schon.
        var b = Assert.Single(Run(Cert(At.AddDays(5), null, null, "b.example.invalid", "a.example.invalid"))).Key;
        Assert.Equal(b, Assert.Single(Run(Cert(At.AddDays(9), null, null, "a.example.invalid", "b.example.invalid"))).Key);
        Assert.NotEqual(b, Assert.Single(Run(Cert(At.AddDays(5), null, null, "a.example.invalid"))).Key);
    }

    [Fact]
    public void Zertifikat_mit_Lesefehler_kein_Befund()
    {
        Assert.Empty(Run(Cert(At.AddDays(-100), error: "Privater Schlüssel nicht lesbar")));
        Assert.Single(Run(Cert(At.AddDays(-100))));
    }

    [Fact]
    public void Zertifikat_Schwelle_einstellbar()
    {
        Assert.Empty(Run(Cert(At.AddDays(60))));
        Assert.Single(RunWith(new FindingThresholds { CertificateDays = 90 }, Cert(At.AddDays(60))));
        Assert.Empty(RunWith(new FindingThresholds { CertificateDays = 10 }, Cert(At.AddDays(20))));
    }

    // ---------- Lizenzen und Support ----------

    private static CollectorOutput VeeamLicense(DateTimeOffset expires, DateTimeOffset? support = null) =>
        Veeam(new JsonObject
        {
            ["license"] = new JsonObject { ["expires"] = Iso(expires), ["supportExpires"] = Iso(support ?? At.AddYears(3)) },
        });

    private static CollectorOutput VsphereLicense(DateTimeOffset expiration) =>
        Vsphere("vcenter", new JsonObject
        {
            ["licenses"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA vSphere Enterprise Plus", ["keyEnd"] = "XXXXX", ["expiration"] = Iso(expiration) }),
        });

    private static CollectorOutput ProxmoxSubscription(string status, DateTimeOffset? due = null) =>
        Proxmox(new JsonObject
        {
            ["nodes"] = new JsonArray(new JsonObject
            {
                ["name"] = "ZZZ QA PVE01",
                ["subscription"] = new JsonObject { ["status"] = status, ["level"] = "c", ["nextDueDate"] = due is { } d ? Iso(d) : null },
            }),
        });

    [Theory]
    [InlineData("veeam", 0, -1, FindingPriority.High)]
    [InlineData("veeam", 61, -1, FindingPriority.Medium)]  // abgerundet 60 Tage
    [InlineData("veeam", 61, 0, null)]
    [InlineData("veeam-support", 0, -1, FindingPriority.High)]
    [InlineData("veeam-support", 61, -1, FindingPriority.Medium)]
    [InlineData("veeam-support", 61, 0, null)]
    [InlineData("vsphere", 0, -1, FindingPriority.High)]
    [InlineData("vsphere", 61, -1, FindingPriority.Medium)]
    [InlineData("vsphere", 61, 0, null)]
    [InlineData("proxmox", 0, -1, FindingPriority.High)]
    [InlineData("proxmox", 61, -1, FindingPriority.Medium)]
    [InlineData("proxmox", 61, 0, null)]
    public void Lizenz_Grenzen(string source, int days, int minutes, FindingPriority? expected)
    {
        var end = At.AddDays(days).AddMinutes(minutes);
        var output = source switch
        {
            "veeam" => VeeamLicense(end),
            "veeam-support" => VeeamLicense(At.AddYears(3), end),
            "vsphere" => VsphereLicense(end),
            _ => ProxmoxSubscription("active", end),
        };
        var found = Run(output);
        if (expected is null)
        {
            Assert.Empty(found);
            return;
        }
        var hit = Assert.Single(found);
        Assert.Equal(expected == FindingPriority.High ? "lizenz-abgelaufen" : "lizenz", hit.Rule);
        Assert.Equal(expected, hit.Priority);
        Assert.EndsWith(source switch
        {
            "veeam" => "|veeam",
            "veeam-support" => "|veeam-support",
            "vsphere" => "|xxxxx",
            _ => "|subscription",
        }, hit.Key, StringComparison.Ordinal);
        Assert.Equal(source switch
        {
            "vsphere" => DocumentBuilder.Chapters.Vsphere,
            "proxmox" => DocumentBuilder.Chapters.Proxmox,
            _ => DocumentBuilder.Chapters.Veeam,
        }, hit.Chapter);
        if (source == "veeam-support") Assert.Contains("Veeam-Support", hit.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Lizenz_Schluessel_bleibt_bei_anderem_Ablauf()
    {
        Assert.Equal(Assert.Single(Run(VeeamLicense(At.AddDays(10)))).Key, Assert.Single(Run(VeeamLicense(At.AddDays(50)))).Key);
        Assert.Equal(Assert.Single(Run(VsphereLicense(At.AddDays(10)))).Key, Assert.Single(Run(VsphereLicense(At.AddDays(50)))).Key);
        // Gegenprobe: abgelaufen ist ein anderer Schlüssel.
        Assert.NotEqual(Assert.Single(Run(VsphereLicense(At.AddDays(10)))).Key, Assert.Single(Run(VsphereLicense(At.AddDays(-10)))).Key);
    }

    [Fact]
    public void Lizenz_vSphere_gleiche_Edition_verschiedene_Schluessel_zwei_Befunde()
    {
        JsonObject License(string keyEnd) => new()
        {
            ["name"] = "ZZZ QA vSphere Enterprise Plus", ["keyEnd"] = keyEnd, ["expiration"] = Iso(At.AddDays(10)),
        };
        var two = Run(Vsphere("vcenter", new JsonObject { ["licenses"] = new JsonArray(License("AAAAA"), License("BBBBB")) }));
        Assert.Equal(2, two.Count);
        // Gegenprobe: dieselbe Lizenz zweimal gemeldet ergibt einen Befund.
        Assert.Single(Run(Vsphere("vcenter", new JsonObject { ["licenses"] = new JsonArray(License("AAAAA"), License("AAAAA")) })));
    }

    [Fact]
    public void Lizenz_Veeam_Lizenz_und_Support_getrennte_Schluessel()
    {
        var found = Run(VeeamLicense(At.AddDays(-1), At.AddDays(-1)));
        Assert.Equal(2, found.Count);
        Assert.Equal(2, found.Select(f => f.Key).Distinct().Count());
        Assert.All(found, f => Assert.Equal(FindingPriority.High, f.Priority));
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("invalid")]
    [InlineData("suspended")]
    public void Lizenz_Proxmox_Subscription_ungueltig_hoch(string status)
    {
        var hit = Assert.Single(Run(ProxmoxSubscription(status)));
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("ZZZ QA PVE01", hit.Subject);
        Assert.Equal("lizenz-abgelaufen|zzz qa pve01|subscription", hit.Key);
    }

    [Fact]
    public void Lizenz_Proxmox_ohne_Subscription_kein_Befund()
    {
        Assert.Empty(Run(ProxmoxSubscription("notfound")));
        Assert.Empty(Run(ProxmoxSubscription("active", At.AddYears(1))));
    }

    [Fact]
    public void Lizenz_Schwelle_einstellbar()
    {
        Assert.Single(Run(VeeamLicense(At.AddDays(45))));
        Assert.Empty(RunWith(new FindingThresholds { LicenseDays = 30 }, VeeamLicense(At.AddDays(45))));
        Assert.Empty(Run(VsphereLicense(At.AddDays(100))));
        Assert.Single(RunWith(new FindingThresholds { LicenseDays = 120 }, VsphereLicense(At.AddDays(100))));
    }

    // ---------- Freier Platz ----------

    /// <summary>Ein Speicherort mit 1000 Byte Größe je Quelle.</summary>
    private static CollectorOutput FreeOutput(string source, decimal free, decimal size = 1000) => source switch
    {
        "windows" => Windows(("volumes", new JsonArray(new JsonObject { ["DeviceID"] = "C:", ["FreeSpace"] = free, ["Size"] = size }))),
        "linux" => Linux(new JsonObject { ["filesystems"] = new JsonArray(new JsonObject { ["mount"] = "/var", ["freeBytes"] = free, ["sizeBytes"] = size }) }),
        "csv" => Windows(("clusterName", "ZZZ QA CL01"), ("cluster", new JsonObject
        {
            ["volumes"] = new JsonArray(new JsonObject { ["path"] = "C:\\ClusterStorage\\Volume1", ["freeBytes"] = free, ["sizeBytes"] = size }),
        })),
        "datastore" => Vsphere("vcenter", new JsonObject
        {
            ["datastores"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA DS01", ["accessible"] = true, ["freeBytes"] = free, ["capacityBytes"] = size }),
        }),
        "proxmox" => Proxmox(new JsonObject
        {
            ["storages"] = new JsonArray(new JsonObject
            {
                ["name"] = "local-lvm", ["node"] = "ZZZ QA PVE01", ["shared"] = false, ["status"] = "available",
                ["capacityBytes"] = size, ["usedBytes"] = size - free,
            }),
        }),
        "veeam" => Veeam(new JsonObject
        {
            ["repositories"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA Repo", ["freeBytes"] = free, ["capacityBytes"] = size }),
        }),
        _ => throw new ArgumentOutOfRangeException(nameof(source)),
    };

    // Schlüssel aus der technischen Kennung; „\“ im Pfad wird als „\\“ maskiert.
    [Theory]
    [InlineData("windows", "frei|zzz qa srv01.example.invalid|c:", DocumentBuilder.Chapters.Windows)]
    [InlineData("linux", "frei|zzz qa lnx01.example.invalid|/var", DocumentBuilder.Chapters.Linux)]
    [InlineData("csv", @"frei|zzz qa cl01|c:\\clusterstorage\\volume1", DocumentBuilder.Chapters.Cluster)]
    [InlineData("datastore", "frei|vsphere|zzz qa ds01", DocumentBuilder.Chapters.Vsphere)]
    [InlineData("proxmox", "frei|proxmox|local-lvm@zzz qa pve01", DocumentBuilder.Chapters.Proxmox)]
    [InlineData("veeam", "frei|zzz qa vbr01.example.invalid|zzz qa repo", DocumentBuilder.Chapters.Veeam)]
    public void Frei_unter_zehn_Prozent_Befund_genau_zehn_nicht(string source, string key, string chapter)
    {
        var hit = Assert.Single(Run(FreeOutput(source, 99)));
        Assert.Equal("frei", hit.Rule);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Equal(key, hit.Key);
        Assert.Equal(chapter, hit.Chapter);
        Assert.Empty(Run(FreeOutput(source, 100)));
    }

    [Theory]
    [InlineData("windows")]
    [InlineData("linux")]
    [InlineData("csv")]
    [InlineData("datastore")]
    [InlineData("proxmox")]
    [InlineData("veeam")]
    public void Frei_Schluessel_bleibt_bei_anderem_Messwert(string source)
    {
        Assert.Equal(Assert.Single(Run(FreeOutput(source, 99))).Key, Assert.Single(Run(FreeOutput(source, 12, size: 4000))).Key);
    }

    [Fact]
    public void Frei_einzeln_gelesene_ESXi_mit_gleichem_Datastore_zwei_Befunde()
    {
        CollectorOutput Esxi(string host, string address) => Vsphere("esxi", new JsonObject
        {
            ["datastores"] = new JsonArray(new JsonObject { ["name"] = "datastore1", ["accessible"] = true, ["freeBytes"] = 1, ["capacityBytes"] = 1000 }),
        }, host: host, target: address);
        var found = Run(Esxi("ZZZ QA ESX01.example.invalid", "10.0.0.41"), Esxi("ZZZ QA ESX02.example.invalid", "10.0.0.42"));
        Assert.Equal(2, found.Count);
        Assert.Equal(new[] { "ZZZ QA ESX01.example.invalid", "ZZZ QA ESX02.example.invalid" }, found.Select(f => f.Subject).Order(StringComparer.Ordinal).ToArray());
        // Gegenprobe: derselbe Host doppelt ergibt einen Befund.
        Assert.Single(Run(Esxi("ZZZ QA ESX01.example.invalid", "10.0.0.41"), Esxi("ZZZ QA ESX01.example.invalid", "10.0.0.41")));
    }

    [Fact]
    public void Frei_ohne_Groesse_kein_Befund()
    {
        Assert.Empty(Run(FreeOutput("windows", 0, size: 0)));
    }

    [Fact]
    public void Frei_Cluster_Volume_nur_mit_Clustername()
    {
        var output = Windows(("cluster", new JsonObject
        {
            ["volumes"] = new JsonArray(new JsonObject { ["path"] = "C:\\ClusterStorage\\Volume1", ["freeBytes"] = 1, ["sizeBytes"] = 1000 }),
        }));
        Assert.Empty(Run(output));
        Assert.Equal("ZZZ QA CL01", Assert.Single(Run(FreeOutput("csv", 1))).Subject);
    }

    [Fact]
    public void Frei_Datastore_nicht_erreichbar_kein_Befund()
    {
        var output = Vsphere("vcenter", new JsonObject
        {
            ["datastores"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA DS01", ["accessible"] = false, ["freeBytes"] = 1, ["capacityBytes"] = 1000 }),
        });
        Assert.Empty(Run(output));
    }

    [Fact]
    public void Frei_Proxmox_Storage_nicht_verfuegbar_kein_Befund()
    {
        var output = Proxmox(new JsonObject
        {
            ["storages"] = new JsonArray(new JsonObject
            {
                ["name"] = "nfs-backup", ["node"] = "ZZZ QA PVE01", ["shared"] = true, ["status"] = "unavailable", ["capacityBytes"] = 1000, ["usedBytes"] = 999,
            }),
        });
        Assert.Empty(Run(output));
    }

    [Fact]
    public void Frei_Schwelle_einstellbar()
    {
        Assert.Empty(Run(FreeOutput("linux", 150)));
        Assert.Single(RunWith(new FindingThresholds { FreePercent = 20 }, FreeOutput("linux", 150)));
        Assert.Empty(RunWith(new FindingThresholds { FreePercent = 5 }, FreeOutput("linux", 60)));
        Assert.Single(RunWith(new FindingThresholds { FreePercent = 5 }, FreeOutput("linux", 49)));
    }

    [Fact]
    public void Frei_Schluessel_ohne_Messwerte()
    {
        var a = Assert.Single(Run(FreeOutput("veeam", 99))).Key;
        var b = Assert.Single(Run(FreeOutput("veeam", 3, size: 5000))).Key;
        Assert.Equal(a, b);
    }

    // ---------- Hardware ----------

    private static JsonObject RedfishData(string cpuHealth = "OK", string psuHealth = "OK", string chassisId = "1", bool driveFailurePredicted = false) => new()
    {
        ["systems"] = new JsonArray(new JsonObject
        {
            ["hostName"] = "ZZZ QA ESX01", ["serviceTag"] = "ZZZQA01", ["chassisIds"] = new JsonArray("1"),
            ["processors"] = new JsonArray(new JsonObject { ["socket"] = "CPU1", ["health"] = cpuHealth }),
            ["memory"] = new JsonArray(new JsonObject { ["slot"] = "A1", ["health"] = "ok" }),
            ["storage"] = new JsonArray(new JsonObject
            {
                ["drives"] = new JsonArray(new JsonObject { ["name"] = "Disk 0", ["health"] = "OK", ["failurePredicted"] = driveFailurePredicted }),
            }),
        }),
        ["chassis"] = new JsonArray(new JsonObject
        {
            ["id"] = chassisId, ["powerSupplies"] = new JsonArray(new JsonObject { ["name"] = "PSU1", ["health"] = psuHealth }),
        }),
        ["managers"] = new JsonArray(new JsonObject { ["health"] = "OK" }),
    };

    [Fact]
    public void Hardware_Redfish_Komponente_defekt_hoch()
    {
        var hit = Assert.Single(Run(Redfish(RedfishData(cpuHealth: "Critical"))));
        Assert.Equal("hardware", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.StartsWith("hardware|zzzqa01|cpu1 (", hit.Key, StringComparison.Ordinal);
        Assert.Contains("CPU1", hit.Text, StringComparison.Ordinal);
        Assert.Equal(DocumentBuilder.Chapters.Hardware, hit.Chapter);

        Assert.Empty(Run(Redfish(RedfishData())));
    }

    [Fact]
    public void Hardware_neue_Stoerung_neuer_Schluessel()
    {
        var cpu = Assert.Single(Run(Redfish(RedfishData(cpuHealth: "Critical")))).Key;
        var cpuAndPsu = Assert.Single(Run(Redfish(RedfishData(cpuHealth: "Critical", psuHealth: "Warning")))).Key;
        Assert.NotEqual(cpu, cpuAndPsu);
        // Gegenprobe: dieselbe Störung im nächsten Lauf, derselbe Schlüssel.
        Assert.Equal(cpu, Assert.Single(Run(Redfish(RedfishData(cpuHealth: "Critical")))).Key);
    }

    [Fact]
    public void Hardware_Redfish_Ausfall_vorhergesagt()
    {
        Assert.Single(Run(Redfish(RedfishData(driveFailurePredicted: true))));
    }

    [Fact]
    public void Hardware_Redfish_nur_eigenes_Gehaeuse()
    {
        Assert.Single(Run(Redfish(RedfishData(psuHealth: "Warning"))));
        // Netzteil eines fremden Gehäuses zählt nicht für dieses System.
        Assert.Empty(Run(Redfish(RedfishData(psuHealth: "Warning", chassisId: "2"))));
    }

    [Fact]
    public void Hardware_Raid_degradiert_hoch()
    {
        JsonObject Raid(bool degraded) => new()
        {
            ["raid"] = new JsonArray(new JsonObject { ["name"] = "md0", ["degraded"] = degraded, ["state"] = "clean, degraded" }),
        };
        var hit = Assert.Single(Run(Linux(Raid(true))));
        Assert.Equal("raid", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("raid|zzz qa lnx01.example.invalid|md0", hit.Key);
        Assert.Empty(Run(Linux(Raid(false))));
    }

    // ---------- Veeam-Jobs und Konfigurationssicherung ----------

    private static CollectorOutput VeeamJob(string result, bool enabled = true) => Veeam(new JsonObject
    {
        ["jobs"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA Fileserver", ["enabled"] = enabled, ["lastResult"] = result, ["lastRun"] = Iso(At.AddHours(-8)) }),
    });

    [Theory]
    [InlineData("Failed", true, FindingPriority.High)]
    [InlineData("Warning", true, FindingPriority.Low)]
    [InlineData("Success", true, null)]
    [InlineData("Failed", false, null)]   // abgeschalteter Job
    public void Veeam_Job(string result, bool enabled, FindingPriority? expected)
    {
        var found = Run(VeeamJob(result, enabled));
        if (expected is null)
        {
            Assert.Empty(found);
            return;
        }
        var hit = Assert.Single(found);
        var rule = expected == FindingPriority.High ? "veeam-job-fehler" : "veeam-job-warnung";
        Assert.Equal(rule, hit.Rule);
        Assert.Equal(expected, hit.Priority);
        Assert.Equal(rule + "|zzz qa vbr01.example.invalid|zzz qa fileserver", hit.Key);
        Assert.Equal(DocumentBuilder.Chapters.Veeam, hit.Chapter);
    }

    [Fact]
    public void Veeam_Job_Warnung_dann_Fehler_verschiedene_Schluessel()
    {
        var warning = Assert.Single(Run(VeeamJob("Warning"))).Key;
        var failed = Assert.Single(Run(VeeamJob("Failed"))).Key;
        Assert.NotEqual(warning, failed);
        // Gegenprobe: wieder Warnung, derselbe Schlüssel wie vorher.
        Assert.Equal(warning, Assert.Single(Run(VeeamJob("Warning"))).Key);
    }

    private static CollectorOutput ConfigBackup(DateTimeOffset lastSuccess, bool enabled = true) => Veeam(new JsonObject
    {
        ["configBackup"] = new JsonObject { ["enabled"] = enabled, ["lastSuccess"] = Iso(lastSuccess) },
    });

    [Fact]
    public void Veeam_Konfigurationssicherung_ab_sieben_Tagen()
    {
        var hit = Assert.Single(Run(ConfigBackup(At.AddDays(-7))));
        Assert.Equal("veeam-konfiguration", hit.Rule);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(ConfigBackup(At.AddDays(-7).AddMinutes(1))));
    }

    [Fact]
    public void Veeam_Konfigurationssicherung_abgeschaltet_kein_Befund()
    {
        Assert.Empty(Run(ConfigBackup(At.AddDays(-100), enabled: false)));
    }

    [Fact]
    public void Veeam_Konfigurationssicherung_Schwelle_einstellbar()
    {
        Assert.Single(RunWith(new FindingThresholds { ConfigBackupDays = 3 }, ConfigBackup(At.AddDays(-3))));
        Assert.Empty(RunWith(new FindingThresholds { ConfigBackupDays = 14 }, ConfigBackup(At.AddDays(-10))));
    }

    // ---------- Active Directory ----------

    private static CollectorOutput Replication(int lastResult) => Ad(new JsonObject
    {
        ["replication"] = new JsonArray(new JsonObject
        {
            ["sourceServer"] = "ZZZ QA DC02", ["namingContext"] = "DC=example,DC=invalid", ["lastResult"] = lastResult,
            ["lastSuccess"] = Iso(At.AddDays(-3)),
        }),
    });

    [Fact]
    public void Ad_Replikation_fehlerhaft_hoch()
    {
        var hit = Assert.Single(Run(Replication(8524)));
        Assert.Equal("ad-replikation", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        // Quelle und Namenskontext stehen in einem Schlüsselteil: der Trenner dazwischen ist maskiert.
        Assert.Equal(@"ad-replikation|zzz qa dc01.example.invalid|zzz qa dc02\|dc=example,dc=invalid", hit.Key);
        Assert.Contains("8524", hit.Text, StringComparison.Ordinal);
        Assert.Equal(DocumentBuilder.Chapters.ActiveDirectory, hit.Chapter);

        Assert.Empty(Run(Replication(0)));
    }

    private static CollectorOutput Krbtgt(DateTimeOffset lastSet) => Ad(new JsonObject
    {
        ["domain"] = new JsonObject { ["dnsRoot"] = "example.invalid", ["krbtgtPasswordLastSet"] = Iso(lastSet) },
    });

    [Fact]
    public void Ad_Krbtgt_ab_180_Tagen()
    {
        var hit = Assert.Single(Run(Krbtgt(At.AddDays(-180))));
        Assert.Equal("krbtgt|example.invalid|kennwort", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(Krbtgt(At.AddDays(-180).AddMinutes(1))));
    }

    [Fact]
    public void Ad_Krbtgt_Schwelle_einstellbar()
    {
        Assert.Empty(Run(Krbtgt(At.AddDays(-100))));
        Assert.Single(RunWith(new FindingThresholds { KrbtgtDays = 90 }, Krbtgt(At.AddDays(-100))));
        Assert.Empty(RunWith(new FindingThresholds { KrbtgtDays = 365 }, Krbtgt(At.AddDays(-200))));
    }

    // ---------- Unsichere Protokolle ----------

    [Fact]
    public void Smb1_eingeschaltet_hoch()
    {
        var hit = Assert.Single(Run(Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = true }))));
        Assert.Equal("smb1", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("smb1|zzz qa srv01.example.invalid|server", hit.Key);
        Assert.Empty(Run(Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = false }))));
    }

    [Fact]
    public void Windows_ohne_Betriebssystem_wird_uebergangen()
    {
        var output = Out("windows", new JsonObject { ["smbServer"] = new JsonObject { ["EnableSMB1Protocol"] = true } }, host: WinHost);
        Assert.Empty(Run(output));
    }

    private static CollectorOutput NetCli(bool telnet) => Out("netcli", new JsonObject
    {
        ["netcli"] = new JsonObject
        {
            ["system"] = new JsonObject { ["hostname"] = "ZZZ QA SW01" },
            ["summary"] = new JsonObject { ["telnet"] = telnet },
        },
    }, target: "192.0.2.80");

    [Fact]
    public void Telnet_erlaubt_hoch()
    {
        var hit = Assert.Single(Run(NetCli(true)));
        Assert.Equal("telnet", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("telnet|zzz qa sw01|", hit.Key);
        Assert.Empty(Run(NetCli(false)));
    }

    [Fact]
    public void Snmp_v2c_mittel()
    {
        var hit = Assert.Single(Run(Snmp(new JsonObject { ["version"] = "v2c" }, "ZZZ QA SW02")));
        Assert.Equal("snmpv2c", hit.Rule);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Equal("snmpv2c|zzz qa sw02|", hit.Key);
        Assert.Equal(DocumentBuilder.Chapters.Snmp, hit.Chapter);
        Assert.Empty(Run(Snmp(new JsonObject { ["version"] = "v3" }, "ZZZ QA SW02")));
    }

    [Theory]
    [InlineData("ups", DocumentBuilder.Chapters.Ups)]
    [InlineData("storage", DocumentBuilder.Chapters.Storage)]
    [InlineData("switch", DocumentBuilder.Chapters.Snmp)]
    public void Snmp_Kapitel_nach_Klasse(string cls, string chapter)
    {
        var hit = Assert.Single(Run(Snmp(new JsonObject { ["version"] = "v2c", ["class"] = cls }, "ZZZ QA DEV01")));
        Assert.Equal(chapter, hit.Chapter);
    }

    [Fact]
    public void Kapitel_Stichproben()
    {
        Assert.Equal(DocumentBuilder.Chapters.NetCli, Assert.Single(Run(NetCli(true))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Linux, Assert.Single(Run(LinuxUpdates(true))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.ActiveDirectory, Assert.Single(Run(Krbtgt(At.AddDays(-400)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Vsphere, Assert.Single(Run(SnapshotOutput("vcenter", At.AddDays(-40)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Windows, Assert.Single(Run(SnapshotOutput("hyperv", At.AddDays(-40)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Proxmox, Assert.Single(Run(SnapshotOutput("proxmox", At.AddDays(-40)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Ups, Assert.Single(Run(UpsAge(2000, cls: "ups"))).Chapter);
    }

    // ---------- Updates und Virenschutz ----------

    private static CollectorOutput Hotfixes(DateTimeOffset newest) => Windows(("hotfixes", new JsonArray(
        new JsonObject { ["HotFixID"] = "KB0000001", ["InstalledOn"] = Iso(newest.AddDays(-300)) },
        new JsonObject { ["HotFixID"] = "KB0000002", ["InstalledOn"] = Iso(newest) })));

    [Fact]
    public void Hotfix_neuestes_Update_ab_60_Tagen()
    {
        var hit = Assert.Single(Run(Hotfixes(At.AddDays(-60))));
        Assert.Equal("updates|zzz qa srv01.example.invalid|windows", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        // Das neueste zählt, nicht das älteste.
        Assert.Empty(Run(Hotfixes(At.AddDays(-60).AddMinutes(1))));
    }

    [Fact]
    public void Hotfix_ohne_Liste_kein_Befund()
    {
        Assert.Empty(Run(Windows(("hotfixes", new JsonArray()))));
    }

    [Fact]
    public void Hotfix_Schwelle_einstellbar()
    {
        Assert.Empty(Run(Hotfixes(At.AddDays(-40))));
        Assert.Single(RunWith(new FindingThresholds { HotfixDays = 30 }, Hotfixes(At.AddDays(-40))));
        Assert.Empty(RunWith(new FindingThresholds { HotfixDays = 90 }, Hotfixes(At.AddDays(-80))));
    }

    /// <summary>Defender-Daten; <paramref name="otherProduct"/> steht als weiterer Eintrag im Sicherheitscenter.</summary>
    private static CollectorOutput Defender(DateTimeOffset signatures, bool enabled = true, string? otherProduct = null)
    {
        var av = new JsonObject
        {
            ["defender"] = new JsonObject { ["AntivirusEnabled"] = enabled, ["AntivirusSignatureLastUpdated"] = Iso(signatures) },
            ["securityCenter"] = new JsonArray(new JsonObject { ["displayName"] = "Windows Defender" }),
        };
        if (otherProduct is not null) av["securityCenter"]!.AsArray().Add(new JsonObject { ["displayName"] = otherProduct });
        return Windows(("antivirus", av));
    }

    [Fact]
    public void Defender_nur_wenn_aktiver_Virenschutz()
    {
        var old = At.AddDays(-30);
        Assert.Single(Run(Defender(old)));
        Assert.Empty(Run(Defender(old, enabled: false)));
        Assert.Empty(Run(Defender(old, otherProduct: "ZZZ QA Endpoint Protection")));
    }

    [Fact]
    public void Defender_Signaturen_ab_sieben_Tagen()
    {
        var hit = Assert.Single(Run(Defender(At.AddDays(-7))));
        Assert.Equal("defender|zzz qa srv01.example.invalid|signaturen", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(Defender(At.AddDays(-7).AddMinutes(1))));
    }

    [Fact]
    public void Defender_Schwelle_einstellbar()
    {
        Assert.Empty(RunWith(new FindingThresholds { DefenderDays = 14 }, Defender(At.AddDays(-10))));
        Assert.Single(RunWith(new FindingThresholds { DefenderDays = 2 }, Defender(At.AddDays(-2))));
    }

    private static CollectorOutput LinuxUpdates(params bool[] security) => Linux(new JsonObject
    {
        ["packages"] = new JsonObject
        {
            ["updates"] = new JsonArray(security.Select((s, i) => (JsonNode?)new JsonObject { ["name"] = $"zzz-qa-paket{i}", ["security"] = s }).ToArray()),
        },
    });

    [Fact]
    public void Linux_Sicherheitsupdates_mittel()
    {
        var hit = Assert.Single(Run(LinuxUpdates(true, false, true)));
        Assert.Equal("linux-updates|zzz qa lnx01.example.invalid|sicherheit", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Contains("2 Sicherheitsupdates", hit.Text, StringComparison.Ordinal);
        Assert.Empty(Run(LinuxUpdates(false, false)));
    }

    // ---------- Status, Sortierung, Schlüssel ----------

    [Theory]
    [InlineData(CollectStatus.Failed, false)]
    [InlineData(CollectStatus.Skipped, false)]
    [InlineData(CollectStatus.Covered, false)]
    [InlineData(CollectStatus.Partial, true)]
    [InlineData(CollectStatus.Ok, true)]
    public void Nur_gelesene_Ausgaben_liefern_Befunde(CollectStatus status, bool expected)
    {
        var output = Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = true }));
        output.Status = status;
        Assert.Equal(expected, Run(output).Count == 1);
    }

    [Fact]
    public void Sortiert_nach_Prioritaet()
    {
        var found = Run(VeeamJob("Warning"), Krbtgt(At.AddDays(-400)), Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = true })));
        Assert.Equal(new[] { FindingPriority.High, FindingPriority.Medium, FindingPriority.Low }, found.Select(f => f.Priority).ToArray());
        Assert.Equal(new[] { "smb1", "krbtgt", "veeam-job-warnung" }, found.Select(f => f.Rule).ToArray());
    }

    /// <summary>Gemischter Lauf mit Befunden vieler Regeln; alle Zeiten relativ zu <paramref name="at"/>.</summary>
    private static CollectorOutput[] MixedRun(DateTimeOffset at) =>
    [
        SnapshotOutput("vcenter", at.AddDays(-45), at),
        Windows(at,
            ("certificates", new JsonArray(new JsonObject { ["subject"] = "CN=ZZZ QA Web", ["store"] = "LocalMachine\\My", ["notAfter"] = Iso(at.AddDays(5)) })),
            ("smbServer", new JsonObject { ["EnableSMB1Protocol"] = true }),
            ("volumes", new JsonArray(new JsonObject { ["DeviceID"] = "D:", ["FreeSpace"] = 5, ["Size"] = 1000 })),
            ("antivirus", new JsonObject
            {
                ["defender"] = new JsonObject { ["AntivirusEnabled"] = true, ["AntivirusSignatureLastUpdated"] = Iso(at.AddDays(-20)) },
            })),
        Veeam(new JsonObject
        {
            ["jobs"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA Job", ["enabled"] = true, ["lastResult"] = "Failed" }),
            ["license"] = new JsonObject { ["expires"] = Iso(at.AddDays(10)) },
        }, at),
        Ad(new JsonObject { ["domain"] = new JsonObject { ["dnsRoot"] = "Example.Invalid", ["krbtgtPasswordLastSet"] = Iso(at.AddDays(-500)) } }, at),
    ];

    [Fact]
    public void Schluessel_stabil_und_klein()
    {
        var first = Run(MixedRun(At)).Select(f => f.Key).ToList();
        Assert.Equal(8, first.Count);
        Assert.All(first, k => Assert.Equal(k.ToLowerInvariant(), k));
        Assert.Equal(first, Run(MixedRun(At)).Select(f => f.Key).ToList());

        // Späterer Lauf mit denselben Verhältnissen: dieselben Schlüssel, obwohl Texte (Tage, Daten) sich ändern dürfen.
        var later = Run(MixedRun(At.AddDays(10))).Select(f => f.Key).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(first.Order(StringComparer.Ordinal).ToList(), later);
    }
}
