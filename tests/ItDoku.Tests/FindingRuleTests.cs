using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Finding rules (<see cref="DocumentBuilder.SuggestFindings"/>): per rule one hit and one counter-check exactly at the
/// boundary the code draws (days rounded down; age from N days, expiry up to N days, free space below N%).
/// All times relative to the fixed query time, never to "now".
/// </summary>
public sealed class FindingRuleTests
{
    private static readonly DateTimeOffset At = new(2026, 6, 15, 10, 0, 0, TimeSpan.FromHours(2));

    private const string WinHost = "ZZZ QA SRV01.example.invalid";
    private const string LinuxHost = "ZZZ QA LNX01.example.invalid";
    private const string VeeamHost = "ZZZ QA VBR01.example.invalid";
    private const string DcHost = "ZZZ QA DC01.example.invalid";

    // ---------- Helpers ----------

    private static string Iso(DateTimeOffset d) => d.ToString("o", CultureInfo.InvariantCulture);

    private static CollectorOutput Out(string collector, JsonObject data, DateTimeOffset? at = null, CollectStatus status = CollectStatus.Ok,
        string? host = null, string target = "192.0.2.10") =>
        new() { Collector = collector, Target = target, HostName = host, CollectedAt = at ?? At, Status = status, Data = data };

    private static IReadOnlyList<FindingSuggestion> Run(params CollectorOutput[] outputs) => DocumentBuilder.SuggestFindings(outputs, new FindingThresholds());

    private static IReadOnlyList<FindingSuggestion> RunWith(FindingThresholds t, params CollectorOutput[] outputs) => DocumentBuilder.SuggestFindings(outputs, t);

    /// <summary>Windows output; without "os" the rule skips the whole device.</summary>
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

    /// <summary>vSphere source; "hosts" is included because only sources with inventory count as read
    /// (VsphereSources).</summary>
    private static CollectorOutput Vsphere(string collector, JsonObject vsphere, DateTimeOffset? at = null,
        string host = "ZZZ QA VC01.example.invalid", string target = "10.0.0.40")
    {
        vsphere["hosts"] ??= new JsonArray();
        return Out(collector, new JsonObject { ["vsphere"] = vsphere }, at, host: host, target: target);
    }

    private static CollectorOutput Proxmox(JsonObject proxmox, DateTimeOffset? at = null) =>
        Out("proxmox", new JsonObject { ["proxmox"] = proxmox }, at, host: "ZZZ QA PVE01.example.invalid", target: "10.0.0.50");

    private static CollectorOutput Snmp(JsonObject snmp, string name = "ZZZ QA UPS01", DateTimeOffset? at = null)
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

    // ---------- Snapshots and checkpoints ----------

    /// <summary>One snapshot per source; all sources go through the same age rule.</summary>
    private static CollectorOutput SnapshotOutput(string source, DateTimeOffset created, DateTimeOffset? at = null)
    {
        var snap = new JsonObject { ["name"] = "ZZZ QA before update", ["created"] = Iso(created) };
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
    public void Snapshot_at_threshold_is_a_finding_one_day_younger_is_not(string source)
    {
        var hit = Assert.Single(Run(SnapshotOutput(source, At.AddDays(-FindingThresholds.DefaultSnapshotDays))));
        Assert.Equal("snapshot", hit.Rule);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Contains("ZZZ QA VM01", hit.Subject, StringComparison.Ordinal);
        Assert.EndsWith("|zzz qa before update", hit.Key, StringComparison.Ordinal);
        if (source == "rvtools") Assert.Contains("RVTools export", hit.Text, StringComparison.Ordinal);

        // One minute younger: rounded down to 29 days.
        Assert.Empty(Run(SnapshotOutput(source, At.AddDays(-FindingThresholds.DefaultSnapshotDays).AddMinutes(1))));
    }

    [Fact]
    public void Snapshot_Proxmox_subject_with_vmid()
    {
        var hit = Assert.Single(Run(SnapshotOutput("proxmox", At.AddDays(-40))));
        Assert.Equal("101 ZZZ QA VM01", hit.Subject);
    }

    [Fact]
    public void Snapshot_threshold_is_configurable()
    {
        var tenDays = SnapshotOutput("vcenter", At.AddDays(-10));
        Assert.Empty(Run(tenDays));
        Assert.Single(RunWith(new FindingThresholds { SnapshotDays = 10 }, SnapshotOutput("vcenter", At.AddDays(-10))));
        // Higher threshold: the default hit disappears.
        Assert.Empty(RunWith(new FindingThresholds { SnapshotDays = 40 }, SnapshotOutput("vcenter", At.AddDays(-30))));
    }

    [Fact]
    public void Snapshot_seen_via_vcenter_and_esxi_counts_once()
    {
        var found = Run(SnapshotOutput("vcenter", At.AddDays(-50)), SnapshotOutput("esxi", At.AddDays(-50)));
        Assert.Single(found);
    }

    [Fact]
    public void Snapshot_rvtools_beside_live_of_same_environment_no_finding()
    {
        // Export (same server name) with an old snapshot that no longer exists live.
        var export = SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-5));
        var live = Vsphere("vcenter", new JsonObject { ["vms"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA VM01" }) });
        Assert.Empty(Run(live, export));
        // Counter-check: the export alone yields the finding.
        Assert.Single(Run(SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-5))));
    }

    [Fact]
    public void Snapshot_older_rvtools_export_of_same_environment_no_finding()
    {
        var older = SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-20));
        var newer = Vsphere("rvtools", new JsonObject { ["vms"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA VM01" }) }, At);
        Assert.Empty(Run(older, newer));
        // Counter-check: the export of another environment remains.
        var other = Vsphere("rvtools", new JsonObject { ["vms"] = new JsonArray() }, At, host: "ZZZ QA VC02.example.invalid", target: "10.0.0.45");
        Assert.Single(Run(SnapshotOutput("rvtools", At.AddDays(-60), At.AddDays(-20)), other));
    }

    [Fact]
    public void Snapshot_without_inventory_no_finding()
    {
        // Only service description, no "hosts": does not count as read.
        var output = SnapshotOutput("vcenter", At.AddDays(-60));
        output.Data["vsphere"]!.AsObject().Remove("hosts");
        Assert.Empty(Run(output));
    }

    [Fact]
    public void Snapshot_separator_in_name_causes_no_mixup()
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
        // Counter-check: the same VM with the same snapshot twice yields one finding.
        Assert.Single(Run(Vm("ZZZ QA a|b", "c"), Vm("ZZZ QA a|b", "c")));
    }

    // ---------- UPS ----------

    [Fact]
    public void Ups_reported_battery_replacement_is_high()
    {
        var hit = Assert.Single(Run(Snmp(new JsonObject { ["version"] = "v3", ["ups"] = new JsonObject { ["replaceBattery"] = true } })));
        Assert.Equal("ups-battery", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("ups-battery|zzz qa ups01|replace", hit.Key);

        Assert.Empty(Run(Snmp(new JsonObject { ["version"] = "v3", ["ups"] = new JsonObject { ["replaceBattery"] = false } })));
    }

    private static CollectorOutput UpsAge(int days, int? runYears = null, string? cls = null)
    {
        var ups = new JsonObject { ["batteryAge"] = new JsonObject { ["days"] = days, ["basis"] = "Battery replacement" } };
        if (runYears is { } y) ups["thresholds"] = new JsonObject { ["batteryAgeYears"] = y };
        return Snmp(new JsonObject { ["version"] = "v3", ["class"] = cls, ["ups"] = ups });
    }

    [Fact]
    public void Ups_battery_age_default_four_years()
    {
        // 4 × 365.25 = 1461 days.
        var hit = Assert.Single(Run(UpsAge(1461)));
        Assert.Equal("ups-battery|zzz qa ups01|age", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(UpsAge(1460)));
    }

    [Fact]
    public void Ups_battery_age_threshold_of_the_run_applies()
    {
        // 3 × 365.25 = 1095.75: from 1096 days.
        Assert.Single(Run(UpsAge(1096, runYears: 3)));
        Assert.Empty(Run(UpsAge(1095, runYears: 3)));
    }

    [Fact]
    public void Ups_battery_age_customer_threshold_beats_run_threshold()
    {
        var t = new FindingThresholds { UpsBatteryYears = 6 };
        Assert.Empty(RunWith(t, UpsAge(1461, runYears: 3)));
        // 6 × 365.25 = 2191.5: from 2192 days.
        Assert.Single(RunWith(t, UpsAge(2192, runYears: 3)));
        Assert.Empty(RunWith(t, UpsAge(2191, runYears: 3)));
        Assert.Single(RunWith(new FindingThresholds { UpsBatteryYears = 2 }, UpsAge(731)));
    }

    // ---------- Certificates ----------

    private static CollectorOutput Cert(DateTimeOffset notAfter, string? error = null, string? thumbprint = null, params string[] dnsNames)
    {
        var cert = new JsonObject { ["subject"] = "CN=ZZZ QA Web", ["store"] = "LocalMachine\\My", ["notAfter"] = Iso(notAfter) };
        if (error is not null) cert["error"] = error;
        if (thumbprint is not null) cert["thumbprint"] = thumbprint;
        if (dnsNames.Length > 0) cert["dnsNames"] = new JsonArray(dnsNames.Select(n => (JsonNode?)n).ToArray());
        return Windows(("certificates", new JsonArray(cert)));
    }

    [Theory]
    [InlineData(0, -1, "certificate-expired", FindingPriority.High)]   // expired one minute ago
    [InlineData(0, 0, "certificate", FindingPriority.Medium)]             // expires right now
    [InlineData(31, -1, "certificate", FindingPriority.Medium)]           // rounded down to 30 days
    [InlineData(31, 0, null, null)]                                      // 31 days: no finding
    public void Certificate_limits(int days, int minutes, string? rule, FindingPriority? expected)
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
    [InlineData(0, 60, "(today)")]
    [InlineData(1, 60, "(tomorrow)")]
    [InlineData(2, 60, "(in 2 days)")]
    public void Certificate_expiry_text(int days, int minutes, string expected)
    {
        var hit = Assert.Single(Run(Cert(At.AddDays(days).AddMinutes(minutes))));
        Assert.Contains(expected, hit.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Certificate_expiring_and_expired_have_different_keys()
    {
        var soon = Assert.Single(Run(Cert(At.AddDays(5)))).Key;
        var expired = Assert.Single(Run(Cert(At.AddDays(-5)))).Key;
        Assert.NotEqual(soon, expired);
        // Counter-check: two "expiring soon" states with different dates share the key.
        Assert.Equal(soon, Assert.Single(Run(Cert(At.AddDays(20)))).Key);
        Assert.Equal(expired, Assert.Single(Run(Cert(At.AddDays(-50)))).Key);
    }

    [Fact]
    public void Certificate_key_comes_from_identifier()
    {
        // With fingerprint: only that counts.
        var a = Assert.Single(Run(Cert(At.AddDays(5), thumbprint: "AB12CD"))).Key;
        Assert.Equal("certificate|zzz qa srv01.example.invalid|ab12cd", a);
        Assert.NotEqual(a, Assert.Single(Run(Cert(At.AddDays(5), thumbprint: "EF34AB"))).Key);
        // Without fingerprint: the order of the DNS names does not count, the names themselves do.
        var b = Assert.Single(Run(Cert(At.AddDays(5), null, null, "b.example.invalid", "a.example.invalid"))).Key;
        Assert.Equal(b, Assert.Single(Run(Cert(At.AddDays(9), null, null, "a.example.invalid", "b.example.invalid"))).Key);
        Assert.NotEqual(b, Assert.Single(Run(Cert(At.AddDays(5), null, null, "a.example.invalid"))).Key);
    }

    [Fact]
    public void Certificate_with_read_error_no_finding()
    {
        Assert.Empty(Run(Cert(At.AddDays(-100), error: "Private key not readable")));
        Assert.Single(Run(Cert(At.AddDays(-100))));
    }

    [Fact]
    public void Certificate_threshold_is_configurable()
    {
        Assert.Empty(Run(Cert(At.AddDays(60))));
        Assert.Single(RunWith(new FindingThresholds { CertificateDays = 90 }, Cert(At.AddDays(60))));
        Assert.Empty(RunWith(new FindingThresholds { CertificateDays = 10 }, Cert(At.AddDays(20))));
    }

    // ---------- Licenses and support ----------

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
    [InlineData("veeam", 61, -1, FindingPriority.Medium)]  // rounded down to 60 days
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
    public void License_limits(string source, int days, int minutes, FindingPriority? expected)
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
        Assert.Equal(expected == FindingPriority.High ? "license-expired" : "license", hit.Rule);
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
        if (source == "veeam-support") Assert.Contains("Veeam support", hit.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void License_key_stays_with_other_expiry()
    {
        Assert.Equal(Assert.Single(Run(VeeamLicense(At.AddDays(10)))).Key, Assert.Single(Run(VeeamLicense(At.AddDays(50)))).Key);
        Assert.Equal(Assert.Single(Run(VsphereLicense(At.AddDays(10)))).Key, Assert.Single(Run(VsphereLicense(At.AddDays(50)))).Key);
        // Counter-check: expired is a different key.
        Assert.NotEqual(Assert.Single(Run(VsphereLicense(At.AddDays(10)))).Key, Assert.Single(Run(VsphereLicense(At.AddDays(-10)))).Key);
    }

    [Fact]
    public void License_vsphere_same_edition_different_keys_two_findings()
    {
        JsonObject License(string keyEnd) => new()
        {
            ["name"] = "ZZZ QA vSphere Enterprise Plus", ["keyEnd"] = keyEnd, ["expiration"] = Iso(At.AddDays(10)),
        };
        var two = Run(Vsphere("vcenter", new JsonObject { ["licenses"] = new JsonArray(License("AAAAA"), License("BBBBB")) }));
        Assert.Equal(2, two.Count);
        // Counter-check: the same license reported twice yields one finding.
        Assert.Single(Run(Vsphere("vcenter", new JsonObject { ["licenses"] = new JsonArray(License("AAAAA"), License("AAAAA")) })));
    }

    [Fact]
    public void License_veeam_license_and_support_have_separate_keys()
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
    public void License_proxmox_invalid_subscription_is_high(string status)
    {
        var hit = Assert.Single(Run(ProxmoxSubscription(status)));
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("ZZZ QA PVE01", hit.Subject);
        Assert.Equal("license-expired|zzz qa pve01|subscription", hit.Key);
    }

    [Fact]
    public void License_proxmox_without_subscription_no_finding()
    {
        Assert.Empty(Run(ProxmoxSubscription("notfound")));
        Assert.Empty(Run(ProxmoxSubscription("active", At.AddYears(1))));
    }

    [Fact]
    public void License_threshold_is_configurable()
    {
        Assert.Single(Run(VeeamLicense(At.AddDays(45))));
        Assert.Empty(RunWith(new FindingThresholds { LicenseDays = 30 }, VeeamLicense(At.AddDays(45))));
        Assert.Empty(Run(VsphereLicense(At.AddDays(100))));
        Assert.Single(RunWith(new FindingThresholds { LicenseDays = 120 }, VsphereLicense(At.AddDays(100))));
    }

    // ---------- Free space ----------

    /// <summary>One storage location of 1000 bytes size per source.</summary>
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

    // Key from the technical identifier; "\" in the path is escaped as "\\".
    [Theory]
    [InlineData("windows", "free|zzz qa srv01.example.invalid|c:", DocumentBuilder.Chapters.Windows)]
    [InlineData("linux", "free|zzz qa lnx01.example.invalid|/var", DocumentBuilder.Chapters.Linux)]
    [InlineData("csv", @"free|zzz qa cl01|c:\\clusterstorage\\volume1", DocumentBuilder.Chapters.Cluster)]
    [InlineData("datastore", "free|vsphere|zzz qa ds01", DocumentBuilder.Chapters.Vsphere)]
    [InlineData("proxmox", "free|proxmox|local-lvm@zzz qa pve01", DocumentBuilder.Chapters.Proxmox)]
    [InlineData("veeam", "free|zzz qa vbr01.example.invalid|zzz qa repo", DocumentBuilder.Chapters.Veeam)]
    public void Free_below_ten_percent_is_a_finding_exactly_ten_is_not(string source, string key, string chapter)
    {
        var hit = Assert.Single(Run(FreeOutput(source, 99)));
        Assert.Equal("free", hit.Rule);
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
    public void Free_key_stays_with_other_reading(string source)
    {
        Assert.Equal(Assert.Single(Run(FreeOutput(source, 99))).Key, Assert.Single(Run(FreeOutput(source, 12, size: 4000))).Key);
    }

    [Fact]
    public void Free_separately_read_esxi_with_same_datastore_two_findings()
    {
        CollectorOutput Esxi(string host, string address) => Vsphere("esxi", new JsonObject
        {
            ["datastores"] = new JsonArray(new JsonObject { ["name"] = "datastore1", ["accessible"] = true, ["freeBytes"] = 1, ["capacityBytes"] = 1000 }),
        }, host: host, target: address);
        var found = Run(Esxi("ZZZ QA ESX01.example.invalid", "10.0.0.41"), Esxi("ZZZ QA ESX02.example.invalid", "10.0.0.42"));
        Assert.Equal(2, found.Count);
        Assert.Equal(new[] { "ZZZ QA ESX01.example.invalid", "ZZZ QA ESX02.example.invalid" }, found.Select(f => f.Subject).Order(StringComparer.Ordinal).ToArray());
        // Counter-check: the same host twice yields one finding.
        Assert.Single(Run(Esxi("ZZZ QA ESX01.example.invalid", "10.0.0.41"), Esxi("ZZZ QA ESX01.example.invalid", "10.0.0.41")));
    }

    [Fact]
    public void Free_without_size_no_finding()
    {
        Assert.Empty(Run(FreeOutput("windows", 0, size: 0)));
    }

    [Fact]
    public void Free_cluster_volume_only_with_cluster_name()
    {
        var output = Windows(("cluster", new JsonObject
        {
            ["volumes"] = new JsonArray(new JsonObject { ["path"] = "C:\\ClusterStorage\\Volume1", ["freeBytes"] = 1, ["sizeBytes"] = 1000 }),
        }));
        Assert.Empty(Run(output));
        Assert.Equal("ZZZ QA CL01", Assert.Single(Run(FreeOutput("csv", 1))).Subject);
    }

    [Fact]
    public void Free_unreachable_datastore_no_finding()
    {
        var output = Vsphere("vcenter", new JsonObject
        {
            ["datastores"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA DS01", ["accessible"] = false, ["freeBytes"] = 1, ["capacityBytes"] = 1000 }),
        });
        Assert.Empty(Run(output));
    }

    [Fact]
    public void Free_unavailable_proxmox_storage_no_finding()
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
    public void Free_threshold_is_configurable()
    {
        Assert.Empty(Run(FreeOutput("linux", 150)));
        Assert.Single(RunWith(new FindingThresholds { FreePercent = 20 }, FreeOutput("linux", 150)));
        Assert.Empty(RunWith(new FindingThresholds { FreePercent = 5 }, FreeOutput("linux", 60)));
        Assert.Single(RunWith(new FindingThresholds { FreePercent = 5 }, FreeOutput("linux", 49)));
    }

    [Fact]
    public void Free_key_without_readings()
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
    public void Hardware_redfish_defective_component_is_high()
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
    public void Keys_do_not_depend_on_the_language()
    {
        // Decisions are stored per customer; a run in the other language must find them again.
        var outputs = Redfish(RedfishData(cpuHealth: "Critical", driveFailurePredicted: true));
        FindingSuggestion english, german;
        using (Texts.Use(Language.English)) english = Assert.Single(Run(outputs));
        using (Texts.Use(Language.German)) german = Assert.Single(Run(outputs));
        Assert.Equal(english.Key, german.Key);
        Assert.NotEqual(english.Text, german.Text); // Counter-check: really two languages
    }

    [Fact]
    public void Hardware_new_fault_new_key()
    {
        var cpu = Assert.Single(Run(Redfish(RedfishData(cpuHealth: "Critical")))).Key;
        var cpuAndPsu = Assert.Single(Run(Redfish(RedfishData(cpuHealth: "Critical", psuHealth: "Warning")))).Key;
        Assert.NotEqual(cpu, cpuAndPsu);
        // Counter-check: same fault in the next run, same key.
        Assert.Equal(cpu, Assert.Single(Run(Redfish(RedfishData(cpuHealth: "Critical")))).Key);
    }

    [Fact]
    public void Hardware_redfish_failure_predicted()
    {
        Assert.Single(Run(Redfish(RedfishData(driveFailurePredicted: true))));
    }

    [Fact]
    public void Hardware_redfish_only_own_chassis()
    {
        Assert.Single(Run(Redfish(RedfishData(psuHealth: "Warning"))));
        // A power supply of a foreign chassis does not count for this system.
        Assert.Empty(Run(Redfish(RedfishData(psuHealth: "Warning", chassisId: "2"))));
    }

    [Fact]
    public void Hardware_degraded_raid_is_high()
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

    // ---------- Veeam jobs and configuration backup ----------

    private static CollectorOutput VeeamJob(string result, bool enabled = true) => Veeam(new JsonObject
    {
        ["jobs"] = new JsonArray(new JsonObject { ["name"] = "ZZZ QA Fileserver", ["enabled"] = enabled, ["lastResult"] = result, ["lastRun"] = Iso(At.AddHours(-8)) }),
    });

    [Theory]
    [InlineData("Failed", true, FindingPriority.High)]
    [InlineData("Warning", true, FindingPriority.Low)]
    [InlineData("Success", true, null)]
    [InlineData("Failed", false, null)]   // disabled job
    public void Veeam_Job(string result, bool enabled, FindingPriority? expected)
    {
        var found = Run(VeeamJob(result, enabled));
        if (expected is null)
        {
            Assert.Empty(found);
            return;
        }
        var hit = Assert.Single(found);
        var rule = expected == FindingPriority.High ? "veeam-job-error" : "veeam-job-warning";
        Assert.Equal(rule, hit.Rule);
        Assert.Equal(expected, hit.Priority);
        Assert.Equal(rule + "|zzz qa vbr01.example.invalid|zzz qa fileserver", hit.Key);
        Assert.Equal(DocumentBuilder.Chapters.Veeam, hit.Chapter);
    }

    [Fact]
    public void Veeam_job_warning_then_failure_have_different_keys()
    {
        var warning = Assert.Single(Run(VeeamJob("Warning"))).Key;
        var failed = Assert.Single(Run(VeeamJob("Failed"))).Key;
        Assert.NotEqual(warning, failed);
        // Counter-check: warning again, same key as before.
        Assert.Equal(warning, Assert.Single(Run(VeeamJob("Warning"))).Key);
    }

    private static CollectorOutput ConfigBackup(DateTimeOffset lastSuccess, bool enabled = true) => Veeam(new JsonObject
    {
        ["configBackup"] = new JsonObject { ["enabled"] = enabled, ["lastSuccess"] = Iso(lastSuccess) },
    });

    [Fact]
    public void Veeam_configuration_backup_from_seven_days()
    {
        var hit = Assert.Single(Run(ConfigBackup(At.AddDays(-7))));
        Assert.Equal("veeam-configuration", hit.Rule);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(ConfigBackup(At.AddDays(-7).AddMinutes(1))));
    }

    [Fact]
    public void Veeam_configuration_backup_disabled_no_finding()
    {
        Assert.Empty(Run(ConfigBackup(At.AddDays(-100), enabled: false)));
    }

    [Fact]
    public void Veeam_configuration_backup_threshold_is_configurable()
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
    public void Ad_failed_replication_is_high()
    {
        var hit = Assert.Single(Run(Replication(8524)));
        Assert.Equal("ad-replication", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        // Source and naming context are in one key part: the separator between them is escaped.
        Assert.Equal(@"ad-replication|zzz qa dc01.example.invalid|zzz qa dc02\|dc=example,dc=invalid", hit.Key);
        Assert.Contains("8524", hit.Text, StringComparison.Ordinal);
        Assert.Equal(DocumentBuilder.Chapters.ActiveDirectory, hit.Chapter);

        Assert.Empty(Run(Replication(0)));
    }

    private static CollectorOutput Krbtgt(DateTimeOffset lastSet) => Ad(new JsonObject
    {
        ["domain"] = new JsonObject { ["dnsRoot"] = "example.invalid", ["krbtgtPasswordLastSet"] = Iso(lastSet) },
    });

    [Fact]
    public void Ad_krbtgt_from_180_days()
    {
        var hit = Assert.Single(Run(Krbtgt(At.AddDays(-180))));
        Assert.Equal("krbtgt|example.invalid|password", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(Krbtgt(At.AddDays(-180).AddMinutes(1))));
    }

    [Fact]
    public void Ad_krbtgt_threshold_is_configurable()
    {
        Assert.Empty(Run(Krbtgt(At.AddDays(-100))));
        Assert.Single(RunWith(new FindingThresholds { KrbtgtDays = 90 }, Krbtgt(At.AddDays(-100))));
        Assert.Empty(RunWith(new FindingThresholds { KrbtgtDays = 365 }, Krbtgt(At.AddDays(-200))));
    }

    // ---------- Insecure protocols ----------

    [Fact]
    public void Smb1_enabled_is_high()
    {
        var hit = Assert.Single(Run(Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = true }))));
        Assert.Equal("smb1", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("smb1|zzz qa srv01.example.invalid|server", hit.Key);
        Assert.Empty(Run(Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = false }))));
    }

    [Fact]
    public void Windows_without_operating_system_is_skipped()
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
    public void Telnet_allowed_is_high()
    {
        var hit = Assert.Single(Run(NetCli(true)));
        Assert.Equal("telnet", hit.Rule);
        Assert.Equal(FindingPriority.High, hit.Priority);
        Assert.Equal("telnet|zzz qa sw01|", hit.Key);
        Assert.Empty(Run(NetCli(false)));
    }

    [Fact]
    public void Snmp_v2c_is_medium()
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
    public void Snmp_chapter_by_class(string cls, string chapter)
    {
        var hit = Assert.Single(Run(Snmp(new JsonObject { ["version"] = "v2c", ["class"] = cls }, "ZZZ QA DEV01")));
        Assert.Equal(chapter, hit.Chapter);
    }

    [Fact]
    public void Chapter_samples()
    {
        Assert.Equal(DocumentBuilder.Chapters.NetCli, Assert.Single(Run(NetCli(true))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Linux, Assert.Single(Run(LinuxUpdates(true))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.ActiveDirectory, Assert.Single(Run(Krbtgt(At.AddDays(-400)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Vsphere, Assert.Single(Run(SnapshotOutput("vcenter", At.AddDays(-40)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Windows, Assert.Single(Run(SnapshotOutput("hyperv", At.AddDays(-40)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Proxmox, Assert.Single(Run(SnapshotOutput("proxmox", At.AddDays(-40)))).Chapter);
        Assert.Equal(DocumentBuilder.Chapters.Ups, Assert.Single(Run(UpsAge(2000, cls: "ups"))).Chapter);
    }

    // ---------- Updates and antivirus ----------

    private static CollectorOutput Hotfixes(DateTimeOffset newest) => Windows(("hotfixes", new JsonArray(
        new JsonObject { ["HotFixID"] = "KB0000001", ["InstalledOn"] = Iso(newest.AddDays(-300)) },
        new JsonObject { ["HotFixID"] = "KB0000002", ["InstalledOn"] = Iso(newest) })));

    [Fact]
    public void Hotfix_newest_update_from_60_days()
    {
        var hit = Assert.Single(Run(Hotfixes(At.AddDays(-60))));
        Assert.Equal("updates|zzz qa srv01.example.invalid|windows", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        // The newest counts, not the oldest.
        Assert.Empty(Run(Hotfixes(At.AddDays(-60).AddMinutes(1))));
    }

    [Fact]
    public void Hotfix_without_list_no_finding()
    {
        Assert.Empty(Run(Windows(("hotfixes", new JsonArray()))));
    }

    [Fact]
    public void Hotfix_threshold_is_configurable()
    {
        Assert.Empty(Run(Hotfixes(At.AddDays(-40))));
        Assert.Single(RunWith(new FindingThresholds { HotfixDays = 30 }, Hotfixes(At.AddDays(-40))));
        Assert.Empty(RunWith(new FindingThresholds { HotfixDays = 90 }, Hotfixes(At.AddDays(-80))));
    }

    /// <summary>Defender data; <paramref name="otherProduct"/> is a further entry in the security center.</summary>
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
    public void Defender_only_if_active_antivirus()
    {
        var old = At.AddDays(-30);
        Assert.Single(Run(Defender(old)));
        Assert.Empty(Run(Defender(old, enabled: false)));
        Assert.Empty(Run(Defender(old, otherProduct: "ZZZ QA Endpoint Protection")));
    }

    [Fact]
    public void Defender_signatures_from_seven_days()
    {
        var hit = Assert.Single(Run(Defender(At.AddDays(-7))));
        Assert.Equal("defender|zzz qa srv01.example.invalid|signatures", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Empty(Run(Defender(At.AddDays(-7).AddMinutes(1))));
    }

    [Fact]
    public void Defender_threshold_is_configurable()
    {
        Assert.Empty(RunWith(new FindingThresholds { DefenderDays = 14 }, Defender(At.AddDays(-10))));
        Assert.Single(RunWith(new FindingThresholds { DefenderDays = 2 }, Defender(At.AddDays(-2))));
    }

    private static CollectorOutput LinuxUpdates(params bool[] security) => Linux(new JsonObject
    {
        ["packages"] = new JsonObject
        {
            ["updates"] = new JsonArray(security.Select((s, i) => (JsonNode?)new JsonObject { ["name"] = $"zzz-qa-pkg{i}", ["security"] = s }).ToArray()),
        },
    });

    [Fact]
    public void Linux_security_updates_are_medium()
    {
        var hit = Assert.Single(Run(LinuxUpdates(true, false, true)));
        Assert.Equal("linux-updates|zzz qa lnx01.example.invalid|security", hit.Key);
        Assert.Equal(FindingPriority.Medium, hit.Priority);
        Assert.Contains("2 security updates", hit.Text, StringComparison.Ordinal);
        Assert.Empty(Run(LinuxUpdates(false, false)));
    }

    // ---------- Status, sorting, keys ----------

    [Theory]
    [InlineData(CollectStatus.Failed, false)]
    [InlineData(CollectStatus.Skipped, false)]
    [InlineData(CollectStatus.Covered, false)]
    [InlineData(CollectStatus.Partial, true)]
    [InlineData(CollectStatus.Ok, true)]
    public void Only_read_outputs_yield_findings(CollectStatus status, bool expected)
    {
        var output = Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = true }));
        output.Status = status;
        Assert.Equal(expected, Run(output).Count == 1);
    }

    [Fact]
    public void Sorted_by_priority()
    {
        var found = Run(VeeamJob("Warning"), Krbtgt(At.AddDays(-400)), Windows(("smbServer", new JsonObject { ["EnableSMB1Protocol"] = true })));
        Assert.Equal(new[] { FindingPriority.High, FindingPriority.Medium, FindingPriority.Low }, found.Select(f => f.Priority).ToArray());
        Assert.Equal(new[] { "smb1", "krbtgt", "veeam-job-warning" }, found.Select(f => f.Rule).ToArray());
    }

    /// <summary>Mixed run with findings from many rules; all times relative to <paramref name="at"/>.</summary>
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
    public void Keys_are_stable_and_lowercase()
    {
        var first = Run(MixedRun(At)).Select(f => f.Key).ToList();
        Assert.Equal(8, first.Count);
        Assert.All(first, k => Assert.Equal(k.ToLowerInvariant(), k));
        Assert.Equal(first, Run(MixedRun(At)).Select(f => f.Key).ToList());

        // Later run with the same conditions: same keys, although texts (days, dates) may change.
        var later = Run(MixedRun(At.AddDays(10))).Select(f => f.Key).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(first.Order(StringComparer.Ordinal).ToList(), later);
    }
}
