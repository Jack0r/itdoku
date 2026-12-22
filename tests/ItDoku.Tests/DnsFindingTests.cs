using System.Net;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Discovery;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Finding rules for DNS (dns-ptr-missing, dns-ptr-mismatch) and the effects of the new connection name from DNS on run
/// comparison and editing. Pure functions, no network. Test data: 10.0.0.x, 192.0.2.x, example.invalid, ZZZ QA, MAC
/// 00-00-5E-00-53-xx.
/// </summary>
public sealed class DnsFindingTests
{
    private const string DnsServer = "10.0.0.2";
    private const string Mac = "00-00-5E-00-53-21";
    private static readonly DateTimeOffset Date = new(2026, 7, 20, 9, 0, 0, TimeSpan.FromHours(2));

    private static Target Device(TargetKind kind, string check, string address = "10.0.0.21", string? server = DnsServer,
        string? name = "zzzqa-lnx01.example.invalid", params int[] ports)
    {
        var t = new Target { Address = address, Kind = kind, OpenPorts = [.. ports] };
        if (server is not null) DnsNames.Apply(t, new DnsNames.Result(server, check, check == TargetFacts.DnsMissing ? null : name, false));
        return t;
    }

    private static CollectorOutput WindowsOutput(string target, int productType) => new()
    {
        Collector = "windows", Target = target, HostName = "zzzqa-win01.example.invalid", CollectedAt = Date,
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["ProductType"] = productType },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = "zzzqa-win01" },
        },
    };

    private static List<FindingSuggestion> Dns(IReadOnlyList<Target> targets, params CollectorOutput[] outputs) =>
        DocumentBuilder.SuggestFindings(outputs, new FindingThresholds(), targets).Where(f => f.Rule.StartsWith("dns-", StringComparison.Ordinal)).ToList();

    // ---------- Rules ----------

    [Fact]
    public void Server_without_ptr_gets_a_low_finding_in_the_devices_chapter()
    {
        var f = Assert.Single(Dns([Device(TargetKind.Linux, TargetFacts.DnsMissing)]));
        Assert.Equal("dns-ptr-missing", f.Rule);
        Assert.Equal(FindingPriority.Low, f.Priority);
        Assert.Equal(DocumentBuilder.Chapters.Devices, f.Chapter);
        Assert.Equal("dns-ptr-missing|10.0.0.21|", f.Key);
        Assert.StartsWith("Linux 10.0.0.21: no PTR record in DNS", f.Text);
        Assert.EndsWith($"(queried from {DnsServer}).", f.Text);
        // Counter-check: without a device list no DNS rules.
        Assert.Empty(DocumentBuilder.SuggestFindings([], new FindingThresholds()));
    }

    [Fact]
    public void Server_with_stale_ptr_gets_a_finding_naming_the_ptr()
    {
        var f = Assert.Single(Dns([Device(TargetKind.Hypervisor, TargetFacts.DnsDiffers, name: "zzzqa-old.example.invalid")]));
        Assert.Equal("dns-ptr-mismatch", f.Rule);
        Assert.Equal(FindingPriority.Low, f.Priority);
        Assert.Contains("zzzqa-old.example.invalid", f.Text);
        Assert.Contains("does not point to 10.0.0.21", f.Text);
        Assert.EndsWith($"(queried from {DnsServer}).", f.Text);
    }

    [Theory]
    [InlineData(TargetFacts.DnsOk)]
    [InlineData(TargetFacts.DnsNoAnswer)]
    [InlineData(TargetFacts.DnsUnverified)]
    public void Ok_unanswered_and_unverified_give_no_finding(string check)
    {
        Assert.Empty(Dns([Device(TargetKind.Linux, check)]));
        Assert.Single(Dns([Device(TargetKind.Linux, TargetFacts.DnsMissing)])); // Positive control
    }

    [Fact]
    public void Only_answers_of_a_customer_dns_server_count()
    {
        // Via Windows, "no PTR" cannot be distinguished from "outdated"; without a source nothing was asked at all.
        Assert.Empty(Dns([Device(TargetKind.Linux, TargetFacts.DnsMissing, server: TargetFacts.DnsWindows)]));
        Assert.Empty(Dns([Device(TargetKind.Linux, TargetFacts.DnsDiffers, server: TargetFacts.DnsWindows)]));
        var noSource = new Target { Address = "10.0.0.21", Kind = TargetKind.Linux };
        noSource.Fingerprints[TargetFacts.DnsCheck] = TargetFacts.DnsMissing;
        Assert.Empty(Dns([noSource]));
        Assert.Single(Dns([Device(TargetKind.Linux, TargetFacts.DnsMissing, server: "10.0.0.3")]));
    }

    [Theory]
    [InlineData(TargetKind.Linux, true)]
    [InlineData(TargetKind.Hypervisor, true)]
    [InlineData(TargetKind.Storage, true)]
    [InlineData(TargetKind.Windows, false)] // without query and without DC ports: could be a workstation
    [InlineData(TargetKind.Printer, false)]
    [InlineData(TargetKind.NetworkDevice, false)]
    [InlineData(TargetKind.Bmc, false)]
    [InlineData(TargetKind.Ups, false)]
    [InlineData(TargetKind.Other, false)]
    public void Only_servers_get_dns_findings(TargetKind kind, bool finding) =>
        Assert.Equal(finding ? 1 : 0, Dns([Device(kind, TargetFacts.DnsMissing)]).Count);

    [Fact]
    public void Windows_counts_as_server_with_dc_ports_or_server_product_type()
    {
        Assert.Empty(Dns([Device(TargetKind.Windows, TargetFacts.DnsMissing, ports: [88])]));
        Assert.Empty(Dns([Device(TargetKind.Windows, TargetFacts.DnsMissing, ports: [389])]));
        Assert.Single(Dns([Device(TargetKind.Windows, TargetFacts.DnsMissing, ports: [88, 389])]));

        var win = Device(TargetKind.Windows, TargetFacts.DnsMissing);
        Assert.Empty(Dns([win], WindowsOutput("10.0.0.21", 1))); // Workstation
        Assert.Single(Dns([win], WindowsOutput("10.0.0.21", 2))); // DC
        Assert.Single(Dns([win], WindowsOutput("10.0.0.21", 3))); // Server
        // The server output of another device does not count.
        Assert.Empty(Dns([win], WindowsOutput("10.0.0.22", 3)));
    }

    [Fact]
    public void Deselected_device_gets_no_finding()
    {
        var t = Device(TargetKind.Linux, TargetFacts.DnsMissing);
        t.Excluded = true;
        Assert.Empty(Dns([t]));
    }

    [Fact]
    public void Key_is_the_address_and_stays_when_the_name_changes()
    {
        // The PTR belongs to the address: the key is always the address, even if a MAC is known; name and MAC do not count.
        var a = Device(TargetKind.Linux, TargetFacts.DnsDiffers, name: "zzzqa-a.example.invalid");
        a.Fingerprints[TargetFacts.Mac] = Mac;
        var b = Device(TargetKind.Linux, TargetFacts.DnsDiffers, name: "zzzqa-b.example.invalid");
        b.HostName = "zzzqa-b.example.invalid";
        var fa = Assert.Single(Dns([a]));
        var fb = Assert.Single(Dns([b]));
        Assert.Equal("dns-ptr-mismatch|10.0.0.21|", fa.Key);
        Assert.Equal(fa.Key, fb.Key);
        Assert.NotEqual(fa.Text, fb.Text);
        // Counter-check: the same MAC under a new address is a different finding.
        var moved = Device(TargetKind.Linux, TargetFacts.DnsDiffers, address: "10.0.0.31", name: "zzzqa-a.example.invalid");
        moved.Fingerprints[TargetFacts.Mac] = Mac;
        Assert.Equal("dns-ptr-mismatch|10.0.0.31|", Assert.Single(Dns([moved])).Key);
    }

    // ---------- Editing ----------

    private static CustomerRedaction Redaction(Action<CustomerRedaction>? change = null)
    {
        var r = new CustomerRedaction { Customer = "ZZZ QA Customer" };
        change?.Invoke(r);
        return r;
    }

    [Fact]
    public void Hidden_device_gets_no_dns_finding()
    {
        IReadOnlyList<Target> targets = [Device(TargetKind.Linux, TargetFacts.DnsMissing), Device(TargetKind.Storage, TargetFacts.DnsMissing, address: "10.0.0.22")];
        var hidden = Redaction(r => r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["10.0.0.21"] }));
        var s = DocumentRedaction.SuggestFindings(hidden, targets, []);
        Assert.Equal(["dns-ptr-missing|10.0.0.22|"], s.Select(f => f.Key));
        // Counter-check: without hiding, both.
        Assert.Equal(2, DocumentRedaction.SuggestFindings(Redaction(), targets, []).Count);
    }

    private static string Html(DocumentModel doc) => WebUtility.HtmlDecode(HtmlRenderer.Render(doc));

    [Fact]
    public void Accepted_dns_finding_reaches_the_document_unless_chapter_or_device_is_hidden()
    {
        IReadOnlyList<Target> targets = [Device(TargetKind.Linux, TargetFacts.DnsMissing)];
        const string key = "dns-ptr-missing|10.0.0.21|";
        const string text = "no PTR record in DNS (queried from 10.0.0.2)";
        void Accept(CustomerRedaction r) => r.Findings.Add(new FindingChoice { Key = key, Decision = FindingDecision.Accepted });

        var shown = DocumentBuilder.Build("ZZZ QA Customer", [], Date, targets, redaction: new RedactionInput(Redaction(Accept)));
        Assert.Contains(shown.Sections, s => s.Id == DocumentBuilder.Chapters.Findings);
        Assert.Contains(text, Html(shown));

        var chapterHidden = DocumentBuilder.Build("ZZZ QA Customer", [], Date, targets, redaction: new RedactionInput(Redaction(r =>
        {
            Accept(r);
            r.Chapters.Add(new ChapterRedaction { Id = DocumentBuilder.Chapters.Devices, Hidden = true });
        })));
        Assert.DoesNotContain(text, Html(chapterHidden));

        var deviceHidden = DocumentBuilder.Build("ZZZ QA Customer", [], Date, targets, redaction: new RedactionInput(Redaction(r =>
        {
            Accept(r);
            r.HiddenDevices.Add(new HiddenDevice { Label = "ZZZ QA", Addresses = ["10.0.0.21"] });
        })));
        Assert.DoesNotContain(text, Html(deviceHidden));
    }

    // ---------- Regressions caused by the new connection name ----------

    private static Target Plain(string address = "192.0.2.10") => new() { Address = address, Kind = TargetKind.Linux, OpenPorts = [22] };

    private static Target Named(string address = "192.0.2.10", string name = "zzzqa-lnx01.example.invalid")
    {
        var t = Plain(address);
        DnsNames.Apply(t, new DnsNames.Result(DnsServer, TargetFacts.DnsOk, name, true));
        Assert.Equal(name, t.HostName); // the real path sets the connection name
        return t;
    }

    private static RunData Run(string folder, DateTimeOffset start, params Target[] targets) =>
        new(new RunSide(folder, "ZZZ QA Customer", start, ["192.0.2.0/24"], []), [], targets.ToList());

    [Fact]
    public void Run_comparison_recognizes_a_device_that_got_a_dns_name()
    {
        var old = Run("2026-07-06_090000", Date.AddDays(-14), Plain(), Plain("192.0.2.11"));
        var renamed = Run("2026-07-20_090000", Date, Named(), Plain("192.0.2.11"));
        var c = RunComparer.Compare(old, renamed, TestContext.Current.CancellationToken);
        Assert.DoesNotContain(c.Changes, x => x.Area == CompareArea.Devices && x.Kind is ChangeKind.Added or ChangeKind.Removed);

        // Counter-check: a really different device under a new address appears as a change.
        var other = Run("2026-07-20_090000", Date, Named("192.0.2.12"), Plain("192.0.2.11"));
        var d = RunComparer.Compare(old, other, TestContext.Current.CancellationToken);
        Assert.Contains(d.Changes, x => x.Area == CompareArea.Devices && x.Kind is ChangeKind.Added or ChangeKind.Removed);
    }

    [Fact]
    public void Hidden_device_stays_hidden_after_getting_a_dns_name()
    {
        // Hidden when it had only an address (this is how editing stores it from the selection).
        var before = DocumentRedaction.DeviceChoices(null, [Plain()], []).Single();
        Assert.Empty(before.Facts.Names);
        var r = Redaction(x => x.HiddenDevices.Add(before.Facts));

        var after = DocumentRedaction.DeviceChoices(r, [Named(), Plain("192.0.2.11")], []);
        Assert.True(after.Single(c => c.Addresses.Contains("192.0.2.10")).Hidden);
        Assert.False(after.Single(c => c.Addresses.Contains("192.0.2.11")).Hidden); // Counter-check
        Assert.Empty(DocumentRedaction.Unmatched(r, [Named(), Plain("192.0.2.11")], []));
    }

    [Fact]
    public void Hidden_device_with_netbios_name_stays_hidden_after_getting_a_dns_name()
    {
        var nb = Plain();
        nb.Fingerprints[TargetFacts.NetBiosName] = "ZZZQA-LNX01";
        var saved = DocumentRedaction.DeviceChoices(null, [nb], []).Single().Facts;
        Assert.NotEmpty(saved.Names);
        var r = Redaction(x => x.HiddenDevices.Add(saved));

        var later = Named(name: "zzzqa-other.example.invalid");
        later.Fingerprints[TargetFacts.NetBiosName] = "ZZZQA-LNX01";
        Assert.True(DocumentRedaction.DeviceChoices(r, [later], []).Single().Hidden);
    }
}
