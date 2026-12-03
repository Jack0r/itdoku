using System.Net.Sockets;
using System.Text.Json;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Access;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;

namespace ItDoku.Tests;

/// <summary>Katalog „Konten und Rechte“: eine Stelle für Datenblatt, Liste, Formular und Behebung.</summary>
public sealed class AccessCatalogTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static string RepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return Path.Combine(dir.FullName, relative);
    }

    /// <summary>Zeilen der Tabelle „| System | Empfohlenes Konto |“ im Datenblatt.</summary>
    private static List<(string Title, string Setup)> DatenblattRows()
    {
        var lines = File.ReadAllLines(RepoFile("docs/Datenblatt.md"));
        var start = Array.IndexOf(lines, "| System | Empfohlenes Konto |");
        Assert.True(start >= 0, "Tabelle „Konten und Rechte“ fehlt im Datenblatt");
        var rows = new List<(string, string)>();
        foreach (var line in lines.Skip(start + 2))
        {
            if (!line.StartsWith("| ", StringComparison.Ordinal)) break;
            var cells = line[2..^2].Split(" | ", 2);
            rows.Add((cells[0], cells[1]));
        }
        return rows;
    }

    [Fact]
    public void DatenblattAccessTableMatchesCatalog()
    {
        var rows = DatenblattRows();
        Assert.Equal(rows, AccessCatalog.All.Select(g => (g.Title, g.Setup)).ToList());
        // Gegenprobe: Der Vergleich erkennt eine Abweichung in einem einzigen Zeichen.
        var changed = rows.Select((r, i) => i == 3 ? (r.Title, r.Setup + ".") : r).ToList();
        Assert.NotEqual(changed, AccessCatalog.All.Select(g => (g.Title, g.Setup)).ToList());
    }

    [Fact]
    public void Keys_are_unique_and_platforms_exist_in_the_device_list()
    {
        Assert.Equal(AccessCatalog.All.Count, AccessCatalog.All.Select(g => g.Key).Distinct().Count());
        var ids = DeviceList.Ids.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var g in AccessCatalog.All)
        {
            foreach (var p in g.Platforms) Assert.True(ids.Contains(p), $"{g.Key}: Plattform {p} gibt es nicht");
            Assert.NotEmpty(g.Kinds);
            Assert.False(string.IsNullOrWhiteSpace(g.Account));
        }
        // Eine Plattform gehört zu genau einem Eintrag.
        var all = AccessCatalog.All.SelectMany(g => g.Platforms).ToList();
        Assert.Equal(all.Count, all.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void Every_collector_and_every_api_key_platform_has_an_entry()
    {
        foreach (var c in CollectorCatalog.All)
            Assert.True(AccessCatalog.All.Any(g => g.Collectors.Contains(c.Name)), $"kein Eintrag für Collector {c.Name}");
        foreach (var p in ApiKeyPlatforms.All)
        {
            var g = AccessCatalog.ForPlatform(p.Id);
            Assert.NotNull(g);
            Assert.Contains(CredentialKind.ApiKey, g.Kinds);
            Assert.Equal(p.Purpose, g.Purpose);
        }
        // Gegenprobe: unbekannte Namen ergeben keinen Eintrag.
        Assert.Null(AccessCatalog.Find("gibtsnicht", null));
        Assert.Null(AccessCatalog.ForPlatform("gibtsnicht"));
    }

    [Fact]
    public void Profile_hints_with_purpose_all_match_the_collectors()
    {
        // „Alle Systeme“ im Formular nur dort nennen, wo der Collector ein solches Profil auch annimmt (lokal oder mit Domäne).
        var all = AccessCatalog.ForProfile(CredentialKind.UserPassword, CredentialPurpose.All);
        foreach (var g in AccessCatalog.All.Where(g => g.Kinds.Contains(CredentialKind.UserPassword)))
            foreach (var name in g.Collectors)
            {
                var collector = CollectorCatalog.All.Single(c => c.Name == name);
                var accepted = new[] { "qa", @"ZZZQA\qa" }.Any(user => CollectorCatalog.Fits(collector,
                    new CredentialProfile { Name = "ZZZ QA", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.All }));
                Assert.True(accepted == all.Contains(g), $"{g.Key}: Collector {name} nimmt „Alle Systeme“ {(accepted ? "" : "nicht ")}an");
            }
    }

    [Fact]
    public void Every_listed_platform_leads_to_an_entry_of_its_collector()
    {
        // Jede Plattform der Geräteliste: Eintrag mit passendem Collector; Netzwerkgeräte (SSH) mit Zweck „Netzwerkgeräte“.
        foreach (var id in DeviceList.Ids)
        {
            var g = AccessCatalog.ForPlatform(id);
            Assert.True(g is not null, $"kein Eintrag für Plattform {id}");
            Assert.Contains(g.Collectors, c => AccessCatalog.Find(c, id) == g);
        }
        foreach (var id in ItDoku.Collectors.NetCli.NetPlatforms.Ids)
            Assert.Equal(CredentialPurpose.Network, AccessCatalog.ForPlatform(id)!.Purpose);
        // Gegenprobe: ohne Plattform kein geratener Eintrag unter mehreren plattformgebundenen.
        Assert.Null(AccessCatalog.Find("storageapi", null));
        Assert.Null(AccessCatalog.Find("firewall", "gibtsnicht"));
    }

    [Fact]
    public void Setup_for_the_ui_has_no_markdown()
    {
        foreach (var g in AccessCatalog.All)
        {
            var plain = AccessCatalog.PlainSetup(g);
            Assert.DoesNotContain("`", plain, StringComparison.Ordinal);
            Assert.DoesNotContain("**", plain, StringComparison.Ordinal);
            Assert.DoesNotContain("Etappe", plain, StringComparison.Ordinal);
        }
        // Gegenprobe: das Datenblatt hat die Auszeichnung.
        Assert.Contains(AccessCatalog.All, g => g.Setup.Contains("**", StringComparison.Ordinal));
    }

    [Fact]
    public void Find_prefers_the_listed_platform_within_the_collector()
    {
        Assert.Equal("ontap", AccessCatalog.Find("storageapi", "netapp-ontap")?.Key);
        Assert.Equal("fortigate", AccessCatalog.Find("firewall", "FortiGate")?.Key);
        // Eine Plattform eines anderen Collectors zählt nicht: Die SNMP-Abfrage an einer FortiGate bleibt SNMP.
        Assert.Equal("snmp", AccessCatalog.Find("snmp", "fortigate")?.Key);
        Assert.Equal("netcli", AccessCatalog.Find("netcli", null)?.Key);
    }

    [Fact]
    public void Fix_combines_problem_and_entry()
    {
        var ontap = AccessCatalog.ByKey("ontap")!;
        var rejected = AccessCatalog.Fix(CollectProblem.Rejected, ontap);
        Assert.Contains(ontap.Rejected!, rejected, StringComparison.Ordinal);
        Assert.Contains(ontap.Account, rejected, StringComparison.Ordinal);
        Assert.Contains("Nur Speichersysteme", rejected, StringComparison.Ordinal);

        Assert.Equal(ontap.Denied, AccessCatalog.Fix(CollectProblem.AccessDenied, ontap));
        // Ohne eigenen Text bei fehlenden Rechten: das nötige Konto.
        var powerstore = AccessCatalog.ByKey("powerstore")!;
        Assert.Contains(powerstore.Account, AccessCatalog.Fix(CollectProblem.AccessDenied, powerstore), StringComparison.Ordinal);
        Assert.Contains("8006", AccessCatalog.Fix(CollectProblem.Unreachable, AccessCatalog.ByKey("proxmox")), StringComparison.Ordinal);
        // Windows braucht keinen Zweck („Alle Systeme“ reicht), BMC schon.
        Assert.DoesNotContain("Zweck", AccessCatalog.Need(AccessCatalog.ByKey("windows")!), StringComparison.Ordinal);
        Assert.Contains("Nur Management-Boards", AccessCatalog.Need(AccessCatalog.ByKey("bmc")!), StringComparison.Ordinal);

        foreach (var problem in Enum.GetValues<CollectProblem>())
        {
            Assert.False(string.IsNullOrWhiteSpace(AccessCatalog.Fix(problem, null)));
            foreach (var g in AccessCatalog.All) Assert.False(string.IsNullOrWhiteSpace(AccessCatalog.Fix(problem, g)));
        }
    }

    [Fact]
    public void Fix_of_an_output_only_for_failed_or_skipped_queries()
    {
        var output = new CollectorOutput
        {
            Collector = "storageapi", Target = "192.0.2.10", Status = CollectStatus.Failed,
            Problem = CollectProblem.Rejected, AccessGuide = "ontap",
        };
        Assert.Contains("ONTAP", AccessCatalog.Fix(output), StringComparison.Ordinal);
        // Gegenproben: Erfolg, ohne Fehlerart und unbekannter Schlüssel.
        output.Status = CollectStatus.Ok;
        Assert.Null(AccessCatalog.Fix(output));
        output.Status = CollectStatus.Failed;
        output.Problem = null;
        Assert.Null(AccessCatalog.Fix(output));
        output.Problem = CollectProblem.Rejected;
        output.AccessGuide = "gibtsnicht";
        Assert.Equal(AccessCatalog.Fix(CollectProblem.Rejected, null), AccessCatalog.Fix(output));
    }

    [Fact]
    public void Fixes_are_grouped_by_text()
    {
        CollectorOutput Failed(string target, string? guide, CollectProblem problem) =>
            new() { Collector = "x", Target = target, Status = CollectStatus.Failed, Problem = problem, AccessGuide = guide };
        var fixes = AccessCatalog.Fixes(
        [
            Failed("192.0.2.2", "bmc", CollectProblem.Rejected),
            Failed("192.0.2.1", "bmc", CollectProblem.Rejected),
            Failed("192.0.2.3", "esxi", CollectProblem.Rejected),
            new() { Collector = "x", Target = "192.0.2.4", Status = CollectStatus.Ok },
        ]);
        Assert.Equal(2, fixes.Count);
        Assert.Equal("192.0.2.1 (x), 192.0.2.2 (x)", fixes[0].Affected);
        Assert.Equal("192.0.2.3 (x)", fixes[1].Affected);

        // Viele Betroffene werden gekürzt.
        var many = AccessCatalog.Fixes(Enumerable.Range(1, 12).Select(i => Failed($"192.0.2.{i}", "bmc", CollectProblem.Rejected)), maxAffected: 3);
        Assert.EndsWith("und 9 weitere", Assert.Single(many).Affected, StringComparison.Ordinal);
    }

    [Fact]
    public void Old_raw_data_without_the_new_fields_still_loads()
    {
        const string json = """{"Schema":1,"Collector":"windows","Target":"192.0.2.1","Status":"Failed","Errors":["x"]}""";
        var output = JsonSerializer.Deserialize<CollectorOutput>(json, RunStore.Json)!;
        Assert.Null(output.Problem);
        Assert.Null(AccessCatalog.Fix(output));

        // Neue Felder werden als Text gespeichert und wieder gelesen.
        output.Problem = CollectProblem.AccessDenied;
        output.AccessGuide = "windows";
        var again = JsonSerializer.Deserialize<CollectorOutput>(JsonSerializer.Serialize(output, RunStore.Json), RunStore.Json)!;
        Assert.Equal((CollectProblem.AccessDenied, "windows"), (again.Problem!.Value, again.AccessGuide));
        Assert.Contains("\"AccessDenied\"", JsonSerializer.Serialize(output, RunStore.Json), StringComparison.Ordinal);
    }

    [Fact]
    public void Protocol_has_a_fix_column()
    {
        var failed = new CollectorOutput
        {
            Collector = "redfish", Target = "192.0.2.5", Status = CollectStatus.Failed, Errors = { "abgelehnt" },
            Problem = CollectProblem.Rejected, AccessGuide = "bmc",
        };
        var ok = new CollectorOutput { Collector = "snmp", Target = "192.0.2.6", Status = CollectStatus.Ok, Problem = CollectProblem.Rejected };
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [failed, ok], new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)));
        var table = doc.Sections.Single(s => s.Title == "Abfrageprotokoll").Blocks.OfType<TableBlock>().Single();
        Assert.Equal("Behebung", table.Header![^1]);
        var rows = table.Rows.ToDictionary(r => r[0], r => r[^1]);
        Assert.Equal(AccessCatalog.Fix(CollectProblem.Rejected, AccessCatalog.ByKey("bmc")), rows["192.0.2.5"]);
        // Gegenprobe: eine erfolgreiche Abfrage hat keine Behebung, auch wenn ein früherer Versuch scheiterte.
        Assert.Equal("", rows["192.0.2.6"]);
    }

    private sealed class NamedCollector(string name, Func<CollectContext, Task> body) : ICollector
    {
        public string Name => name;
        public string DisplayName => name;
        public CollectorCategory Category => CollectorCategory.Hardware;
        public CredentialPurpose Purpose => CredentialPurpose.Bmc;
        public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };
        public bool AppliesTo(Target target) => true;
        public Task CollectAsync(CollectContext context, CancellationToken ct) => body(context);
    }

    private async Task<CollectorOutput> RunOne(ICollector collector, Target target, params CredentialProfile[] profiles)
    {
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var runner = new CollectionRunner(transport, store, new SyncProgress<RunEvent>(_ => { }), new RunOptions { Parallelism = 1 });
        var outputs = await runner.RunAsync([new CollectJob(target, collector, profiles)], TestContext.Current.CancellationToken);
        return Assert.Single(outputs);
    }

    private static CredentialProfile Profile(string name) =>
        new() { Name = name, Kind = CredentialKind.UserPassword, UserName = "qa", Secret = CredentialProfile.ToSecure("x"), Purpose = CredentialPurpose.Bmc };

    [Fact]
    public async Task Runner_stores_problem_and_entry()
    {
        var rejecting = new NamedCollector("redfish", _ => throw new AuthenticationFailedException("abgelehnt"));
        var output = await RunOne(rejecting, new Target { Address = "127.0.0.1" }, Profile("ZZZ QA A"));
        Assert.Equal((CollectStatus.Failed, CollectProblem.Rejected, "bmc"), (output.Status, output.Problem, output.AccessGuide));

        var denied = new NamedCollector("redfish", _ => throw new AuthenticationFailedException("verweigert", accessDenied: true));
        Assert.Equal(CollectProblem.AccessDenied, (await RunOne(denied, new Target { Address = "127.0.0.1" }, Profile("ZZZ QA A"))).Problem);

        var unreachable = new NamedCollector("redfish", _ => throw new HttpRequestException("weg", new SocketException(10061)));
        Assert.Equal(CollectProblem.Unreachable, (await RunOne(unreachable, new Target { Address = "127.0.0.1" }, Profile("ZZZ QA A"))).Problem);

        // Gegenprobe: ein Programmfehler ohne erkennbare Ursache bekommt keine erfundene Behebung.
        var broken = new NamedCollector("redfish", _ => throw new InvalidOperationException("kaputt"));
        var none = await RunOne(broken, new Target { Address = "127.0.0.1" }, Profile("ZZZ QA A"));
        Assert.Equal((CollectStatus.Failed, (CollectProblem?)null), (none.Status, none.Problem));
    }

    [Fact]
    public async Task Runner_sets_each_problem_kind_and_none_for_violations()
    {
        var target = new Target { Address = "127.0.0.1" };
        async Task<CollectProblem?> Problem(Func<CollectContext, Task> body) => (await RunOne(new NamedCollector("redfish", body), target, Profile("ZZZ QA A"))).Problem;

        Assert.Equal(CollectProblem.IdentityChanged, await Problem(_ => throw new IdentityChangedException("anderes Zertifikat")));
        Assert.Equal(CollectProblem.NotSuitable, await Problem(_ => throw new ProfileNotSuitableException("Zwei-Faktor")));
        Assert.Equal(CollectProblem.Unreachable, await Problem(_ => throw new OperationCanceledException("Verbindung")));
        Assert.Null(await Problem(_ => throw new ScopeViolationException("außerhalb")));
        Assert.Null(await Problem(_ => throw new ReadOnlyViolationException("schreibt")));
    }

    [Fact]
    public async Task Runner_sets_time_limit()
    {
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var runner = new CollectionRunner(transport, store, new SyncProgress<RunEvent>(_ => { }),
            new RunOptions { Parallelism = 1, CollectorTimeout = TimeSpan.FromMilliseconds(50) });
        var slow = new NamedCollector("redfish", ctx => Task.Delay(Timeout.Infinite, ctx.Cancellation));
        var output = Assert.Single(await runner.RunAsync([new CollectJob(new Target { Address = "127.0.0.1" }, slow, [Profile("ZZZ QA A")])], TestContext.Current.CancellationToken));
        Assert.Equal((CollectStatus.Failed, (CollectProblem?)CollectProblem.TimeLimit), (output.Status, output.Problem));
    }

    [Fact]
    public async Task Runner_does_not_keep_a_rejection_after_a_later_other_failure()
    {
        // Erst abgelehnt (nur an diesem Gerät), dann ein Programmfehler: Die Ablehnung darf nicht stehen bleiben.
        var first = Profile("ZZZ QA A");
        var collector = new NamedCollector("redfish", ctx =>
            ctx.Credential == first ? throw new AuthenticationFailedException("abgelehnt", targetOnly: true) : throw new InvalidOperationException("kaputt"));
        var output = await RunOne(collector, new Target { Address = "127.0.0.1" }, first, Profile("ZZZ QA B"));
        Assert.Equal((CollectStatus.Failed, (CollectProblem?)null), (output.Status, output.Problem));

        // Gegenprobe: beide abgelehnt, dann bleibt die Ablehnung.
        var rejecting = new NamedCollector("redfish", _ => throw new AuthenticationFailedException("abgelehnt", targetOnly: true));
        Assert.Equal(CollectProblem.Rejected, (await RunOne(rejecting, new Target { Address = "127.0.0.1" }, Profile("ZZZ QA C"), Profile("ZZZ QA D"))).Problem);
    }

    [Fact]
    public async Task Runner_marks_a_query_skipped_for_blocked_profiles_as_rejected()
    {
        var blocked = Profile("ZZZ QA A");
        blocked.Disable("abgelehnt");
        var output = await RunOne(new NamedCollector("redfish", _ => Task.CompletedTask), new Target { Address = "127.0.0.1" }, blocked);
        Assert.Equal((CollectStatus.Skipped, (CollectProblem?)CollectProblem.Rejected), (output.Status, output.Problem));
        // Gegenprobe: mit nutzbarem Profil läuft die Abfrage ohne Fehlerart.
        var fine = await RunOne(new NamedCollector("redfish", _ => Task.CompletedTask), new Target { Address = "127.0.0.1" }, Profile("ZZZ QA B"));
        Assert.Equal((CollectStatus.Ok, (CollectProblem?)null), (fine.Status, fine.Problem));
    }

    [Fact]
    public async Task Runner_clears_the_problem_when_a_later_profile_succeeds()
    {
        var first = Profile("ZZZ QA A");
        var collector = new NamedCollector("redfish", ctx =>
            ctx.Credential == first ? throw new AuthenticationFailedException("abgelehnt", targetOnly: true) : Task.CompletedTask);
        var output = await RunOne(collector, new Target { Address = "127.0.0.1" }, first, Profile("ZZZ QA B"));
        Assert.Equal((CollectStatus.Ok, (CollectProblem?)null), (output.Status, output.Problem));
        Assert.Null(AccessCatalog.Fix(output));
    }

    [Fact]
    public void Needs_come_from_the_catalog()
    {
        Assert.Equal(AccessCatalog.ByKey("windows")!.Account, AccessNeeds.For(new Target { Address = "192.0.2.1", Kind = TargetKind.Windows }));
        var unknown = AccessNeeds.For(new Target { Address = "192.0.2.1" });
        Assert.Contains("SNMPv3", unknown, StringComparison.Ordinal);
        Assert.Contains("Plattform wählen", unknown, StringComparison.Ordinal);
        Assert.Contains(" oder ", AccessNeeds.For(new Target { Address = "192.0.2.1", Kind = TargetKind.Hypervisor }), StringComparison.Ordinal);
        Assert.Contains(AccessCatalog.ByKey("esxi")!, AccessNeeds.Guides(new Target { Address = "192.0.2.1", Kind = TargetKind.Hypervisor }));

        // Domänencontroller: AD zuerst; Gegenprobe: ein gewöhnlicher Windows-Server nur Windows.
        var dc = new Target { Address = "192.0.2.1", Kind = TargetKind.Windows, OpenPorts = [88, 135, 389] };
        Assert.Equal(["activedirectory", "windows"], AccessNeeds.Guides(dc).Select(g => g.Key));
        Assert.Equal(["windows"], AccessNeeds.Guides(new Target { Address = "192.0.2.1", Kind = TargetKind.Windows, OpenPorts = [135] }).Select(g => g.Key));

        // WLAN-Controller auf einem Windows-Server: beides nennen.
        var controller = new Target { Address = "192.0.2.1", Kind = TargetKind.Windows };
        controller.Fingerprints["wlan.listed"] = "omada";
        Assert.Equal(["omada", "windows"], AccessNeeds.Guides(controller).Select(g => g.Key));
        Assert.Contains("Plattform wählen", AccessNeeds.For(new Target { Address = "192.0.2.1", Kind = TargetKind.Storage }), StringComparison.Ordinal);

        // Gewählte Plattform schlägt die Art: eine eingetragene FortiGate braucht den API-Schlüssel, kein SNMP.
        var listed = new Target { Address = "192.0.2.1", Kind = TargetKind.NetworkDevice };
        listed.Fingerprints["firewall.listed"] = "fortigate";
        Assert.Equal([AccessCatalog.ByKey("fortigate")!], AccessNeeds.Guides(listed));
        Assert.Equal("fortigate", AccessNeeds.GuideKey("firewall", listed));
        Assert.DoesNotContain("Plattform wählen", AccessNeeds.For(listed), StringComparison.Ordinal);
    }

    [Fact]
    public void Profile_hints_follow_kind_purpose_and_platform()
    {
        var storage = AccessCatalog.ForProfile(CredentialKind.UserPassword, CredentialPurpose.Storage).Select(g => g.Key).ToList();
        Assert.Contains("ontap", storage);
        Assert.DoesNotContain("windows", storage);
        var all = AccessCatalog.ForProfile(CredentialKind.UserPassword, CredentialPurpose.All).Select(g => g.Key).ToList();
        Assert.Contains("windows", all);
        Assert.Contains("bmc", all);
        Assert.Contains("esxi", all);
        // Gegenprobe: „Alle Systeme“ geht nie ans vCenter, per SSH oder an Geräte mit Plattform.
        Assert.DoesNotContain("vcenter", all);
        Assert.DoesNotContain("linux", all);
        Assert.DoesNotContain("ontap", all);
        Assert.Equal(["omada"], AccessCatalog.ForProfile(CredentialKind.ApiKey, CredentialPurpose.Wlan, "omada").Select(g => g.Key));
        Assert.Equal(["snmp"], AccessCatalog.ForProfile(CredentialKind.SnmpV3, CredentialPurpose.All).Select(g => g.Key));
        Assert.Equal(2, AccessCatalog.KindNotes(CredentialKind.SshKey, CredentialPurpose.Network).Count);
        // Der v3-Hinweis gehört nicht zur Community.
        Assert.Contains("authPriv", AccessCatalog.KindNotes(CredentialKind.SnmpV3, CredentialPurpose.All).Single(), StringComparison.Ordinal);
        Assert.DoesNotContain("authPriv", AccessCatalog.KindNotes(CredentialKind.SnmpCommunity, CredentialPurpose.All).Single(), StringComparison.Ordinal);
        Assert.Single(AccessCatalog.KindNotes(CredentialKind.SshKey, CredentialPurpose.Linux));
    }
}
