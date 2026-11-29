using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Windows;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Tests;

public sealed class CollectionRunnerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private sealed class FakeCollector(Func<CollectContext, Task> body) : ICollector
    {
        public int Calls;
        public string Name => "fake";
        public string DisplayName => "Fake";
        public CollectorCategory Category => CollectorCategory.Windows;
        public CredentialPurpose Purpose => CredentialPurpose.Windows;
        public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };
        public bool AppliesTo(Target target) => true;
        public Task CollectAsync(CollectContext context, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return body(context);
        }
    }

    private (CollectionRunner Runner, RunStore Store, List<RunEvent> Events) Create(int parallelism = 1, TimeSpan? timeout = null)
    {
        var store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        var events = new List<RunEvent>();
        var progress = new SyncProgress<RunEvent>(e => { lock (events) events.Add(e); });
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var options = new RunOptions { Parallelism = parallelism };
        if (timeout is { } t) options = new RunOptions { Parallelism = parallelism, CollectorTimeout = t };
        return (new CollectionRunner(transport, store, progress, options), store, events);
    }

    private static CollectJob Job(string address, ICollector collector, params CredentialProfile[] profiles) =>
        new(new Target { Address = address }, collector, profiles);

    [Fact]
    public async Task Shared_data_is_read_once_per_run_and_again_in_the_next_run()
    {
        var (runner, store, _) = Create(parallelism: 2);
        using var _s = store;
        var reads = 0;
        var collector = new FakeCollector(ctx => ctx.OnceAsync("domain", () =>
        {
            Interlocked.Increment(ref reads);
            return Task.FromResult(true);
        }));
        await runner.RunAsync([Job("10.0.0.1", collector), Job("10.0.0.2", collector), Job("10.0.0.3", collector)], TestContext.Current.CancellationToken);
        Assert.Equal(1, reads);

        // Gegenprobe: Ein neuer Lauf hat eine eigene Abstimmung und liest erneut.
        await runner.RunAsync([Job("10.0.0.1", collector)], TestContext.Current.CancellationToken);
        Assert.Equal(2, reads);
    }

    [Fact]
    public async Task Shared_data_is_read_again_when_its_reader_switches_profile()
    {
        var (runner, store, _) = Create();
        using var _s = store;
        var bad = Profile("Alt");
        var good = Profile("Neu");
        var reads = 0;
        var collector = new FakeCollector(async ctx =>
        {
            await ctx.OnceAsync("domain", () =>
            {
                Interlocked.Increment(ref reads);
                ctx.Output.Data["domain"] = ctx.Credential!.Name;
                return Task.FromResult(true);
            });
            // Anmeldefehler erst nach dem gemeinsamen Teil (z. B. LDAP 49 mitten im Lesen).
            if (ctx.Credential == bad) throw new AuthenticationFailedException("abgelehnt");
        });

        var results = await runner.RunAsync([Job("10.0.0.1", collector, bad, good)], TestContext.Current.CancellationToken);

        Assert.Equal(2, reads);
        Assert.Equal("Neu", (string?)results[0].Data["domain"]);
    }

    [Fact]
    public async Task Waiting_for_shared_data_frees_the_parallel_slot_and_pauses_the_time_limit()
    {
        // Zwei Plätze: A liest und wartet auf C; B wartet auf A. Hielte B seinen Platz, käme C nie dran (Test liefe ins Leere);
        // liefe Bs Zeitlimit beim Warten weiter, wäre B danach abgebrochen.
        var (runner, store, _) = Create(parallelism: 2, timeout: TimeSpan.FromMilliseconds(300));
        using var _s = store;
        var holding = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var collector = new FakeCollector(async ctx =>
        {
            switch (ctx.Target.Address)
            {
                case "10.0.0.1":
                    // A ignoriert sein Zeitlimit bewusst, damit nur B geprüft wird.
                    await ctx.OnceAsync("domain", async () =>
                    {
                        holding.SetResult();
                        await gate.Task;
                        return true;
                    });
                    break;
                case "10.0.0.2":
                    await holding.Task;
                    await ctx.OnceAsync("domain", () => Task.FromResult(true));
                    ctx.Cancellation.ThrowIfCancellationRequested();
                    ctx.Output.Data["b"] = true;
                    break;
                default:
                    // C simuliert Arbeit, die länger dauert als Bs Zeitlimit, und gibt A dann frei.
                    await Task.Delay(TimeSpan.FromMilliseconds(600), TestContext.Current.CancellationToken);
                    gate.SetResult();
                    break;
            }
        });

        using var guard = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        guard.CancelAfter(TimeSpan.FromSeconds(30));
        var results = await runner.RunAsync([Job("10.0.0.1", collector), Job("10.0.0.2", collector), Job("10.0.0.3", collector)], guard.Token);

        Assert.Equal(CollectStatus.Ok, results[1].Status);
        Assert.Equal(true, (bool?)results[1].Data["b"]);
    }

    [Fact]
    public void Domain_controllers_get_only_domain_accounts()
    {
        var local = new CredentialProfile { Name = "Lokal", Kind = CredentialKind.UserPassword, UserName = @".\Administrator", Secret = CredentialProfile.ToSecure("x") };
        var plain = new CredentialProfile { Name = "Ohne Domäne", Kind = CredentialKind.UserPassword, UserName = "admin", Secret = CredentialProfile.ToSecure("x") };
        var domain = new CredentialProfile { Name = "Domäne", Kind = CredentialKind.UserPassword, UserName = @"CORP\admin", Secret = CredentialProfile.ToSecure("x") };
        var upn = new CredentialProfile { Name = "UPN", Kind = CredentialKind.UserPassword, UserName = "admin@corp.local", Secret = CredentialProfile.ToSecure("x") };
        var dc = new Target { Address = "10.0.0.5", OpenPorts = [88, 135, 389, 445] };
        var member = new Target { Address = "10.0.0.6", OpenPorts = [135, 445] };

        var jobs = CollectorCatalog.Plan([dc, member], [local, plain, domain, upn]);

        // Ein DC hat keine lokalen Konten: Jeder Versuch mit „admin“ zählte am gleichnamigen Domänenkonto.
        Assert.Equal(["Domäne", "UPN"], jobs.Single(j => j.Collector.Name == "activedirectory").Credentials.Select(c => c!.Name));
        Assert.Equal(["Domäne", "UPN"], jobs.Single(j => j.Collector.Name == "windows" && j.Target == dc).Credentials.Select(c => c!.Name));
        // Gegenprobe: Ein Mitgliedsserver bekommt weiterhin alle Profile, auch die lokalen.
        Assert.Equal(4, jobs.Single(j => j.Collector.Name == "windows" && j.Target == member).Credentials.Count);
        // Nur lokale Profile: am DC das angemeldete Konto statt eines aussichtslosen Versuchs, auch für Windows.
        var onlyLocal = CollectorCatalog.Plan([dc], [local, plain]);
        Assert.All(onlyLocal, j => Assert.Equal([null], j.Credentials));
        Assert.Equal(["activedirectory", "windows"], onlyLocal.Select(j => j.Collector.Name).Order());
    }

    private static CredentialProfile Profile(string name) =>
        new() { Name = name, Kind = CredentialKind.UserPassword, UserName = "qa", Secret = CredentialProfile.ToSecure("falsch") };

    [Fact]
    public async Task Rejection_by_a_device_account_affects_only_that_target()
    {
        var (runner, store, _) = Create();
        using var _s = store;
        var local = Profile("ZZZ QA BMC alt");
        var other = Profile("ZZZ QA BMC neu");
        var attempts = new List<string>();
        // Das erste BMC kennt nur das zweite Profil, das zweite BMC nur das erste.
        var collector = new FakeCollector(ctx =>
        {
            lock (attempts) attempts.Add($"{ctx.Target.Address}:{ctx.Credential!.Name}");
            var accepted = ctx.Target.Address == "10.0.0.1" ? other : local;
            return ctx.Credential == accepted ? Task.CompletedTask : throw AuthErrors.RejectedHere(ctx.Target.Address, "HTTP");
        });
        var results = await runner.RunAsync([Job("10.0.0.1", collector, local, other), Job("10.0.0.2", collector, local, other)], TestContext.Current.CancellationToken);

        Assert.All(results, r => Assert.Equal(CollectStatus.Ok, r.Status));
        Assert.False(local.IsDisabled);
        Assert.Equal(["10.0.0.1:ZZZ QA BMC alt", "10.0.0.1:ZZZ QA BMC neu", "10.0.0.2:ZZZ QA BMC alt"], attempts);
        Assert.Contains(results[0].Warnings, w => w.Contains("an diesem Gerät abgelehnt", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Device_rejections_on_several_devices_in_a_row_disable_the_profile()
    {
        // Ein unqualifizierter Name kann an BMCs mit Verzeichnisanbindung doch ein Domänenkonto sein.
        var (runner, store, _) = Create();
        using var _s = store;
        var profile = Profile("ZZZ QA BMC");
        var collector = new FakeCollector(ctx => throw AuthErrors.RejectedHere(ctx.Target.Address, "HTTP"));
        var jobs = Enumerable.Range(1, CollectionRunner.MaxDeviceRejections + 2).Select(i => Job($"10.0.0.{i}", collector, profile)).ToList();
        await runner.RunAsync(jobs, TestContext.Current.CancellationToken);

        Assert.True(profile.IsDisabled);
        Assert.Equal(CollectionRunner.MaxDeviceRejections, collector.Calls);
    }

    private sealed class TokenCollector(Func<CollectContext, Task> body) : ICollector
    {
        public int Calls;
        public string Name => "fake-token";
        public string DisplayName => "Fake-Token";
        public CollectorCategory Category => CollectorCategory.Virtualization;
        public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
        public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.ApiToken };
        public bool AppliesTo(Target target) => true;
        public Task CollectAsync(CollectContext context, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return body(context);
        }
    }

    [Fact]
    public async Task Api_token_rejected_at_many_clusters_stays_usable()
    {
        // Ein Token gilt nur in seinem Proxmox-Cluster: Fremde Cluster lehnen es zu Recht ab; das sperrt es nicht für den Lauf
        // (Gegenprobe mit Kennwort-Profil: Device_rejections_on_several_devices_in_a_row_disable_the_profile oben).
        var (runner, store, _) = Create();
        using var _s = store;
        var token = new CredentialProfile
        {
            Name = "ZZZ QA Token", Kind = CredentialKind.ApiToken, UserName = "zzzqa@pve!doku",
            Secret = CredentialProfile.ToSecure("01234567-89ab-cdef-0123-456789abcdef"), Purpose = CredentialPurpose.Virtualization,
        };
        var count = CollectionRunner.MaxDeviceRejections + 2;
        var collector = new TokenCollector(ctx => ctx.Target.Address == $"10.0.0.{count}"
            ? Task.CompletedTask
            : throw AuthErrors.RejectedHere(ctx.Target.Address, "HTTP"));
        var jobs = Enumerable.Range(1, count).Select(i => Job($"10.0.0.{i}", collector, token)).ToList();
        var results = await runner.RunAsync(jobs, TestContext.Current.CancellationToken);

        Assert.False(token.IsDisabled);
        Assert.Equal(count, collector.Calls);
        // Positivkontrolle: Im eigenen Cluster (letztes Ziel) wird mit dem Token gelesen.
        Assert.Equal(CollectStatus.Ok, results.Single(r => r.Target == $"10.0.0.{count}").Status);

        // Gegenprobe im selben Ablauf: Ein Kennwortprofil wird nach MaxDeviceRejections Ablehnungen gesperrt.
        var (runner2, store2, _) = Create();
        using var _s2 = store2;
        var password = Profile("ZZZ QA BMC");
        var bmc = new FakeCollector(ctx => ctx.Target.Address == $"10.0.0.{count}"
            ? Task.CompletedTask
            : throw AuthErrors.RejectedHere(ctx.Target.Address, "HTTP"));
        await runner2.RunAsync(Enumerable.Range(1, count).Select(i => Job($"10.0.0.{i}", bmc, password)).ToList(), TestContext.Current.CancellationToken);
        Assert.True(password.IsDisabled);
        Assert.Equal(CollectionRunner.MaxDeviceRejections, bmc.Calls);
    }

    [Fact]
    public async Task A_success_in_between_resets_the_device_rejection_count()
    {
        // Gegenprobe: abwechselnd abgelehnt und angenommen – nie drei Ablehnungen in Folge, also keine Sperre.
        var (runner, store, _) = Create();
        using var _s = store;
        var profile = Profile("ZZZ QA BMC");
        var collector = new FakeCollector(ctx =>
            ctx.Target.Address.EndsWith('1') || ctx.Target.Address.EndsWith('3') || ctx.Target.Address.EndsWith('5')
                ? throw AuthErrors.RejectedHere(ctx.Target.Address, "HTTP")
                : Task.CompletedTask);
        var jobs = new[] { "10.0.0.1", "10.0.0.3", "10.0.0.2", "10.0.0.5", "10.0.0.11", "10.0.0.4" }.Select(a => Job(a, collector, profile)).ToList();
        var results = await runner.RunAsync(jobs, TestContext.Current.CancellationToken);

        Assert.False(profile.IsDisabled);
        Assert.Equal(6, collector.Calls);
        Assert.Equal(CollectStatus.Ok, results.Last().Status);
    }

    [Fact]
    public async Task At_most_three_profiles_are_tried_on_one_device()
    {
        var (runner, store, _) = Create();
        using var _s = store;
        var profiles = Enumerable.Range(1, 5).Select(i => Profile($"ZZZ QA BMC {i}")).ToArray();
        var collector = new FakeCollector(ctx => throw AuthErrors.RejectedHere(ctx.Target.Address, "HTTP"));
        var results = await runner.RunAsync([Job("10.0.0.1", collector, profiles)], TestContext.Current.CancellationToken);

        Assert.Equal(CollectionRunner.MaxRejectedProfilesPerDevice, collector.Calls);
        Assert.Contains(results[0].Warnings, w => w.Contains("keine weiteren Versuche an diesem Gerät", StringComparison.Ordinal));
        Assert.All(profiles, p => Assert.False(p.IsDisabled));
    }

    [Fact]
    public async Task Device_rejection_of_a_domain_account_still_disables_the_profile()
    {
        // Gegenprobe zur Ausnahme oben: Domänenkonten dürfen gar nicht an ein BMC; kommt doch eine Ablehnung, gilt die alte Sperre.
        var (runner, store, _) = Create();
        using var _s = store;
        var domain = new CredentialProfile { Name = "ZZZ QA Domäne", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\svc-doku", Secret = CredentialProfile.ToSecure("x") };
        var collector = new FakeCollector(ctx => throw AuthErrors.RejectedHere(ctx.Target.Address, "HTTP"));
        await runner.RunAsync([Job("10.0.0.1", collector, domain), Job("10.0.0.2", collector, domain)], TestContext.Current.CancellationToken);

        Assert.True(domain.IsDisabled);
        Assert.Equal(1, collector.Calls);
    }

    [Fact]
    public async Task Failed_login_disables_profile_and_prevents_further_attempts()
    {
        var (runner, store, events) = Create();
        using var _ = store;
        var collector = new FakeCollector(_ => throw new AuthenticationFailedException("abgelehnt"));
        var profile = Profile("Domäne");
        var jobs = Enumerable.Range(1, 3)
            .Select(i => new CollectJob(new Target { Address = $"10.0.0.{i}" }, collector, [profile]))
            .ToArray();

        var results = await runner.RunAsync(jobs, TestContext.Current.CancellationToken);

        Assert.Equal(1, collector.Calls); // nur ein einziger Anmeldeversuch
        Assert.True(profile.IsDisabled);
        Assert.Equal(CollectStatus.Failed, results[0].Status);
        Assert.All(results.Skip(1), r => Assert.Equal(CollectStatus.Skipped, r.Status));
        Assert.Contains(events, e => e.Message.Contains("gesperrt", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Next_profile_is_tried_after_rejected_one()
    {
        var (runner, store, _) = Create();
        using var _s = store;
        var bad = Profile("Alt");
        var good = Profile("Neu");
        var collector = new FakeCollector(ctx =>
        {
            if (ctx.Credential == bad) throw new AuthenticationFailedException("abgelehnt");
            ctx.Output.Data["ok"] = true;
            return Task.CompletedTask;
        });

        var results = await runner.RunAsync([new CollectJob(new Target { Address = "10.0.0.1" }, collector, [bad, good])], TestContext.Current.CancellationToken);

        Assert.Equal(CollectStatus.Ok, results[0].Status);
        Assert.Equal("Neu", results[0].CredentialProfile);
        Assert.Empty(results[0].Errors);
        // Positivkontrolle: das gute Profil bleibt nutzbar
        Assert.False(good.IsDisabled);
    }

    [Fact]
    public async Task Failing_section_makes_result_partial_not_failed()
    {
        var (runner, store, _) = Create();
        using var _s = store;
        var collector = new FakeCollector(async ctx =>
        {
            await ctx.SectionAsync("Teil A", () => { ctx.Output.Data["a"] = 1; });
            await ctx.SectionAsync("Teil B", () => throw new InvalidOperationException("Klasse fehlt"));
            await ctx.SectionAsync("Teil C", () => { ctx.Output.Data["c"] = 3; });
        });

        var results = await runner.RunAsync([new CollectJob(new Target { Address = "10.0.0.1" }, collector, [])], TestContext.Current.CancellationToken);

        Assert.Equal(CollectStatus.Partial, results[0].Status);
        Assert.NotNull(results[0].Data["a"]);
        Assert.NotNull(results[0].Data["c"]);
        Assert.Contains(results[0].Warnings, w => w.Contains("Klasse fehlt", StringComparison.Ordinal));
        // Rohdaten wurden geschrieben und lassen sich wieder lesen
        Assert.Single(store.ReadAllRaw());
    }

    [Fact]
    public async Task Windows_collector_reads_local_machine()
    {
        var (runner, store, _) = Create();
        using var _s = store;
        var target = new Target { Address = "localhost", Kind = TargetKind.Windows };

        var results = await runner.RunAsync([new CollectJob(target, new WindowsCollector(), [])], TestContext.Current.CancellationToken);

        var r = results[0];
        Assert.NotEqual(CollectStatus.Failed, r.Status);
        Assert.Contains("Windows", r.Data["os"]?["Caption"]?.GetValue<string>());
        Assert.True(r.Data["services"]!.AsArray().Count > 20);
        Assert.True(r.Data["software"]!.AsArray().Count > 0);
        Assert.NotNull(r.Data["pendingReboot"]?["pending"]);
    }
}

/// <summary>IProgress ohne SynchronizationContext: meldet sofort im aufrufenden Thread.</summary>
internal sealed class SyncProgress<T>(Action<T> action) : IProgress<T>
{
    public void Report(T value) => action(value);
}
