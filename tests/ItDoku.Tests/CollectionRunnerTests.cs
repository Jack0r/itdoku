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
        public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };
        public bool AppliesTo(Target target) => true;
        public Task CollectAsync(CollectContext context, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return body(context);
        }
    }

    private (CollectionRunner Runner, RunStore Store, List<RunEvent> Events) Create(int parallelism = 1)
    {
        var store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        var events = new List<RunEvent>();
        var progress = new SyncProgress<RunEvent>(e => { lock (events) events.Add(e); });
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        return (new CollectionRunner(transport, store, progress, new RunOptions { Parallelism = parallelism }), store, events);
    }

    private static CredentialProfile Profile(string name) =>
        new() { Name = name, Kind = CredentialKind.UserPassword, UserName = "qa", Secret = CredentialProfile.ToSecure("falsch") };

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
