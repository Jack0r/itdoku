using System.Diagnostics;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Tests;

/// <summary>Regression tests for the findings of the code review (each with a counter-check).</summary>
public sealed class CodeReviewTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static TransportSettings Local() =>
        new(ScopePolicy.Parse(["127.0.0.1", "10.0.0.0/8"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(3) };

    private static CredentialProfile Profile() =>
        new() { Name = "QA", Kind = CredentialKind.UserPassword, UserName = "qa", Secret = CredentialProfile.ToSecure("x") };

    private (CollectionRunner Runner, RunStore Store) Runner(int parallelism = 4, TimeSpan? timeout = null)
    {
        var store = RunStore.Create(_dir, "ZZZ QA", DateTimeOffset.Now);
        var options = new RunOptions { Parallelism = parallelism, CollectorTimeout = timeout ?? TimeSpan.FromMinutes(1) };
        return (new CollectionRunner(Local(), store, new SyncProgress<RunEvent>(_ => { }), options), store);
    }

    private static CollectJob[] Jobs(ICollector collector, int count, params CredentialProfile?[] profiles) =>
        Enumerable.Range(1, count).Select(i => new CollectJob(new Target { Address = $"10.0.0.{i}" }, collector, profiles)).ToArray();

    // K1: connection test must fail, not silently return "false"
    [Fact]
    public async Task Cim_connect_to_unreachable_host_throws()
    {
        var settings = new TransportSettings(ScopePolicy.Parse(["192.0.2.0/24"], allowPublic: true), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(2) };
        await Assert.ThrowsAnyAsync<Exception>(() => SafeCim.ConnectAsync(settings, "192.0.2.1", CimProtocol.WsMan, null, Ct));
        // Counter-check: the own machine connects
        using var local = await SafeCim.ConnectAsync(settings, "localhost", CimProtocol.Dcom, null, Ct);
        Assert.NotEmpty(local.Query(@"root\cimv2", "SELECT Caption FROM Win32_OperatingSystem"));
    }

    // K2: raw data path unique, a write error does not abort the run
    [Fact]
    public void Raw_folder_contains_name_and_address()
    {
        var a = new CollectorOutput { Collector = "windows", Target = "10.0.0.1", HostName = "srv01" };
        var b = new CollectorOutput { Collector = "windows", Target = "10.0.0.2", HostName = "srv01" };
        Assert.NotEqual(RunStore.RawFolderName(a), RunStore.RawFolderName(b));
        Assert.Equal("10.0.0.3", RunStore.RawFolderName(new CollectorOutput { Collector = "x", Target = "10.0.0.3" }));
    }

    [Fact]
    public async Task Unwritable_raw_data_does_not_abort_run()
    {
        var (runner, store) = Runner();
        using var _ = store;
        // A folder with the name of the raw file: writing fails for exactly this target.
        Directory.CreateDirectory(Path.Combine(store.RawDirectory, "10.0.0.1", "lambda.json"));
        var collector = new LambdaCollector(_ => Task.CompletedTask);

        var results = await runner.RunAsync(Jobs(collector, 2, Profile()), Ct);

        Assert.Equal(CollectStatus.Failed, results[0].Status);
        Assert.Contains(results[0].Errors, e => e.Contains("could not be saved", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Ok, results[1].Status); // Counter-check
    }

    [Fact]
    public void Corrupt_raw_file_becomes_failed_entry()
    {
        var raw = Path.Combine(_dir, "run", "raw", "srv");
        Directory.CreateDirectory(raw);
        File.WriteAllText(Path.Combine(raw, "windows.json"), "{ broken");
        File.WriteAllText(Path.Combine(raw, "linux.json"), """{"Collector":"linux","Target":"srv"}""");
        var all = RunStore.ReadRaw(Path.Combine(_dir, "run"));
        Assert.Equal(2, all.Count);
        Assert.Contains(all, o => o is { Collector: "windows", Status: CollectStatus.Failed });
        Assert.Contains(all, o => o is { Collector: "linux", Status: CollectStatus.Ok });
    }

    [Fact]
    public void Raw_file_with_null_required_field_becomes_failed_entry()
    {
        // Valid JSON but null in required fields: would otherwise abort report and run comparison with a
        // NullReferenceException.
        var raw = Path.Combine(_dir, "run", "raw", "srv");
        Directory.CreateDirectory(raw);
        File.WriteAllText(Path.Combine(raw, "windows.json"), """{"Collector":"windows","Target":"srv","Data":null}""");
        File.WriteAllText(Path.Combine(raw, "firewall.json"), """{"Collector":"firewall","Target":null}""");
        File.WriteAllText(Path.Combine(raw, "linux.json"), """{"Collector":"linux","Target":"srv","Data":{}}""");
        var all = RunStore.ReadRaw(Path.Combine(_dir, "run"));
        Assert.Contains(all, o => o is { Collector: "windows", Status: CollectStatus.Failed } && o.Data is not null);
        Assert.Contains(all, o => o is { Collector: "firewall", Status: CollectStatus.Failed } && o.Target is not null);
        Assert.Contains(all, o => o is { Collector: "linux", Status: CollectStatus.Ok }); // Counter-check
    }

    [Fact]
    public void Duplicate_targets_are_planned_once()
    {
        var collector = new LambdaCollector(_ => Task.CompletedTask);
        var targets = new[] { new Target { Address = "10.0.0.1" }, new Target { Address = "10.0.0.1 " }, new Target { Address = "10.0.0.2" } };
        Assert.Equal(2, CollectorCatalog.Plan(targets, [Profile()], [collector]).Count);
    }

    // 1/3: job time limit vs. cancellation by the user
    [Fact]
    public async Task Collector_timeout_marks_job_failed()
    {
        var (runner, store) = Runner(timeout: TimeSpan.FromMilliseconds(200));
        using var _ = store;
        var collector = new LambdaCollector(ctx => Task.Delay(Timeout.Infinite, ctx.Cancellation));
        var results = await runner.RunAsync(Jobs(collector, 1, Profile()), Ct);
        Assert.Equal(CollectStatus.Failed, results[0].Status);
        Assert.Contains("Time limit", results[0].Errors.Single(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task User_cancel_is_not_reported_as_timeout()
    {
        var (runner, store) = Runner();
        using var _ = store;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var collector = new LambdaCollector(async ctx =>
        {
            await cts.CancelAsync();
            await Task.Delay(Timeout.Infinite, ctx.Cancellation);
        });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => runner.RunAsync(Jobs(collector, 1, Profile()), cts.Token));
    }

    [Fact]
    public async Task Inner_timeout_is_failure_with_own_message()
    {
        var (runner, store) = Runner();
        using var _ = store;
        var collector = new LambdaCollector(_ => throw new TaskCanceledException("Connection hung"));
        var results = await runner.RunAsync(Jobs(collector, 1, Profile()), Ct);
        Assert.Equal(CollectStatus.Failed, results[0].Status);
        Assert.DoesNotContain("Time limit of", results[0].Errors.Single(), StringComparison.Ordinal);
    }

    // 2: violations of read-only and target range in a section are errors, not warnings
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Violations_inside_section_fail_the_job(bool readOnly)
    {
        var (runner, store) = Runner();
        using var _ = store;
        var collector = new LambdaCollector(ctx => ctx.SectionAsync("Part", () =>
            throw (readOnly ? new ReadOnlyViolationException("write attempt") : new ScopeViolationException("outside"))));
        var results = await runner.RunAsync(Jobs(collector, 1, Profile()), Ct);
        Assert.Equal(CollectStatus.Failed, results[0].Status);
    }

    [Fact]
    public async Task Ordinary_error_inside_section_is_partial()
    {
        // Counter-check to the above
        var (runner, store) = Runner();
        using var _ = store;
        var collector = new LambdaCollector(ctx => ctx.SectionAsync("Part", () => throw new InvalidOperationException("missing")));
        var results = await runner.RunAsync(Jobs(collector, 1, Profile()), Ct);
        Assert.Equal(CollectStatus.Partial, results[0].Status);
    }

    // 4: after a confirmed logon further jobs run, even while the first is still working
    [Fact]
    public async Task Profile_is_released_after_authentication_not_after_job()
    {
        var (runner, store) = Runner(parallelism: 4);
        using var _ = store;
        var firstMayFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var others = 0;
        var collector = new LambdaCollector(async ctx =>
        {
            ctx.MarkAuthenticated();
            if (ctx.Target.Address == "10.0.0.1")
            {
                await firstMayFinish.Task.WaitAsync(TimeSpan.FromSeconds(10), ctx.Cancellation);
                return;
            }
            // The others run while the first is still hanging; the last one releases it.
            if (Interlocked.Increment(ref others) == 3) firstMayFinish.TrySetResult();
        });
        var sw = Stopwatch.StartNew();
        var results = await runner.RunAsync(Jobs(collector, 4, Profile()), Ct);
        Assert.All(results, r => Assert.Equal(CollectStatus.Ok, r.Status));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(8), "The first job blocked the others");
    }

    [Fact]
    public async Task Waiting_for_profile_does_not_block_other_profiles()
    {
        var (runner, store) = Runner(parallelism: 2);
        using var _ = store;
        var other = Profile();
        var otherRan = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var collector = new LambdaCollector(async ctx =>
        {
            if (ctx.Credential == other)
            {
                otherRan.TrySetResult();
                return;
            }
            // Unconfirmed profile that takes long: holds the profile lock
            await otherRan.Task.WaitAsync(TimeSpan.FromSeconds(10), ctx.Cancellation);
        });
        var slow = Profile();
        CollectJob[] jobs =
        [
            new(new Target { Address = "10.0.0.1" }, collector, [slow]),
            new(new Target { Address = "10.0.0.2" }, collector, [slow]),  // waits for the profile lock
            new(new Target { Address = "10.0.0.3" }, collector, [other]), // needs the released slot
        ];
        var results = await runner.RunAsync(jobs, Ct);
        Assert.All(results, r => Assert.Equal(CollectStatus.Ok, r.Status));
    }

    // 5: warnings of a discarded attempt are dropped
    [Fact]
    public async Task Warnings_of_rejected_attempt_are_dropped()
    {
        var (runner, store) = Runner();
        using var _ = store;
        var bad = Profile();
        var good = Profile();
        var collector = new LambdaCollector(ctx =>
        {
            ctx.Output.Warnings.Add("falling back to DCOM");
            if (ctx.Credential == bad) throw new AuthenticationFailedException("rejected");
            return Task.CompletedTask;
        });
        var results = await runner.RunAsync(Jobs(collector, 1, bad, good), Ct);
        var r = results[0];
        Assert.Equal(CollectStatus.Ok, r.Status);
        Assert.Single(r.Warnings, w => w.Contains("DCOM", StringComparison.Ordinal));
        Assert.Contains(r.Warnings, w => w.Contains("rejected", StringComparison.Ordinal)); // Counter-check: the warning remains
    }

    // Owner's decision: "Access denied" disables only an unconfirmed profile
    [Fact]
    public void Access_denied_is_distinguished_from_logon_failure()
    {
        Assert.True(AuthErrors.IsAccessDeniedOnly(new System.ComponentModel.Win32Exception(5)));
        Assert.False(AuthErrors.IsAccessDeniedOnly(new System.ComponentModel.Win32Exception(1326)));
        Assert.False(AuthErrors.IsAccessDeniedOnly(new InvalidOperationException("x", new System.ComponentModel.Win32Exception(1909))));
        var profile = Profile();
        var ex = AuthErrors.Fail(profile, "srv", "CIM", new System.ComponentModel.Win32Exception(5));
        Assert.True(ex.AccessDenied);
        Assert.False(profile.IsDisabled); // Transport does not disable on code 5 itself
        // Counter-check: a wrong password disables immediately
        var ex2 = AuthErrors.Fail(profile, "srv", "CIM", new System.ComponentModel.Win32Exception(1326));
        Assert.False(ex2.AccessDenied);
        Assert.True(profile.IsDisabled);
    }

    private static CredentialProfile DomainProfile(string user = @"ZZZQA\qa") =>
        new() { Name = "QA domain", Kind = CredentialKind.UserPassword, UserName = user, Secret = CredentialProfile.ToSecure("x") };

    [Theory]
    [InlineData(@"ZZZQA\qa", true)]
    [InlineData("qa@zzzqa.example", true)]
    [InlineData("qa", false)]
    [InlineData(@".\qa", false)]
    [InlineData(@"localhost\qa", false)]
    [InlineData(@"LOCALHOST\qa", false)]
    public void Domain_accounts_are_recognized(string user, bool expected) =>
        Assert.Equal(expected, CollectionRunner.IsDomainAccount(DomainProfile(user)));

    private static LambdaCollector DeniedOn(params string[] addresses) => new(ctx =>
    {
        if (addresses.Contains(ctx.Target.Address))
            throw AuthErrors.Fail(ctx.Credential, ctx.Target.Address, "CIM", new System.ComponentModel.Win32Exception(5));
        ctx.MarkAuthenticated();
        return Task.CompletedTask;
    });

    [Fact]
    public async Task Access_denied_on_one_host_keeps_verified_profile()
    {
        var (runner, store) = Runner(parallelism: 1);
        using var _ = store;
        var profile = DomainProfile();
        var results = await runner.RunAsync(Jobs(DeniedOn("10.0.0.2"), 3, profile), Ct);
        Assert.Equal([CollectStatus.Ok, CollectStatus.Failed, CollectStatus.Ok], results.Select(r => r.Status));
        Assert.False(profile.IsDisabled);
    }

    [Fact]
    public async Task Access_denied_streak_disables_verified_profile()
    {
        // Code 5 can be a wrong password (NTLM/DCOM): disable after MaxAccessDeniedStreak in a row.
        var (runner, store) = Runner(parallelism: 1);
        using var _ = store;
        var profile = DomainProfile();
        var results = await runner.RunAsync(Jobs(DeniedOn("10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"), 6, profile), Ct);
        Assert.Equal(3, CollectionRunner.MaxAccessDeniedStreak);
        Assert.True(profile.IsDisabled);
        Assert.Equal([CollectStatus.Ok, CollectStatus.Failed, CollectStatus.Failed, CollectStatus.Failed, CollectStatus.Skipped, CollectStatus.Skipped],
            results.Select(r => r.Status));
    }

    [Fact]
    public async Task Success_resets_access_denied_streak()
    {
        // Counter-check to the counter: successes in between reset it
        var (runner, store) = Runner(parallelism: 1);
        using var _ = store;
        var profile = DomainProfile();
        var results = await runner.RunAsync(Jobs(DeniedOn("10.0.0.2", "10.0.0.3", "10.0.0.5", "10.0.0.6"), 6, profile), Ct);
        Assert.False(profile.IsDisabled);
        Assert.Equal(2, results.Count(r => r.Status == CollectStatus.Ok));
    }

    [Fact]
    public async Task Access_denied_for_local_account_disables_even_when_verified()
    {
        var (runner, store) = Runner(parallelism: 1);
        using var _ = store;
        var profile = DomainProfile("qa");
        var results = await runner.RunAsync(Jobs(DeniedOn("10.0.0.2"), 3, profile), Ct);
        Assert.True(profile.IsDisabled);
        Assert.Equal(CollectStatus.Skipped, results[2].Status);
    }

    [Fact]
    public async Task Job_success_without_reported_login_does_not_verify_profile()
    {
        // A run against the own machine checks no password: without MarkAuthenticated the profile stays unconfirmed, a
        // subsequent "Access denied" then disables immediately.
        var (runner, store) = Runner(parallelism: 1);
        using var _ = store;
        var profile = DomainProfile();
        var collector = new LambdaCollector(ctx => ctx.Target.Address == "10.0.0.1"
            ? Task.CompletedTask
            : throw AuthErrors.Fail(ctx.Credential, ctx.Target.Address, "CIM", new System.ComponentModel.Win32Exception(5)));
        await runner.RunAsync(Jobs(collector, 2, profile), Ct);
        Assert.True(profile.IsDisabled);
    }

    [Fact]
    public void Sspi_logon_denied_is_logon_failure()
    {
        Assert.True(AuthErrors.IsAuthFailure(new Exception("Fehler 0x8009030C bei der Anmeldung"))); // German Windows output
        Assert.False(AuthErrors.IsAccessDeniedOnly(new Exception("x", new Exception("Code 0x8009030C")) { HResult = unchecked((int)0x80070005) }));
        Assert.True(AuthErrors.IsAuthFailure(new System.ComponentModel.Win32Exception(1793)));
        Assert.False(AuthErrors.IsAuthFailure(new Exception("Fehler 0x80090301"))); // Counter-check: different SSPI code
    }

    [Fact]
    public async Task Access_denied_on_unverified_profile_disables_it()
    {
        // Counter-check: without a previous success it is still disabled
        var (runner, store) = Runner(parallelism: 1);
        using var _ = store;
        var profile = Profile();
        var calls = 0;
        var collector = new LambdaCollector(ctx =>
        {
            Interlocked.Increment(ref calls);
            throw AuthErrors.Fail(ctx.Credential, ctx.Target.Address, "CIM", new System.ComponentModel.Win32Exception(5));
        });
        var results = await runner.RunAsync(Jobs(collector, 3, profile), Ct);
        Assert.True(profile.IsDisabled);
        Assert.Equal(1, calls);
        Assert.Equal(CollectStatus.Skipped, results[2].Status);
    }

    // 10: limit before enumerating
    [Fact]
    public async Task Huge_range_is_refused_before_enumeration()
    {
        var service = new DiscoveryService(Local(), new SyncProgress<RunEvent>(_ => { }));
        var sw = Stopwatch.StartNew();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.DiscoverAsync([IpRange.Parse("10.0.0.0/8")], new DiscoveryOptions { MaxHosts = 100 }, Ct));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"took {sw.Elapsed}");
    }

    // 15: HRESULT codes from CIM error data
    [Theory]
    [InlineData(0x8007052EL, true)]
    [InlineData(1326L, true)]
    [InlineData(5L, true)]
    [InlineData(0x80070002L, false)]
    [InlineData(2L, false)]
    [InlineData(0x8004100EL, false)]
    public void Auth_codes(long code, bool expected) => Assert.Equal(expected, AuthErrors.IsAuthCode(code));

    // JSON: values that would have prevented saving
    [Fact]
    public void Json_conversion_handles_special_numbers()
    {
        Assert.Null(JsonConvert.ToNode(double.NaN));
        Assert.Null(JsonConvert.ToNode(float.PositiveInfinity));
        Assert.Equal("0.1", JsonConvert.ToNode(0.1f)!.ToJsonString());
        Assert.Equal("1.5", JsonConvert.ToNode(1.5d)!.ToJsonString()); // Counter-check
    }

    // SafeName: foreign names yield valid, unique file names
    [Theory]
    [InlineData("..\\..\\Windows", "_._.._Windows")]
    [InlineData("CON", "_CON")]
    [InlineData("nul.txt", "_nul.txt")]
    [InlineData(".hidden", "_hidden")]
    [InlineData("srv01", "srv01")]
    public void Safe_names(string input, string expected) => Assert.Equal(expected, RunStore.SafeName(input));

    [Fact]
    public void Runs_in_same_second_get_separate_folders()
    {
        var start = DateTimeOffset.Now;
        using var a = RunStore.Create(_dir, "ZZZ QA", start);
        using var b = RunStore.Create(_dir, "ZZZ QA", start);
        Assert.NotEqual(a.Directory, b.Directory);
    }

    private sealed class LambdaCollector(Func<CollectContext, Task> body) : ICollector
    {
        public string Name => "lambda";
        public string DisplayName => "Lambda";
        public CollectorCategory Category => CollectorCategory.Windows;
        public CredentialPurpose Purpose => CredentialPurpose.Windows;
        public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };
        public bool AppliesTo(Target target) => true;
        public Task CollectAsync(CollectContext context, CancellationToken ct) => body(context);
    }
}
