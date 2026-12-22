using System.ComponentModel;
using System.Net;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using ItDoku.Transports.Ssh;
using ItDoku.Transports.Windows;

namespace ItDoku.Tests;

/// <summary>Regression tests for the findings of the security review of the transport layer (each with a
/// counter-check).</summary>
public sealed class SecurityReviewTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static TransportSettings Local(MemoryAuditSink? audit = null) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(5) };

    private static CredentialProfile Profile(string name = "QA") =>
        new() { Name = name, Kind = CredentialKind.UserPassword, UserName = "qa", Secret = CredentialProfile.ToSecure("x") };

    // H1: parallel jobs with an unconfirmed profile
    [Fact]
    public async Task Unverified_profile_is_tried_only_once_even_in_parallel()
    {
        var store = RunStore.Create(_dir, "ZZZ QA", DateTimeOffset.Now);
        using var _ = store;
        var calls = 0;
        var collector = new LambdaCollector(async _ =>
        {
            Interlocked.Increment(ref calls);
            await Task.Delay(50, Ct);
            throw new AuthenticationFailedException("rejected");
        });
        var profile = Profile();
        var jobs = Enumerable.Range(1, 8).Select(i => new CollectJob(new Target { Address = $"10.0.0.{i}" }, collector, [profile])).ToArray();
        var runner = new CollectionRunner(Local(), store, new SyncProgress<RunEvent>(_ => { }), new RunOptions { Parallelism = 8 });

        await runner.RunAsync(jobs, Ct);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task Verified_profile_is_used_in_parallel()
    {
        // Positive control: after the first successful logon jobs run concurrently.
        var store = RunStore.Create(_dir, "ZZZ QA", DateTimeOffset.Now);
        using var _ = store;
        var running = 0;
        var maxParallel = 0;
        var collector = new LambdaCollector(async ctx =>
        {
            ctx.MarkAuthenticated(); // only a reported logon confirms the profile
            var now = Interlocked.Increment(ref running);
            InterlockedMax(ref maxParallel, now);
            await Task.Delay(100, Ct);
            Interlocked.Decrement(ref running);
        });
        var profile = Profile();
        var jobs = Enumerable.Range(1, 6).Select(i => new CollectJob(new Target { Address = $"10.0.0.{i}" }, collector, [profile])).ToArray();
        var runner = new CollectionRunner(Local(), store, new SyncProgress<RunEvent>(_ => { }), new RunOptions { Parallelism = 6 });

        await runner.RunAsync(jobs, Ct);
        Assert.True(maxParallel > 1, $"at most {maxParallel} at the same time");
    }

    // H2: recognize logon errors independent of language
    [Fact]
    public void Auth_errors_are_recognized_by_code()
    {
        Assert.True(AuthErrors.IsAuthFailure(new Win32Exception(1326)));
        Assert.True(AuthErrors.IsAuthFailure(new InvalidOperationException("x", new Win32Exception(1909))));
        Assert.True(AuthErrors.IsAuthFailure(new Exception("Fehler 0x8007052E beim Verbinden"))); // German Windows output
        Assert.True(AuthErrors.IsAuthFailure(new IOException("x") { HResult = unchecked((int)0x80070005) }));
        // Counter-check: "file not found" or network errors are not logon errors
        Assert.False(AuthErrors.IsAuthFailure(new Win32Exception(2)));
        Assert.False(AuthErrors.IsAuthFailure(new IOException("Netzwerkpfad nicht gefunden") { HResult = unchecked((int)0x80070035) })); // German Windows output
    }

    [Fact]
    public async Task Http_401_disables_profile()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(401));
        using var http = new SafeHttp(Local());
        var profile = Profile();
        await Assert.ThrowsAsync<AuthenticationFailedException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Get, server.BaseUri), Ct, profile));
        Assert.True(profile.IsDisabled);
        // After that no connection is established at all
        await Assert.ThrowsAsync<AuthenticationFailedException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Get, server.BaseUri), Ct, profile));
        Assert.Equal(1, server.Connections);

        // Counter-check: 200 leaves the profile usable
        await using var ok = new TestHttpServer();
        var good = Profile("good");
        using var resp = await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, ok.BaseUri), Ct, good);
        Assert.False(good.IsDisabled);
    }

    // H3: all addresses of a name must be in the target range
    [Fact]
    public async Task Name_with_address_outside_scope_is_refused_for_windows_transports()
    {
        var addresses = await Dns.GetHostAddressesAsync("localhost", Ct);
        Assert.Contains(addresses, a => a.Equals(IPAddress.IPv6Loopback)); // Precondition: localhost also has ::1
        await Assert.ThrowsAsync<ScopeViolationException>(() =>
            ScopedResolver.EnsureAllAddressesAllowedAsync("localhost", ScopePolicy.Parse(["127.0.0.1"]), Ct));
        // Counter-check: if both addresses are approved, it works
        await ScopedResolver.EnsureAllAddressesAllowedAsync("localhost", ScopePolicy.Parse(["127.0.0.1", "::1"]), Ct);
    }

    // H4: detour via base classes
    [Theory]
    [InlineData("SELECT * FROM CIM_Product")]
    [InlineData("SELECT * FROM Win32_SoftwareElement")]
    [InlineData("SELECT * FROM Win32_SoftwareFeature")]
    [InlineData("SELECT * FROM CIM_LogicalElement")]
    [InlineData("SELECT * FROM win32_productsoftwarefeatures")]
    public void Msi_and_cim_base_classes_are_blocked(string wql)
    {
        Assert.Throws<ReadOnlyViolationException>(() => SafeCim.ValidateQuery(wql));
        Assert.NotEmpty(ScriptSafety.Analyze($"Get-CimInstance -Query \"{wql}\""));
    }

    [Theory]
    [InlineData("SELECT * FROM Win32_Service")]
    [InlineData("SELECT * FROM Win32_PhysicalMemory")]
    [InlineData("SELECT * FROM MSFT_NetFirewallProfile")]
    public void Ordinary_classes_stay_allowed(string wql) => SafeCim.ValidateQuery(wql);

    // H5: method override
    [Fact]
    public async Task Method_override_is_blocked()
    {
        await using var server = new TestHttpServer();
        using var http = new SafeHttp(Local(), new HttpWritePolicy().AllowLoginPost("/api/login"));
        var withHeader = new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/login"));
        withHeader.Headers.Add("X-HTTP-Method-Override", "DELETE");
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(withHeader, Ct));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.GetAsync(new Uri(server.BaseUri, "api/x?_method=DELETE"), Ct));
        Assert.Throws<ReadOnlyViolationException>(() => http.SetSessionHeader("X-HTTP-Method-Override", "PATCH"));
        Assert.Equal(0, server.Connections);
        // Counter-check: the login POST itself works
        using var ok = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/login")), Ct);
        Assert.Equal(1, server.Connections);
    }

    // M2: HTTP/3 is forced to HTTP/1.1
    [Fact]
    public async Task Http3_request_is_downgraded_to_http11()
    {
        await using var server = new TestHttpServer();
        using var http = new SafeHttp(Local());
        var req = new HttpRequestMessage(HttpMethod.Get, server.BaseUri) { Version = HttpVersion.Version30, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using var resp = await http.SendAsync(req, Ct);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.Contains(server.RequestLines, l => l.EndsWith("HTTP/1.1", StringComparison.Ordinal));
    }

    // M3: patterns with alternatives are fully anchored
    [Fact]
    public async Task Login_pattern_with_alternatives_is_anchored()
    {
        await using var server = new TestHttpServer();
        using var http = new SafeHttp(Local(), new HttpWritePolicy().AllowLoginPost("/api/login|/api/session"));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/loginX/Actions/Reset")), Ct));
        using var ok = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "api/session")), Ct);
        Assert.Equal(1, server.Connections);
    }

    // M4: DELETE only on a session directly below the login path
    [Fact]
    public async Task Location_outside_session_collection_is_not_deletable()
    {
        await using var server = new TestHttpServer(line => line.StartsWith("POST", StringComparison.Ordinal)
            ? TestHttpServer.Response(201, "{}", "Location: /redfish/v1/AccountService/Accounts/2")
            : TestHttpServer.Response(200));
        using var http = new SafeHttp(Local(), new HttpWritePolicy().AllowSessionLogin("/redfish/v1/SessionService/Sessions"));
        using var login = await http.SendAsync(new HttpRequestMessage(HttpMethod.Post, new Uri(server.BaseUri, "redfish/v1/SessionService/Sessions")), Ct);
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() =>
            http.SendAsync(new HttpRequestMessage(HttpMethod.Delete, new Uri(server.BaseUri, "redfish/v1/AccountService/Accounts/2")), Ct));
    }

    // M5: no query values (tokens) in the audit
    [Fact]
    public async Task Query_values_are_not_audited()
    {
        await using var server = new TestHttpServer();
        var audit = new MemoryAuditSink();
        using var http = new SafeHttp(Local(audit));
        using var resp = await http.GetAsync(new Uri(server.BaseUri, "api/status?access_token=SECRET123"), Ct);
        Assert.DoesNotContain(audit.Entries, e => (e.Operation + e.Detail).Contains("SECRET123", StringComparison.Ordinal));
        Assert.Contains(audit.Entries, e => e.Operation == "GET /api/status");
    }

    // M6: credentials only over HTTPS
    [Fact]
    public async Task Basic_auth_over_plain_http_is_blocked()
    {
        await using var server = new TestHttpServer();
        using var http = new SafeHttp(Local(), basicAuth: Profile());
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.GetAsync(server.BaseUri, Ct));
        Assert.Equal(0, server.Connections);
        // Counter-check: without credentials http is allowed
        using var plain = new SafeHttp(Local());
        using var ok = await plain.GetAsync(server.BaseUri, Ct);
        Assert.Equal(1, server.Connections);
    }

    // N1: SSH commands
    [Theory]
    [InlineData("show\tversion")]
    [InlineData("show version\u2028reload")]
    [InlineData("show versi\u00F3n")]
    public void Ssh_control_and_non_ascii_characters_are_rejected(string cmd) =>
        Assert.Throws<ReadOnlyViolationException>(() => SshCommandPolicy.Validate(cmd, SshCommandPolicy.Compile(["show version", @"show\sversion"])));

    [Fact]
    public void Ssh_profile_wildcards_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => SshCommandPolicy.Compile(["show .*"]));
        Assert.Equal("show version", SshCommandPolicy.Validate("  show version ", SshCommandPolicy.Compile(["show version"])));
    }

    // N2: unambiguous range specifications
    [Theory]
    [InlineData("192.168.1")]
    [InlineData("10")]
    [InlineData("010.0.0.1")]
    [InlineData("0x0A.0.0.1")]
    public void Ambiguous_addresses_are_rejected(string text) => Assert.False(IpRange.TryParse(text, out _));

    [Fact]
    public void Host_bits_in_cidr_lead_to_suggestion()
    {
        var ex = Assert.Throws<FormatException>(() => IpRange.Parse("10.1.2.3/8"));
        Assert.Contains("10.0.0.0/8", ex.Message, StringComparison.Ordinal);
        Assert.True(IpRange.TryParse("10.0.0.0/8", out _));
    }

    private static void InterlockedMax(ref int target, int value)
    {
        int current;
        while ((current = Volatile.Read(ref target)) < value && Interlocked.CompareExchange(ref target, value, current) != current) { }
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
