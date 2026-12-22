using System.Management.Automation;
using System.Text.Json.Nodes;
using ItDoku.Collectors;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Veeam;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Tests;

/// <summary>
/// Veeam with sample data (anonymized, "ZZZ QA"): REST against an HTTPS test server, the script with simulated Get-VBR*
/// commands in PowerShell 7. There is no real VBR server here.
/// </summary>
public sealed class VeeamTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Profile() =>
        new() { Name = "ZZZ QA Veeam", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\svc-doku", Secret = CredentialProfile.ToSecure("geheim") };

    private static (CollectContext Ctx, CollectorOutput Output, MemoryAuditSink Audit) Context(CredentialProfile? credential, string address = "127.0.0.1", params int[] ports)
    {
        var audit = new MemoryAuditSink();
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };
        var output = new CollectorOutput { Collector = "veeam", Target = address, Category = CollectorCategory.Backup };
        var target = new Target { Address = address, OpenPorts = [.. ports] };
        return (new CollectContext(target, credential, transport, output, _ => { }, Ct), output, audit);
    }

    // ---------- Sample server (REST) ----------

    private static string Page(params string[] items) =>
        "{\"data\":[" + string.Join(",", items) + "],\"pagination\":{\"total\":" + items.Length + ",\"count\":" + items.Length + ",\"skip\":0,\"limit\":200}}";

    /// <summary>Responses like a VBR 12; <paramref name="overrides"/> replaces individual paths (status, body).</summary>
    private static Func<string, string> VbrServer(Dictionary<string, (int Status, string Body)>? overrides = null) => line =>
    {
        var parts = line.Split(' ');
        var path = parts[1].Split('?')[0];
        if (overrides is not null && overrides.TryGetValue(path, out var o)) return TestHttpServer.Response(o.Status, o.Body);
        return path switch
        {
            "/api/oauth2/token" => TestHttpServer.Response(200, """{"access_token":"tok-zzzqa","token_type":"bearer","refresh_token":"ref-zzzqa","expires_in":900}"""),
            "/api/oauth2/logout" => TestHttpServer.Response(200),
            "/api/v1/serverInfo" => TestHttpServer.Response(200, """{"vbrId":"1","name":"zzzqa-vbr","buildVersion":"12.3.1.1139","databaseVendor":"PostgreSql","sqlServerVersion":"15.1"}"""),
            "/api/v1/license" => TestHttpServer.Response(200, """{"status":"Valid","type":"Subscription","edition":"EnterprisePlus","expirationDate":"2027-03-31T00:00:00Z","supportExpirationDate":"2027-03-31T00:00:00Z","licensedTo":"ZZZ QA GmbH","instanceLicenseSummary":{"licensedInstancesNumber":50,"usedInstancesNumber":12}}"""),
            "/api/v1/jobs/states" => TestHttpServer.Response(200, Page(
                """{"id":"j1","name":"ZZZ QA Server","type":"Backup","status":"inactive","lastRun":"2026-11-27T23:10:00Z","lastResult":"Success","nextRun":"2026-11-28T21:00:00Z","repositoryName":"ZZZ QA Repo"}""",
                """{"id":"j2","name":"ZZZ QA Fileserver","type":"Backup","status":"inactive","lastRun":"2026-11-27T23:40:00Z","lastResult":"Failed","repositoryName":"ZZZ QA Hardened"}""",
                """{"id":"j3","name":"ZZZ QA Alt","type":"Backup","status":"disabled","lastResult":"None"}""")),
            "/api/v1/jobs" => TestHttpServer.Response(200, Page(
                """{"id":"j1","name":"ZZZ QA Server","isDisabled":false,"description":"Nachts alle Server","storage":{"retentionPolicy":{"type":"RestorePoints","quantity":14}},"schedule":{"runAutomatically":true,"daily":{"isEnabled":true,"localTime":"22:00","dailyKind":"Everyday"}}}""",
                """{"id":"j2","name":"ZZZ QA Fileserver","isDisabled":false,"storage":{"retentionPolicy":{"type":"Days","quantity":30}},"schedule":{"runAutomatically":true,"daily":{"isEnabled":false},"afterThisJob":{"isEnabled":true,"jobName":"ZZZ QA Server"}}}""",
                """{"id":"j3","name":"ZZZ QA Alt","isDisabled":true,"storage":{"retentionPolicy":{"type":"RestorePoints","quantity":7}},"schedule":{"runAutomatically":false}}""")),
            "/api/v1/backupInfrastructure/repositories/states" => TestHttpServer.Response(200, Page(
                """{"id":"r1","name":"ZZZ QA Repo","type":"WinLocal","hostName":"zzzqa-vbr","path":"D:\\Backup","capacityGB":1024,"freeGB":50}""",
                """{"id":"r2","name":"ZZZ QA Hardened","type":"LinuxHardened","hostName":"zzzqa-lhr","path":"/backup","capacityGB":2048,"freeGB":1024}""")),
            "/api/v1/backupInfrastructure/repositories" => TestHttpServer.Response(200, Page(
                """{"id":"r1","name":"ZZZ QA Repo","type":"WinLocal","repository":{"path":"D:\\Backup","maxTaskCount":4}}""",
                """{"id":"r2","name":"ZZZ QA Hardened","type":"LinuxHardened","repository":{"path":"/backup","makeRecentBackupsImmutableDays":14}}""")),
            "/api/v1/backupInfrastructure/proxies" => TestHttpServer.Response(200, Page(
                """{"id":"p1","name":"zzzqa-vbr","type":"ViProxy","server":{"hostId":"h1","transportMode":"Auto","maxTaskCount":4}}""")),
            "/api/v1/backupInfrastructure/managedServers" => TestHttpServer.Response(200, Page(
                """{"id":"h1","name":"zzzqa-vbr","type":"WindowsHost","description":"Sicherungsserver","status":"Available"}""",
                """{"id":"h2","name":"zzzqa-esx01","type":"ViHost","status":"Unavailable"}""")),
            "/api/v1/configBackup" => TestHttpServer.Response(200, """{"isEnabled":true,"backupRepositoryId":"r1","restorePointsToKeep":10,"lastSuccessfulBackup":{"lastSuccessfulTime":"2026-11-27T10:00:00Z"},"encryption":{"isEnabled":false}}"""),
            _ => TestHttpServer.Response(404, "{}"),
        };
    };

    private static async Task<(JsonObject? Model, CollectorOutput Output, TestHttpServer Server, CredentialProfile Profile)> RunRest(Dictionary<string, (int, string)>? overrides = null)
    {
        var server = new TestHttpServer(VbrServer(overrides), tls: true);
        try
        {
            var profile = Profile();
            var (ctx, output, _) = Context(profile);
            var model = await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct);
            return (model, output, server, profile);
        }
        catch
        {
            await server.DisposeAsync();
            throw;
        }
    }

    [Fact]
    public async Task Rest_reads_the_model_with_get_only_and_logs_out()
    {
        var (model, output, server, _) = await RunRest();
        await using var _s = server;

        Assert.NotNull(model);
        Assert.Equal("rest", (string?)model["source"]);
        Assert.Equal("12.3.1.1139", (string?)model["server"]!["version"]);
        Assert.Equal("PostgreSql 15.1", (string?)model["server"]!["database"]);
        Assert.Equal(12, (int?)model["license"]!["instancesUsed"]);
        var jobs = model["jobs"]!.AsArray();
        Assert.Equal(3, jobs.Count);
        var j1 = jobs.Single(j => (string?)j!["name"] == "ZZZ QA Server")!;
        Assert.Equal("daily", (string?)j1["schedule"]!["kind"]);
        Assert.Equal("22:00", (string?)j1["schedule"]!["time"]);
        Assert.Equal("points", (string?)j1["retention"]!["type"]);
        Assert.Equal("after", (string?)jobs.Single(j => (string?)j!["name"] == "ZZZ QA Fileserver")!["schedule"]!["kind"]);
        Assert.False((bool?)jobs.Single(j => (string?)j!["name"] == "ZZZ QA Alt")!["enabled"]);
        var repos = model["repositories"]!.AsArray();
        Assert.Equal([false, true], repos.Select(r => (bool?)r!["immutable"]));
        Assert.Equal(1024m * 1024 * 1024 * 1024, (decimal?)repos[0]!["capacityBytes"]);
        Assert.Null(repos[0]!["id"]); // only for matching, not in the model
        Assert.Equal("ZZZ QA Repo", (string?)model["configBackup"]!["repository"]);
        Assert.Equal(CollectStatus.Ok, output.Status);

        var lines = server.RequestLines.ToList();
        Assert.StartsWith("POST /api/oauth2/token", lines[0], StringComparison.Ordinal);
        Assert.StartsWith("POST /api/oauth2/logout", lines[^1], StringComparison.Ordinal);
        Assert.All(lines.Skip(1).SkipLast(1), l => Assert.StartsWith("GET ", l, StringComparison.Ordinal));
        // Token only on the queries, API revision on all.
        var requests = server.Requests.ToList();
        Assert.All(requests, r => Assert.Contains("x-api-version: 1.1-rev0", r, StringComparison.OrdinalIgnoreCase));
        Assert.All(requests.Skip(1), r => Assert.Contains("Authorization: Bearer tok-zzzqa", r, StringComparison.Ordinal));
        Assert.DoesNotContain("Authorization", requests[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rest_reads_all_pages()
    {
        var states = Enumerable.Range(1, 250).Select(i => $$"""{"id":"j{{i}}","name":"ZZZ QA Job {{i}}","type":"Backup","lastResult":"Success"}""").ToArray();
        var server = new TestHttpServer(line =>
        {
            var path = line.Split(' ')[1];
            if (path.StartsWith("/api/v1/jobs/states?skip=0&", StringComparison.Ordinal))
                return TestHttpServer.Response(200, "{\"data\":[" + string.Join(",", states.Take(200)) + "],\"pagination\":{\"total\":250,\"count\":200,\"skip\":0,\"limit\":200}}");
            if (path.StartsWith("/api/v1/jobs/states?skip=200&", StringComparison.Ordinal))
                return TestHttpServer.Response(200, "{\"data\":[" + string.Join(",", states.Skip(200)) + "],\"pagination\":{\"total\":250,\"count\":50,\"skip\":200,\"limit\":200}}");
            return VbrServer()(line);
        }, tls: true);
        await using var _s = server;
        var profile = Profile();
        var (ctx, _, _) = Context(profile);
        var model = await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct);
        Assert.Equal(250, model!["jobs"]!.AsArray().Count);
        // Counter-check: exactly two pages, no third request.
        Assert.Equal(2, server.RequestLines.Count(l => l.Contains("/api/v1/jobs/states", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Rejected_login_locks_the_profile_and_does_not_fall_back()
    {
        var overrides = new Dictionary<string, (int, string)> { ["/api/oauth2/token"] = (401, """{"error":"invalid_grant"}""") };
        await using var server = new TestHttpServer(VbrServer(overrides), tls: true);
        var profile = Profile();
        var (ctx, _, _) = Context(profile);
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct));
        Assert.True(profile.IsDisabled);
        Assert.Single(server.RequestLines);
    }

    [Fact]
    public async Task Missing_rest_api_falls_back_without_locking()
    {
        // Older Veeam without REST API (or another service on the port): 404 on the token endpoint.
        var overrides = new Dictionary<string, (int, string)> { ["/api/oauth2/token"] = (404, "{}") };
        await using var server = new TestHttpServer(VbrServer(overrides), tls: true);
        var profile = Profile();
        var (ctx, output, _) = Context(profile);
        Assert.Null(await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct));
        Assert.False(profile.IsDisabled);
        Assert.Contains(output.Warnings, w => w.StartsWith("REST-API nicht nutzbar", StringComparison.Ordinal));
        // Counter-check: a server outside the target range is no reason for a fallback, it is blocked.
        var outside = new TransportSettings(ScopePolicy.Parse(["10.0.0.0/8"]), new MemoryAuditSink());
        var blocked = new CollectContext(new Target { Address = "127.0.0.1" }, profile, outside, new CollectorOutput { Collector = "veeam", Target = "127.0.0.1" }, _ => { }, Ct);
        var connectionsBefore = server.Connections;
        await Assert.ThrowsAsync<ScopeViolationException>(() => VeeamRest.ReadAsync(blocked, profile, server.BaseUri, Ct));
        Assert.Equal(connectionsBefore, server.Connections);
        Assert.Empty(blocked.Output.Warnings); // no "fallback to PowerShell"
        Assert.False(profile.IsDisabled);
    }

    [Fact]
    public async Task Unreachable_token_endpoint_falls_back_after_timeout()
    {
        // Service accepts but does not answer: timeout of the request, not of the job, hence fallback.
        await using var server = new TestHttpServer(line =>
        {
            if (line.Contains("/api/oauth2/token", StringComparison.Ordinal)) Thread.Sleep(TimeSpan.FromSeconds(3));
            return VbrServer()(line);
        }, tls: true);
        var profile = Profile();
        var output = new CollectorOutput { Collector = "veeam", Target = "127.0.0.1", Category = CollectorCategory.Backup };
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(1) };
        var ctx = new CollectContext(new Target { Address = "127.0.0.1" }, profile, transport, output, _ => { }, Ct);
        Assert.Null(await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct));
        Assert.Contains(output.Warnings, w => w.StartsWith("REST-API nicht nutzbar", StringComparison.Ordinal));
        Assert.False(profile.IsDisabled);
    }

    [Fact]
    public async Task Run_cancellation_still_logs_out()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        await using var server = new TestHttpServer(line =>
        {
            // Cancellation by the user in the middle of reading.
            if (line.Contains("/api/v1/license", StringComparison.Ordinal)) cts.Cancel();
            return VbrServer()(line);
        }, tls: true);
        var profile = Profile();
        var (ctx, _, _) = Context(profile);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => VeeamRest.ReadAsync(ctx, profile, server.BaseUri, cts.Token));
        Assert.StartsWith("POST /api/oauth2/logout", server.RequestLines.Last(), StringComparison.Ordinal);
        // Counter-check: nothing more was read after the cancellation.
        Assert.DoesNotContain(server.RequestLines, l => l.Contains("/api/v1/jobs", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Pages_without_total_are_read_until_a_short_page()
    {
        var states = Enumerable.Range(1, 250).Select(i => $$"""{"id":"j{{i}}","name":"ZZZ QA Job {{i}}","type":"Backup","lastResult":"Success"}""").ToArray();
        await using var server = new TestHttpServer(line =>
        {
            var path = line.Split(' ')[1];
            if (path.StartsWith("/api/v1/jobs/states?skip=0&", StringComparison.Ordinal))
                return TestHttpServer.Response(200, "{\"data\":[" + string.Join(",", states.Take(200)) + "]}");
            if (path.StartsWith("/api/v1/jobs/states?skip=200&", StringComparison.Ordinal))
                return TestHttpServer.Response(200, "{\"data\":[" + string.Join(",", states.Skip(200)) + "]}");
            return VbrServer()(line);
        }, tls: true);
        var profile = Profile();
        var (ctx, _, _) = Context(profile);
        var model = await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct);
        Assert.Equal(250, model!["jobs"]!.AsArray().Count);
        Assert.Equal(2, server.RequestLines.Count(l => l.Contains("/api/v1/jobs/states", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Endless_paging_is_cut_off_with_a_warning()
    {
        // Counter-check for the paging loop: a service that always returns full pages ends after the maximum number.
        var full = "{\"data\":[" + string.Join(",", Enumerable.Range(1, 200).Select(i => $$"""{"id":"p{{i}}","name":"ZZZ QA {{i}}"}""")) + "]}";
        await using var server = new TestHttpServer(line =>
            line.Contains("/api/v1/backupInfrastructure/proxies", StringComparison.Ordinal) ? TestHttpServer.Response(200, full) : VbrServer()(line), tls: true);
        var profile = Profile();
        var (ctx, output, _) = Context(profile);
        var model = await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct);
        Assert.Null(model!["proxies"]);
        Assert.Contains(output.Warnings, w => w.StartsWith("Proxies lesen:", StringComparison.Ordinal) && w.Contains("abgebrochen", StringComparison.Ordinal));
        Assert.Equal(100, server.RequestLines.Count(l => l.Contains("/proxies", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Oversized_answer_is_a_warning()
    {
        var huge = "{\"name\":\"" + new string('x', 33 * 1024 * 1024) + "\"}";
        var overrides = new Dictionary<string, (int, string)> { ["/api/v1/serverInfo"] = (200, huge) };
        var (model, output, server, _) = await RunRest(overrides);
        await using var _s = server;
        Assert.Null(model!["server"]);
        Assert.NotNull(model["license"]); // Counter-check: normal responses are read
        Assert.Contains(output.Warnings, w => w.StartsWith("Server lesen:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("""{"error":"invalid_grant"}""", true)]
    [InlineData("""{"error":"unauthorized_client"}""", true)]
    [InlineData("""{"error":"invalid_request"}""", false)]
    [InlineData("<html>Bad Request</html>", false)]
    public async Task Login_with_400_locks_only_on_credential_errors(string body, bool locks)
    {
        // OAuth reports a wrong password as 400 invalid_grant; another service on the port returns an arbitrary 400.
        var overrides = new Dictionary<string, (int, string)> { ["/api/oauth2/token"] = (400, body) };
        await using var server = new TestHttpServer(VbrServer(overrides), tls: true);
        var profile = Profile();
        var (ctx, output, _) = Context(profile);
        if (locks)
        {
            await Assert.ThrowsAsync<AuthenticationFailedException>(() => VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct));
            Assert.True(profile.IsDisabled);
        }
        else
        {
            Assert.Null(await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct));
            Assert.False(profile.IsDisabled);
            Assert.Contains(output.Warnings, w => w.StartsWith("REST-API nicht nutzbar", StringComparison.Ordinal));
        }
        Assert.Single(server.RequestLines);
    }

    [Fact]
    public async Task Login_with_403_is_access_denied_without_lock()
    {
        // Valid account without a Veeam role: the runner decides, nothing is disabled here.
        var overrides = new Dictionary<string, (int, string)> { ["/api/oauth2/token"] = (403, """{"message":"Access denied"}""") };
        await using var server = new TestHttpServer(VbrServer(overrides), tls: true);
        var profile = Profile();
        var (ctx, _, _) = Context(profile);
        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct));
        Assert.True(ex.AccessDenied);
        Assert.False(profile.IsDisabled);
    }

    [Fact]
    public async Task Token_rejected_after_login_is_a_warning_and_still_logs_out()
    {
        // Token expired or revoked in the middle of reading: not a logon failure of the profile.
        var overrides = new Dictionary<string, (int, string)> { ["/api/v1/jobs/states"] = (401, "{}") };
        var (model, output, server, profile) = await RunRest(overrides);
        await using var _s = server;
        Assert.NotNull(model);
        Assert.Null(model["jobs"]);
        Assert.NotNull(model["repositories"]);
        Assert.False(profile.IsDisabled);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("Jobs lesen:", StringComparison.Ordinal) && w.Contains("401", StringComparison.Ordinal));
        Assert.StartsWith("POST /api/oauth2/logout", server.RequestLines.Last(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Forbidden_part_is_a_warning_and_shows_as_not_read()
    {
        var overrides = new Dictionary<string, (int, string)> { ["/api/v1/configBackup"] = (403, """{"message":"Access denied"}""") };
        var (model, output, server, profile) = await RunRest(overrides);
        await using var _s = server;
        Assert.Null(model!["configBackup"]);
        Assert.NotNull(model["jobs"]);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("Konfigurations-Backup lesen:", StringComparison.Ordinal));
        Assert.False(profile.IsDisabled); // 403 on a query is not a logon failure
        output.Data["veeam"] = model;
        Assert.Contains("nicht gelesen (siehe Hinweise zur Abfrage)", VeeamTexts(output));
    }

    // ---------- Script (PowerShell fallback) ----------

    /// <summary>Simulated Veeam commands with the same sample data as the REST server.</summary>
    private const string Stubs = """
        function New-ZzzObject($Props, $Methods) {
            $o = [pscustomobject]$Props
            foreach ($k in $Methods.Keys) { $o | Add-Member -MemberType ScriptMethod -Name $k -Value $Methods[$k] }
            $o
        }
        $none = [pscustomobject]@{ Enabled = $false }
        # Wie auf einem deutschen Server: NextRun als Text im Format der Kultur.
        [System.Threading.Thread]::CurrentThread.CurrentCulture = 'de-DE'
        $nextRun = ([datetime]'2026-11-28T21:00:00Z').ToLocalTime().ToString('dd.MM.yyyy HH:mm:ss', [System.Globalization.CultureInfo]'de-DE')
        function Get-VBRJob { [CmdletBinding()] param()
            New-ZzzObject @{ Name = 'ZZZ QA Server'; JobType = 'Backup'; Description = 'Nachts alle Server'; IsScheduleEnabled = $true
                ScheduleOptions = [pscustomobject]@{ OptionsContinuous = $none; OptionsDaily = [pscustomobject]@{ Enabled = $true; TimeLocal = [datetime]'2026-01-01T22:00:00' }; OptionsMonthly = $none; OptionsPeriodically = $none; NextRun = $nextRun }
                Options = [pscustomobject]@{ JobOptions = [pscustomobject]@{ RunManually = $false }; BackupStorageOptions = [pscustomobject]@{ RetentionType = 'Cycles'; RetainCycles = 14 } } } @{
                GetLastResult = { 'Success' }; FindLastSession = { [pscustomobject]@{ EndTime = [datetime]'2026-11-27T23:10:00Z' } }; GetTargetRepository = { [pscustomobject]@{ Name = 'ZZZ QA Repo' } } }
            New-ZzzObject @{ Name = 'ZZZ QA Fileserver'; JobType = 'Backup'; Description = ''; IsScheduleEnabled = $true; PreviousJobIdInScheduleChain = 'j1'
                ScheduleOptions = [pscustomobject]@{ OptionsContinuous = $none; OptionsDaily = $none; OptionsMonthly = $none; OptionsPeriodically = $none; NextRun = $null }
                Options = [pscustomobject]@{ JobOptions = [pscustomobject]@{ RunManually = $false }; BackupStorageOptions = [pscustomobject]@{ RetentionType = 'Days'; RetainDaysToKeep = 30 } } } @{
                GetLastResult = { 'Failed' }; FindLastSession = { [pscustomobject]@{ EndTime = [datetime]'2026-11-27T23:40:00Z' } }; GetTargetRepository = { [pscustomobject]@{ Name = 'ZZZ QA Hardened' } } }
            New-ZzzObject @{ Name = 'ZZZ QA Alt'; JobType = 'Backup'; Description = ''; IsScheduleEnabled = $false
                ScheduleOptions = [pscustomobject]@{ OptionsContinuous = $none; OptionsDaily = $none; OptionsMonthly = $none; OptionsPeriodically = $none; NextRun = $null }
                Options = [pscustomobject]@{ JobOptions = [pscustomobject]@{ RunManually = $true }; BackupStorageOptions = [pscustomobject]@{ RetentionType = 'Cycles'; RetainCycles = 7 } } } @{
                GetLastResult = { 'None' }; FindLastSession = { $null }; GetTargetRepository = { $null } }
        }
        function Get-VBRBackupRepository { [CmdletBinding()] param([switch]$ScaleOut)
            if ($ScaleOut) { return }
            New-ZzzObject @{ Name = 'ZZZ QA Repo'; Type = 'WinLocal'; FriendlyPath = 'D:\Backup' } @{
                GetContainer = { [pscustomobject]@{ CachedTotalSpace = [pscustomobject]@{ InBytes = [long]1TB }; CachedFreeSpace = [pscustomobject]@{ InBytes = [long]50GB } } }; GetHost = { [pscustomobject]@{ Name = 'zzzqa-vbr' } } }
            New-ZzzObject @{ Name = 'ZZZ QA Hardened'; Type = 'LinuxHardened'; FriendlyPath = '/backup'; ImmutabilityPeriod = [int]14 } @{
                GetContainer = { [pscustomobject]@{ CachedTotalSpace = [pscustomobject]@{ InBytes = [long]2TB }; CachedFreeSpace = [pscustomobject]@{ InBytes = [long]1TB } } }; GetHost = { [pscustomobject]@{ Name = 'zzzqa-lhr' } } }
        }
        function Get-VBRViProxy { [CmdletBinding()] param() [pscustomobject]@{ Name = 'zzzqa-vbr'; Type = 'Vi'; MaxTasksCount = 4; Options = [pscustomobject]@{ TransportMode = 'Auto' } } }
        function Get-VBRHvProxy { [CmdletBinding()] param() }
        function Get-VBRServer { [CmdletBinding()] param()
            [pscustomobject]@{ Name = 'zzzqa-vbr'; Type = 'Windows'; Description = 'Sicherungsserver'; IsUnavailable = $false }
            [pscustomobject]@{ Name = 'zzzqa-esx01'; Type = 'ESXi'; Description = ''; IsUnavailable = $true } }
        function Get-VBRInstalledLicense { [CmdletBinding()] param()
            [pscustomobject]@{ Status = 'Valid'; Type = 'Subscription'; Edition = 'EnterprisePlus'; ExpirationDate = [datetime]'2027-03-31T00:00:00Z'; SupportExpirationDate = [datetime]'2027-03-31T00:00:00Z'; LicensedTo = 'ZZZ QA GmbH'
                InstanceLicenseSummary = [pscustomobject]@{ LicensedInstancesNumber = 50; UsedInstancesNumber = 12 } } }
        function Get-VBRConfigurationBackupJob { [CmdletBinding()] param()
            [pscustomobject]@{ Enabled = $true; Repository = [pscustomobject]@{ Name = 'ZZZ QA Repo' }; RestorePointsToKeep = 10; LastResult = 'Success'; EncryptionOptions = [pscustomobject]@{ Enabled = $false } } }
        """;

    private static (JsonObject Model, IReadOnlyList<string> Warnings) RunScript(string stubs)
    {
        var script = RemoteScript.Load(CollectorsAssembly.Assembly, "Veeam.ps1");
        // The stubs change the culture, and PowerShell runs on the test thread here: reset afterwards.
        var culture = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            using var ps = PowerShell.Create();
            ps.AddScript(stubs + "\n" + script.Text);
            var json = string.Concat(ps.Invoke().Select(o => o?.BaseObject?.ToString()));
            Assert.Empty(ps.Streams.Error);
            return (VeeamCollector.ParseScriptResult(json), ps.Streams.Warning.Select(w => w.Message).ToList());
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentCulture = culture;
        }
    }

    [Fact]
    public void Script_does_not_guess_flags_or_immutability()
    {
        var (model, _) = RunScript(Stubs + """

            function Get-VBRConfigurationBackupJob { [CmdletBinding()] param() [pscustomobject]@{ LastResult = 'Success' } }
            function Get-VBRBackupRepository { [CmdletBinding()] param([switch]$ScaleOut)
                if ($ScaleOut) { return }
                [pscustomobject]@{ Name = 'ZZZ QA Fähig'; Type = 'LinuxHardened'; FriendlyPath = '/b'; IsImmutabilitySupported = $true; CanUseImmutability = $true } }
            function Get-VBRJob { [CmdletBinding()] param()
                $o = [pscustomobject]@{ Name = 'ZZZ QA Kette'; JobType = 'Backup'; PreviousJobIdInScheduleChain = [guid]::Empty
                    ScheduleOptions = [pscustomobject]@{ OptionsContinuous = $none; OptionsDaily = $none; OptionsMonthly = $none; OptionsPeriodically = $none }
                    Options = [pscustomobject]@{ JobOptions = [pscustomobject]@{ RunManually = $false } } }
                $o | Add-Member -MemberType ScriptMethod -Name GetLastResult -Value { throw 'nicht lesbar' }
                $o }
            """);
        // Capability is not a setting; missing values stay empty instead of "no".
        Assert.False((bool?)model["repositories"]![0]!["immutable"]);
        Assert.Null(model["configBackup"]!["enabled"]);
        var job = model["jobs"]![0]!;
        Assert.Null(job["enabled"]);
        Assert.Null(job["lastResult"]);
        Assert.Equal("manual", (string?)job["schedule"]!["kind"]); // empty GUID is not a chain
        // Counter-check with the sample data: set values arrive.
        var (full, _) = RunScript(Stubs);
        Assert.True((bool?)full["configBackup"]!["enabled"]);
        Assert.True((bool?)full["repositories"]!.AsArray().Single(r => (string?)r!["name"] == "ZZZ QA Hardened")!["immutable"]);
        Assert.Equal("after", (string?)full["jobs"]!.AsArray().Single(j => (string?)j!["name"] == "ZZZ QA Fileserver")!["schedule"]!["kind"]);
    }

    /// <summary>What the document evaluates, as comparable text (times as UTC).</summary>
    private static List<string> Essentials(JsonObject model) =>
    [
        .. model["jobs"]!.AsArray().OrderBy(j => (string?)j!["name"]).Select(j =>
            $"{j!["name"]}|{j["enabled"]}|{j["schedule"]?["kind"]}|{j["schedule"]?["time"]}|{j["retention"]?["type"]}|{j["retention"]?["quantity"]}|{j["lastResult"]}|{Utc(j["lastRun"])}|{Utc(j["nextRun"])}|{j["repository"]}"),
        .. model["proxies"]!.AsArray().Select(p => $"{p!["name"]}|{p["maxTasks"]}|{p["transportMode"]}"),
        .. model["repositories"]!.AsArray().OrderBy(r => (string?)r!["name"]).Select(r =>
            $"{r!["name"]}|{r["type"]}|{r["capacityBytes"]}|{r["freeBytes"]}|{r["immutable"]}|{r["host"]}"),
        .. model["managedServers"]!.AsArray().Select(s => $"{s!["name"]}|{s["status"]}"),
        $"{model["license"]!["edition"]}|{model["license"]!["instancesUsed"]}|{Utc(model["license"]!["expires"])}",
        $"{model["configBackup"]!["enabled"]}|{model["configBackup"]!["repository"]}|{model["configBackup"]!["encrypted"]}",
    ];

    private static string Utc(JsonNode? value) =>
        value is null ? "" : DateTimeOffset.Parse(value.ToString(), System.Globalization.CultureInfo.InvariantCulture).ToUniversalTime().ToString("u", System.Globalization.CultureInfo.InvariantCulture);

    [Fact]
    public async Task Script_and_rest_produce_the_same_model()
    {
        var (fromScript, warnings) = RunScript(Stubs);
        var (fromRest, _, server, _) = await RunRest();
        await using var _s = server;

        Assert.Equal("powershell", (string?)fromScript["source"]);
        Assert.Equal(Essentials(fromRest!), Essentials(fromScript));
        // Without a Veeam installation the registry key is missing: a warning, not an abort.
        Assert.Contains(warnings, w => w.StartsWith("Version:", StringComparison.Ordinal));
        Assert.Equal(14L, (long?)fromScript["repositories"]!.AsArray().Single(r => (string?)r!["name"] == "ZZZ QA Hardened")!["immutableDays"]);
    }

    [Fact]
    public async Task Script_runs_in_windows_powershell_51()
    {
        // On the VBR server the script runs in the Microsoft.PowerShell endpoint (5.1), not in PowerShell 7.
        var exe = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        Assert.True(File.Exists(exe), "Windows PowerShell 5.1 fehlt auf diesem Rechner");
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var file = Path.Combine(dir, "veeam-stub.ps1");
            // With BOM: 5.1 reads files without BOM as ANSI.
            await File.WriteAllTextAsync(file, Stubs + "\n" + RemoteScript.Load(CollectorsAssembly.Assembly, "Veeam.ps1").Text, new System.Text.UTF8Encoding(true), Ct);
            var start = new System.Diagnostics.ProcessStartInfo(exe, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8,
            };
            using var process = System.Diagnostics.Process.Start(start)!;
            var stdout = process.StandardOutput.ReadToEndAsync(Ct);
            var stderr = process.StandardError.ReadToEndAsync(Ct);
            try
            {
                await process.WaitForExitAsync(Ct);
            }
            catch (OperationCanceledException)
            {
                // Leave no powershell.exe process behind if the test is canceled.
                process.Kill(entireProcessTree: true);
                throw;
            }
            Assert.Equal("", (await stderr).Trim());
            var json = (await stdout).Split('\n').Single(l => l.TrimStart().StartsWith('{'));
            var model = VeeamCollector.ParseScriptResult(json);
            var (fromPs7, _) = RunScript(Stubs);
            Assert.Equal(Essentials(fromPs7), Essentials(model));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Script_reports_a_failing_part_and_keeps_the_rest()
    {
        var (model, warnings) = RunScript(Stubs + "\nfunction Get-VBRConfigurationBackupJob { [CmdletBinding()] param() throw 'Zugriff verweigert' }");
        Assert.Null(model["configBackup"]);
        Assert.Equal(3, model["jobs"]!.AsArray().Count);
        Assert.Contains(warnings, w => w == "Configuration backup: Zugriff verweigert");
    }

    [Fact]
    public void Script_keeps_missing_numbers_and_names_empty()
    {
        // Older versions without instance summary: "unknown", not 0 licensed.
        var (model, _) = RunScript(Stubs + """

            function Get-VBRInstalledLicense { [CmdletBinding()] param() [pscustomobject]@{ Status = 'Valid'; Edition = 'Standard' } }
            function Get-VBRConfigurationBackupJob { [CmdletBinding()] param() [pscustomobject]@{ Enabled = $true; LastResult = 'Success' } }
            """);
        Assert.Null(model["license"]!["instancesLicensed"]);
        Assert.Null(model["license"]!["instancesUsed"]);
        Assert.Null(model["configBackup"]!["restorePoints"]);
        Assert.Null(model["configBackup"]!["repository"]);
        // Counter-check: with values they arrive (see sample data).
        var (full, _) = RunScript(Stubs);
        Assert.Equal(12L, (long?)full["license"]!["instancesUsed"]);
        Assert.Equal(10L, (long?)full["configBackup"]!["restorePoints"]);
        Assert.Equal("ZZZ QA Repo", (string?)full["configBackup"]!["repository"]);
    }

    [Fact]
    public void Script_result_keeps_known_fields_only()
    {
        var model = VeeamCollector.ParseScriptResult("""{"server":{"name":"x","password":"geheim"},"jobs":[{"name":"j","credentials":{"user":"a"}}],"extra":1}""");
        Assert.DoesNotContain("geheim", model.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain("credentials", model.ToJsonString(), StringComparison.Ordinal);
        Assert.DoesNotContain("extra", model.ToJsonString(), StringComparison.Ordinal);
        Assert.Equal("x", (string?)model["server"]!["name"]); // Counter-check: known fields stay
        Assert.Null(model["license"]); // not delivered = not read
        Assert.Throws<InvalidDataException>(() => VeeamCollector.ParseScriptResult("""{"error":"Veeam-PowerShell-Modul nicht gefunden"}"""));
        Assert.Throws<InvalidDataException>(() => VeeamCollector.ParseScriptResult(""));
    }

    [Fact]
    public async Task Without_password_profile_the_collector_uses_powershell_and_reports_a_missing_module()
    {
        // Real run of the script on the local machine (without Veeam): without a password profile there is no REST fallback,
        // the script's error (missing module) is the result.
        var (ctx, output, audit) = Context(null, "localhost", VeeamCollector.RestPort);
        var ex = await Assert.ThrowsAsync<InvalidDataException>(() => new VeeamCollector().CollectAsync(ctx, Ct));
        Assert.Contains("Veeam-PowerShell-Modul nicht gefunden", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(output.Warnings, w => w.Contains("REST", StringComparison.Ordinal));
        Assert.Contains(audit.Entries, e => e.Operation == "Skript Veeam.ps1" && e.Outcome == "ok");
        Assert.DoesNotContain(audit.Entries, e => e.Transport is "HTTP" or "TCP");
    }

    [Fact]
    public async Task Remoting_comes_first_and_rest_is_only_the_fallback()
    {
        // Password profile, REST port reported: first the script runs (Kerberos, no password on the wire). Only when it fails
        // (here: module missing) does REST follow; on this machine nothing listens there.
        var profile = Profile();
        var (ctx, output, audit) = Context(profile, "localhost", VeeamCollector.RestPort);
        var ex = await Assert.ThrowsAsync<IOException>(() => new VeeamCollector().CollectAsync(ctx, Ct));
        Assert.Contains("weder per PowerShell-Remoting noch über die REST-API", ex.Message, StringComparison.Ordinal);
        var remoting = output.Warnings.FindIndex(w => w.StartsWith("PowerShell-Remoting nicht nutzbar", StringComparison.Ordinal));
        var rest = output.Warnings.FindIndex(w => w.StartsWith("REST-API nicht nutzbar", StringComparison.Ordinal));
        Assert.True(remoting >= 0 && rest > remoting, string.Join(" | ", output.Warnings));
        var entries = audit.Entries.ToList();
        var script = entries.FindIndex(e => e.Operation == "Skript Veeam.ps1");
        Assert.True(script >= 0);
        Assert.DoesNotContain(entries.Take(script), e => e.Transport is "HTTP" or "TCP"); // no REST attempt before the script
        Assert.False(profile.IsDisabled);
    }

    [Fact]
    public void Remoting_falls_back_only_when_the_account_is_not_rejected()
    {
        // Fallback: endpoint/module missing, connection timeout, "access denied".
        Assert.True(VeeamCollector.IsRemotingUnusable(new IOException("WinRM nicht erreichbar"), Ct));
        Assert.True(VeeamCollector.IsRemotingUnusable(new AuthenticationFailedException("keine Rechte", accessDenied: true), Ct));
        Assert.True(VeeamCollector.IsRemotingUnusable(new OperationCanceledException(), Ct));
        // Never: rejected password, violations, cancellation of the job.
        Assert.False(VeeamCollector.IsRemotingUnusable(new AuthenticationFailedException("abgelehnt"), Ct));
        Assert.False(VeeamCollector.IsRemotingUnusable(new ScopeViolationException("außerhalb"), Ct));
        Assert.False(VeeamCollector.IsRemotingUnusable(new ReadOnlyViolationException("schreibend"), Ct));
        Assert.False(VeeamCollector.IsRemotingUnusable(new OperationCanceledException(), new CancellationToken(canceled: true)));
    }

    [Fact]
    public async Task Rest_login_does_not_confirm_the_profile()
    {
        // Unverified certificate: a token could come from a foreign service and proves no password.
        await using var server = new TestHttpServer(VbrServer(), tls: true);
        var profile = Profile();
        var confirmed = 0;
        var output = new CollectorOutput { Collector = "veeam", Target = "127.0.0.1", Category = CollectorCategory.Backup };
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var ctx = new CollectContext(new Target { Address = "127.0.0.1" }, profile, transport, output, _ => { }, Ct, authenticated: () => confirmed++);
        Assert.NotNull(await VeeamRest.ReadAsync(ctx, profile, server.BaseUri, Ct)); // Counter-check: it was read
        Assert.Equal(0, confirmed);
    }

    [Fact]
    public async Task Rejected_login_of_a_verified_profile_is_access_denied_without_lock()
    {
        // The password already logged on in this run: a 401 from Veeam means "no role here".
        var overrides = new Dictionary<string, (int, string)> { ["/api/oauth2/token"] = (401, """{"error":"invalid_grant"}""") };
        await using var server = new TestHttpServer(VbrServer(overrides), tls: true);
        var profile = Profile();
        var output = new CollectorOutput { Collector = "veeam", Target = "127.0.0.1", Category = CollectorCategory.Backup };
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var verified = new CollectContext(new Target { Address = "127.0.0.1" }, profile, transport, output, _ => { }, Ct, credentialVerified: () => true);
        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => VeeamRest.ReadAsync(verified, profile, server.BaseUri, Ct));
        Assert.True(ex.AccessDenied);
        Assert.False(profile.IsDisabled);
        // Counter-check: unconfirmed, the same 401 disables (see Rejected_login_locks_the_profile_and_does_not_fall_back).
        var (unverified, _, _) = Context(profile);
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => VeeamRest.ReadAsync(unverified, profile, server.BaseUri, Ct));
        Assert.True(profile.IsDisabled);
    }

    [Fact]
    public void Collector_applies_to_veeam_ports_only()
    {
        var c = new VeeamCollector();
        Assert.True(c.AppliesTo(new Target { Address = "x", OpenPorts = [9419] }));
        Assert.True(c.AppliesTo(new Target { Address = "x", OpenPorts = [9392, 445] }));
        Assert.False(c.AppliesTo(new Target { Address = "x", OpenPorts = [445, 5985] }));
        Assert.Contains(CollectorCatalog.Plan([new Target { Address = "x", OpenPorts = [9419] }], []), j => j.Collector.Name == "veeam");
    }

    // ---------- Document ----------

    private static List<string> VeeamTexts(params CollectorOutput[] outputs) =>
        DocumentBuilder.Build("ZZZ QA Kunde", outputs, DateTimeOffset.Now).Sections.SingleOrDefault(s => s.Title == "Datensicherung (Veeam)") is { } s
            ? WindowsDetailsTests.Texts(s).ToList()
            : [];

    [Fact]
    public async Task Document_shows_jobs_repositories_and_problems()
    {
        var (model, output, server, _) = await RunRest();
        await using var _s = server;
        output.Data["veeam"] = model;
        var texts = VeeamTexts(output);

        Assert.Contains("Veeam-Server zzzqa-vbr", texts);
        Assert.Contains("täglich 22:00", texts);
        Assert.Contains("nach Job ZZZ QA Server", texts);
        Assert.Contains("14 Wiederherstellungspunkte", texts);
        Assert.Contains("30 Tage", texts);
        Assert.Contains("Zuletzt fehlgeschlagen: ZZZ QA Fileserver.", texts);
        Assert.Contains("Deaktiviert: ZZZ QA Alt.", texts);
        Assert.Contains("ja (14 Tage)", texts);
        Assert.Contains("Weniger als 10 % frei: ZZZ QA Repo.", texts);
        Assert.Contains("Nicht erreichbare Server: zzzqa-esx01.", texts);
        Assert.Contains(texts, t => t.StartsWith("Das Konfigurations-Backup ist nicht verschlüsselt", StringComparison.Ordinal));
        Assert.Contains(texts, t => t.StartsWith("Die Job-Beschreibungen", StringComparison.Ordinal));
        Assert.Contains(texts, t => t.StartsWith("Die Beschreibungen der verwalteten Server", StringComparison.Ordinal));
        Assert.Contains("12 / 50", texts);
        // An immutable repository exists: no note that it is missing.
        Assert.DoesNotContain(texts, t => t.StartsWith("Kein Repository mit Unveränderbarkeit", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Document_warns_without_immutable_repository_and_without_config_backup()
    {
        var overrides = new Dictionary<string, (int, string)>
        {
            ["/api/v1/backupInfrastructure/repositories"] = (200, Page("""{"id":"r1","name":"ZZZ QA Repo","type":"WinLocal"}""")),
            ["/api/v1/configBackup"] = (200, """{"isEnabled":false}"""),
        };
        var (model, output, server, _) = await RunRest(overrides);
        await using var _s = server;
        output.Data["veeam"] = model;
        var texts = VeeamTexts(output);
        Assert.Contains(texts, t => t.StartsWith("Kein Repository mit Unveränderbarkeit", StringComparison.Ordinal));
        Assert.Contains(texts, t => t.StartsWith("Das Konfigurations-Backup ist ausgeschaltet", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Document_handles_missing_licence_count_and_descriptions()
    {
        var overrides = new Dictionary<string, (int, string)>
        {
            ["/api/v1/license"] = (200, """{"status":"Valid","instanceLicenseSummary":{"usedInstancesNumber":12}}"""),
            ["/api/v1/backupInfrastructure/managedServers"] = (200, Page("""{"id":"h1","name":"zzzqa-vbr","type":"WindowsHost","status":"Available"}""")),
        };
        var (model, output, server, _) = await RunRest(overrides);
        await using var _s = server;
        output.Data["veeam"] = model;
        var texts = VeeamTexts(output);
        Assert.Contains("12 / unbekannt", texts);
        // Without a description, no note about unchanged free texts of the servers.
        Assert.DoesNotContain(texts, t => t.StartsWith("Die Beschreibungen der verwalteten Server", StringComparison.Ordinal));
    }

    [Fact]
    public void Document_explains_when_no_server_could_be_read()
    {
        Assert.Empty(VeeamTexts());
        var failed = new CollectorOutput { Collector = "veeam", Target = "zzzqa-vbr", Status = CollectStatus.Failed, Errors = ["Veeam-PowerShell-Modul nicht gefunden"] };
        var texts = VeeamTexts(failed);
        Assert.Contains("Veeam Backup & Replication konnte auf keinem Server gelesen werden.", texts);
        Assert.Contains("Veeam-PowerShell-Modul nicht gefunden", texts);
    }
}
