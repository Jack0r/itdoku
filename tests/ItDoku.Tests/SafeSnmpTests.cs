using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Snmp;
using Lextm.SharpSnmpLib;

namespace ItDoku.Tests;

/// <summary>
/// SafeSnmp against the local <see cref="SnmpTestAgent"/>: GET and walk over v2c and v3 (SHA-256 with AES-128/AES-256), allow
/// list without a packet sent, timeout with a second attempt, v3 rejections only for this device, no secret in the audit log.
/// Not testable locally: real devices (packet sizes, vendor-specific quirks, AES-256 key extension per Reeder/Blumenthal;
/// client and agent here come from the same library).
/// </summary>
public sealed class SafeSnmpTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string Community = "zzzqa-community-7f3";
    private const string User = "zzzqa-doku";
    private const string AuthPass = "zzzqa-auth-passphrase";
    private const string PrivPass = "zzzqa-priv-passphrase";
    private const string SysName = "1.3.6.1.2.1.1.5.0";
    private const string SysUpTime = "1.3.6.1.2.1.1.3.0";
    private const string IfDescr = "1.3.6.1.2.1.2.2.1.2";
    private const string IfType = "1.3.6.1.2.1.2.2.1.3";

    private static TransportSettings Transport(MemoryAuditSink? audit = null, int timeoutMs = 2000) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };

    private static CredentialProfile V2(string community = Community) =>
        new() { Name = "ZZZ QA SNMP v2c", Kind = CredentialKind.SnmpCommunity, Secret = CredentialProfile.ToSecure(community) };

    private static CredentialProfile V3(string user = User, string auth = AuthPass, string priv = PrivPass,
        SnmpPrivProtocol privProtocol = SnmpPrivProtocol.Aes128) =>
        new()
        {
            Name = "ZZZ QA SNMP v3", Kind = CredentialKind.SnmpV3, UserName = user, Secret = CredentialProfile.ToSecure(auth),
            PrivacySecret = CredentialProfile.ToSecure(priv), SnmpAuth = SnmpAuthProtocol.Sha256, SnmpPriv = privProtocol,
        };

    private static SnmpTestAgent Agent() => new SnmpTestAgent(Community).SetText(SysName, "zzzqa-sw1").AddUser(User, AuthPass, PrivPass);

    private static Task<SafeSnmp> Connect(SnmpTestAgent agent, CredentialProfile profile, TransportSettings? transport = null) =>
        SafeSnmp.CreateAsync(transport ?? Transport(), "127.0.0.1", profile, Ct, agent.Port);

    /// <summary>Column with <paramref name="count"/> rows and a neighboring column that the walk must no longer read.</summary>
    private static SnmpTestAgent WithIfDescr(SnmpTestAgent agent, int count)
    {
        for (var i = 1; i <= count; i++) agent.SetText($"{IfDescr}.{i}", $"zzzqa-port{i}");
        agent.SetInteger($"{IfType}.1", 6);
        return agent;
    }

    private static string[] ExpectedIfDescr(int count) => Enumerable.Range(1, count).Select(i => $"{IfDescr}.{i}").ToArray();

    // ---------- GET ----------

    [Fact]
    public async Task Get_v2c_returns_values_of_all_types()
    {
        await using var agent = Agent()
            .SetTimeTicks(SysUpTime, 123456)
            .SetOid("1.3.6.1.2.1.1.2.0", "1.3.6.1.4.1.9.1.1208")
            .SetInteger("1.3.6.1.2.1.2.1.0", 48)
            .SetCounter32("1.3.6.1.2.1.2.2.1.10.1", 4_000_000_000)
            .SetGauge32("1.3.6.1.2.1.2.2.1.5.1", 1_000_000_000)
            .SetCounter64("1.3.6.1.2.1.31.1.1.1.6.1", 12_345_678_901_234)
            .SetBytes("1.3.6.1.2.1.2.2.1.6.1", [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01])
            .SetIp("1.3.6.1.2.1.4.20.1.1.192.0.2.10", "192.0.2.10");
        var snmp = await Connect(agent, V2());

        var values = await snmp.GetAsync([SysName, SysUpTime, "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.2.1.0", "1.3.6.1.2.1.2.2.1.10.1",
            "1.3.6.1.2.1.2.2.1.5.1", "1.3.6.1.2.1.31.1.1.1.6.1", "1.3.6.1.2.1.2.2.1.6.1", "1.3.6.1.2.1.4.20.1.1.192.0.2.10"], Ct);

        Assert.Equal(9, values.Count);
        Assert.Equal(new SnmpValue(SysName, "zzzqa-sw1", "OctetString"), values[0] with { Raw = null });
        Assert.Equal("zzzqa-sw1"u8.ToArray(), values[0].Raw);
        // TimeTicks as a plain number (hundredths of a second), not as the library's formatted text.
        Assert.Equal(("123456", "TimeTicks"), (values[1].Value, values[1].Type));
        Assert.Equal(("1.3.6.1.4.1.9.1.1208", "ObjectIdentifier"), (values[2].Value, values[2].Type));
        Assert.Equal(("48", "Integer32"), (values[3].Value, values[3].Type));
        Assert.Equal(("4000000000", "Counter32"), (values[4].Value, values[4].Type));
        Assert.Equal(("1000000000", "Gauge32"), (values[5].Value, values[5].Type));
        Assert.Equal(("12345678901234", "Counter64"), (values[6].Value, values[6].Type));
        Assert.Equal([0x02, 0x00, 0x5e, 0x10, 0x00, 0x01], values[7].Raw);
        Assert.Equal(("192.0.2.10", "IPAddress"), (values[8].Value, values[8].Type));
        Assert.All(values, v => Assert.False(v.IsMissing));
        Assert.All(values.Where(v => v.Type != "OctetString"), v => Assert.Null(v.Raw));

        var request = Assert.Single(agent.Requests);
        Assert.Equal((VersionCode.V2, Community, SnmpType.GetRequestPdu), (request.Version, request.Community, request.PduType));
    }

    [Fact]
    public async Task Get_marks_missing_objects_and_instances()
    {
        await using var agent = Agent().SetText("1.3.6.1.2.1.1.1.0", "zzzqa-descr");
        var snmp = await Connect(agent, V2());

        var values = await snmp.GetAsync(["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.1.7", "1.3.6.1.2.1.47.1.1.1.1.2.1"], Ct);

        Assert.False(values[0].IsMissing); // Counter-check: existing value
        Assert.Equal(("NoSuchInstance", true), (values[1].Type, values[1].IsMissing));
        Assert.Equal(("NoSuchObject", true), (values[2].Type, values[2].IsMissing));
    }

    [Theory]
    [InlineData(SnmpPrivProtocol.Aes128)]
    [InlineData(SnmpPrivProtocol.Aes256)]
    public async Task Get_v3_with_sha256_and_aes(SnmpPrivProtocol priv)
    {
        await using var agent = new SnmpTestAgent(Community).SetText(SysName, "zzzqa-sw1").SetTimeTicks(SysUpTime, 4711)
            .AddUser(User, AuthPass, PrivPass, SnmpAuthProtocol.Sha256, priv);
        var snmp = await Connect(agent, V3(privProtocol: priv));

        var values = await snmp.GetAsync([SysName, SysUpTime], Ct);

        Assert.Equal(["zzzqa-sw1", "4711"], values.Select(v => v.Value));
        var requests = agent.Requests;
        Assert.Equal(2, requests.Count);
        // First the engine discovery without a user, then the request with a user (readable only with the right key).
        Assert.True(requests[0].IsDiscovery);
        Assert.Equal("", requests[0].UserName);
        Assert.Equal((false, User, SnmpType.GetRequestPdu), (requests[1].IsDiscovery, requests[1].UserName, requests[1].PduType));
        Assert.Equal([SysName, SysUpTime], requests[1].Oids);
        Assert.All(requests, r => Assert.Equal(VersionCode.V3, r.Version));
        Assert.Equal((1, 0, 0, 0), agent.Reports);
    }

    [Fact]
    public async Task V3_discovery_is_reused_for_further_requests()
    {
        await using var agent = Agent();
        var snmp = await Connect(agent, V3());

        await snmp.GetAsync([SysName], Ct);
        await snmp.GetAsync([SysName], Ct);
        await snmp.WalkAsync("1.3.6.1.2.1.1", Ct);

        Assert.Single(agent.Requests, r => r.IsDiscovery);
        // Two GET and two GETBULK (first round with one row, then the rest).
        Assert.Equal(4, agent.Requests.Count(r => r.UserName == User));
    }

    [Fact]
    public async Task V3_with_other_priv_protocol_than_agent_fails()
    {
        // Counter-check for the AES tests: if the algorithm does not match, no value may be "read".
        await using var agent = new SnmpTestAgent(Community).SetText(SysName, "zzzqa-sw1")
            .AddUser(User, AuthPass, PrivPass, SnmpAuthProtocol.Sha256, SnmpPrivProtocol.Aes256);
        var snmp = await Connect(agent, V3(privProtocol: SnmpPrivProtocol.Aes128), Transport(timeoutMs: 300));

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => snmp.GetAsync([SysName], Ct));

        // As with real devices: report decryptionErrors, counts as a rejection only on this device.
        Assert.True(ex.TargetOnly);
        // Whether the agent reports wrongDigests or decryptionErrors is decided by the library while parsing (it marks the
        // message as invalid); both must count as a rejection only here. Exactly one report, no time window error.
        Assert.Equal(1, agent.Reports.WrongDigest + agent.DecryptionErrorReports);
        Assert.Equal((0, 0), (agent.Reports.UnknownUser, agent.Reports.NotInTimeWindow));
    }

    [Fact]
    public async Task V3_other_report_is_an_error_not_a_rejection()
    {
        // Only reports meaning "this profile does not fit here" disable the profile on this device. A report that persists
        // even after resynchronization (the device's clock jumps) is a device error.
        await using var agent = Agent();
        agent.AlwaysOutOfTime = true;
        var profile = V3();
        var snmp = await Connect(agent, profile);

        var ex = await Assert.ThrowsAsync<SnmpErrorException>(() => snmp.GetAsync([SysName], Ct));

        Assert.Contains("1.3.6.1.6.3.15.1.1.2.0", ex.Message);
        Assert.False(profile.IsDisabled);
        // Retried at most twice (with the time from the report, then with a new discovery).
        Assert.Equal(3, agent.Reports.NotInTimeWindow);
    }

    // ---------- Walk ----------

    [Fact]
    public async Task Walk_v2c_spans_several_bulk_rounds_in_numeric_order()
    {
        await using var agent = WithIfDescr(Agent(), 45);
        var snmp = await Connect(agent, V2());

        var walk = await snmp.WalkAsync(IfDescr, Ct);

        // Numeric: …2.2 before …2.10 (with text sorting the progress test would stop after …2.9).
        Assert.Equal(ExpectedIfDescr(45), walk.Values.Select(v => v.Oid));
        Assert.Equal("zzzqa-port45", walk.Values[^1].Value);
        Assert.False(walk.Truncated);
        Assert.DoesNotContain(walk.Values, v => v.Oid.StartsWith(IfType, StringComparison.Ordinal));
        // 1 + 20 + 20 + 4 values: the first round asks for only one row (so empty tables pull in hardly anything foreign), the
        // fourth response already reaches beyond the column.
        var bulks = agent.Requests.Where(r => r.PduType == SnmpType.GetBulkRequestPdu).ToArray();
        Assert.Equal(4, bulks.Length);
        Assert.Equal([IfDescr, $"{IfDescr}.1", $"{IfDescr}.21", $"{IfDescr}.41"], bulks.Select(b => Assert.Single(b.Oids)));
    }

    [Theory]
    [InlineData(SnmpPrivProtocol.Aes128)]
    [InlineData(SnmpPrivProtocol.Aes256)]
    public async Task Walk_v3_ends_at_end_of_mib_view(SnmpPrivProtocol priv)
    {
        // The column is the end of the tree: the last response contains endOfMibView.
        await using var agent = new SnmpTestAgent(Community).AddUser(User, AuthPass, PrivPass, priv: priv);
        for (var i = 1; i <= 25; i++) agent.SetText($"{IfDescr}.{i}", $"zzzqa-port{i}");
        var snmp = await Connect(agent, V3(privProtocol: priv));

        var walk = await snmp.WalkAsync(IfDescr, Ct);

        Assert.Equal(ExpectedIfDescr(25), walk.Values.Select(v => v.Oid));
        Assert.False(walk.Truncated);
        Assert.DoesNotContain(walk.Values, v => v.IsMissing);
        // 1 + 20 + rest with endOfMibView.
        Assert.Equal(3, agent.Requests.Count(r => r.PduType == SnmpType.GetBulkRequestPdu && r.UserName == User));
    }

    [Fact]
    public async Task Walk_of_empty_subtree_returns_nothing()
    {
        await using var agent = Agent();
        var snmp = await Connect(agent, V2());

        var walk = await snmp.WalkAsync("1.3.6.1.2.1.17", Ct);

        Assert.Empty(walk.Values);
        Assert.False(walk.Truncated);
        Assert.Single(agent.Requests); // Counter-check: it really was queried.
    }

    [Theory]
    [InlineData(ErrorCode.TooBig, 1)] // already the first round (1 row) is "too big": give up
    [InlineData(ErrorCode.GenError, 1)]
    public async Task Walk_error_status_is_reported_not_swallowed(ErrorCode error, int expectedRequests)
    {
        // An error response must not pass as "table complete, just shorter".
        await using var agent = WithIfDescr(Agent(), 30);
        agent.BulkError = error;
        var snmp = await Connect(agent, V2());

        var ex = await Assert.ThrowsAsync<SnmpErrorException>(() => snmp.WalkAsync(IfDescr, Ct));

        Assert.Contains(error.ToString(), ex.Message);
        Assert.Equal(expectedRequests, agent.Requests.Count);
        // Counter-check: without error status the same agent reads everything.
        agent.BulkError = null;
        Assert.Equal(30, (await snmp.WalkAsync(IfDescr, Ct)).Values.Count);
    }

    [Fact]
    public async Task Walk_too_big_reads_everything_with_fewer_rows_per_round()
    {
        // Device manages at most 5 rows per response: 1, then 20 (too big), then 5 until the end.
        await using var agent = WithIfDescr(Agent(), 30);
        agent.TooBigAbove = 5;
        var snmp = await Connect(agent, V2());

        var walk = await snmp.WalkAsync(IfDescr, Ct);

        Assert.Equal(ExpectedIfDescr(30), walk.Values.Select(v => v.Oid));
        Assert.False(walk.Truncated);
        // 1 + (20 rejected) + 6 × 5 (the last reaches beyond the column); without shrinking it would be errors.
        Assert.Equal(8, agent.Requests.Count);
    }

    [Fact]
    public async Task Get_error_status_is_reported_and_values_are_not_taken()
    {
        await using var agent = Agent();
        agent.GetError = ErrorCode.GenError;
        var snmp = await Connect(agent, V2());

        var ex = await Assert.ThrowsAsync<SnmpErrorException>(() => snmp.GetAsync([SysName], Ct));

        Assert.Contains(nameof(ErrorCode.GenError), ex.Message);
        // Counter-check: without error status the real value.
        agent.GetError = null;
        Assert.Equal("zzzqa-sw1", Assert.Single(await snmp.GetAsync([SysName], Ct)).Value);
    }

    [Fact]
    public async Task Closed_port_counts_as_no_answer_without_waiting_for_the_timeout()
    {
        // A port nobody is listening on: Windows reports the ICMP "port unreachable" on receive.
        int closedPort;
        using (var probe = new System.Net.Sockets.UdpClient(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0)))
            closedPort = ((System.Net.IPEndPoint)probe.Client.LocalEndPoint!).Port;
        var started = System.Diagnostics.Stopwatch.StartNew();
        var snmp = await SafeSnmp.CreateAsync(Transport(timeoutMs: 20_000), "127.0.0.1", V2(), Ct, closedPort);

        var ex = await Assert.ThrowsAsync<SnmpNoResponseException>(() => snmp.GetAsync([SysName], Ct));

        Assert.Contains(SnmpTexts.NoAnswer, ex.Message);
        // Well before the 20 s timeout: the ICMP message was evaluated, not waited out.
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(10), $"dauerte {started.Elapsed}");
        // Counter-check: the agent answers on the open port.
        await using var agent = Agent();
        var open = await Connect(agent, V2());
        Assert.Single(await open.GetAsync([SysName], Ct));
    }

    [Fact]
    public async Task Get_returns_only_the_requested_objects()
    {
        await using var agent = Agent();
        var snmp = await Connect(agent, V2());

        var values = await snmp.GetAsync([SysName], Ct);

        Assert.Equal([SysName], values.Select(v => v.Oid));
    }

    [Theory]
    [InlineData(45, 40, 40, true)]
    [InlineData(41, 40, 40, true)]
    [InlineData(41, 41, 41, false)] // exactly at the limit and at the round change (1 + 2 × 20): complete
    [InlineData(40, 40, 40, false)]
    [InlineData(39, 40, 39, false)]
    [InlineData(21, 20, 20, true)]
    [InlineData(20, 20, 20, false)]
    [InlineData(5, 3, 3, true)]
    public async Task Walk_max_values_truncates_only_when_more_exist(int rows, int maxValues, int expected, bool truncated)
    {
        await using var agent = WithIfDescr(Agent(), rows);
        var snmp = await Connect(agent, V2());

        var walk = await snmp.WalkAsync(IfDescr, Ct, maxValues);

        Assert.Equal(ExpectedIfDescr(expected), walk.Values.Select(v => v.Oid));
        Assert.Equal(truncated, walk.Truncated);
    }

    [Fact]
    public async Task Walk_truncation_is_noted_in_audit()
    {
        var audit = new MemoryAuditSink();
        await using var agent = WithIfDescr(Agent(), 30);
        var snmp = await Connect(agent, V2(), Transport(audit));

        await snmp.WalkAsync(IfDescr, Ct, 10);
        await snmp.WalkAsync(IfDescr, Ct);

        var walks = audit.Entries.Where(e => e.Operation == $"WALK {IfDescr}").Select(e => e.Outcome).ToArray();
        Assert.Equal(["10 Werte (gekürzt)", "30 Werte"], walks);
    }

    [Fact]
    public async Task Walk_stops_when_agent_repeats_the_same_oid()
    {
        await using var agent = WithIfDescr(Agent(), 30);
        agent.RepeatRequestedOid = true;
        var snmp = await Connect(agent, V2());
        // Safeguard: an error should not hang the test run but fail it.
        using var guard = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        guard.CancelAfter(TimeSpan.FromSeconds(20));

        var walk = await snmp.WalkAsync(IfDescr, guard.Token);

        Assert.Equal([$"{IfDescr}.1"], walk.Values.Select(v => v.Oid));
        Assert.False(walk.Truncated);
        // The first round (one row) returns .1, the second repeats .1: stop. A third request would be a loop.
        Assert.Equal(2, agent.Requests.Count);
    }

    [Fact]
    public async Task Walk_repeat_check_counterpart_reads_all_with_correct_agent()
    {
        // Counter-check for the faulty agent: same tree, correct agent → all values.
        await using var agent = WithIfDescr(Agent(), 30);
        var snmp = await Connect(agent, V2());

        var walk = await snmp.WalkAsync(IfDescr, Ct);

        Assert.Equal(30, walk.Values.Count);
    }

    // ---------- Allow list ----------

    [Theory]
    [InlineData("1.3.6.1.2.1.1.5.0", true)]
    [InlineData("1.3.6.1.2.1.1", true)]
    [InlineData("1.3.6.1.2.1.17.7.1.4.3.1.1", true)]
    [InlineData("1.0.8802.1.1.2.1.4.1.1.9", true)]
    [InlineData("1.3.6.1.4.1.9.9.23.1.2.1.1.6", true)]
    [InlineData("1.3.6.1.2.1.10", false)] // not under 1.3.6.1.2.1.1 (dot boundary)
    [InlineData("1.3.6.1.2.1.170", false)]
    [InlineData("1.3.6.1.2.1.25.4.2.1.2", false)] // HOST-RESOURCES process list
    [InlineData("1.3.6.1.6.3.15.1.2.2.1.3", false)] // USM user table
    [InlineData("1.3.6.1.6.3.18.1.1.1.2", false)] // community table
    [InlineData("1.3.6.1.4.1.9.9.96", false)] // Cisco Config-Copy
    [InlineData("1.3.6.1.4.1.9", false)]
    [InlineData("1.3.6.1.2.1", false)] // parent nodes of the allowed trees
    [InlineData("1.3.6.1.2.1.47.1.1.1.1.13.1", true)] // entPhysicalModelName
    [InlineData("1.3.6.1.2.1.47.1.2.1.1.4.1", false)] // entLogicalCommunity (Cisco: communities per VLAN)
    [InlineData("1.3.6.1.2.1.47", false)]
    // UPS: measurements yes; control, configuration and network card no.
    [InlineData("1.3.6.1.2.1.33.1.2.3.0", true)] // upsEstimatedMinutesRemaining
    [InlineData("1.3.6.1.2.1.33.1.9.5.0", true)] // upsConfigOutputVA
    [InlineData("1.3.6.1.2.1.33.1.7.1.0", false)] // upsTestId (starts tests)
    [InlineData("1.3.6.1.2.1.33.1.8.1.0", false)] // upsShutdownType
    [InlineData("1.3.6.1.2.1.33.1.9.7.0", false)] // upsConfigLowBattTime
    [InlineData("1.3.6.1.4.1.318.1.1.1.2.2.3.0", true)] // APC upsAdvBatteryRunTimeRemaining
    [InlineData("1.3.6.1.4.1.318.1.1.1.5.2.15.0", false)] // APC upsAdvConfigPassword (front panel)
    [InlineData("1.3.6.1.4.1.318.1.1.1.6.2.1.0", false)] // APC upsControl
    [InlineData("1.3.6.1.4.1.318.1.1.1.7.2.2.0", false)] // APC upsAdvTestDiagnostics (starts self-test)
    [InlineData("1.3.6.1.4.1.318.2.1.2.1.3.1", false)] // APC trap community
    [InlineData("1.3.6.1.4.1.318.2.4.2.3.3.0", false)] // APC FTP password
    [InlineData("1.3.6.1.4.1.534.1.2.1.0", true)] // Eaton xupsBatTimeRemaining
    [InlineData("1.3.6.1.4.1.534.1.8.1.0", false)] // Eaton xupsTestStart
    [InlineData("1.3.6.1.4.1.534.1.9.1.0", false)] // Eaton xupsControl
    [InlineData("1.3.6.1.4.1.534.1.10.5.0", false)] // Eaton xupsConfigDateAndTime
    [InlineData("1.3.6.1.4.1.534.1.11.1.0", false)] // Eaton xupsTrapControl
    [InlineData("1.3.6.1.4.1.318.1.1.1.7.2.5.0", false)] // APC upsAdvTestRuntimeCalibration (starts calibration)
    [InlineData("1.3.6.1.4.1.318.1.1.1.7.2.30.0", false)] // dot boundary against 7.2.3
    [InlineData("1.3.6.1.4.1.534.1.12.1.0", false)] // Eaton xupsRecepTable (outlet control)
    [InlineData("1.3.6.1.4.1.534.1.10.30.0", false)] // dot boundary against 10.3
    [InlineData("1.3.6.1.4.1.534.1.6.1.0", true)] // xupsEnvAmbientTemp
    [InlineData("1.3.6.1.4.1.534.1.6.2.0", false)] // rest of xupsEnvironment (contact descriptions)
    [InlineData("1.3.6.1.4.1.534.1.7.2.1.1", false)] // xupsAlarmTable is not read
    [InlineData("1.3.6.1.2.1.33.1.7.2.0", false)] // upsTestSpinLock
    [InlineData("", false)]
    public void Allowlist_respects_dot_boundaries(string oid, bool allowed) => Assert.Equal(allowed, SafeSnmp.IsAllowed(oid));

    [Theory]
    [InlineData("1.3.6.1.6.3.15")]
    [InlineData("1.3.6.1.6.3.15.1.1.4.0")]
    [InlineData("1.3.6.1.2.1.25")]
    [InlineData("1.3.6.1.2.1.10")]
    [InlineData("1.3.6.1.2.1")]
    public async Task Forbidden_oids_are_rejected_before_any_packet(string oid)
    {
        await using var agent = Agent();
        agent.SetText(oid + ".1", "zzzqa-geheim");
        var snmp = await Connect(agent, V2());

        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => snmp.GetAsync([oid], Ct));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => snmp.GetAsync([SysName, oid], Ct));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => snmp.WalkAsync(oid, Ct));
        Assert.Empty(agent.Requests);

        // Positive control: an allowed OID goes out and arrives as the only request.
        var values = await snmp.GetAsync([SysName], Ct);
        Assert.Equal("zzzqa-sw1", Assert.Single(values).Value);
        Assert.Equal([SysName], Assert.Single(agent.Requests).Oids);
    }

    [Fact]
    public async Task Forbidden_oids_with_v3_send_no_discovery_either()
    {
        await using var agent = Agent();
        var snmp = await Connect(agent, V3());

        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => snmp.GetAsync(["1.3.6.1.6.3.15.1.2.2.1.3"], Ct));
        Assert.Empty(agent.Requests);

        await snmp.GetAsync([SysName], Ct); // Positive control
        Assert.Equal(2, agent.Requests.Count);
    }

    // ---------- Timeout and second attempt ----------

    [Fact]
    public async Task Wrong_community_gives_no_response_after_two_attempts()
    {
        await using var agent = Agent();
        var snmp = await Connect(agent, V2("zzzqa-falsch"), Transport(timeoutMs: 300));

        var ex = await Assert.ThrowsAsync<SnmpNoResponseException>(() => snmp.GetAsync([SysName], Ct));

        Assert.IsAssignableFrom<TimeoutException>(ex);
        await agent.WaitForRequestsAsync(2, Ct);
        Assert.Equal(2, agent.Requests.Count);
        Assert.All(agent.Requests, r => Assert.Equal(("zzzqa-falsch", false), (r.Community, r.Answered)));

        // Positive control: the same device with the right community answers.
        var good = await Connect(agent, V2(), Transport(timeoutMs: 300));
        Assert.Equal("zzzqa-sw1", Assert.Single(await good.GetAsync([SysName], Ct)).Value);
    }

    [Fact]
    public async Task Wrong_community_in_walk_gives_no_response()
    {
        await using var agent = WithIfDescr(Agent(), 5);
        var snmp = await Connect(agent, V2("zzzqa-falsch"), Transport(timeoutMs: 300));

        await Assert.ThrowsAsync<SnmpNoResponseException>(() => snmp.WalkAsync(IfDescr, Ct));
        await agent.WaitForRequestsAsync(2, Ct);
        Assert.All(agent.Requests, r => Assert.Equal(SnmpType.GetBulkRequestPdu, r.PduType));
    }

    [Fact]
    public async Task Second_attempt_recovers_a_lost_packet_v2c()
    {
        await using var agent = Agent();
        agent.DropFirstPackets = 1;
        var snmp = await Connect(agent, V2(), Transport(timeoutMs: 300));

        var values = await snmp.GetAsync([SysName], Ct);

        Assert.Equal("zzzqa-sw1", Assert.Single(values).Value);
        Assert.Equal([false, true], agent.Requests.Select(r => r.Answered));
    }

    [Fact]
    public async Task Third_attempt_is_not_made()
    {
        // Counter-check for the second attempt: if two packets are lost, the device counts as silent (exactly 2 attempts).
        await using var agent = Agent();
        agent.DropFirstPackets = 2;
        var snmp = await Connect(agent, V2(), Transport(timeoutMs: 300));

        await Assert.ThrowsAsync<SnmpNoResponseException>(() => snmp.GetAsync([SysName], Ct));

        // A third attempt would show up with the following request: it must be the third one at the agent.
        Assert.Single(await snmp.GetAsync([SysName], Ct));
        Assert.Equal([false, false, true], agent.Requests.Select(r => r.Answered));
    }

    [Fact]
    public async Task Second_attempt_recovers_a_lost_v3_discovery()
    {
        await using var agent = Agent();
        agent.DropFirstPackets = 1;
        var snmp = await Connect(agent, V3(), Transport(timeoutMs: 300));

        var values = await snmp.GetAsync([SysName], Ct);

        Assert.Equal("zzzqa-sw1", Assert.Single(values).Value);
        Assert.Equal([true, true, false], agent.Requests.Select(r => r.IsDiscovery));
        Assert.Equal([false, true, true], agent.Requests.Select(r => r.Answered));
    }

    [Fact]
    public async Task Cancellation_by_caller_is_not_reported_as_no_response()
    {
        await using var agent = Agent();
        agent.Silent = true;
        var snmp = await Connect(agent, V2(), Transport(timeoutMs: 30_000));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        var call = snmp.GetAsync([SysName], cts.Token);
        await agent.WaitForRequestsAsync(1, Ct);
        await cts.CancelAsync();
        var ex = await Record.ExceptionAsync(() => call);

        Assert.IsAssignableFrom<OperationCanceledException>(ex);
        Assert.Single(agent.Requests); // no second attempt after cancellation
    }

    // ---------- v3 rejection ----------

    [Fact]
    public async Task V3_unknown_user_is_rejected_for_this_device_only()
    {
        await using var agent = Agent();
        var profile = V3(user: "zzzqa-unbekannt");
        var snmp = await Connect(agent, profile);

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => snmp.GetAsync([SysName], Ct));

        Assert.True(ex.TargetOnly);
        Assert.False(ex.AccessDenied);
        Assert.False(profile.IsDisabled);
        Assert.Equal(1, agent.Reports.UnknownUser);
        Assert.Equal(0, agent.Reports.WrongDigest);
        // The profile remains usable for other devices (CreateAsync checks disabled profiles).
        await Connect(agent, profile);
    }

    [Fact]
    public async Task V3_wrong_passphrase_is_rejected_for_this_device_only()
    {
        await using var agent = Agent();
        var profile = V3(auth: "zzzqa-falsche-passphrase");
        var snmp = await Connect(agent, profile);

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => snmp.WalkAsync("1.3.6.1.2.1.1", Ct));

        Assert.True(ex.TargetOnly);
        Assert.False(profile.IsDisabled);
        Assert.Equal(1, agent.Reports.WrongDigest);
        Assert.Equal(0, agent.Reports.UnknownUser);
        // The agent could not read the request (wrong digest) and answered only with a report.
        Assert.DoesNotContain(agent.Requests, r => r.UserName == User && r.PduType is not null);

        // Positive control: the same device with the right passphrase returns values.
        var good = await Connect(agent, V3());
        Assert.Equal("zzzqa-sw1", Assert.Single(await good.GetAsync([SysName], Ct)).Value);
    }

    [Fact]
    public async Task V3_rejection_is_audited_without_secrets()
    {
        var audit = new MemoryAuditSink();
        await using var agent = Agent();
        var snmp = await Connect(agent, V3(auth: "zzzqa-falsche-passphrase"), Transport(audit));

        await Assert.ThrowsAsync<AuthenticationFailedException>(() => snmp.GetAsync([SysName], Ct));

        Assert.Contains(audit.Entries, e => e is { Operation: "v3-Anmeldung", Outcome: "abgelehnt" });
        Assert.DoesNotContain(audit.Entries, e => AuditText(e).Contains("zzzqa-falsche-passphrase", StringComparison.Ordinal)
            || AuditText(e).Contains(PrivPass, StringComparison.Ordinal));
    }

    [Fact]
    public async Task V3_after_engine_restart_resynchronizes_instead_of_rejecting()
    {
        // RFC 3414, 3.2 step 7: after a device restart (engineBoots/-Time new) it answers with a report
        // usmStatsNotInTimeWindows. That is not a rejection of the logon: resynchronize and send again.
        await using var agent = Agent();
        var profile = V3();
        var snmp = await Connect(agent, profile);
        await snmp.GetAsync([SysName], Ct); // engine time is now cached
        agent.EngineBoots++; // Restart: the agent rejects requests with the old boots.

        var values = await snmp.GetAsync([SysName], Ct);

        Assert.Equal("zzzqa-sw1", Assert.Single(values).Value);
        Assert.False(profile.IsDisabled);
        Assert.Equal(1, agent.Reports.NotInTimeWindow);
        // Merely repeating with the old boots would not help: the new values come from the report (without a new discovery).
        Assert.Equal(1, agent.Requests.Count(r => r.IsDiscovery));
        Assert.Equal(agent.EngineBoots, agent.Requests.Last(r => r.UserName == User).EngineBoots);
    }

    [Fact]
    public async Task V3_to_silent_device_sends_no_user_name()
    {
        await using var agent = Agent();
        agent.Silent = true;
        var snmp = await Connect(agent, V3(), Transport(timeoutMs: 300));

        await Assert.ThrowsAsync<SnmpNoResponseException>(() => snmp.GetAsync([SysName], Ct));

        await agent.WaitForRequestsAsync(2, Ct);
        Assert.Equal(2, agent.Requests.Count);
        Assert.All(agent.Requests, r => Assert.Equal((true, ""), (r.IsDiscovery, r.UserName)));

        // Counter-check: if the device answers, the user name arrives (so the check above detects it).
        agent.Silent = false;
        await snmp.GetAsync([SysName], Ct);
        Assert.Contains(agent.Requests, r => r.UserName == User);
    }

    [Fact]
    public async Task Disabled_profile_sends_nothing()
    {
        await using var agent = Agent();
        var profile = V2();
        var snmp = await Connect(agent, profile);
        profile.Disable("ZZZ QA gesperrt");

        await Assert.ThrowsAsync<AuthenticationFailedException>(() => snmp.GetAsync([SysName], Ct));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => snmp.WalkAsync("1.3.6.1.2.1.1", Ct));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => Connect(agent, profile));
        Assert.Empty(agent.Requests);
    }

    // ---------- Profile, scope, audit ----------

    [Fact]
    public async Task Non_snmp_profiles_and_targets_outside_scope_are_refused()
    {
        await using var agent = Agent();
        var password = new CredentialProfile { Name = "ZZZ QA Kennwort", Kind = CredentialKind.UserPassword, UserName = "zzzqa", Secret = CredentialProfile.ToSecure("x") };

        await Assert.ThrowsAsync<ArgumentException>(() => Connect(agent, password));
        await Assert.ThrowsAsync<ScopeViolationException>(() => SafeSnmp.CreateAsync(Transport(), "127.0.0.2", V2(), Ct, agent.Port));
        // Positive control: target in the range, SNMP profile.
        Assert.Equal("127.0.0.1", (await Connect(agent, V2())).Host);
    }

    [Fact]
    public async Task Community_never_appears_in_audit()
    {
        var audit = new MemoryAuditSink();
        await using var agent = WithIfDescr(Agent(), 3);
        var transport = Transport(audit, timeoutMs: 300);

        var snmp = await Connect(agent, V2(), transport);
        await snmp.GetAsync([SysName], Ct);
        await snmp.WalkAsync(IfDescr, Ct);
        var wrong = await Connect(agent, V2("zzzqa-falsche-community"), transport);
        await Assert.ThrowsAsync<SnmpNoResponseException>(() => wrong.GetAsync([SysName], Ct));
        await Assert.ThrowsAsync<SnmpNoResponseException>(() => wrong.WalkAsync(IfDescr, Ct));

        // Counter-check: the entries exist (success and error), just without the community.
        Assert.Contains(audit.Entries, e => e.Operation == $"GET {SysName}" && e.Outcome == "1 Werte");
        Assert.Contains(audit.Entries, e => e.Operation == $"WALK {IfDescr}" && e.Outcome == "3 Werte");
        Assert.Contains(audit.Entries, e => e.Operation == $"GET {SysName}" && e.Outcome == "keine Antwort");
        Assert.Contains(audit.Entries, e => e.Operation == $"WALK {IfDescr}" && e.Outcome == "keine Antwort");
        Assert.All(audit.Entries, e => Assert.Equal(("127.0.0.1", "SNMP"), (e.Target, e.Transport)));
        Assert.DoesNotContain(audit.Entries, e => AuditText(e).Contains(Community, StringComparison.Ordinal)
            || AuditText(e).Contains("zzzqa-falsche-community", StringComparison.Ordinal));
    }

    [Fact]
    public void A_walk_root_must_not_contain_a_denied_tree()
    {
        // Every current allowance is walkable (no block below an allowance).
        Assert.All(SafeSnmp.AllowedRoots.Concat(SafeSnmp.ProfileRoots), r => Assert.True(SafeSnmp.CanWalk(r, SafeSnmp.AllowedRoots, SafeSnmp.DeniedRoots), r));
        // Counter-check: a broad allowance above a block would be allowed as a root, not as a walk.
        string[] allowed = ["1.3.6.1.2.1.25"], denied = ["1.3.6.1.2.1.25.4"];
        Assert.True(SafeSnmp.IsAllowed("1.3.6.1.2.1.25", allowed, denied));
        Assert.False(SafeSnmp.CanWalk("1.3.6.1.2.1.25", allowed, denied));
        Assert.True(SafeSnmp.CanWalk("1.3.6.1.2.1.25.2", allowed, denied));
    }

    private static string AuditText(AuditEntry e) => $"{e.Target}|{e.Transport}|{e.Operation}|{e.Outcome}|{e.Detail}";
}
