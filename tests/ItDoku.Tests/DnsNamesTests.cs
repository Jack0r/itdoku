using System.Net;
using System.Reflection;
using ItDoku.Collectors.Discovery;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Probe;
using static ItDoku.Tests.Support.DnsWire;

namespace ItDoku.Tests;

/// <summary>
/// DNS names of the devices (<see cref="DnsNames"/>), suggestions for DNS servers (<see cref="DnsSuggestions"/>) and display
/// (<see cref="TargetFacts"/>). Only a fake on localhost is queried. In the lookup tests the PTR name is "localhost": as a
/// single-label name it never becomes a connection name, so <see cref="DnsNames"/> never asks the Windows resolver for it (no
/// real network). Never build with an empty server list: the reverse lookup would then go through Windows to the real network.
/// Test data: 192.0.2.x, 10.0.0.x, example.invalid, ZZZ QA.
/// </summary>
public sealed class DnsNamesTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly IPAddress Device = IPAddress.Parse("192.0.2.10");
    private const string DeviceRev = "10.2.0.192.in-addr.arpa";
    // Generous enough that the answering server also replies in time in the full, parallel test run.
    private static readonly TimeSpan Short = TimeSpan.FromSeconds(1);

    private static TransportSettings Loopback(MemoryAuditSink? audit = null) => new(ScopePolicy.Parse(["127.0.0.0/8"]), audit ?? new MemoryAuditSink());

    private static ScopePolicy Scope(string range = "10.0.0.0/24", params string[] exclude) => ScopePolicy.Parse([range], exclude);

    // ---------- Usable ----------

    [Fact]
    public void Usable_takes_full_ip_addresses_in_scope_once_in_order()
    {
        var (servers, problems) = DnsNames.Usable(Scope(), ["10.0.0.3", " 10.0.0.2 ", "", "10.0.0.3", "::ffff:10.0.0.2"]);
        Assert.Empty(problems);
        Assert.Equal([IPAddress.Parse("10.0.0.3"), IPAddress.Parse("10.0.0.2")], servers);
        // IPv6 within the range works too.
        var (v6, none) = DnsNames.Usable(Scope("fd00::/64"), ["fd00::53"]);
        Assert.Empty(none);
        Assert.Equal([IPAddress.Parse("fd00::53")], v6);
    }

    [Theory]
    [InlineData("10.1")] // Windows would read it as 10.0.0.1
    [InlineData("10.0.1")]
    [InlineData("167772162")] // 10.0.0.2 as a number
    [InlineData("dc01.example.invalid")]
    [InlineData("10.0.0.2:53")]
    [InlineData("10.0.0.2 10.0.0.3")]
    public void Usable_refuses_short_forms_and_names(string entry)
    {
        var (servers, problems) = DnsNames.Usable(Scope(), [entry, "10.0.0.4"]);
        Assert.Equal([IPAddress.Parse("10.0.0.4")], servers); // Positive control in the same list
        Assert.Contains("bitte als IP-Adresse", Assert.Single(problems));
    }

    [Theory]
    [InlineData("10.0.1.5", "außerhalb")]
    [InlineData("10.0.0.1", "ausgeschlossen")]
    [InlineData("8.8.8.8", "außerhalb")]
    public void Usable_reports_servers_the_scope_does_not_allow(string entry, string reason)
    {
        var (servers, problems) = DnsNames.Usable(Scope("10.0.0.0/24", "10.0.0.1"), [entry]);
        Assert.Empty(servers);
        var p = Assert.Single(problems);
        Assert.Contains(entry, p);
        Assert.Contains(reason, p);
        Assert.Contains("Bereich ergänzen", p);
    }

    // ---------- Lookup against a fake server ----------

    [Fact]
    public async Task Ptr_with_matching_a_record_is_ok()
    {
        await using var server = DnsTestServer.Start();
        server.Ptrs[DeviceRev] = ["localhost"];
        server.Addresses["localhost"] = [Device];
        var audit = new MemoryAuditSink();
        var names = new DnsNames(Loopback(audit), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        Assert.True(names.Active);
        var r = await names.LookupAsync(Device, Ct);
        Assert.NotNull(r);
        Assert.Equal("127.0.0.1", r.Server);
        Assert.Equal(TargetFacts.DnsOk, r.Check);
        Assert.Equal("localhost", r.Name);
        // Single-label name: never a connection name.
        Assert.False(r.Connectable);
        // PTR and cross-check on the same server, A for an IPv4 address.
        Assert.Equal([(DeviceRev, DnsRecordType.Ptr), ("localhost", DnsRecordType.A)], server.Queries.Select(q => (q.Name, q.Type)));
        Assert.Equal(2, audit.Entries.Count(e => e.Transport == "DNS"));
    }

    [Fact]
    public async Task Single_label_name_is_never_connectable_and_windows_is_not_asked()
    {
        // PTR "localhost", cross-check ok: Windows also answers a single-label name via LLMNR/NetBIOS, so it never becomes a
        // connection name, and Windows is not even asked (no audit entry "DNS (Windows)").
        await using var server = DnsTestServer.Start();
        server.Ptrs[DeviceRev] = ["localhost"];
        server.Addresses["localhost"] = [Device];
        var audit = new MemoryAuditSink();
        var names = new DnsNames(Loopback(audit), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(Device, Ct);
        Assert.NotNull(r);
        Assert.Equal(TargetFacts.DnsOk, r.Check);
        Assert.False(r.Connectable);
        Assert.DoesNotContain(audit.Entries, e => e.Transport == "DNS (Windows)");
        Assert.Equal(2, audit.Entries.Count); // Positive control: PTR and A at the customer server are in it
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.0.0.2")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    public async Task Loopback_is_not_asked(string address)
    {
        await using var server = DnsTestServer.Start();
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        Assert.Null(await names.LookupAsync(IPAddress.Parse(address), Ct));
        Assert.Empty(server.Queries);
        // Positive control: a different address to the same server is queried.
        Assert.NotNull(await names.LookupAsync(Device, Ct));
        Assert.Single(server.Queries);
    }

    [Fact]
    public async Task Server_outside_the_scope_is_not_swallowed()
    {
        // Whoever bypasses Usable and passes a server outside the range gets the target range violation, not "no name".
        var names = new DnsNames(Loopback(), [IPAddress.Parse("10.0.0.2")], Short);
        await Assert.ThrowsAsync<ScopeViolationException>(() => names.LookupAsync(Device, Ct));
    }

    [Fact]
    public async Task Of_several_ptr_names_the_one_pointing_back_wins()
    {
        await using var server = DnsTestServer.Start();
        server.Ptrs[DeviceRev] = ["zzzqa-alt", "zzzqa-neu", "zzzqa-dritt"];
        server.Addresses["zzzqa-alt"] = [IPAddress.Parse("192.0.2.99")];
        server.Addresses["zzzqa-neu"] = [Device];
        server.Addresses["zzzqa-dritt"] = [Device];
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(Device, Ct);
        Assert.Equal(TargetFacts.DnsOk, r!.Check);
        Assert.Equal("zzzqa-neu", r.Name);
        // No further cross-check after the hit.
        Assert.DoesNotContain(server.Queries, q => q.Name == "zzzqa-dritt");

        // If none points back: the first one, as mismatched.
        server.Addresses["zzzqa-neu"] = [IPAddress.Parse("192.0.2.98")];
        server.Addresses["zzzqa-dritt"] = [IPAddress.Parse("192.0.2.97")];
        var none = await names.LookupAsync(Device, Ct);
        Assert.Equal(TargetFacts.DnsDiffers, none!.Check);
        Assert.Equal("zzzqa-alt", none.Name);
    }

    [Fact]
    public async Task At_most_three_ptr_names_are_checked()
    {
        await using var server = DnsTestServer.Start();
        server.Ptrs[DeviceRev] = ["zzzqa-a", "zzzqa-b", "zzzqa-c", "zzzqa-d"];
        server.Addresses["zzzqa-d"] = [Device]; // only the fourth points back
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(Device, Ct);
        Assert.Equal(TargetFacts.DnsDiffers, r!.Check);
        Assert.Equal("zzzqa-a", r.Name);
        Assert.Equal(["zzzqa-a", "zzzqa-b", "zzzqa-c"], server.Queries.Where(q => q.Type == DnsRecordType.A).Select(q => q.Name));
        // Counter-check: in third place it is found.
        server.Ptrs[DeviceRev] = ["zzzqa-a", "zzzqa-b", "zzzqa-d"];
        Assert.Equal("zzzqa-d", (await names.LookupAsync(Device, Ct))!.Name);
    }

    [Fact]
    public async Task Non_recursive_empty_answer_is_no_answer_not_missing()
    {
        // NXDOMAIN without AA and RA (e.g. a server that only refers): not "no PTR", hence no finding either.
        await using var server = DnsTestServer.Start();
        server.Udp = q => Answer(q.Id, q.Name, q.Type, rcode: 3, flags: 0x8100);
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        Assert.Equal(TargetFacts.DnsNoAnswer, (await names.LookupAsync(Device, Ct))!.Check);
        server.Udp = q => Answer(q.Id, q.Name, q.Type, rcode: 3, flags: 0x8100 | 0x0400); // Counter-check with AA
        Assert.Equal(TargetFacts.DnsMissing, (await names.LookupAsync(Device, Ct))!.Check);
    }

    [Fact]
    public void Query_timeout_is_three_seconds() => Assert.Equal(TimeSpan.FromSeconds(3), DnsNames.QueryTimeout);

    [Fact]
    public async Task Connect_false_asks_the_same_but_never_gives_a_connect_name()
    {
        await using var server = DnsTestServer.Start();
        server.Ptrs[DeviceRev] = ["localhost"];
        server.Addresses["localhost"] = [Device];
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(Device, Ct, connect: false);
        Assert.Equal(new DnsNames.Result("127.0.0.1", TargetFacts.DnsOk, "localhost", false), r);
        Assert.Equal(2, server.Queries.Count);
    }

    [Theory]
    [InlineData("zzzqa-srv01.example.invalid", true)]
    [InlineData("zzzqa-srv01.example.invalid.", true)]
    [InlineData("zzzqa-srv01", false)] // single-label: LLMNR/NetBIOS
    [InlineData("zzzqa-srv01.", false)]
    [InlineData("zzzqa-srv01.local", false)] // mDNS
    [InlineData("zzzqa-srv01.LOCAL.", false)]
    [InlineData("zzzqa-srv01.local.example.invalid", true)] // .local only at the end
    [InlineData("zzzqa-srv01.localdomain", true)]
    public void Only_full_names_outside_local_can_become_connect_names(string name, bool ok) =>
        Assert.Equal(ok, DnsNames.IsConnectableName(name));

    [Theory]
    [InlineData("10.0.0.53", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.255", true)]
    [InlineData("192.168.178.1", true)]
    [InlineData("fd00::53", true)]
    [InlineData("fc00::1", true)]
    [InlineData("::ffff:10.0.0.53", true)]
    [InlineData("172.15.0.1", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.169.0.1", false)]
    [InlineData("127.0.0.1", false)] // local forwarder: where it asks is unknown
    [InlineData("::1", false)]
    [InlineData("169.254.0.1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("100.100.100.100", false)] // CGNAT (e.g. Tailscale)
    [InlineData("8.8.8.8", false)]
    [InlineData("2001:4860:4860::8888", false)]
    [InlineData("11.0.0.1", false)]
    public void Internal_dns_servers_are_rfc1918_and_ula_only(string address, bool internalServer) =>
        Assert.Equal(internalServer, SafeDns.IsInternalDnsServer(IPAddress.Parse(address)));

    [Fact]
    public async Task Ipv4_in_ipv6_notation_is_asked_as_ipv4()
    {
        await using var server = DnsTestServer.Start();
        server.Ptrs[DeviceRev] = ["localhost"];
        server.Addresses["localhost"] = [Device];
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(IPAddress.Parse("::ffff:192.0.2.10"), Ct);
        Assert.Equal(TargetFacts.DnsOk, r!.Check);
        Assert.DoesNotContain(server.Queries, q => q.Type == DnsRecordType.Aaaa);
    }

    [Fact]
    public async Task Ipv6_device_is_checked_with_aaaa()
    {
        var v6 = IPAddress.Parse("2001:db8::10");
        await using var server = DnsTestServer.Start();
        server.Ptrs[SafeDnsClient.ReverseName(v6)] = ["localhost"];
        server.Addresses["localhost"] = [v6];
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(v6, Ct);
        Assert.Equal(TargetFacts.DnsOk, r!.Check);
        Assert.Equal(DnsRecordType.Aaaa, server.Queries[1].Type);
    }

    [Fact]
    public async Task Name_pointing_elsewhere_or_nowhere_differs()
    {
        await using var server = DnsTestServer.Start();
        server.Ptrs[DeviceRev] = ["localhost"];
        server.Addresses["localhost"] = [IPAddress.Parse("192.0.2.99")];
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(Device, Ct);
        Assert.Equal(TargetFacts.DnsDiffers, r!.Check);
        Assert.Equal("localhost", r.Name);
        Assert.False(r.Connectable);

        // Authoritatively no A record (NOERROR without data): also mismatched.
        server.Addresses["localhost"] = [];
        Assert.Equal(TargetFacts.DnsDiffers, (await names.LookupAsync(Device, Ct))!.Check);
        // NXDOMAIN for the name: mismatched.
        server.Addresses.Remove("localhost");
        Assert.Equal(TargetFacts.DnsDiffers, (await names.LookupAsync(Device, Ct))!.Check);
    }

    [Fact]
    public async Task Unanswered_forward_check_is_unverified()
    {
        await using var server = DnsTestServer.Start();
        server.Udp = q => q.Type == DnsRecordType.Ptr ? Answer(q.Id, q.Name, q.Type, records: [Ptr("localhost")]) : null;
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], Short, server.Port);
        var r = await names.LookupAsync(Device, Ct);
        Assert.Equal(TargetFacts.DnsUnverified, r!.Check);
        Assert.Equal("localhost", r.Name);
        // SERVFAIL on the cross-check: likewise unverified, not mismatched.
        server.Udp = q => q.Type == DnsRecordType.Ptr ? Answer(q.Id, q.Name, q.Type, records: [Ptr("localhost")]) : Answer(q.Id, q.Name, q.Type, rcode: 2);
        Assert.Equal(TargetFacts.DnsUnverified, (await names.LookupAsync(Device, Ct))!.Check);
    }

    [Fact]
    public async Task Nxdomain_and_no_data_mean_missing_ptr()
    {
        await using var server = DnsTestServer.Start(); // without entries: NXDOMAIN
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var r = await names.LookupAsync(Device, Ct);
        Assert.Equal(new DnsNames.Result("127.0.0.1", TargetFacts.DnsMissing, null, false), r);
        Assert.Single(server.Queries); // no cross-check without a name
        server.Ptrs[DeviceRev] = [];
        Assert.Equal(TargetFacts.DnsMissing, (await names.LookupAsync(Device, Ct))!.Check);
    }

    [Theory]
    [InlineData(2)] // SERVFAIL
    [InlineData(5)] // REFUSED
    public async Task Server_errors_are_no_answer(int rcode)
    {
        await using var server = DnsTestServer.Start();
        server.Udp = q => Answer(q.Id, q.Name, q.Type, rcode: rcode);
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        Assert.Equal(new DnsNames.Result("127.0.0.1", TargetFacts.DnsNoAnswer, null, false), await names.LookupAsync(Device, Ct));
    }

    [Fact]
    public async Task Silent_server_is_no_answer()
    {
        await using var server = DnsTestServer.Start();
        server.Udp = _ => null;
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], Short, server.Port);
        Assert.Equal(new DnsNames.Result("127.0.0.1", TargetFacts.DnsNoAnswer, null, false), await names.LookupAsync(Device, Ct));
    }

    [Fact]
    public async Task First_authoritative_server_wins_and_answers_the_forward_check()
    {
        // 127.0.0.1 refuses, 127.0.0.2 answers: name and cross-check from 127.0.0.2.
        await using var refusing = DnsTestServer.Start();
        await using var answering = DnsTestServer.Start(IPAddress.Parse("127.0.0.2"), refusing.Port);
        refusing.Udp = q => Answer(q.Id, q.Name, q.Type, rcode: 5);
        answering.Ptrs[DeviceRev] = ["localhost"];
        answering.Addresses["localhost"] = [Device];
        var names = new DnsNames(Loopback(), [IPAddress.Loopback, IPAddress.Parse("127.0.0.2")], TimeSpan.FromSeconds(5), refusing.Port);
        var r = await names.LookupAsync(Device, Ct);
        Assert.Equal("127.0.0.2", r!.Server);
        Assert.Equal(TargetFacts.DnsOk, r.Check);
        Assert.Single(refusing.Queries); // only the PTR, not the cross-check
        Assert.Equal(2, answering.Queries.Count);

        // Counter-check: if the first one already answers authoritatively (NXDOMAIN), the second is not asked.
        refusing.Udp = q => Answer(q.Id, q.Name, q.Type, rcode: 3);
        var second = await names.LookupAsync(Device, Ct);
        Assert.Equal(new DnsNames.Result("127.0.0.1", TargetFacts.DnsMissing, null, false), second);
        Assert.Equal(2, answering.Queries.Count);
    }

    [Fact]
    public async Task Server_is_skipped_after_two_timeouts()
    {
        await using var silent = DnsTestServer.Start();
        await using var answering = DnsTestServer.Start(IPAddress.Parse("127.0.0.2"), silent.Port);
        silent.Udp = _ => null;
        var names = new DnsNames(Loopback(), [IPAddress.Loopback, IPAddress.Parse("127.0.0.2")], Short, silent.Port);

        for (var i = 1; i <= DnsNames.SkipAfterTimeouts; i++)
        {
            var r = await names.LookupAsync(Device, Ct);
            Assert.Equal(new DnsNames.Result("127.0.0.2", TargetFacts.DnsMissing, null, false), r);
            await silent.WaitForQueries(i);
            Assert.Equal(i, answering.Queries.Count);
        }
        Assert.Equal(DnsNames.SkipAfterTimeouts, silent.Queries.Count);

        // From now on the second server directly: the silent one gets no more requests.
        var third = await names.LookupAsync(Device, Ct);
        Assert.Equal("127.0.0.2", third!.Server);
        Assert.Equal(DnsNames.SkipAfterTimeouts + 1, answering.Queries.Count);
        Assert.Equal(DnsNames.SkipAfterTimeouts, silent.Queries.Count);
    }

    [Fact]
    public async Task All_servers_skipped_is_no_answer_from_the_last_one_asked()
    {
        await using var silent = DnsTestServer.Start();
        silent.Udp = _ => null;
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], Short, silent.Port);
        for (var i = 0; i < DnsNames.SkipAfterTimeouts; i++) await names.LookupAsync(Device, Ct);
        await silent.WaitForQueries(DnsNames.SkipAfterTimeouts);
        // Skipped: "no response" without waiting (the query is not even sent any more).
        var r = await names.LookupAsync(Device, Ct);
        Assert.Equal(TargetFacts.DnsNoAnswer, r!.Check);
        Assert.Equal(DnsNames.SkipAfterTimeouts, silent.Queries.Count);
    }

    // ---------- Apply ----------

    private static Target Ip(string address = "192.0.2.10", string? host = null) => new() { Address = address, HostName = host };

    [Fact]
    public void Apply_sets_name_only_as_display_unless_connectable()
    {
        var t = Ip();
        DnsNames.Apply(t, new DnsNames.Result("10.0.0.2", TargetFacts.DnsOk, "zzzqa-srv01.example.invalid", false));
        Assert.Null(t.HostName);
        Assert.Equal("zzzqa-srv01.example.invalid", t.Fingerprint(TargetFacts.DnsName));
        Assert.Equal("10.0.0.2", t.Fingerprint(TargetFacts.DnsServer));
        Assert.Equal(TargetFacts.DnsOk, t.Fingerprint(TargetFacts.DnsCheck));
        Assert.Equal("192.0.2.10", t.ConnectName); // the connection still uses the address

        // Counter-check: connectable → connection name.
        var c = Ip();
        DnsNames.Apply(c, new DnsNames.Result("10.0.0.2", TargetFacts.DnsOk, "zzzqa-srv01.example.invalid", true));
        Assert.Equal("zzzqa-srv01.example.invalid", c.HostName);
        Assert.Equal("zzzqa-srv01.example.invalid", c.ConnectName);
    }

    [Fact]
    public void Apply_keeps_a_name_set_by_hand()
    {
        var t = Ip(host: "zzzqa-hand");
        DnsNames.Apply(t, new DnsNames.Result(TargetFacts.DnsWindows, TargetFacts.DnsOk, "zzzqa-srv01.example.invalid", true));
        Assert.Equal("zzzqa-hand", t.HostName);
        Assert.Equal("zzzqa-srv01.example.invalid", t.Fingerprint(TargetFacts.DnsName));
    }

    [Fact]
    public void Apply_without_name_records_only_the_check()
    {
        var t = Ip();
        DnsNames.Apply(t, new DnsNames.Result("10.0.0.2", TargetFacts.DnsMissing, null, true));
        Assert.Null(t.HostName);
        Assert.Null(t.Fingerprint(TargetFacts.DnsName));
        Assert.Equal(TargetFacts.DnsMissing, t.Fingerprint(TargetFacts.DnsCheck));
    }

    [Fact]
    public async Task Resolve_skips_checked_targets_and_names()
    {
        await using var server = DnsTestServer.Start();
        var names = new DnsNames(Loopback(), [IPAddress.Loopback], TimeSpan.FromSeconds(5), server.Port);
        var checkedBefore = Ip();
        checkedBefore.Fingerprints[TargetFacts.DnsCheck] = TargetFacts.DnsOk;
        await names.ResolveAsync(checkedBefore, Ct);
        await names.ResolveAsync(Ip("zzzqa-srv01"), Ct);
        Assert.Empty(server.Queries);
        // Positive control: an unverified IP target is queried.
        var open = Ip();
        await names.ResolveAsync(open, Ct);
        Assert.Single(server.Queries);
        Assert.Equal(TargetFacts.DnsMissing, open.Fingerprint(TargetFacts.DnsCheck));
    }

    // ---------- DiscoveryOptions ----------

    [Fact]
    public void WithDnsServers_copies_every_other_setting()
    {
        var properties = typeof(DiscoveryOptions).GetProperties(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        var options = new DiscoveryOptions();
        var defaults = new DiscoveryOptions();
        var set = 0;
        foreach (var p in properties.Where(p => p.Name != nameof(DiscoveryOptions.DnsServers)))
        {
            // Set every option to a value other than the default first: otherwise the test would pass even without a copy.
            object value = p.GetValue(defaults) switch
            {
                int i => i + 7,
                bool b => !b,
                TimeSpan s => s + TimeSpan.FromSeconds(1),
                IReadOnlyList<int> => new List<int> { 9991, 9992 },
                var other => throw new InvalidOperationException($"{p.Name} ({other?.GetType().Name}): Typ im Test ergänzen"),
            };
            p.SetValue(options, value);
            Assert.NotEqual(p.GetValue(defaults), p.GetValue(options));
            set++;
        }
        var servers = new List<IPAddress> { IPAddress.Parse("10.0.0.2") };
        var copy = options.WithDnsServers(servers);
        Assert.Same(servers, copy.DnsServers);
        var compared = 0;
        foreach (var p in properties.Where(p => p.Name != nameof(DiscoveryOptions.DnsServers)))
        {
            var expected = p.GetValue(options);
            var actual = p.GetValue(copy);
            if (expected is IEnumerable<int> list) Assert.Equal(list, (IEnumerable<int>)actual!);
            else Assert.Equal(expected, actual);
            compared++;
        }
        Assert.Equal(properties.Length - 1, compared);
        Assert.Equal(set, compared);
        Assert.Contains(properties, p => p.Name == "DnsPort"); // the internal option is included
    }

    // ---------- Suggestions ----------

    private static Target Known(string address, params int[] ports) => new() { Address = address, OpenPorts = [.. ports] };

    [Fact]
    public void Suggestions_put_domain_controllers_first_then_dns_port_then_local()
    {
        var dc20 = Known("10.0.0.20", 88, 389);
        dc20.HostName = "zzzqa-dc02.example.invalid";
        var known = new[]
        {
            Known("10.0.0.5", 53),
            dc20, // DC without port 53 (older run)
            Known("10.0.0.3", 53, 88, 389),
            Known("10.0.0.7", 88), // Kerberos only: not a DC
            Known("zzzqa-srv", 53), // not an IP target
        };
        var s = DnsSuggestions.Suggest(Scope(), [IPAddress.Parse("10.0.0.1"), IPAddress.Parse("10.0.0.20")], known, []);
        // Numerically, not as text: 10.0.0.3 before 10.0.0.20.
        Assert.Equal(["10.0.0.3", "10.0.0.20", "10.0.0.5", "10.0.0.1"], s.Select(x => x.Address));
        Assert.StartsWith("Domänencontroller", s[0].Reason);
        Assert.Contains("DNS-Port offen", s[0].Reason);
        // If the DC is also on the network card, it stays a DC; without port 53 it does not say so.
        Assert.Equal("Domänencontroller zzzqa-dc02.example.invalid (Kerberos und LDAP offen)", s[1].Reason);
        Assert.Equal("DNS-Port offen", s[2].Reason);
        Assert.Equal("DNS-Server dieses Rechners", s[3].Reason);
        Assert.All(s, x => Assert.Null(x.Problem));
    }

    [Fact]
    public void Suggestions_leave_out_loopback_listed_and_deselected()
    {
        var deselected = Known("10.0.0.8", 53);
        deselected.Excluded = true;
        var s = DnsSuggestions.Suggest(Scope(), [IPAddress.Loopback, IPAddress.Parse("10.0.0.1")],
            [Known("10.0.0.5", 53), Known("10.0.0.6", 53), deselected, Known("127.0.0.1", 53, 88, 389)], [" 10.0.0.5 ", "::ffff:10.0.0.1"]);
        Assert.Equal(["10.0.0.6"], s.Select(x => x.Address));
        // Counter-check: without entries in the list both come back.
        var all = DnsSuggestions.Suggest(Scope(), [IPAddress.Loopback, IPAddress.Parse("10.0.0.1")], [Known("10.0.0.5", 53), Known("10.0.0.6", 53)], []);
        Assert.Equal(["10.0.0.5", "10.0.0.6", "10.0.0.1"], all.Select(x => x.Address));
    }

    [Fact]
    public void Suggestions_outside_scope_carry_a_problem()
    {
        var s = DnsSuggestions.Suggest(Scope("10.0.0.0/28"), [IPAddress.Parse("192.168.178.1")], [Known("10.0.0.5", 53), Known("10.0.0.20", 53)], []);
        Assert.Null(s.Single(x => x.Address == "10.0.0.5").Problem);
        Assert.Contains("Bereich ergänzen", s.Single(x => x.Address == "10.0.0.20").Problem);
        Assert.Contains("Bereich ergänzen", s.Single(x => x.Address == "192.168.178.1").Problem);
        // Without a readable range: all of them with a hint.
        var noScope = DnsSuggestions.Suggest(null, [], [Known("10.0.0.5", 53)], []);
        Assert.Equal("Zielbereiche prüfen", Assert.Single(noScope).Problem);
    }

    [Fact]
    public void Suggestions_are_limited()
    {
        var known = Enumerable.Range(1, DnsSuggestions.MaxSuggestions + 5).Select(i => Known($"10.0.0.{i}", 53)).ToList();
        known.Add(Known("10.0.0.200", 88, 389));
        var s = DnsSuggestions.Suggest(Scope(), [], known, []);
        Assert.Equal(DnsSuggestions.MaxSuggestions, s.Count);
        Assert.Equal("10.0.0.200", s[0].Address); // the DC does not fall victim to the limit
        Assert.Equal("10.0.0.1", s[1].Address);
    }

    // ---------- Display ----------

    private static Target WithDns(string check, string? name = "zzzqa-srv01.example.invalid")
    {
        var t = Ip();
        DnsNames.Apply(t, new DnsNames.Result("10.0.0.2", check, name, false));
        return t;
    }

    [Fact]
    public void Name_of_prefers_connect_name_then_dns_then_netbios()
    {
        var ok = WithDns(TargetFacts.DnsOk);
        ok.Fingerprints[TargetFacts.NetBiosName] = "ZZZQA-SRV01";
        Assert.Equal("zzzqa-srv01.example.invalid (DNS)", TargetFacts.NameOf(ok));
        Assert.Equal("zzzqa-srv01.example.invalid (PTR veraltet?)", TargetFacts.NameOf(WithDns(TargetFacts.DnsDiffers)));
        Assert.Equal("zzzqa-srv01.example.invalid (DNS, ungeprüft)", TargetFacts.NameOf(WithDns(TargetFacts.DnsUnverified)));
        ok.HostName = "zzzqa-verbinden";
        Assert.Equal("zzzqa-verbinden", TargetFacts.NameOf(ok));
        var nb = Ip();
        nb.Fingerprints[TargetFacts.NetBiosName] = "ZZZQA-SRV01";
        Assert.Equal("ZZZQA-SRV01 (NetBIOS)", TargetFacts.NameOf(nb));
        Assert.Null(TargetFacts.NameOf(WithDns(TargetFacts.DnsMissing, null)));
    }

    [Fact]
    public void Dns_note_only_for_noteworthy_checks()
    {
        Assert.Equal("PTR veraltet? (zzzqa-srv01.example.invalid zeigt nicht auf 192.0.2.10)", TargetFacts.DnsNote(WithDns(TargetFacts.DnsDiffers)));
        Assert.Equal("kein PTR-Eintrag", TargetFacts.DnsNote(WithDns(TargetFacts.DnsMissing, null)));
        Assert.Equal("DNS-Name nicht gegengeprüft", TargetFacts.DnsNote(WithDns(TargetFacts.DnsUnverified)));
        Assert.Null(TargetFacts.DnsNote(WithDns(TargetFacts.DnsOk)));
        Assert.Null(TargetFacts.DnsNote(WithDns(TargetFacts.DnsNoAnswer, null)));
        Assert.Null(TargetFacts.DnsNote(Ip()));
    }

    [Fact]
    public void Summary_starts_with_the_dns_note()
    {
        var t = WithDns(TargetFacts.DnsMissing, null);
        t.Fingerprints[TargetFacts.PingTtl] = "128";
        Assert.Equal("kein PTR-Eintrag · TTL 128", TargetFacts.Summary(t));
        var plain = Ip();
        plain.Fingerprints[TargetFacts.PingTtl] = "128";
        Assert.Equal("TTL 128", TargetFacts.Summary(plain));
    }
}
