using System.Buffers.Binary;
using System.Net;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Probe;
using static ItDoku.Tests.Support.DnsWire;

namespace ItDoku.Tests;

/// <summary>
/// Own DNS client (<see cref="SafeDnsClient"/>): responses are foreign data and are read strictly; queries only to servers in
/// the target range, each one in the audit log. Network only against a fake on localhost, never into the real network.
/// Test data: 192.0.2.x, 2001:db8::/32, example.invalid.
/// </summary>
public sealed class SafeDnsClientTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const ushort Id = 0x1234;
    private const string Host = "zzzqa-srv01.example.invalid";
    private const string Rev = "10.2.0.192.in-addr.arpa";

    // ---------- Request and reverse name ----------

    [Fact]
    public void Request_carries_one_question_with_recursion_and_class_in()
    {
        var r = SafeDnsClient.Request(Id, Host + ".", DnsRecordType.Aaaa);
        Assert.Equal(Id, BinaryPrimitives.ReadUInt16BigEndian(r));
        Assert.Equal(0x0100, BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(2))); // only RD, query
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(4)));
        Assert.Equal([0, 0, 0, 0, 0, 0], r[6..12]);
        // Exactly the packet a standard client would build: header, name in labels, type, class IN.
        Assert.Equal([.. Header(Id, 0x0100, 1, 0), .. Question(Host, DnsRecordType.Aaaa)], r);
        // Counter-check: different type, different ending.
        Assert.Equal((ushort)DnsRecordType.Ptr, BinaryPrimitives.ReadUInt16BigEndian(SafeDnsClient.Request(Id, Host, DnsRecordType.Ptr).AsSpan(^4)));
    }

    [Fact]
    public void Reverse_names_for_ipv4_and_ipv6()
    {
        Assert.Equal(Rev, SafeDnsClient.ReverseName(IPAddress.Parse("192.0.2.10")));
        // IPv4 in IPv6 notation counts as IPv4.
        Assert.Equal(Rev, SafeDnsClient.ReverseName(IPAddress.Parse("::ffff:192.0.2.10")));
        Assert.Equal("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            SafeDnsClient.ReverseName(IPAddress.Parse("2001:db8::1")));
        Assert.Equal("f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            SafeDnsClient.ReverseName(IPAddress.Parse("2001:db8::123:4567:89ab:cdef")));
    }

    [Theory]
    [InlineData(Host, true)]
    [InlineData(Rev, true)]
    [InlineData("", false)]
    [InlineData("192.0.2.10", false)] // an address is not a name
    [InlineData("zzz qa.example.invalid", false)]
    [InlineData("zzzqa..example.invalid", false)]
    [InlineData("zzzqa:53", false)]
    public void Only_plain_names_are_sent(string name, bool ok) => Assert.Equal(ok, SafeDnsClient.IsQueryName(name));

    [Fact]
    public void Too_long_labels_and_names_are_not_sent()
    {
        Assert.True(SafeDnsClient.IsQueryName(new string('a', 63) + ".example.invalid"));
        Assert.False(SafeDnsClient.IsQueryName(new string('a', 64) + ".example.invalid"));
        var name253 = string.Join('.', Enumerable.Repeat(new string('a', 62), 4)) + ".a"; // 4*62+3+2 = 253
        Assert.Equal(253, name253.Length);
        Assert.True(SafeDnsClient.IsQueryName(name253));
        Assert.False(SafeDnsClient.IsQueryName(name253 + "a"));
    }

    // ---------- Reading responses ----------

    private static DnsAnswer Parse(byte[] data, DnsRecordType type = DnsRecordType.A, string name = Host) =>
        SafeDnsClient.Parse(data, Id, name, type);

    [Fact]
    public void Valid_a_aaaa_and_ptr_answers()
    {
        var a = Parse(Answer(Id, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10")), Address(IPAddress.Parse("192.0.2.11"))]));
        Assert.Equal(DnsOutcome.Answer, a.Outcome);
        Assert.Equal([IPAddress.Parse("192.0.2.10"), IPAddress.Parse("192.0.2.11")], a.Addresses);
        Assert.True(a.Authoritative);

        var aaaa = Parse(Answer(Id, Host, DnsRecordType.Aaaa, records: [Address(IPAddress.Parse("2001:db8::10"))]), DnsRecordType.Aaaa);
        Assert.Equal([IPAddress.Parse("2001:db8::10")], aaaa.Addresses);

        // PTR in uppercase, twice: once, lowercase.
        var ptr = Parse(Answer(Id, Rev, DnsRecordType.Ptr, records: [Ptr("ZZZQA-SRV01.Example.Invalid"), Ptr("zzzqa-srv01.example.invalid")]), DnsRecordType.Ptr, Rev);
        Assert.Equal(DnsOutcome.Answer, ptr.Outcome);
        Assert.Equal([Host], ptr.Names);
        Assert.Empty(ptr.Addresses);
    }

    [Fact]
    public void Question_is_matched_without_case_and_trailing_dot()
    {
        var data = Answer(Id, Host.ToUpperInvariant(), DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))]);
        Assert.Equal(DnsOutcome.Answer, Parse(data, name: Host + ".").Outcome);
    }

    [Fact]
    public void Compressed_ptr_name_pointing_back_into_the_question_is_read()
    {
        // PTR data: label "zzzqa-srv01" + pointer to "in-addr.arpa" in the question (after the labels 10, 2, 0, 192).
        var question = Question(Rev, DnsRecordType.Ptr);
        var inAddrOffset = 12 + 3 + 2 + 2 + 4;
        Assert.Equal((byte)7, question[inAddrOffset - 12]); // Counter-check of the calculation: label "in-addr" has length 7
        byte[] rdata = [11, .. "zzzqa-srv01"u8, 0xC0, (byte)inAddrOffset];
        var data = (byte[])[.. Header(Id, ResponseFlags, 1, 1), .. question, .. Record((int)DnsRecordType.Ptr, rdata)];
        var r = Parse(data, DnsRecordType.Ptr, Rev);
        Assert.Equal(["zzzqa-srv01.in-addr.arpa"], r.Names);
    }

    [Fact]
    public void Self_and_forward_pointers_are_rejected()
    {
        // The answer's name points to itself or forward: invalid, never a loop.
        var head = (byte[])[.. Header(Id, ResponseFlags, 1, 1), .. Question(Host, DnsRecordType.A)];
        var self = (byte)head.Length;
        byte[] selfPtr = [.. head, 0xC0, self, .. U16(1), .. U16(1), 0, 0, 0, 1, .. U16(4), 192, 0, 2, 10];
        Assert.Equal(DnsOutcome.Invalid, Parse(selfPtr).Outcome);
        byte[] forward = [.. head, 0xC0, (byte)(self + 2), .. U16(1), .. U16(1), 0, 0, 0, 1, .. U16(4), 192, 0, 2, 10];
        Assert.Equal(DnsOutcome.Invalid, Parse(forward).Outcome);
        // Counter-check: the same structure with a pointer back to the question is valid.
        byte[] back = [.. head, 0xC0, 12, .. U16(1), .. U16(1), 0, 0, 0, 1, .. U16(4), 192, 0, 2, 10];
        Assert.Equal(DnsOutcome.Answer, Parse(back).Outcome);
    }

    [Fact]
    public void Pointer_chains_are_limited_to_16_jumps()
    {
        // Name "a" at offset 0, then pointers each pointing to the previous one (always backwards, so no loop).
        static (byte[] Data, int Start) Chain(int jumps)
        {
            var data = new List<byte> { 1, (byte)'a', 0 };
            var previous = 0;
            for (var i = 0; i < jumps; i++)
            {
                var here = data.Count;
                data.Add((byte)(0xC0 | (previous >> 8)));
                data.Add((byte)previous);
                previous = here;
            }
            return ([.. data], previous);
        }
        var (ok, okStart) = Chain(16);
        var pos = okStart;
        Assert.Equal("a", SafeDnsClient.ReadName(ok, ref pos));
        Assert.Equal(okStart + 2, pos); // after the first pointer, not after the target
        var (bad, badStart) = Chain(17);
        pos = badStart;
        Assert.Null(SafeDnsClient.ReadName(bad, ref pos));
    }

    [Fact]
    public void Name_limits_and_printable_ascii()
    {
        static string? Read(byte[] data)
        {
            var pos = 0;
            return SafeDnsClient.ReadName(data, ref pos);
        }
        var name253 = string.Join('.', Enumerable.Repeat(new string('a', 62), 4)) + ".a";
        Assert.Equal(name253, Read(Name(name253)));
        Assert.Null(Read(Name(name253 + "a"))); // 254 characters
        Assert.Equal(new string('b', 63), Read(Name(new string('b', 63))));
        Assert.Null(Read([64, .. Enumerable.Repeat((byte)'b', 64), 0])); // label 64: invalid as a length (0x40 bits)
        Assert.Null(Read([3, (byte)'a', 0x20, (byte)'b', 0])); // space
        Assert.Null(Read([3, (byte)'a', 0xC3, (byte)'b', 0])); // not ASCII
        Assert.Null(Read([3, (byte)'a', 0x7F, (byte)'b', 0])); // control character
        Assert.Null(Read([3, (byte)'a', (byte)'b'])); // truncated
        Assert.Null(Read([0x80, 0])); // extended label type
        Assert.Equal("", Read([0])); // root
    }

    [Fact]
    public void Answers_that_do_not_fit_the_question_are_invalid()
    {
        var good = Answer(Id, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))]);
        Assert.Equal(DnsOutcome.Answer, Parse(good).Outcome); // Positive control

        Assert.Equal(DnsOutcome.Invalid, SafeDnsClient.Parse(good, Id + 1, Host, DnsRecordType.A).Outcome); // wrong ID
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, Host, DnsRecordType.A, flags: 0x0180, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome); // QR=0
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, Host, DnsRecordType.A, flags: ResponseFlags | 0x0800, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome); // opcode 1
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, "zzzqa-other.example.invalid", DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome); // different question
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, Host, DnsRecordType.Aaaa)).Outcome); // different type in the question
        var twoQuestions = (byte[])good.Clone();
        twoQuestions[5] = 2;
        Assert.Equal(DnsOutcome.Invalid, Parse(twoQuestions).Outcome);
        var otherClass = (byte[])good.Clone();
        otherClass[12 + Name(Host).Length + 3] = 3; // class CH instead of IN
        Assert.Equal(DnsOutcome.Invalid, Parse(otherClass).Outcome);
    }

    [Fact]
    public void Truncated_data_is_invalid_at_every_length()
    {
        var good = Answer(Id, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))]);
        Assert.Equal(DnsOutcome.Answer, Parse(good).Outcome);
        for (var n = 0; n < good.Length; n++)
            Assert.Equal(DnsOutcome.Invalid, Parse(good[..n]).Outcome);
        // RDLENGTH beyond the end of the packet
        var longer = (byte[])good.Clone();
        longer[^5] = 0x10;
        Assert.Equal(DnsOutcome.Invalid, Parse(longer).Outcome);
    }

    [Theory]
    [InlineData(3, DnsOutcome.NameError)]
    [InlineData(5, DnsOutcome.Refused)]
    [InlineData(2, DnsOutcome.ServerFailure)]
    [InlineData(1, DnsOutcome.ServerFailure)]
    [InlineData(4, DnsOutcome.ServerFailure)]
    public void Response_codes(int rcode, DnsOutcome expected)
    {
        var r = Parse(Answer(Id, Host, DnsRecordType.A, rcode: rcode));
        Assert.Equal(expected, r.Outcome);
        Assert.Equal(expected == DnsOutcome.NameError, r.Authoritative);
    }

    [Fact]
    public void Nxdomain_and_empty_answer_count_only_with_aa_or_ra()
    {
        const int noFlags = 0x8100; // QR, RD: neither authoritative (AA) nor recursive (RA)
        // Without AA and RA, "nothing" can be a referral from a non-recursive server: no finding from it.
        Assert.Equal(DnsOutcome.ServerFailure, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags)).Outcome);
        Assert.Equal(DnsOutcome.ServerFailure, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags)).Outcome);
        Assert.False(Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags)).Authoritative);
        // Authoritative with RA or AA.
        Assert.Equal(DnsOutcome.NameError, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags | 0x0080)).Outcome);
        Assert.Equal(DnsOutcome.NameError, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags | 0x0400)).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags | 0x0080)).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags | 0x0400)).Outcome);
        // A response with data is valid even without both flags.
        Assert.Equal(DnsOutcome.Answer, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome);
        // REFUSED does not depend on the flags.
        Assert.Equal(DnsOutcome.Refused, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 5, flags: noFlags)).Outcome);
    }

    [Fact]
    public void Response_code_counts_only_with_matching_question()
    {
        // NXDOMAIN for a foreign question says nothing about this name.
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, "zzzqa-other.example.invalid", DnsRecordType.A, rcode: 3)).Outcome);
        Assert.Equal(DnsOutcome.NameError, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3)).Outcome);
    }

    [Fact]
    public void At_most_64_answer_records()
    {
        var records = Enumerable.Range(1, 65).Select(i => Address(new IPAddress([192, 0, 2, (byte)i]))).ToArray();
        var ok = Parse(Answer(Id, Host, DnsRecordType.A, records: records[..64]));
        Assert.Equal(DnsOutcome.Answer, ok.Outcome);
        Assert.Equal(64, ok.Addresses.Count);
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, Host, DnsRecordType.A, records: records)).Outcome);
    }

    [Theory]
    [InlineData("zzz qa.example.invalid")] // space
    [InlineData("zzzqä.example.invalid")] // not ASCII
    [InlineData("zzzqa:1.example.invalid")] // colon
    [InlineData("192.0.2.99")] // looks like an address
    public void Unusable_ptr_names_are_dropped_as_no_data(string bad)
    {
        var r = Parse(Answer(Id, Rev, DnsRecordType.Ptr, records: [Ptr(bad)]), DnsRecordType.Ptr, Rev);
        Assert.Equal(DnsOutcome.NoData, r.Outcome);
        Assert.Empty(r.Names);
        // Counter-check: next to a valid name only the valid one remains.
        var mixed = Parse(Answer(Id, Rev, DnsRecordType.Ptr, records: [Ptr(bad), Ptr(Host)]), DnsRecordType.Ptr, Rev);
        Assert.Equal([Host], mixed.Names);
    }

    [Fact]
    public void Ptr_name_must_end_inside_its_data_field()
    {
        // Name "zzzqa-srv01.example.invalid" (29 bytes), but RDLENGTH only 12: the name would run past the field.
        var name = Name(Host);
        byte[] overflow = [0xC0, 0x0C, .. U16((int)DnsRecordType.Ptr), .. U16(1), 0, 0, 0x0E, 0x10, .. U16(12), .. name];
        var r = Parse([.. Header(Id, ResponseFlags, 1, 1), .. Question(Rev, DnsRecordType.Ptr), .. overflow], DnsRecordType.Ptr, Rev);
        Assert.Equal(DnsOutcome.NoData, r.Outcome);
        Assert.Empty(r.Names);
        // Counter-check: the same bytes with a matching length.
        byte[] exact = [0xC0, 0x0C, .. U16((int)DnsRecordType.Ptr), .. U16(1), 0, 0, 0x0E, 0x10, .. U16(name.Length), .. name];
        Assert.Equal([Host], Parse([.. Header(Id, ResponseFlags, 1, 1), .. Question(Rev, DnsRecordType.Ptr), .. exact], DnsRecordType.Ptr, Rev).Names);
        // A pointer out of the field (backwards) remains allowed: the field itself ends with the pointer.
        Assert.Equal(["zzzqa-srv01.in-addr.arpa"], Parse([.. Header(Id, ResponseFlags, 1, 1), .. Question(Rev, DnsRecordType.Ptr),
            .. Record((int)DnsRecordType.Ptr, [11, .. "zzzqa-srv01"u8, 0xC0, 12 + 3 + 2 + 2 + 4])], DnsRecordType.Ptr, Rev).Names);
    }

    [Fact]
    public void Other_record_types_are_skipped()
    {
        // Only a CNAME: no data. CNAME before the A: the A counts.
        var cname = Record(5, Name("zzzqa-alias.example.invalid"));
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [cname])).Outcome);
        var both = Parse(Answer(Id, Host, DnsRecordType.A, records: [cname, Address(IPAddress.Parse("192.0.2.10"))]));
        Assert.Equal([IPAddress.Parse("192.0.2.10")], both.Addresses);
        // AAAA for an A question, A with the wrong length, different class: no data.
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("2001:db8::1"))])).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [Record(1, [192, 0, 2, 10, 0])])).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [Record(1, [192, 0, 2, 10], cls: 3)])).Outcome);
        // No records at all: authoritatively "no data".
        var none = Parse(Answer(Id, Host, DnsRecordType.A));
        Assert.Equal(DnsOutcome.NoData, none.Outcome);
        Assert.True(none.Authoritative);
    }

    // ---------- Query against a fake server on localhost ----------

    private static (TransportSettings Settings, MemoryAuditSink Audit) Local(string range = "127.0.0.1")
    {
        var audit = new MemoryAuditSink();
        return (new TransportSettings(ScopePolicy.Parse([range]), audit), audit);
    }

    [Fact]
    public async Task Query_over_udp_with_audit_entry()
    {
        await using var server = DnsTestServer.Start();
        server.Ptrs[Rev] = [Host];
        var (settings, audit) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Rev, DnsRecordType.Ptr, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal(DnsOutcome.Answer, r.Outcome);
        Assert.Equal([Host], r.Names);
        var q = Assert.Single(server.Queries);
        Assert.False(q.Tcp);
        Assert.Equal(DnsRecordType.Ptr, q.Type);
        var entry = Assert.Single(audit.Entries);
        Assert.Equal("127.0.0.1", entry.Target);
        Assert.Equal("DNS", entry.Transport);
        Assert.Equal("PTR " + Rev, entry.Operation);
        Assert.Equal("Answer", entry.Outcome);
        Assert.Equal(Host, entry.Detail);

        // NXDOMAIN is also in the audit log, without detail.
        var nx = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, "zzzqa-missing.example.invalid", DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal(DnsOutcome.NameError, nx.Outcome);
        Assert.Equal(2, audit.Entries.Count);
        Assert.Equal("A zzzqa-missing.example.invalid", audit.Entries[1].Operation);
        Assert.Equal("NameError", audit.Entries[1].Outcome);
        Assert.Null(audit.Entries[1].Detail);
    }

    [Fact]
    public async Task Truncated_udp_answer_falls_back_to_tcp()
    {
        await using var server = DnsTestServer.Start();
        // UDP and TCP return different addresses: shows which response counts.
        server.Udp = q => Answer(q.Id, q.Name, q.Type, flags: ResponseFlags | 0x0200, records: [Address(IPAddress.Parse("192.0.2.1"))]);
        server.Tcp = q => Answer(q.Id, q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.2"))]);
        var (settings, _) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal([IPAddress.Parse("192.0.2.2")], r.Addresses);
        Assert.Equal([false, true], server.Queries.Select(q => q.Tcp));

        // Counter-check: without the TC bit the UDP response applies, no TCP request.
        server.Udp = q => Answer(q.Id, q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.1"))]);
        var plain = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal([IPAddress.Parse("192.0.2.1")], plain.Addresses);
        Assert.Equal([false, true, false], server.Queries.Select(q => q.Tcp));
    }

    [Fact]
    public async Task Oversized_tcp_answer_is_invalid()
    {
        await using var server = DnsTestServer.Start();
        server.Udp = q => Answer(q.Id, q.Name, q.Type, flags: ResponseFlags | 0x0200);
        var answer = Answer(0, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.2"))]);
        server.Tcp = q => [.. Answer(q.Id, q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.2"))]), .. new byte[SafeDnsClient.MaxTcpBytes + 1 - answer.Length]];
        var (settings, _) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal(DnsOutcome.Invalid, r.Outcome);
        // Counter-check: exactly at the limit it is read (surplus bytes after the response do not disturb the parser).
        server.Tcp = q => [.. Answer(q.Id, q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.2"))]), .. new byte[SafeDnsClient.MaxTcpBytes - answer.Length]];
        var ok = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal([IPAddress.Parse("192.0.2.2")], ok.Addresses);
    }

    [Fact]
    public async Task Udp_datagram_over_512_bytes_is_invalid()
    {
        await using var server = DnsTestServer.Start();
        var answer = Answer(0, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))]);
        server.Udp = q => [.. Answer(q.Id, q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.10"))]), .. new byte[SafeDnsClient.MaxUdpBytes + 1 - answer.Length]];
        var (settings, audit) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal(DnsOutcome.Invalid, r.Outcome);
        Assert.Equal("Invalid", Assert.Single(audit.Entries).Outcome);
        // Counter-check: exactly 512 bytes are read.
        server.Udp = q => [.. Answer(q.Id, q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.10"))]), .. new byte[SafeDnsClient.MaxUdpBytes - answer.Length]];
        var ok = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal([IPAddress.Parse("192.0.2.10")], ok.Addresses);
    }

    [Fact]
    public async Task Silent_server_gives_timeout_not_an_answer()
    {
        await using var server = DnsTestServer.Start();
        server.Udp = _ => null;
        var (settings, audit) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Rev, DnsRecordType.Ptr, TimeSpan.FromMilliseconds(300), Ct, server.Port);
        Assert.Equal(DnsOutcome.Timeout, r.Outcome);
        Assert.False(r.Authoritative);
        Assert.Single(server.Queries); // was queried
        Assert.Equal("Timeout", Assert.Single(audit.Entries).Outcome);
    }

    [Fact]
    public async Task Answer_with_foreign_id_is_ignored()
    {
        await using var server = DnsTestServer.Start();
        server.Udp = q => Answer((ushort)(q.Id + 1), q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.10"))]);
        var (settings, _) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(2), Ct, server.Port);
        Assert.Equal(DnsOutcome.Invalid, r.Outcome);
        Assert.Empty(r.Addresses);
    }

    [Fact]
    public async Task Closed_port_in_scope_is_not_answered()
    {
        // A port without a receiver: no exception, just "not answered".
        int port;
        await using (var s = DnsTestServer.Start()) port = s.Port;
        var (settings, _) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromMilliseconds(500), Ct, port);
        Assert.False(r.Authoritative);
    }

    [Fact]
    public async Task Server_outside_scope_gets_no_packet_positive_control_does()
    {
        await using var server = DnsTestServer.Start();
        server.Addresses[Host] = [IPAddress.Parse("192.0.2.10")];
        var (outside, outsideAudit) = Local("10.0.0.0/24");
        var ex = await Assert.ThrowsAsync<ScopeViolationException>(() =>
            SafeDnsClient.QueryAsync(outside, IPAddress.Loopback, "zzzqa-refused.example.invalid", DnsRecordType.A, TimeSpan.FromSeconds(2), Ct, server.Port));
        Assert.Contains("outside the allowed ranges", ex.Message);
        Assert.Empty(outsideAudit.Entries);

        // Positive control: the same server within the range is queried. The first request there is the control's, so nothing
        // arrived before.
        var (inside, insideAudit) = Local();
        var r = await SafeDnsClient.QueryAsync(inside, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal([IPAddress.Parse("192.0.2.10")], r.Addresses);
        Assert.Equal(Host, Assert.Single(server.Queries).Name);
        Assert.Single(insideAudit.Entries);
    }

    [Theory]
    [InlineData("10.0.0.0/24", "outside the allowed ranges")]
    [InlineData("8.8.8.0/24", "public address")] // in the range, but public and not approved
    public async Task Public_dns_server_is_refused_before_any_packet(string range, string reason)
    {
        var (settings, audit) = Local(range);
        // Port 9 (discard): even if the check were missing, nothing useful would go to 8.8.8.8; but it applies beforehand.
        var ex = await Assert.ThrowsAsync<ScopeViolationException>(() =>
            SafeDnsClient.QueryAsync(settings, IPAddress.Parse("8.8.8.8"), Host, DnsRecordType.A, TimeSpan.FromMilliseconds(200), Ct, port: 9));
        Assert.Contains(reason, ex.Message);
        Assert.Empty(audit.Entries);
    }

    [Fact]
    public async Task Invalid_query_names_are_refused_before_sending()
    {
        await using var server = DnsTestServer.Start();
        var (settings, audit) = Local();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, "zzz qa.example.invalid", DnsRecordType.A, TimeSpan.FromSeconds(2), Ct, server.Port));
        Assert.Empty(audit.Entries);
        // Positive control: a valid name to the same server is the first request there.
        await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal(Host, Assert.Single(server.Queries).Name);
    }
}
