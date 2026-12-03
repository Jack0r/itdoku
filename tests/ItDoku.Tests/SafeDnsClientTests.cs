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
/// Eigener DNS-Client (<see cref="SafeDnsClient"/>): Antworten sind fremde Daten und werden streng gelesen; Abfragen nur an
/// Server im Zielbereich, jede im Audit-Log. Netzwerk nur gegen einen Fake auf localhost, nie ins echte Netz.
/// Testdaten: 192.0.2.x, 2001:db8::/32, example.invalid.
/// </summary>
public sealed class SafeDnsClientTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const ushort Id = 0x1234;
    private const string Host = "zzzqa-srv01.example.invalid";
    private const string Rev = "10.2.0.192.in-addr.arpa";

    // ---------- Anfrage und Rückwärtsname ----------

    [Fact]
    public void Request_carries_one_question_with_recursion_and_class_in()
    {
        var r = SafeDnsClient.Request(Id, Host + ".", DnsRecordType.Aaaa);
        Assert.Equal(Id, BinaryPrimitives.ReadUInt16BigEndian(r));
        Assert.Equal(0x0100, BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(2))); // nur RD, Abfrage
        Assert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(4)));
        Assert.Equal([0, 0, 0, 0, 0, 0], r[6..12]);
        // Genau das Paket, das ein Standard-Client bauen würde: Header, Name in Labels, Typ, Klasse IN.
        Assert.Equal([.. Header(Id, 0x0100, 1, 0), .. Question(Host, DnsRecordType.Aaaa)], r);
        // Gegenprobe: anderer Typ, anderes Ende.
        Assert.Equal((ushort)DnsRecordType.Ptr, BinaryPrimitives.ReadUInt16BigEndian(SafeDnsClient.Request(Id, Host, DnsRecordType.Ptr).AsSpan(^4)));
    }

    [Fact]
    public void Reverse_names_for_ipv4_and_ipv6()
    {
        Assert.Equal(Rev, SafeDnsClient.ReverseName(IPAddress.Parse("192.0.2.10")));
        // IPv4 in IPv6-Schreibweise zählt als IPv4.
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
    [InlineData("192.0.2.10", false)] // eine Adresse ist kein Name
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

    // ---------- Antworten lesen ----------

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

        // PTR in Großbuchstaben, doppelt: einmal, klein.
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
        // PTR-Daten: Label „zzzqa-srv01“ + Verweis auf „in-addr.arpa“ in der Frage (hinter den Labels 10, 2, 0, 192).
        var question = Question(Rev, DnsRecordType.Ptr);
        var inAddrOffset = 12 + 3 + 2 + 2 + 4;
        Assert.Equal((byte)7, question[inAddrOffset - 12]); // Gegenprobe der Rechnung: Label „in-addr“ hat Länge 7
        byte[] rdata = [11, .. "zzzqa-srv01"u8, 0xC0, (byte)inAddrOffset];
        var data = (byte[])[.. Header(Id, ResponseFlags, 1, 1), .. question, .. Record((int)DnsRecordType.Ptr, rdata)];
        var r = Parse(data, DnsRecordType.Ptr, Rev);
        Assert.Equal(["zzzqa-srv01.in-addr.arpa"], r.Names);
    }

    [Fact]
    public void Self_and_forward_pointers_are_rejected()
    {
        // Name der Antwort zeigt auf sich selbst bzw. nach vorn: ungültig, nie eine Schleife.
        var head = (byte[])[.. Header(Id, ResponseFlags, 1, 1), .. Question(Host, DnsRecordType.A)];
        var self = (byte)head.Length;
        byte[] selfPtr = [.. head, 0xC0, self, .. U16(1), .. U16(1), 0, 0, 0, 1, .. U16(4), 192, 0, 2, 10];
        Assert.Equal(DnsOutcome.Invalid, Parse(selfPtr).Outcome);
        byte[] forward = [.. head, 0xC0, (byte)(self + 2), .. U16(1), .. U16(1), 0, 0, 0, 1, .. U16(4), 192, 0, 2, 10];
        Assert.Equal(DnsOutcome.Invalid, Parse(forward).Outcome);
        // Gegenprobe: derselbe Aufbau mit Verweis zurück auf die Frage gilt.
        byte[] back = [.. head, 0xC0, 12, .. U16(1), .. U16(1), 0, 0, 0, 1, .. U16(4), 192, 0, 2, 10];
        Assert.Equal(DnsOutcome.Answer, Parse(back).Outcome);
    }

    [Fact]
    public void Pointer_chains_are_limited_to_16_jumps()
    {
        // Name „a“ bei Offset 0, danach Verweise, die jeweils auf den vorigen zeigen (immer rückwärts, also keine Schleife).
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
        Assert.Equal(okStart + 2, pos); // hinter dem ersten Verweis, nicht hinter dem Ziel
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
        Assert.Null(Read(Name(name253 + "a"))); // 254 Zeichen
        Assert.Equal(new string('b', 63), Read(Name(new string('b', 63))));
        Assert.Null(Read([64, .. Enumerable.Repeat((byte)'b', 64), 0])); // Label 64: als Länge ungültig (0x40-Bits)
        Assert.Null(Read([3, (byte)'a', 0x20, (byte)'b', 0])); // Leerzeichen
        Assert.Null(Read([3, (byte)'a', 0xC3, (byte)'b', 0])); // kein ASCII
        Assert.Null(Read([3, (byte)'a', 0x7F, (byte)'b', 0])); // Steuerzeichen
        Assert.Null(Read([3, (byte)'a', (byte)'b'])); // abgeschnitten
        Assert.Null(Read([0x80, 0])); // erweiterter Label-Typ
        Assert.Equal("", Read([0])); // Wurzel
    }

    [Fact]
    public void Answers_that_do_not_fit_the_question_are_invalid()
    {
        var good = Answer(Id, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))]);
        Assert.Equal(DnsOutcome.Answer, Parse(good).Outcome); // Positivkontrolle

        Assert.Equal(DnsOutcome.Invalid, SafeDnsClient.Parse(good, Id + 1, Host, DnsRecordType.A).Outcome); // falsche ID
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, Host, DnsRecordType.A, flags: 0x0180, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome); // QR=0
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, Host, DnsRecordType.A, flags: ResponseFlags | 0x0800, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome); // Opcode 1
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, "zzzqa-anders.example.invalid", DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome); // andere Frage
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, Host, DnsRecordType.Aaaa)).Outcome); // anderer Typ in der Frage
        var twoQuestions = (byte[])good.Clone();
        twoQuestions[5] = 2;
        Assert.Equal(DnsOutcome.Invalid, Parse(twoQuestions).Outcome);
        var otherClass = (byte[])good.Clone();
        otherClass[12 + Name(Host).Length + 3] = 3; // Klasse CH statt IN
        Assert.Equal(DnsOutcome.Invalid, Parse(otherClass).Outcome);
    }

    [Fact]
    public void Truncated_data_is_invalid_at_every_length()
    {
        var good = Answer(Id, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("192.0.2.10"))]);
        Assert.Equal(DnsOutcome.Answer, Parse(good).Outcome);
        for (var n = 0; n < good.Length; n++)
            Assert.Equal(DnsOutcome.Invalid, Parse(good[..n]).Outcome);
        // RDLENGTH über das Paketende hinaus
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
        const int noFlags = 0x8100; // QR, RD: weder verbindlich (AA) noch rekursiv (RA)
        // Ohne AA und RA kann „nichts“ ein Verweis eines nicht rekursiven Servers sein: kein Befund daraus.
        Assert.Equal(DnsOutcome.ServerFailure, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags)).Outcome);
        Assert.Equal(DnsOutcome.ServerFailure, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags)).Outcome);
        Assert.False(Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags)).Authoritative);
        // Mit RA oder AA verbindlich.
        Assert.Equal(DnsOutcome.NameError, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags | 0x0080)).Outcome);
        Assert.Equal(DnsOutcome.NameError, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 3, flags: noFlags | 0x0400)).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags | 0x0080)).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags | 0x0400)).Outcome);
        // Eine Antwort mit Daten gilt auch ohne beide Flags.
        Assert.Equal(DnsOutcome.Answer, Parse(Answer(Id, Host, DnsRecordType.A, flags: noFlags, records: [Address(IPAddress.Parse("192.0.2.10"))])).Outcome);
        // REFUSED hängt nicht an den Flags.
        Assert.Equal(DnsOutcome.Refused, Parse(Answer(Id, Host, DnsRecordType.A, rcode: 5, flags: noFlags)).Outcome);
    }

    [Fact]
    public void Response_code_counts_only_with_matching_question()
    {
        // NXDOMAIN zu einer fremden Frage ist keine Aussage über diesen Namen.
        Assert.Equal(DnsOutcome.Invalid, Parse(Answer(Id, "zzzqa-anders.example.invalid", DnsRecordType.A, rcode: 3)).Outcome);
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
    [InlineData("zzz qa.example.invalid")] // Leerzeichen
    [InlineData("zzzqä.example.invalid")] // kein ASCII
    [InlineData("zzzqa:1.example.invalid")] // Doppelpunkt
    [InlineData("192.0.2.99")] // sieht aus wie eine Adresse
    public void Unusable_ptr_names_are_dropped_as_no_data(string bad)
    {
        var r = Parse(Answer(Id, Rev, DnsRecordType.Ptr, records: [Ptr(bad)]), DnsRecordType.Ptr, Rev);
        Assert.Equal(DnsOutcome.NoData, r.Outcome);
        Assert.Empty(r.Names);
        // Gegenprobe: neben einem gültigen Namen bleibt nur der gültige.
        var mixed = Parse(Answer(Id, Rev, DnsRecordType.Ptr, records: [Ptr(bad), Ptr(Host)]), DnsRecordType.Ptr, Rev);
        Assert.Equal([Host], mixed.Names);
    }

    [Fact]
    public void Ptr_name_must_end_inside_its_data_field()
    {
        // Name „zzzqa-srv01.example.invalid“ (29 Byte), RDLENGTH aber nur 12: Der Name liefe über das Feld hinaus.
        var name = Name(Host);
        byte[] overflow = [0xC0, 0x0C, .. U16((int)DnsRecordType.Ptr), .. U16(1), 0, 0, 0x0E, 0x10, .. U16(12), .. name];
        var r = Parse([.. Header(Id, ResponseFlags, 1, 1), .. Question(Rev, DnsRecordType.Ptr), .. overflow], DnsRecordType.Ptr, Rev);
        Assert.Equal(DnsOutcome.NoData, r.Outcome);
        Assert.Empty(r.Names);
        // Gegenprobe: dieselben Bytes mit passender Länge.
        byte[] exact = [0xC0, 0x0C, .. U16((int)DnsRecordType.Ptr), .. U16(1), 0, 0, 0x0E, 0x10, .. U16(name.Length), .. name];
        Assert.Equal([Host], Parse([.. Header(Id, ResponseFlags, 1, 1), .. Question(Rev, DnsRecordType.Ptr), .. exact], DnsRecordType.Ptr, Rev).Names);
        // Ein Verweis aus dem Feld heraus (rückwärts) bleibt erlaubt: Das Feld selbst endet mit dem Verweis.
        Assert.Equal(["zzzqa-srv01.in-addr.arpa"], Parse([.. Header(Id, ResponseFlags, 1, 1), .. Question(Rev, DnsRecordType.Ptr),
            .. Record((int)DnsRecordType.Ptr, [11, .. "zzzqa-srv01"u8, 0xC0, 12 + 3 + 2 + 2 + 4])], DnsRecordType.Ptr, Rev).Names);
    }

    [Fact]
    public void Other_record_types_are_skipped()
    {
        // Nur ein CNAME: keine Daten. CNAME vor dem A: das A zählt.
        var cname = Record(5, Name("zzzqa-alias.example.invalid"));
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [cname])).Outcome);
        var both = Parse(Answer(Id, Host, DnsRecordType.A, records: [cname, Address(IPAddress.Parse("192.0.2.10"))]));
        Assert.Equal([IPAddress.Parse("192.0.2.10")], both.Addresses);
        // AAAA auf eine A-Frage, A mit falscher Länge, andere Klasse: keine Daten.
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [Address(IPAddress.Parse("2001:db8::1"))])).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [Record(1, [192, 0, 2, 10, 0])])).Outcome);
        Assert.Equal(DnsOutcome.NoData, Parse(Answer(Id, Host, DnsRecordType.A, records: [Record(1, [192, 0, 2, 10], cls: 3)])).Outcome);
        // Ganz ohne Einträge: verbindlich „keine Daten“.
        var none = Parse(Answer(Id, Host, DnsRecordType.A));
        Assert.Equal(DnsOutcome.NoData, none.Outcome);
        Assert.True(none.Authoritative);
    }

    // ---------- Abfrage gegen einen Fake-Server auf localhost ----------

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

        // NXDOMAIN steht ebenso im Audit, ohne Detail.
        var nx = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, "zzzqa-fehlt.example.invalid", DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal(DnsOutcome.NameError, nx.Outcome);
        Assert.Equal(2, audit.Entries.Count);
        Assert.Equal("A zzzqa-fehlt.example.invalid", audit.Entries[1].Operation);
        Assert.Equal("NameError", audit.Entries[1].Outcome);
        Assert.Null(audit.Entries[1].Detail);
    }

    [Fact]
    public async Task Truncated_udp_answer_falls_back_to_tcp()
    {
        await using var server = DnsTestServer.Start();
        // UDP und TCP liefern verschiedene Adressen: sichtbar, welche Antwort zählt.
        server.Udp = q => Answer(q.Id, q.Name, q.Type, flags: ResponseFlags | 0x0200, records: [Address(IPAddress.Parse("192.0.2.1"))]);
        server.Tcp = q => Answer(q.Id, q.Name, q.Type, records: [Address(IPAddress.Parse("192.0.2.2"))]);
        var (settings, _) = Local();
        var r = await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal([IPAddress.Parse("192.0.2.2")], r.Addresses);
        Assert.Equal([false, true], server.Queries.Select(q => q.Tcp));

        // Gegenprobe: ohne TC-Bit gilt die UDP-Antwort, keine TCP-Anfrage.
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
        // Gegenprobe: genau an der Grenze wird gelesen (überzählige Bytes nach der Antwort stören den Parser nicht).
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
        // Gegenprobe: genau 512 Byte werden gelesen.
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
        Assert.Single(server.Queries); // gefragt wurde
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
        // Ein Port ohne Empfänger: keine Ausnahme, nur „nicht beantwortet“.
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
            SafeDnsClient.QueryAsync(outside, IPAddress.Loopback, "zzzqa-verweigert.example.invalid", DnsRecordType.A, TimeSpan.FromSeconds(2), Ct, server.Port));
        Assert.Contains("außerhalb", ex.Message);
        Assert.Empty(outsideAudit.Entries);

        // Positivkontrolle: derselbe Server im Bereich wird gefragt. Die erste Anfrage dort ist die der Kontrolle, also kam vorher nichts an.
        var (inside, insideAudit) = Local();
        var r = await SafeDnsClient.QueryAsync(inside, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal([IPAddress.Parse("192.0.2.10")], r.Addresses);
        Assert.Equal(Host, Assert.Single(server.Queries).Name);
        Assert.Single(insideAudit.Entries);
    }

    [Theory]
    [InlineData("10.0.0.0/24", "außerhalb")]
    [InlineData("8.8.8.0/24", "öffentliche")] // im Bereich, aber öffentlich und nicht freigegeben
    public async Task Public_dns_server_is_refused_before_any_packet(string range, string reason)
    {
        var (settings, audit) = Local(range);
        // Port 9 (Discard): Selbst wenn die Prüfung fehlte, ginge an 8.8.8.8 nichts Brauchbares; sie greift aber vorher.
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
        // Positivkontrolle: gültiger Name an denselben Server ist die erste Anfrage dort.
        await SafeDnsClient.QueryAsync(settings, IPAddress.Loopback, Host, DnsRecordType.A, TimeSpan.FromSeconds(5), Ct, server.Port);
        Assert.Equal(Host, Assert.Single(server.Queries).Name);
    }
}
