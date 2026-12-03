using System.Buffers.Binary;
using System.Net;
using System.Text;
using ItDoku.Collectors.Discovery;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Probe;

namespace ItDoku.Tests;

/// <summary>
/// Merkmale der Gerätesuche nur zur Anzeige: MAC und Hersteller (IEEE-Liste), Nachbartabelle, NetBIOS, Zertifikat,
/// Webserver, Ping. Testadressen aus den Dokumentationsbereichen (MAC 00-00-5E-00-53-xx nach RFC 7042, IP 192.0.2.x).
/// </summary>
public sealed class DiscoveryFactsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string DocMac = "00-00-5E-00-53-01";

    // ---------- MAC und Hersteller ----------

    [Theory]
    [InlineData("00:00:5e:00:53:01")]
    [InlineData("00-00-5E-00-53-01")]
    [InlineData("0000.5e00.5301")]
    [InlineData("00005E005301")]
    public void Mac_spellings_are_normalized(string input) => Assert.Equal(DocMac, MacVendors.Normalize(input));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("00-00-5E-00-53")] // zu kurz
    [InlineData("00-00-5E-00-53-01-02")] // zu lang
    [InlineData("00-00-5E-00-53-0G")] // kein Hex
    [InlineData("00/00/5E/00/53/01")] // fremdes Trennzeichen
    public void Invalid_macs_are_rejected(string? input) => Assert.Null(MacVendors.Normalize(input));

    [Fact]
    public void Vendor_comes_from_the_embedded_ieee_list()
    {
        // Positivkontrolle: 00-00-5E gehört der IANA (Dokumentationsbereich nach RFC 7042).
        Assert.Equal("ICANN, IANA Department", MacVendors.Vendor(DocMac));
        Assert.True(MacVendors.Count > 30000);
        Assert.Matches(@"^Stand \d{4}-\d{2}-\d{2}$", MacVendors.ListDate);
    }

    [Fact]
    public void Longest_prefix_wins()
    {
        // 8C-1F-64 ist ein Block der IEEE, darin vergibt sie 36-Bit-Präfixe an einzelne Hersteller.
        // Ein Block der IEEE ohne passendes kleineres Präfix ist kein Hersteller: unbekannt statt „IEEE Registration Authority“.
        Assert.Null(MacVendors.Vendor("8C-1F-64-FF-F0-01")); // im Block (noch) nicht vergeben
        Assert.StartsWith("INSTITUTO DE GEST", MacVendors.Vendor("8C-1F-64-9A-60-01"));
        // 28 Bit
        Assert.Equal("Shinko Technos co.,ltd.", MacVendors.Vendor("00-55-DA-00-00-01"));
        // Alte IAB-Blöcke (36 Bit unter 00-50-C2): Hersteller statt „unbekannt“.
        Assert.Equal("T.L.S. Corp.", MacVendors.Vendor("00-50-C2-00-00-01"));
    }

    [Fact]
    public void Unknown_local_zero_and_group_addresses_have_no_vendor()
    {
        Assert.Null(MacVendors.Vendor("FC-00-00-00-00-01")); // (noch) nicht vergeben
        Assert.Equal(MacVendors.LocallyAdministered, MacVendors.Vendor("02-00-5E-00-53-01")); // lokal vergeben, nicht nachgeschlagen
        Assert.Null(MacVendors.Vendor("00-00-00-00-00-00"));
        Assert.Null(MacVendors.Vendor("FF-FF-FF-FF-FF-FF"));
        Assert.Null(MacVendors.Vendor("01-00-5E-00-00-01")); // Multicast
        Assert.Null(MacVendors.Vendor(null));
    }

    // ---------- Nachbartabelle ----------

    private static readonly IPAddress Ip = IPAddress.Parse("192.0.2.10");

    [Theory]
    [InlineData(2)] // Probe
    [InlineData(4)] // Stale
    [InlineData(5)] // Reachable
    [InlineData(6)] // Permanent
    public void Neighbor_entry_in_a_usable_state_gives_the_mac(int state) =>
        Assert.Equal(DocMac, SafeNeighbors.Pick([new(Ip, DocMac, state)], Ip));

    [Theory]
    [InlineData(0, DocMac)] // unerreichbar
    [InlineData(1, DocMac)] // unvollständig
    [InlineData(5, "00-00-00-00-00-00")]
    [InlineData(5, "FF-FF-FF-FF-FF-FF")]
    [InlineData(5, null)]
    public void Unusable_neighbor_entries_are_discarded(int state, string? mac) =>
        Assert.Null(SafeNeighbors.Pick([new(Ip, mac, state)], Ip));

    [Fact]
    public void Neighbor_of_another_address_is_never_used()
    {
        // Ein Gerät hinter dem Router steht nicht in der Tabelle: nie die MAC des Routers nehmen.
        var router = IPAddress.Parse("192.0.2.1");
        Assert.Null(SafeNeighbors.Pick([new(router, DocMac, 5)], Ip));
    }

    [Fact]
    public void Neighbor_lookup_checks_the_scope()
    {
        var transport = new TransportSettings(ScopePolicy.Parse(["10.0.0.0/8"]), new MemoryAuditSink());
        Assert.Throws<ScopeViolationException>(() => SafeNeighbors.MacFor(transport, Ip, new Dictionary<IPAddress, string>()));
        // Positivkontrolle: im Zielbereich, eigene Adresse aus der Liste der eigenen Karten
        var inside = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        Assert.Equal((DocMac, "eigener Rechner"), SafeNeighbors.MacFor(inside, IPAddress.Loopback, new Dictionary<IPAddress, string> { [IPAddress.Loopback] = DocMac }));
    }

    // ---------- NetBIOS ----------

    [Fact]
    public void NetBios_request_asks_for_the_status_of_star()
    {
        var packet = SafeNetBios.Request(0x1234);
        Assert.Equal(50, packet.Length);
        Assert.Equal(0x1234, BinaryPrimitives.ReadUInt16BigEndian(packet));
        // „*“ (0x2A) mit Nullen aufgefüllt, erste Stufe kodiert: CK, dann 15-mal AA
        Assert.Equal("CK" + string.Concat(Enumerable.Repeat("AA", 15)), Encoding.ASCII.GetString(packet, 13, 32));
        Assert.Equal(0x21, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(46)));
    }

    /// <summary>Antwort wie von Windows: Namen (15 Zeichen, Suffix, Flags), danach die MAC.</summary>
    private static byte[] Response(ushort id, (string Name, byte Suffix, bool Group)[] names, byte[]? mac, ushort flags = 0x8400, bool pointerName = false)
    {
        var rdata = new List<byte> { (byte)names.Length };
        foreach (var (name, suffix, group) in names)
        {
            rdata.AddRange(Encoding.Latin1.GetBytes(name.PadRight(15)[..15]));
            rdata.Add(suffix);
            rdata.Add(group ? (byte)0x84 : (byte)0x04);
            rdata.Add(0x00);
        }
        if (mac is not null) rdata.AddRange(mac);
        var p = new List<byte>();
        p.AddRange([(byte)(id >> 8), (byte)id, (byte)(flags >> 8), (byte)flags, 0, 0, 0, 1, 0, 0, 0, 0]);
        if (pointerName) p.AddRange([0xC0, 0x0C]);
        else
        {
            p.Add(32);
            p.AddRange(Encoding.ASCII.GetBytes("CK" + string.Concat(Enumerable.Repeat("AA", 15))));
            p.Add(0);
        }
        p.AddRange([0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, (byte)(rdata.Count >> 8), (byte)rdata.Count]);
        p.AddRange(rdata);
        return [.. p];
    }

    private static readonly byte[] DocMacBytes = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x01];

    [Fact]
    public void NetBios_response_gives_name_group_and_mac()
    {
        var data = Response(7, [("ZZZQA-SRV01", 0x00, false), ("ZZZQA-SRV01", 0x20, false), ("ZZZQA", 0x00, true), ("ZZZQA", 0x1C, true)], DocMacBytes);
        Assert.Equal(new NetBiosInfo("ZZZQA-SRV01", "ZZZQA", DocMac), SafeNetBios.Parse(data, 7));
        // Gegenprobe: dieselbe Antwort mit verkürztem Namen der Antwort (Verweis) wird genauso gelesen
        Assert.Equal(new NetBiosInfo("ZZZQA-SRV01", "ZZZQA", DocMac), SafeNetBios.Parse(Response(7, [("ZZZQA-SRV01", 0, false), ("ZZZQA", 0, true)], DocMacBytes, pointerName: true), 7));
    }

    [Fact]
    public void NetBios_response_of_samba_has_no_mac()
    {
        var info = SafeNetBios.Parse(Response(7, [("ZZZQA-NAS", 0x00, false)], new byte[6]), 7);
        Assert.Equal(new NetBiosInfo("ZZZQA-NAS", null, null), info);
    }

    [Fact]
    public void NetBios_names_lose_control_characters()
    {
        var info = SafeNetBios.Parse(Response(7, [("ZZZ\u0007QA\u001b[1m", 0x00, false)], null), 7);
        Assert.Equal("ZZZQA[1m", info?.Name);
    }

    [Fact]
    public void NetBios_answers_that_do_not_fit_are_ignored()
    {
        var good = Response(7, [("ZZZQA-SRV01", 0x00, false)], DocMacBytes);
        Assert.NotNull(SafeNetBios.Parse(good, 7)); // Positivkontrolle
        Assert.Null(SafeNetBios.Parse(good, 8)); // andere Anfrage
        Assert.Null(SafeNetBios.Parse(Response(7, [("ZZZQA-SRV01", 0x00, false)], DocMacBytes, flags: 0x0000), 7)); // keine Antwort
        Assert.Null(SafeNetBios.Parse(Response(7, [("ZZZQA-SRV01", 0x00, false)], DocMacBytes, flags: 0x8403), 7)); // Fehlercode
        Assert.Null(SafeNetBios.Parse(good.AsSpan(0, good.Length - 30), 7)); // abgeschnitten
        var tooMany = (byte[])good.Clone();
        tooMany[12 + 34 + 10] = 200; // mehr Namen angekündigt als enthalten
        Assert.Null(SafeNetBios.Parse(tooMany, 7));
    }

    [Fact]
    public void NetBios_parser_survives_random_input()
    {
        var random = new Random(4711);
        var good = Response(7, [("ZZZQA-SRV01", 0x00, false), ("ZZZQA", 0x00, true)], DocMacBytes);
        for (var i = 0; i < 20000; i++)
        {
            var data = (byte[])good.Clone();
            for (var k = 0; k < 1 + random.Next(4); k++) data[random.Next(data.Length)] = (byte)random.Next(256);
            var length = random.Next(data.Length + 1);
            var info = SafeNetBios.Parse(data.AsSpan(0, length), 7);
            Assert.True(info?.Name is null or { Length: <= 15 });
        }
    }

    // ---------- Zertifikat ----------

    [Fact]
    public async Task Certificate_is_read_without_checking_or_storing_it()
    {
        var requests = 0;
        await using var server = TestHttpServer.ForRequests(_ => { Interlocked.Increment(ref requests); return TestHttpServer.Response(200, "ok"); }, tls: true);
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var info = await SafeProbe.ReadCertificateAsync(transport, IPAddress.Loopback, server.Port, TimeSpan.FromSeconds(5), Ct);
        Assert.NotNull(info);
        Assert.Equal("127.0.0.1", info.Subject);
        Assert.Equal("127.0.0.1", info.Issuer); // selbst ausgestellt
        Assert.True(info.NotAfter > DateTime.Now);
        Assert.Equal(1, server.Connections);
        Assert.Equal(0, Volatile.Read(ref requests)); // Handshake abgebrochen: keine Anfrage
    }

    [Fact]
    public async Task Certificate_read_of_a_plain_port_gives_nothing()
    {
        // Gegenprobe: Ein Dienst ohne TLS liefert kein Zertifikat (und keinen Fehler).
        await using var server = TestHttpServer.ForRequests(_ => TestHttpServer.Response(200, "ok"));
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        Assert.Null(await SafeProbe.ReadCertificateAsync(transport, IPAddress.Loopback, server.Port, TimeSpan.FromSeconds(3), Ct));
    }

    [Fact]
    public async Task Certificate_and_netbios_respect_the_scope()
    {
        var transport = new TransportSettings(ScopePolicy.Parse(["10.0.0.0/8"]), new MemoryAuditSink());
        await Assert.ThrowsAsync<ScopeViolationException>(() => SafeProbe.ReadCertificateAsync(transport, IPAddress.Loopback, 443, TimeSpan.FromSeconds(1), Ct));
        await Assert.ThrowsAsync<ScopeViolationException>(() => SafeNetBios.QueryAsync(transport, IPAddress.Loopback, TimeSpan.FromSeconds(1), Ct));
    }

    // ---------- Webserver, Merkmale, Einstufung ----------

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Web_server_and_page_title_are_read_without_credentials(bool tls)
    {
        var requests = new List<string>();
        await using var server = TestHttpServer.ForRequests(r =>
        {
            lock (requests) requests.Add(r);
            return TestHttpServer.Response(200, "<html><title>ZZZQA Portal</title></html>", "Server: ZZZQA-httpd/1.0");
        }, tls);
        var discovery = new DiscoveryService(new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()), new SyncProgress<RunEvent>(_ => { }));

        Assert.Equal(("ZZZQA-httpd/1.0", "ZZZQA Portal"), await discovery.ProbeWebAsync("127.0.0.1", tls, Ct, server.Port));
        var request = Assert.Single(requests);
        Assert.StartsWith("GET / ", request, StringComparison.Ordinal);
        Assert.DoesNotContain("Authorization", request, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Web_probe_outside_the_scope_reads_nothing()
    {
        // Gegenprobe: Der Zielbereich gilt auch hier (Prüfung beim Verbindungsaufbau).
        var requests = 0;
        await using var server = TestHttpServer.ForRequests(_ => { Interlocked.Increment(ref requests); return TestHttpServer.Response(200, "<title>x</title>", "Server: x"); });
        var discovery = new DiscoveryService(new TransportSettings(ScopePolicy.Parse(["10.0.0.0/8"]), new MemoryAuditSink()), new SyncProgress<RunEvent>(_ => { }));
        Assert.Equal((null, null), await discovery.ProbeWebAsync("127.0.0.1", false, Ct, server.Port));
        Assert.Equal(0, Volatile.Read(ref requests));
    }

    [Theory]
    [InlineData("<html><head><title>ZZZQA Drucker &amp; Scanner</title></head>", "ZZZQA Drucker & Scanner")]
    [InlineData("<TITLE lang=\"de\">\n  Anmeldung\n</TITLE >", "Anmeldung")]
    [InlineData("<html><body>kein Titel</body></html>", null)]
    [InlineData("<title></title>", null)]
    [InlineData(null, null)]
    public void Page_title_is_read_from_the_start_page(string? html, string? expected) =>
        Assert.Equal(expected, DiscoveryService.PageTitle(html));

    [Fact]
    public void Long_page_titles_are_shortened()
    {
        var title = DiscoveryService.PageTitle($"<title>{new string('x', 500)}</title>");
        Assert.Equal(101, title!.Length);
        Assert.EndsWith("…", title, StringComparison.Ordinal);
    }

    [Fact]
    public void Facts_from_the_device_change_neither_kind_nor_connection_name()
    {
        static Target Windows()
        {
            var t = new Target { Address = "192.0.2.10" };
            t.OpenPorts.Add(135);
            t.OpenPorts.Add(445);
            return t;
        }
        var plain = Windows();
        var withFacts = Windows();
        DiscoveryService.AddFacts(withFacts, new NetBiosInfo("ZZZQA-DC01", "ZZZQA", DocMac),
            new TlsCertificateInfo("dc01.example.invalid", "ZZZQA CA", new DateTime(2027, 5, 1)), ("Microsoft-IIS/10.0", "ZZZQA Portal"));

        Assert.Equal("ZZZQA-DC01", withFacts.Fingerprint(TargetFacts.NetBiosName));
        Assert.Equal("dc01.example.invalid", withFacts.Fingerprint(TargetFacts.TlsSubject));
        Assert.Equal("2027-05-01", withFacts.Fingerprint(TargetFacts.TlsNotAfter));
        // Die Merkmale stammen vom Gerät: Sie dürfen nie bestimmen, wohin Zugangsdaten gehen.
        Assert.Equal(DiscoveryService.Classify(plain), DiscoveryService.Classify(withFacts));
        Assert.Null(withFacts.HostName);
        Assert.Equal("192.0.2.10", withFacts.ConnectName);
        Assert.Equal("ZZZQA-DC01 (NetBIOS)", TargetFacts.NameOf(withFacts)); // nur angezeigt, als ungeprüft gekennzeichnet
        // Auch die Auswahl der Abfragen bleibt gleich (davon hängt ab, wohin Zugangsdaten gehen).
        var profile = new CredentialProfile
        {
            Name = "ZZZQA Domäne", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\pruefer", Secret = CredentialProfile.ToSecure("x"),
        };
        Assert.Equal(Plan(plain, profile), Plan(withFacts, profile));
    }

    [Fact]
    public void Facts_lose_control_characters_and_empty_values()
    {
        var t = new Target { Address = "192.0.2.10" };
        DiscoveryService.AddFacts(t, null, null, ("nginx\r\nSet-Cookie: x", "   "));
        Assert.Equal("nginx Set-Cookie: x", t.Fingerprint(TargetFacts.HttpServer));
        Assert.Null(t.Fingerprint(TargetFacts.HttpTitle));
    }

    [Fact]
    public void Ping_text_and_summary()
    {
        var t = new Target { Address = "192.0.2.10" };
        Assert.Equal("", TargetFacts.PingText(t));
        Assert.Equal("", TargetFacts.Summary(t));
        t.Fingerprints[TargetFacts.PingMs] = "0";
        Assert.Equal("<1 ms", TargetFacts.PingText(t));
        t.Fingerprints[TargetFacts.PingMs] = "12";
        t.Fingerprints[TargetFacts.PingTtl] = "128";
        t.Fingerprints[TargetFacts.TlsSubject] = "ZZZQA";
        t.Fingerprints[TargetFacts.TlsIssuer] = "ZZZQA";
        Assert.Equal("12 ms", TargetFacts.PingText(t));
        Assert.Equal("TTL 128 · Zertifikat ZZZQA (selbst ausgestellt)", TargetFacts.Summary(t));
    }

    [Fact]
    public async Task Ping_reports_time_and_ttl()
    {
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var reply = await SafeProbe.PingAsync(transport, IPAddress.Loopback, TimeSpan.FromSeconds(2), Ct);
        Assert.NotNull(reply);
        Assert.InRange(reply.RoundtripMs, 0, 2000);
        Assert.InRange(reply.Ttl ?? 0, 1, 255);
        // Gegenprobe: außerhalb des Zielbereichs wird nicht gepingt
        var outside = new TransportSettings(ScopePolicy.Parse(["10.0.0.0/8"]), new MemoryAuditSink());
        await Assert.ThrowsAsync<ScopeViolationException>(() => SafeProbe.PingAsync(outside, IPAddress.Loopback, TimeSpan.FromSeconds(1), Ct));
    }

    // ---------- Dokument ----------

    private static Target Device(string address, string? mac, TargetKind kind = TargetKind.Windows, params int[] ports)
    {
        var t = new Target { Address = address, Kind = kind };
        if (mac is not null) t.Fingerprints[TargetFacts.Mac] = mac;
        foreach (var p in ports) t.OpenPorts.Add(p);
        return t;
    }

    [Fact]
    public void Document_lists_devices_with_mac_and_vendor_sorted_by_address()
    {
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [], DateTimeOffset.Now,
        [
            Device("192.0.2.20", null, TargetKind.Linux, 22),
            Device("192.0.2.3", DocMac, TargetKind.Windows, 135, 445),
        ]);
        var section = Assert.Single(doc.Sections, s => s.Title == DocumentBuilder.DevicesTitle);
        var table = section.Blocks.OfType<TableBlock>().First();
        Assert.Equal(["192.0.2.3", "", DocMac, "ICANN, IANA Department", "Windows", "135, 445"], table.Rows[0]);
        Assert.Equal("192.0.2.20", table.Rows[1][0]); // numerisch sortiert, nicht als Text
        Assert.Equal("", table.Rows[1][2]);
        // Vor dem Abfrageprotokoll
        Assert.Equal("Abfrageprotokoll", doc.Sections[^1].Title);
        Assert.Equal(DocumentBuilder.DevicesTitle, doc.Sections[^2].Title);
    }

    [Fact]
    public void Document_without_targets_has_no_device_chapter()
    {
        Assert.DoesNotContain(DocumentBuilder.Build("ZZZ QA Kunde", [], DateTimeOffset.Now).Sections, s => s.Title == DocumentBuilder.DevicesTitle);
        Assert.DoesNotContain(DocumentBuilder.Build("ZZZ QA Kunde", [], DateTimeOffset.Now, []).Sections, s => s.Title == DocumentBuilder.DevicesTitle);
    }

    [Fact]
    public void Device_strings_are_escaped_in_html()
    {
        var t = Device("192.0.2.3", DocMac);
        t.Fingerprints[TargetFacts.HttpTitle] = "<script>alert(1)</script>";
        var html = HtmlRenderer.Render(DocumentBuilder.Build("ZZZ QA Kunde", [], DateTimeOffset.Now, [t]));
        Assert.DoesNotContain("<script>alert", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
    }

    [Fact]
    public void Old_and_broken_targets_json_still_give_a_document()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-targets-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            Assert.Empty(RunStore.ReadTargets(dir)); // keine Datei
            // Laufordner von vor Phase 3: ohne MAC und weitere Merkmale
            File.WriteAllText(Path.Combine(dir, "targets.json"),
                """[{ "Address": "192.0.2.5", "Kind": "Linux", "OpenPorts": [22], "Fingerprints": { "ssh.banner": "SSH-2.0-OpenSSH_9.6" } }]""");
            var old = Assert.Single(RunStore.ReadTargets(dir));
            Assert.Equal(TargetKind.Linux, old.Kind);
            Assert.Null(TargetFacts.MacOf(old));
            Assert.NotNull(DocumentBuilder.DevicesSection([old]));
            File.WriteAllText(Path.Combine(dir, "targets.json"), "{ kaputt");
            Assert.Empty(RunStore.ReadTargets(dir));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static string[] Plan(Target t, CredentialProfile profile) =>
        [.. ItDoku.Collectors.Engine.CollectorCatalog.Plan([t], [profile]).Select(j => $"{j.Collector.Name}:{string.Join(",", j.Credentials.Select(c => c?.Name))}")];

    // ---------- Robustheit und Verdrahtung ----------

    [Fact]
    public void Clean_removes_lone_surrogates_and_line_separators_but_keeps_pairs()
    {
        Assert.Equal("a b c", TargetFacts.Clean("a\u2028b\u2029c"));
        Assert.Equal("a b", TargetFacts.Clean("a\uD800b"));
        Assert.Equal("x y", TargetFacts.Clean("x\uFFFFy"));
        Assert.Equal("ok \U0001F600", TargetFacts.Clean("ok \U0001F600")); // Gegenprobe: gültiges Paar bleibt
        var cut = TargetFacts.Clean("ab\U0001F600", 3)!; // Kürzen mitten im Paar
        Assert.False(cut.Any(char.IsSurrogate), cut);
    }

    [Fact]
    public async Task Word_document_survives_odd_characters_from_devices()
    {
        var t = Device("192.0.2.3", DocMac);
        DiscoveryService.AddFacts(t, new NetBiosInfo("ZZZQA", null, null), new TlsCertificateInfo("a\uD800b", "c\uFFFFd", new DateTime(2027, 1, 1)),
            ("srv\u0001", "<title>&#xFFFF;\u2028x"));
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-docx-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var file = Path.Combine(dir, "zzzqa.docx");
            WordRenderer.Render(DocumentBuilder.Build("ZZZ QA Kunde", [], DateTimeOffset.Now, [t]), file);
            Assert.True(new FileInfo(file).Length > 0);
            using var docx = DocumentFormat.OpenXml.Packaging.WordprocessingDocument.Open(file, false); // lesbar = gültiges XML
            Assert.Contains("ZZZQA", docx.MainDocumentPart!.Document!.InnerText, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
        await Task.CompletedTask;
    }

    [Fact]
    public void Report_writer_takes_the_devices_from_targets_json()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-run-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var html = WebUtility.HtmlDecode(File.ReadAllText(ReportWriter.WriteAll(dir, "ZZZ QA Kunde", DateTimeOffset.Now).Html));
            Assert.DoesNotContain(DocumentBuilder.DevicesTitle, html, StringComparison.Ordinal); // Gegenprobe: ohne targets.json kein Kapitel
            File.WriteAllText(Path.Combine(dir, "targets.json"), System.Text.Json.JsonSerializer.Serialize(new[] { Device("192.0.2.3", DocMac) }, RunStore.Json));
            html = WebUtility.HtmlDecode(File.ReadAllText(ReportWriter.WriteAll(dir, "ZZZ QA Kunde", DateTimeOffset.Now).Html));
            Assert.Contains(DocumentBuilder.DevicesTitle, html, StringComparison.Ordinal);
            Assert.Contains(DocMac, html, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Web_probe_keeps_the_server_of_a_redirect_without_following_it()
    {
        var requests = new List<string>();
        await using var server = TestHttpServer.ForRequests(r =>
        {
            lock (requests) requests.Add(r);
            return TestHttpServer.Response(302, "<title>Weiter</title>", "Server: ZZZQA-httpd", "Location: http://192.0.2.99/login");
        });
        var discovery = new DiscoveryService(new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()), new SyncProgress<RunEvent>(_ => { }));
        Assert.Equal(("ZZZQA-httpd", null), await discovery.ProbeWebAsync("127.0.0.1", false, Ct, server.Port));
        Assert.Single(requests); // keine Weiterleitung verfolgt
    }

    /// <summary>Antwortet einmal auf eine NetBIOS-Anfrage an localhost (mit der ID der Anfrage).</summary>
    private static async Task<(int Port, Task Done)> NetBiosResponder(Func<ushort, byte[]?> answer)
    {
        var udp = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var done = Task.Run(async () =>
        {
            using (udp)
            {
                var request = await udp.ReceiveAsync(Ct);
                var reply = answer(BinaryPrimitives.ReadUInt16BigEndian(request.Buffer));
                if (reply is not null) await udp.SendAsync(reply, request.RemoteEndPoint, Ct);
            }
        });
        await Task.Yield();
        return (port, done);
    }

    private static TransportSettings Local => new(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());

    [Fact]
    public async Task NetBios_query_end_to_end()
    {
        var (port, done) = await NetBiosResponder(id => Response(id, [("ZZZQA-SRV01", 0x00, false), ("ZZZQA", 0x00, true)], DocMacBytes));
        Assert.Equal(new NetBiosInfo("ZZZQA-SRV01", "ZZZQA", DocMac), await SafeNetBios.QueryAsync(Local, IPAddress.Loopback, TimeSpan.FromSeconds(3), Ct, port));
        await done;
    }

    [Fact]
    public async Task NetBios_query_ignores_foreign_ids_silence_and_oversized_answers()
    {
        var (port, done) = await NetBiosResponder(id => Response((ushort)(id + 1), [("ZZZQA-SRV01", 0x00, false)], DocMacBytes));
        Assert.Null(await SafeNetBios.QueryAsync(Local, IPAddress.Loopback, TimeSpan.FromSeconds(2), Ct, port));
        await done;
        (port, done) = await NetBiosResponder(_ => null);
        Assert.Null(await SafeNetBios.QueryAsync(Local, IPAddress.Loopback, TimeSpan.FromMilliseconds(500), Ct, port));
        await done;
        (port, done) = await NetBiosResponder(id => [.. Response(id, [("ZZZQA-SRV01", 0x00, false)], DocMacBytes), .. new byte[SafeNetBios.MaxResponseBytes]]);
        Assert.Null(await SafeNetBios.QueryAsync(Local, IPAddress.Loopback, TimeSpan.FromSeconds(2), Ct, port));
        await done;
    }

    [Fact]
    public async Task NetBios_in_scope_without_listener_gives_nothing()
    {
        // Positivkontrolle zum Zielbereich-Test: im Bereich keine Ausnahme, nur keine Antwort.
        Assert.Null(await SafeNetBios.QueryAsync(Local, IPAddress.Loopback, TimeSpan.FromMilliseconds(500), Ct, port: 9));
    }

    [Fact]
    public async Task Probe_host_sets_ping_facts_and_leaves_names_alone()
    {
        var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var open = ((IPEndPoint)listener.LocalEndpoint).Port;
            var audit = new MemoryAuditSink();
            var discovery = new DiscoveryService(new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), audit), new SyncProgress<RunEvent>(_ => { }));
            var own = new Dictionary<IPAddress, string> { [IPAddress.Loopback] = DocMac };
            var withNetBios = new DiscoveryOptions { TcpPorts = [open], UsePing = true, ReverseDns = false };
            var t = await discovery.ProbeHostAsync(IPAddress.Loopback, withNetBios, false, own, Ct);
            Assert.NotNull(t);
            Assert.NotNull(t.Fingerprint(TargetFacts.PingMs));
            Assert.NotNull(t.Fingerprint(TargetFacts.PingTtl));
            Assert.Equal(DocMac, t.Fingerprint(TargetFacts.Mac));
            Assert.Equal("eigener Rechner", t.Fingerprint(TargetFacts.MacSource));
            Assert.Null(t.HostName);
            Assert.Contains("NetBIOS", Assert.Single(audit.Entries, e => e.Target == "127.0.0.1" && e.Transport == "Discovery").Operation, StringComparison.Ordinal);

            // Gegenprobe: ohne Ping keine Pingzeit, ohne NetBIOS-Abfrage nennt das Audit sie nicht
            var noPing = new DiscoveryOptions { TcpPorts = [open], UsePing = false, ReverseDns = false, NetBios = false };
            var t2 = await discovery.ProbeHostAsync(IPAddress.Loopback, noPing, false, new Dictionary<IPAddress, string>(), Ct);
            Assert.NotNull(t2);
            Assert.Null(t2.Fingerprint(TargetFacts.PingMs));
            Assert.Null(t2.Fingerprint(TargetFacts.Mac)); // Loopback steht in keiner Nachbartabelle
            Assert.DoesNotContain("NetBIOS", audit.Entries.Where(e => e.Transport == "Discovery").Last().Operation, StringComparison.Ordinal);
        }
        finally
        {
            listener.Stop();
        }
    }
}
