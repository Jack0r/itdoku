using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;
using ItDoku.Transports.Vim;

namespace ItDoku.Tests;

/// <summary>
/// TLS-Zertifikate nach dem ersten Kontakt (TOFU): Ein abweichendes Zertifikat bricht im Handshake ab, also bevor eine
/// Anfrage mit Zugangsdaten das Gerät erreicht. Gegen einen echten TLS-Server auf 127.0.0.1, der sein Zertifikat wechseln
/// kann; jede Ablehnung hat ihre Positivkontrolle (dasselbe Zertifikat bzw. derselbe Schlüssel geht durch).
/// </summary>
public sealed class TlsCertificateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-tls-" + Guid.NewGuid().ToString("N"));
    private string StorePath => Path.Combine(_dir, TlsCertificateStore.FileName);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static TransportSettings Settings(TlsCertificateStore store, MemoryAuditSink? audit = null) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit ?? new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10), TlsCertificates = store };

    private static CredentialProfile Basic() => new()
    {
        Name = "ZZZ QA BMC", Kind = CredentialKind.UserPassword, UserName = "zzzqa-user",
        Secret = CredentialProfile.ToSecure("zzzqa-pass-0123"), Purpose = CredentialPurpose.Bmc,
    };

    private static async Task<int> GetStatus(TransportSettings settings, TestHttpServer server)
    {
        using var http = new SafeHttp(settings, HttpWritePolicy.ReadOnly, Basic(), "127.0.0.1", deviceAccounts: true);
        using var response = await http.GetAsync(new Uri(server.BaseUri, "redfish/v1/"), TestContext.Current.CancellationToken);
        return (int)response.StatusCode;
    }

    private static string Key(TestHttpServer server) => TlsCertificateStore.Key("127.0.0.1", server.Port);

    [Fact]
    public async Task Same_certificate_is_stored_on_first_contact_and_accepted_again()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        var settings = Settings(new TlsCertificateStore(StorePath), audit);

        Assert.Equal(200, await GetStatus(settings, server));
        Assert.Equal(200, await GetStatus(settings, server));

        Assert.Equal(2, server.Requests.Count);
        var entry = Assert.Single(TofuStore.ReadEntries(StorePath));
        Assert.Equal(Key(server), entry.Key);
        Assert.Equal(TlsCertificateStore.Fingerprint(server.Certificate), entry.Value);
        Assert.Contains(audit.Entries, e => e.Target == Key(server) && e.Operation == "Zertifikat beim ersten Kontakt gespeichert");
    }

    [Fact]
    public async Task Changed_certificate_aborts_before_any_request_reaches_the_device()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        var settings = Settings(new TlsCertificateStore(StorePath), audit);
        Assert.Equal(200, await GetStatus(settings, server));
        var before = TlsCertificateStore.Fingerprint(server.Certificate);
        var requests = server.Requests.Count;

        server.ReplaceCertificate(sameKey: false);
        var after = TlsCertificateStore.Fingerprint(server.Certificate);
        var ex = await Assert.ThrowsAsync<IdentityChangedException>(() => GetStatus(settings, server));

        // Kein einziges HTTP-Byte, also auch kein Authorization-Header, kam beim Server an.
        Assert.Equal(requests, server.Requests.Count);
        Assert.Contains(before, ex.Message);
        Assert.Contains(after, ex.Message);
        Assert.Contains(Key(server), ex.Message);
        // Der gespeicherte Eintrag bleibt der alte: Eine Abweichung überschreibt nichts.
        Assert.Equal(before, Assert.Single(TofuStore.ReadEntries(StorePath)).Value);
        Assert.Contains(audit.Entries, e => e.Target == Key(server) && e.Outcome == "abgebrochen");
    }

    [Fact]
    public async Task Stored_certificate_is_checked_in_a_later_run()
    {
        await using var server = new TestHttpServer(tls: true);
        Assert.Equal(200, await GetStatus(Settings(new TlsCertificateStore(StorePath)), server));

        // Positivkontrolle: neuer Lauf, gleiches Zertifikat.
        var second = new TlsCertificateStore(StorePath);
        Assert.True(second.KnownBeforeRun(Key(server)));
        Assert.Equal(200, await GetStatus(Settings(second), server));

        server.ReplaceCertificate(sameKey: false);
        await Assert.ThrowsAsync<IdentityChangedException>(() => GetStatus(Settings(new TlsCertificateStore(StorePath)), server));
    }

    [Fact]
    public async Task Reissued_certificate_with_the_same_key_is_accepted()
    {
        await using var server = new TestHttpServer(tls: true);
        var settings = Settings(new TlsCertificateStore(StorePath));
        Assert.Equal(200, await GetStatus(settings, server));
        var thumbprint = server.Certificate.Thumbprint;

        server.ReplaceCertificate(sameKey: true);

        Assert.NotEqual(thumbprint, server.Certificate.Thumbprint);
        Assert.Equal(200, await GetStatus(new TransportSettings(settings.Scope, settings.Audit) { TlsCertificates = new TlsCertificateStore(StorePath) }, server));
    }

    [Fact]
    public async Task Settings_with_another_timeout_keep_the_store()
    {
        await using var server = new TestHttpServer(tls: true);
        var settings = Settings(new TlsCertificateStore(StorePath));
        Assert.Equal(200, await GetStatus(settings, server));
        server.ReplaceCertificate(sameKey: false);

        // Ginge der Speicher beim Kopieren verloren, hätte die Kopie einen leeren und nähme das neue Zertifikat an.
        await Assert.ThrowsAsync<IdentityChangedException>(() => GetStatus(settings.WithTimeout(TimeSpan.FromSeconds(5)), server));
        Assert.Same(settings.TlsCertificates, settings.WithTimeout(TimeSpan.FromSeconds(5)).TlsCertificates);
    }

    [Fact]
    public async Task Discovery_neither_checks_nor_stores()
    {
        await using var server = new TestHttpServer(tls: true);
        var settings = Settings(new TlsCertificateStore(StorePath));

        using (var probe = new SafeHttp(settings.ForDiscovery(TimeSpan.FromSeconds(5))))
            Assert.Equal(200, (await probe.ProbeAsync(new Uri(server.BaseUri, "redfish/v1/"), TestContext.Current.CancellationToken)).Status);
        Assert.False(File.Exists(StorePath));

        Assert.Equal(200, await GetStatus(settings, server));
        server.ReplaceCertificate(sameKey: false);
        using (var probe = new SafeHttp(settings.ForDiscovery(TimeSpan.FromSeconds(5))))
            Assert.Equal(200, (await probe.ProbeAsync(new Uri(server.BaseUri, "redfish/v1/"), TestContext.Current.CancellationToken)).Status);
        // Gegenprobe: Der Collector mit Zugangsdaten bricht ab.
        await Assert.ThrowsAsync<IdentityChangedException>(() => GetStatus(settings, server));
    }

    [Fact]
    public async Task Each_port_has_its_own_entry()
    {
        await using var first = new TestHttpServer(tls: true);
        await using var second = new TestHttpServer(tls: true);
        var settings = Settings(new TlsCertificateStore(StorePath));

        Assert.Equal(200, await GetStatus(settings, first));
        Assert.Equal(200, await GetStatus(settings, second));

        Assert.Equal([Key(first), Key(second)], TofuStore.ReadEntries(StorePath).Select(e => e.Key).Order(StringComparer.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Forgotten_certificate_counts_as_first_contact_again()
    {
        await using var server = new TestHttpServer(tls: true);
        Assert.Equal(200, await GetStatus(Settings(new TlsCertificateStore(StorePath)), server));
        server.ReplaceCertificate(sameKey: false);
        await Assert.ThrowsAsync<IdentityChangedException>(() => GetStatus(Settings(new TlsCertificateStore(StorePath)), server));

        Assert.Equal(0, TofuStore.Forget(StorePath, ["127.0.0.1:1"]));
        Assert.Equal(1, TofuStore.Forget(StorePath, [Key(server)]));

        Assert.Equal(200, await GetStatus(Settings(new TlsCertificateStore(StorePath)), server));
        Assert.Equal(TlsCertificateStore.Fingerprint(server.Certificate), Assert.Single(TofuStore.ReadEntries(StorePath)).Value);
    }

    [Fact]
    public async Task Vsphere_connection_is_checked_too()
    {
        await using var server = TestHttpServer.ForRequests(_ => TestHttpServer.Response(500, "<x/>"), tls: true);
        var settings = Settings(new TlsCertificateStore(StorePath));
        using (var vim = new SafeVim(settings, "127.0.0.1", port: server.Port))
            await Assert.ThrowsAnyAsync<Exception>(() => vim.ConnectAsync(TestContext.Current.CancellationToken));
        Assert.Single(TofuStore.ReadEntries(StorePath));
        var requests = server.Requests.Count;

        server.ReplaceCertificate(sameKey: false);
        using (var vim = new SafeVim(settings, "127.0.0.1", port: server.Port))
            await Assert.ThrowsAsync<IdentityChangedException>(() => vim.ConnectAsync(TestContext.Current.CancellationToken));
        Assert.Equal(requests, server.Requests.Count);
    }

    [Fact]
    public async Task Firewall_api_does_not_send_its_key_to_a_changed_certificate()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(200, """{"results":[]}"""), tls: true);
        var settings = Settings(new TlsCertificateStore(StorePath));
        using (var api = new SafeFirewallApi(settings, FirewallApiKind.FortiGate, FirewallApiTests.Key(), "127.0.0.1", server.Port))
            await api.FortiGetAsync("cmdb/firewall/policy", "root", TestContext.Current.CancellationToken);
        var requests = server.Requests.Count;
        Assert.True(requests > 0);

        server.ReplaceCertificate(sameKey: false);
        using (var api = new SafeFirewallApi(settings, FirewallApiKind.FortiGate, FirewallApiTests.Key(), "127.0.0.1", server.Port))
            await Assert.ThrowsAsync<IdentityChangedException>(() => api.FortiGetAsync("cmdb/firewall/policy", "root", TestContext.Current.CancellationToken));
        Assert.Equal(requests, server.Requests.Count);
    }

    [Theory]
    [InlineData("10.0.0.1", 443, "10.0.0.1:443")]
    [InlineData("FW.Example.Invalid", 4444, "fw.example.invalid:4444")]
    [InlineData("[FE80::1]", 8443, "[fe80::1]:8443")]
    [InlineData("fe80::1", 8443, "[fe80::1]:8443")]
    public void Key_is_normalised(string host, int port, string expected) =>
        Assert.Equal(expected, TlsCertificateStore.Key(host, port));
    [Fact]
    public async Task Discovery_settings_never_carry_credentials()
    {
        await using var server = new TestHttpServer(tls: true);
        var discovery = Settings(new TlsCertificateStore(StorePath)).ForDiscovery(TimeSpan.FromSeconds(5));

        Assert.Throws<ReadOnlyViolationException>(() => new SafeHttp(discovery, HttpWritePolicy.ReadOnly, Basic(), "127.0.0.1"));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeVim(discovery, "127.0.0.1", Basic(), port: server.Port));
        // Zugangsdaten, die erst nach dem Aufbau dazukommen (Firewall-Schlüssel als Header), hält der Wächter auf.
        using (var api = new SafeFirewallApi(discovery, FirewallApiKind.FortiGate, FirewallApiTests.Key(), "127.0.0.1", server.Port))
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => api.FortiGetAsync("cmdb/firewall/policy", "root", TestContext.Current.CancellationToken));
        using (var http = new SafeHttp(discovery))
        {
            http.SetBearer("zzzqa-token");
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.GetAsync(new Uri(server.BaseUri, "x"), TestContext.Current.CancellationToken));
        }
        Assert.Empty(server.Requests);

        // Positivkontrolle: dieselben Zugriffe mit geprüften Zertifikaten gehen hinaus.
        var checkedSettings = Settings(new TlsCertificateStore(StorePath));
        using (var api = new SafeFirewallApi(checkedSettings, FirewallApiKind.FortiGate, FirewallApiTests.Key(), "127.0.0.1", server.Port))
            await api.FortiGetAsync("cmdb/firewall/policy", "root", TestContext.Current.CancellationToken);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task Discovery_may_read_the_vsphere_service_description_only()
    {
        await using var server = TestHttpServer.ForRequests(_ => TestHttpServer.Response(500, "<x/>"), tls: true);
        using var vim = new SafeVim(Settings(new TlsCertificateStore(StorePath)).ForDiscovery(TimeSpan.FromSeconds(5)), "127.0.0.1", port: server.Port);
        // RetrieveServiceContent geht hinaus (die Antwort 500 ist hier gleich).
        await Assert.ThrowsAnyAsync<Exception>(() => vim.ConnectAsync(TestContext.Current.CancellationToken));
        Assert.Contains("RetrieveServiceContent", Assert.Single(server.Requests), StringComparison.Ordinal);
    }

    [Fact]
    public void Discovery_settings_keep_everything_but_the_certificate_check()
    {
        var store = new TlsCertificateStore(StorePath);
        var settings = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { AllowSnmpVendorWalk = true, TlsCertificates = store };
        var discovery = settings.ForDiscovery(TimeSpan.FromSeconds(3));
        Assert.Same(settings.Scope, discovery.Scope);
        Assert.Same(settings.Audit, discovery.Audit);
        Assert.Same(settings.SshHostKeys, discovery.SshHostKeys);
        Assert.True(discovery.AllowSnmpVendorWalk);
        Assert.Equal(TimeSpan.FromSeconds(3), discovery.Timeout);
        Assert.False(discovery.TlsCertificates.Enforced);
        Assert.True(settings.TlsCertificates.Enforced);
    }

    [Fact]
    public void Discovery_settings_are_used_by_the_discovery_only()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        var users = Directory.EnumerateFiles(Path.Combine(dir.FullName, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Where(f => File.ReadAllText(f).Contains("ForDiscovery(", StringComparison.Ordinal))
            .Select(Path.GetFileName)
            .Order(StringComparer.Ordinal);
        // Gegenprobe gegen einen leeren Fund: Die Suche selbst muss die beiden erwarteten Dateien finden.
        Assert.Equal(["DiscoveryService.cs", "TransportSettings.cs"], users);
    }

    [Fact]
    public void Valid_chain_replaces_the_entry_and_is_audited()
    {
        using var first = SelfSigned();
        using var second = SelfSigned();
        var audit = new MemoryAuditSink();
        var store = new TlsCertificateStore(StorePath);
        Assert.True(store.Check("192.0.2.1:443", "192.0.2.1:443", first, chainValid: false, audit));

        // Gegenprobe: ohne gültige Kette wird nicht ersetzt.
        Assert.False(store.Check("192.0.2.1:443", "192.0.2.1:443", second, chainValid: false, audit));
        Assert.Equal(TlsCertificateStore.Fingerprint(first), Assert.Single(TofuStore.ReadEntries(StorePath)).Value);

        Assert.True(store.Check("192.0.2.1:443", "192.0.2.1:443", second, chainValid: true, audit));
        Assert.Equal(TlsCertificateStore.Fingerprint(second), Assert.Single(TofuStore.ReadEntries(StorePath)).Value);
        var replaced = Assert.Single(audit.Entries, e => e.Operation == "Zertifikat mit gültiger Kette ersetzt gespeichertes");
        Assert.Contains(TlsCertificateStore.Fingerprint(first), replaced.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Other_errors_after_a_mismatch_stay_what_they_are()
    {
        var server = new TestHttpServer(tls: true);
        var settings = Settings(new TlsCertificateStore(StorePath));
        Assert.Equal(200, await GetStatus(settings, server));
        server.ReplaceCertificate(sameKey: false);
        await Assert.ThrowsAsync<IdentityChangedException>(() => GetStatus(settings, server));

        await server.DisposeAsync();
        // Abgewiesene Verbindung ohne Handshake: keine Meldung über ein geändertes Zertifikat.
        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => GetStatus(settings, server));
        Assert.IsNotType<IdentityChangedException>(ex);
    }

    [Fact]
    public async Task Known_certificate_does_not_rewrite_the_file()
    {
        await using var server = new TestHttpServer(tls: true);
        Assert.Equal(200, await GetStatus(Settings(new TlsCertificateStore(StorePath)), server));
        var later = Settings(new TlsCertificateStore(StorePath));
        File.Delete(StorePath);

        Assert.Equal(200, await GetStatus(later, server));
        Assert.False(File.Exists(StorePath));

        // Gegenprobe: ein neues Ziel schreibt.
        await using var other = new TestHttpServer(tls: true);
        Assert.Equal(200, await GetStatus(later, other));
        Assert.Single(TofuStore.ReadEntries(StorePath));
    }

    [Fact]
    public async Task Two_runs_keep_each_others_entries_and_a_forgotten_one_stays_forgotten()
    {
        await using var a = new TestHttpServer(tls: true);
        await using var b = new TestHttpServer(tls: true);
        await using var c = new TestHttpServer(tls: true);
        Assert.Equal(200, await GetStatus(Settings(new TlsCertificateStore(StorePath)), a));

        var run1 = Settings(new TlsCertificateStore(StorePath));
        var run2 = Settings(new TlsCertificateStore(StorePath));
        Assert.Equal(200, await GetStatus(run1, b));
        Assert.Equal(200, await GetStatus(run2, c));
        // Beide Seiten sortiert: Die Schlüssel enthalten zufällige Ports, die Reihenfolge der Server sagt nichts.
        Assert.Equal(new[] { Key(a), Key(b), Key(c) }.Order(StringComparer.Ordinal), TofuStore.ReadEntries(StorePath).Select(e => e.Key).Order(StringComparer.Ordinal));

        // Während eines Laufs vergessen: Der Lauf kannte a nur aus der Datei und schreibt es nicht zurück.
        TofuStore.Forget(StorePath, [Key(a)]);
        await using var d = new TestHttpServer(tls: true);
        Assert.Equal(200, await GetStatus(run1, d));
        Assert.DoesNotContain(TofuStore.ReadEntries(StorePath), e => e.Key == Key(a));
        Assert.Contains(TofuStore.ReadEntries(StorePath), e => e.Key == Key(d));
    }

    [Theory]
    [InlineData("{")]
    [InlineData("null")]
    public void Damaged_file_stops_with_a_message(string content)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(StorePath, content);
        var ex = Assert.Throws<InvalidDataException>(() => new TlsCertificateStore(StorePath));
        Assert.Contains(TlsCertificateStore.FileName, ex.Message, StringComparison.Ordinal);
        // Gegenprobe: eine gültige Datei lädt.
        File.WriteAllText(StorePath, """{"192.0.2.1:443":"SPKI SHA256:aaa"}""");
        Assert.True(new TlsCertificateStore(StorePath).KnownBeforeRun("192.0.2.1:443"));
    }

    private static System.Security.Cryptography.X509Certificates.X509Certificate2 SelfSigned()
    {
        using var key = System.Security.Cryptography.RSA.Create(2048);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=zzzqa", key,
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1));
    }
    private sealed class Answer : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK));
        }
    }

    private static HttpRequestMessage Soap(string method, string? cookie = null)
    {
        var body = $"""<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25"><soapenv:Body><vim25:{method}><vim25:_this type="SessionManager">SessionManager</vim25:_this></vim25:{method}></soapenv:Body></soapenv:Envelope>""";
        var request = new HttpRequestMessage(HttpMethod.Post, "https://192.0.2.5/sdk") { Content = new StringContent(body) };
        if (cookie is not null) request.Headers.TryAddWithoutValidation("Cookie", cookie);
        return request;
    }

    [Fact]
    public async Task Vsphere_guard_without_checked_certificate_allows_the_service_description_only()
    {
        var inner = new Answer();
        using var unchecked_ = new HttpMessageInvoker(new VimGuardHandler(new MemoryAuditSink(), certificatesChecked: false) { InnerHandler = inner });
        var ct = TestContext.Current.CancellationToken;

        (await unchecked_.SendAsync(Soap("RetrieveServiceContent"), ct)).Dispose();
        Assert.Equal(1, inner.Calls);
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => unchecked_.SendAsync(Soap("Logout"), ct));
        await Assert.ThrowsAsync<ReadOnlyViolationException>(() => unchecked_.SendAsync(Soap("RetrieveServiceContent", "vmware_soap_session=zzzqa"), ct));
        Assert.Equal(1, inner.Calls);

        // Positivkontrolle: mit geprüftem Zertifikat geht Logout durch.
        var checkedInner = new Answer();
        using var checked_ = new HttpMessageInvoker(new VimGuardHandler(new MemoryAuditSink()) { InnerHandler = checkedInner });
        (await checked_.SendAsync(Soap("Logout"), ct)).Dispose();
        Assert.Equal(1, checkedInner.Calls);
    }
}
