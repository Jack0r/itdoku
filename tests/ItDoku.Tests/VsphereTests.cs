using System.Net;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Vim;

namespace ItDoku.Tests;

/// <summary>
/// vSphere gegen einen HTTPS-Testserver mit Antworten, die einmal vom Simulator vcsim (govmomi, Apache 2.0) aufgenommen
/// wurden (Fixtures/Vsphere/vcenter und /esxi). Das sind erfundene Umgebungen (DC0, DC0_C0_H0 …), keine Kundendaten.
/// vcsim meldet API 6.5: Neuere Eigenschaften (z. B. die Seriennummer in hardware.systemInfo) fehlen darin.
/// </summary>
public sealed class VsphereTests : IDisposable
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    internal static CredentialProfile Profile(string user = "zzzqa@vsphere.local", CredentialPurpose purpose = CredentialPurpose.All) =>
        new() { Name = "ZZZ QA vSphere", Kind = CredentialKind.UserPassword, UserName = user, Secret = CredentialProfile.ToSecure("zzzqa-pw"), Purpose = purpose };

    internal static (CollectContext Ctx, CollectorOutput Output, RunShared Shared) Context(CredentialProfile profile, string collector = "vcenter", RunShared? shared = null)
    {
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(20) };
        var output = new CollectorOutput { Collector = collector, Target = "127.0.0.1", Category = CollectorCategory.Virtualization };
        shared ??= new RunShared();
        return (new CollectContext(new Target { Address = "127.0.0.1" }, profile, transport, output, _ => { }, Ct, shared: shared), output, shared);
    }

    internal static async Task<(JsonObject Data, CollectorOutput Output, VimReplay Replay, RunShared Shared)> Read(string mode, Action<VimReplay>? setup = null,
        CredentialProfile? profile = null)
    {
        var replay = new VimReplay(mode);
        setup?.Invoke(replay);
        await using var server = TestHttpServer.ForRequests(replay.Respond, tls: true);
        profile ??= Profile(mode == "esxi" ? "root" : "zzzqa@vsphere.local");
        var (ctx, output, shared) = Context(profile, mode);
        var data = await VsphereReader.ReadAsync(ctx, profile, mode == "esxi" ? "HostAgent" : "VirtualCenter", deviceAccounts: mode == "esxi", Ct, server.Port);
        Assert.Same(data, output.Data["vsphere"]);
        return (data, output, replay, shared);
    }

    /// <summary>Wie <see cref="Read"/>, aber für Fälle, die mit einer Ausnahme enden.</summary>
    private static async Task<(Exception Error, VimReplay Replay, CredentialProfile Profile)> ReadFailing(string mode, Action<VimReplay> setup,
        string? expectedApiType = null)
    {
        var replay = new VimReplay(mode);
        setup(replay);
        await using var server = TestHttpServer.ForRequests(replay.Respond, tls: true);
        var profile = Profile(mode == "esxi" ? "root" : "zzzqa@vsphere.local");
        var (ctx, _, _) = Context(profile, mode);
        var error = await Record.ExceptionAsync(() => VsphereReader.ReadAsync(ctx, profile,
            expectedApiType ?? (mode == "esxi" ? "HostAgent" : "VirtualCenter"), deviceAccounts: mode == "esxi", Ct, server.Port));
        Assert.NotNull(error);
        return (error, replay, profile);
    }

    private static JsonObject Find(JsonNode? list, string name) =>
        list!.AsArray().OfType<JsonObject>().Single(o => (string?)o["name"] == name);

    // ---------- Lesen der Aufnahmen ----------

    [Fact]
    public async Task Reads_vcenter_inventory_over_several_pages_and_logs_out()
    {
        var (data, output, replay, shared) = await Read("vcenter");

        Assert.Empty(output.Errors);
        Assert.Equal("VirtualCenter", (string?)data["about"]!["apiType"]);
        Assert.Equal("DC0", (string?)data["datacenters"]![0]!["name"]);

        var cluster = Find(data["clusters"], "DC0_C0");
        Assert.Equal(3, cluster["hosts"]!.AsArray().Count);
        // Aus der zweiten Abfrage (Cluster-Details); HA/DRS liefert vcsim nicht.
        Assert.Equal(3, (long?)cluster["numHosts"]);

        // Drei Hosts im Cluster und ein freistehender; der Host kennt seinen Cluster.
        Assert.Equal(4, data["hosts"]!.AsArray().Count);
        Assert.Equal("DC0_C0", (string?)Find(data["hosts"], "DC0_C0_H0")["cluster"]);
        Assert.Null((string?)Find(data["hosts"], "DC0_H0")["cluster"]);

        // Die Folgeseite (Datastore, verteilte Portgruppen, Hosts) wurde gelesen und ergänzt die erste.
        Assert.Contains(replay.Calls, c => c.StartsWith("ContinueRetrievePropertiesEx-", StringComparison.Ordinal));
        Assert.Equal(6, data["vms"]!.AsArray().Count);
        Assert.Equal("LocalDS_0", (string?)data["datastores"]![0]!["name"]);
        Assert.Equal("verteilt", (string?)Find(data["networks"], "DC0_DVPG0")["type"]);
        Assert.Equal("Standard", (string?)Find(data["networks"], "VM Network")["type"]);

        // Die VM mit Notiz und zwei Snapshots (beim Aufnehmen im Simulator angelegt).
        var vm = Find(data["vms"], "DC0_H0_VM0");
        Assert.Equal("ZZZ QA Notiz: Testserver", (string?)vm["annotation"]);
        Assert.Equal("DC0_H0", (string?)vm["host"]);
        Assert.Equal(["ZZZ QA vor Update", "ZZZ QA nach Update"], vm["snapshots"]!.AsArray().Select(s => (string?)s!["name"]));
        // Gegenprobe: Eine andere VM hat keine Snapshots.
        Assert.Empty(Find(data["vms"], "DC0_H0_VM1")["snapshots"]!.AsArray());

        // Lizenzschlüssel nur maskiert.
        var license = data["licenses"]!.AsArray().OfType<JsonObject>().First(l => l["keyEnd"] is not null && (string?)l["keyEnd"] != "…");
        Assert.Equal("…00000", (string?)license["keyEnd"]);
        Assert.DoesNotContain("00000-00000", data.ToJsonString(), StringComparison.Ordinal);

        // Die verwalteten Hosts stehen für die ESXi-Aufträge bereit.
        Assert.Equal("127.0.0.1", shared.Published(VsphereReader.ManagedHostsKey)["DC0_C0_H0"]);
        Assert.Equal("Logout", replay.Calls.Last());
    }

    [Fact]
    public async Task Reads_standalone_esxi_and_publishes_no_managed_hosts()
    {
        var (data, output, replay, shared) = await Read("esxi");

        Assert.Empty(output.Errors);
        Assert.Equal("HostAgent", (string?)data["about"]!["apiType"]);
        var host = Assert.Single(data["hosts"]!.AsArray());
        Assert.Equal("localhost.localdomain", (string?)host!["name"]);
        Assert.Equal(["ha-host_VM0", "ha-host_VM1"], data["vms"]!.AsArray().Select(v => (string?)v!["name"]).Order());
        Assert.Empty(data["clusters"]!.AsArray());
        // Ein direkt gelesener ESXi verwaltet keine anderen Hosts: Er darf keinen anderen ESXi-Auftrag auslassen lassen.
        Assert.Empty(shared.Published(VsphereReader.ManagedHostsKey));
        Assert.Equal("Logout", replay.Calls.Last());
    }

    [Fact]
    public async Task Password_is_sent_only_in_the_login_request()
    {
        var (_, _, replay, _) = await Read("vcenter");

        var withPassword = replay.Bodies.Where(b => b.Contains("zzzqa-pw", StringComparison.Ordinal)).ToList();
        // Gegenprobe: Es gibt genau eine Anfrage mit Kennwort, und das ist die Anmeldung.
        var login = Assert.Single(withPassword);
        Assert.Equal("Login", VimReplay.Key(login));
        Assert.True(replay.Bodies.Count > 5);
    }

    [Fact]
    public async Task Long_notes_are_cut()
    {
        var file = Path.Combine(VimReplay.FixtureRoot, "vcenter", "RetrievePropertiesEx-Datacenter.http");
        var lines = File.ReadAllText(file).Split('\n', 3);
        var longNote = "ZZZ QA " + new string('x', VsphereReader.MaxTextLength + 500);
        var body = lines[2].Replace("ZZZ QA Notiz: Testserver", longNote, StringComparison.Ordinal);
        Assert.NotEqual(lines[2], body);

        var (data, _, _, _) = await Read("vcenter", r => r.Overrides["RetrievePropertiesEx-Datacenter"] = (200, body));

        var note = (string?)Find(data["vms"], "DC0_H0_VM0")["annotation"];
        Assert.NotNull(note);
        Assert.True(note.Length <= VsphereReader.MaxTextLength + 1, $"Länge {note.Length}");
        Assert.StartsWith("ZZZ QA xxx", note, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ABCDE-12345-FGHIJ-67890-KLMNO", "…KLMNO")]
    [InlineData("00000-00000-00000-00000-00000", "…00000")]
    [InlineData("1234567890", "…")]
    [InlineData("kurz", "…")]
    public void License_keys_are_masked(string key, string expected) =>
        Assert.Equal(expected, VsphereReader.MaskKey(key));

    // ---------- Anmeldung, Fehler, Abmelden ----------

    [Fact]
    public async Task Rejected_login_at_vcenter_disables_the_profile_and_sends_nothing_else()
    {
        var (error, replay, profile) = await ReadFailing("vcenter", r => r.Overrides["Login"] = (500, VimReplay.Fault("InvalidLogin", "Cannot complete login")));

        var ex = Assert.IsType<AuthenticationFailedException>(error);
        Assert.False(ex.TargetOnly);
        Assert.True(profile.IsDisabled);
        // Nach der Ablehnung keine weitere Anfrage (auch kein Logout ohne Sitzung).
        Assert.Equal(["RetrieveServiceContent", "Login"], replay.Calls);
    }

    [Fact]
    public async Task Rejected_login_at_esxi_counts_only_for_this_host()
    {
        var (error, replay, profile) = await ReadFailing("esxi", r => r.Overrides["Login"] = (500, VimReplay.Fault("InvalidLogin", "Cannot complete login")));

        var ex = Assert.IsType<AuthenticationFailedException>(error);
        Assert.True(ex.TargetOnly);
        Assert.False(profile.IsDisabled);
        Assert.Equal(["RetrieveServiceContent", "Login"], replay.Calls);
    }

    [Fact]
    public async Task Login_without_permission_is_access_denied_and_does_not_disable_by_itself()
    {
        var (error, _, profile) = await ReadFailing("vcenter", r => r.Overrides["Login"] = (500, VimReplay.Fault("NoPermission", "Permission to perform this operation was denied.")));

        var ex = Assert.IsType<AuthenticationFailedException>(error);
        Assert.True(ex.AccessDenied);
        Assert.False(profile.IsDisabled);
    }

    [Fact]
    public async Task Logout_follows_even_when_reading_fails()
    {
        var (error, replay, _) = await ReadFailing("vcenter", r => r.Overrides["RetrievePropertiesEx-Datacenter"] = (500, VimReplay.Fault("SystemError", "ZZZ QA Fehler")));

        Assert.IsType<VimFaultException>(error);
        Assert.Equal("SystemError", ((VimFaultException)error).Fault);
        Assert.Equal("Logout", replay.Calls.Last());
    }

    [Fact]
    public async Task Wrong_service_type_gets_no_login()
    {
        // Ein vCenter an einer Adresse, an der ein ESXi erwartet wird (z. B. geänderte IP): kein Kennwort senden.
        var (error, replay, profile) = await ReadFailing("vcenter", _ => { }, expectedApiType: "HostAgent");

        Assert.IsType<IOException>(error);
        Assert.Equal(["RetrieveServiceContent"], replay.Calls);
        Assert.DoesNotContain(replay.Bodies, b => b.Contains("zzzqa-pw", StringComparison.Ordinal));
        Assert.False(profile.IsDisabled);
    }

    // ---------- Sperre vor dem Netz ----------

    private static string Envelope(string call) =>
        $"""<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns="urn:vim25"><soapenv:Body>{call}</soapenv:Body></soapenv:Envelope>""";

    private static string Retrieve(string pathSet, string all = "false") => Envelope(
        $"""<RetrievePropertiesEx><_this type="PropertyCollector">propertyCollector</_this><specSet><propSet><type>VirtualMachine</type><all>{all}</all><pathSet>{pathSet}</pathSet></propSet></specSet><options/></RetrievePropertiesEx>""");

    private static readonly Uri Sdk = new("https://10.0.0.9/sdk");

    [Theory]
    [InlineData("RetrieveServiceContent")]
    [InlineData("Login")]
    [InlineData("Logout")]
    [InlineData("ContinueRetrievePropertiesEx")]
    [InlineData("CancelRetrievePropertiesEx")]
    public void Guard_lets_the_listed_methods_through(string method) =>
        Assert.Equal((method, (string?)null), VimGuardHandler.Check(HttpMethod.Post, Sdk, Envelope($"<{method}/>")));

    [Theory]
    [InlineData("PowerOffVM_Task")]
    [InlineData("Destroy_Task")]
    [InlineData("CreateContainerView")]
    [InlineData("CreateFilter")]
    [InlineData("AcquireCloneTicket")]
    [InlineData("RetrieveProperties")]
    public void Guard_blocks_every_other_method(string method)
    {
        var (name, reason) = VimGuardHandler.Check(HttpMethod.Post, Sdk, Envelope($"<{method}/>"));
        Assert.Equal(method, name);
        Assert.NotNull(reason);
    }

    [Theory]
    [InlineData("config.hardware.numCPU", true)]
    [InlineData("config.annotation", true)]
    [InlineData("config.extraConfig", false)]
    [InlineData("config.vAppConfig", false)]
    [InlineData("vAppConfig", false)]
    // Ein übergeordneter Pfad enthielte die gesperrten Werte mit.
    [InlineData("config", false)]
    [InlineData("config.extraConfig[\"guestinfo.x\"]", false)]
    [InlineData("Config.ExtraConfig", false)]
    [InlineData("vAppConfig.property", false)]
    // Erweiterte Einstellungen von vCenter und Hosts (SMTP, SNMP-Community …).
    [InlineData("setting", false)]
    [InlineData("config.option", false)]
    [InlineData("configManager.advancedOption", false)]
    [InlineData("configManager", false)]
    // Gegenproben: Ein ähnlicher Name, der nicht darunter liegt, und gelesene Pfade bleiben erlaubt.
    [InlineData("config.extraConfigX", true)]
    [InlineData("config.network.vnic", true)]
    [InlineData("settings", true)]
    public void Guard_blocks_properties_that_can_hold_secrets(string path, bool allowed)
    {
        var (_, reason) = VimGuardHandler.Check(HttpMethod.Post, Sdk, Retrieve(path));
        Assert.Equal(allowed, reason is null);
    }

    [Fact]
    public void Guard_blocks_all_properties_wrong_paths_and_several_calls()
    {
        Assert.Null(VimGuardHandler.Check(HttpMethod.Post, Sdk, Retrieve("name")).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk, Retrieve("name", all: "true")).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Get, Sdk, Retrieve("name")).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, new Uri("http://10.0.0.9/sdk"), Retrieve("name")).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, new Uri("https://10.0.0.9/sdk?x=1"), Retrieve("name")).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, new Uri("https://10.0.0.9/mob"), Retrieve("name")).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk, Envelope("<Logout/><PowerOffVM_Task/>")).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk, "kein XML").Reason);
        // Fremder Namensraum mit erlaubtem Namen.
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk,
            """<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><x:Login xmlns:x="urn:fremd"/></soapenv:Body></soapenv:Envelope>""").Reason);
        // Der Umschlag ist streng: kein Header, kein zweiter Body, kein anderes Wurzelelement.
        const string soap = "http://schemas.xmlsoap.org/soap/envelope/";
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk,
            $"""<s:Envelope xmlns:s="{soap}" xmlns="urn:vim25"><s:Header/><s:Body><Logout/></s:Body></s:Envelope>""").Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk,
            $"""<s:Envelope xmlns:s="{soap}" xmlns="urn:vim25"><s:Body><Logout/></s:Body><s:Body><PowerOffVM_Task/></s:Body></s:Envelope>""").Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk,
            $"""<s:Fremd xmlns:s="{soap}" xmlns="urn:vim25"><s:Body><Logout/></s:Body></s:Fremd>""").Reason);
        // all und pathSet ohne Namensraum werden genauso geprüft.
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk, Retrieve("name").Replace("<all>false</all>", "<all xmlns=\"\">true</all>", StringComparison.Ordinal)).Reason);
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk, Retrieve("name").Replace("<pathSet>name</pathSet>", "<pathSet xmlns=\"\">config.extraConfig</pathSet>", StringComparison.Ordinal)).Reason);
        // DTDs werden nicht verarbeitet.
        Assert.NotNull(VimGuardHandler.Check(HttpMethod.Post, Sdk, "<!DOCTYPE x [<!ENTITY e \"Login\">]>" + Envelope("<Logout/>")).Reason);
    }

    private sealed class CountingHandler : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }

    [Fact]
    public async Task Blocked_request_never_reaches_the_network_and_is_audited()
    {
        var audit = new MemoryAuditSink();
        var inner = new CountingHandler();
        using var client = new HttpClient(new VimGuardHandler(audit) { InnerHandler = inner });

        await Assert.ThrowsAsync<ReadOnlyViolationException>(() =>
            client.PostAsync(Sdk, new StringContent(Envelope("<PowerOffVM_Task/>")), Ct));
        Assert.Equal(0, inner.Calls);
        Assert.Contains(audit.Entries, e => e.Operation == "SOAP PowerOffVM_Task" && e.Outcome == "blockiert");

        // Positivkontrolle: Eine erlaubte Anfrage geht durch denselben Handler hinaus.
        using var ok = await client.PostAsync(Sdk, new StringContent(Envelope("<RetrieveServiceContent/>")), Ct);
        Assert.Equal(1, inner.Calls);
        Assert.Contains(audit.Entries, e => e.Operation == "SOAP RetrieveServiceContent" && e.Outcome == "200");
    }

    [Fact]
    public void Fault_type_is_read_from_the_soap_detail()
    {
        var fault = System.Xml.Linq.XElement.Parse(VimReplay.Fault("InvalidLogin", "Cannot complete login"))
            .Descendants().Single(e => e.Name.LocalName == "Fault");
        var ex = VimFaultException.From("10.0.0.9", "Login", fault);
        Assert.Equal("InvalidLogin", ex.Fault);
        Assert.Contains("Cannot complete login", ex.Message, StringComparison.Ordinal);
    }

    // ---------- Erkennung ----------

    [Fact]
    public async Task Discovery_reads_the_service_type_without_logging_in()
    {
        var replay = new VimReplay("vcenter");
        await using var server = TestHttpServer.ForRequests(replay.Respond, tls: true);
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var discovery = new DiscoveryService(transport, new SyncProgress<RunEvent>(_ => { }));
        var target = new Target { Address = "127.0.0.1" };

        await discovery.ProbeVsphereAsync(target, Ct, server.Port);

        Assert.Equal("VirtualCenter", target.Fingerprint(VsphereFingerprints.ApiType));
        Assert.NotNull(target.Fingerprint(VsphereFingerprints.Version));
        Assert.Equal(TargetKind.Hypervisor, DiscoveryService.Classify(target));
        Assert.True(new VcenterCollector().AppliesTo(target));
        Assert.False(new EsxiCollector().AppliesTo(target));
        Assert.Equal(["RetrieveServiceContent"], replay.Calls);
    }

    [Fact]
    public async Task Discovery_ignores_a_web_server_that_is_not_vsphere()
    {
        await using var server = TestHttpServer.ForRequests(_ => VimReplay.Http(404, "<html>nicht gefunden</html>"), tls: true);
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink());
        var discovery = new DiscoveryService(transport, new SyncProgress<RunEvent>(_ => { }));
        var target = new Target { Address = "127.0.0.1" };

        await discovery.ProbeVsphereAsync(target, Ct, server.Port);

        Assert.Empty(target.Fingerprints);
        Assert.False(new VcenterCollector().AppliesTo(target));
        Assert.False(new EsxiCollector().AppliesTo(target));
    }

    // ---------- Konten und Zweck ----------

    [Theory]
    [InlineData("zzzqa@vsphere.local", true, false)]
    [InlineData(@"ZZZQA\svc-doku", true, false)]
    [InlineData("root", false, true)]
    [InlineData(@".\Administrator", false, false)]
    public void Accounts_go_to_vcenter_or_esxi(string user, bool vcenter, bool esxi)
    {
        var profile = Profile(user, CredentialPurpose.Virtualization);
        Assert.Equal(vcenter, CollectorCatalog.Fits(new VcenterCollector(), profile));
        Assert.Equal(esxi, CollectorCatalog.Fits(new EsxiCollector(), profile));
        // Mit Zweck „Alle Systeme“ geht kein Konto ans vCenter (so entschieden), an ESXi wie bei BMCs schon.
        Assert.False(CollectorCatalog.Fits(new VcenterCollector(), Profile(user)));
        Assert.Equal(esxi, CollectorCatalog.Fits(new EsxiCollector(), Profile(user)));
    }

    [Theory]
    [InlineData("itdoku@vsphere.local", CredentialPurpose.All, true)]
    [InlineData("ITDOKU@VSPHERE.LOCAL", CredentialPurpose.Windows, true)]
    [InlineData(@"vsphere.local\itdoku", CredentialPurpose.All, true)]
    [InlineData("itdoku@vsphere.local", CredentialPurpose.Virtualization, false)]
    // Gegenproben: andere Konten wie bisher.
    [InlineData("itdoku@zzzqa.local", CredentialPurpose.All, false)]
    [InlineData("root", CredentialPurpose.Virtualization, false)]
    [InlineData(@".\Administrator", CredentialPurpose.Virtualization, true)]
    public void Sso_accounts_must_be_for_virtualization_only(string user, CredentialPurpose purpose, bool problem) =>
        Assert.Equal(problem, CollectorCatalog.ProfileProblem(Profile(user, purpose)) is not null);

    [Fact]
    public void Virtualization_profiles_go_only_to_vsphere()
    {
        var sso = Profile("zzzqa@vsphere.local", CredentialPurpose.Virtualization);
        Assert.Equal(["vcenter"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, sso)).Select(c => c.Name));

        // Ein Domänenkonto für Windows oder für alles geht nie ans vCenter (kein Admin-Kennwort an einen ungeprüften
        // Dienst, keine Sperre des Windows-Profils durch das vCenter); dasselbe Konto mit eigenem Profil schon.
        Assert.False(CollectorCatalog.Fits(new VcenterCollector(), Profile(@"ZZZQA\svc-doku", CredentialPurpose.Windows)));
        Assert.False(CollectorCatalog.Fits(new VcenterCollector(), Profile(@"ZZZQA\svc-doku")));
        Assert.True(CollectorCatalog.Fits(new VcenterCollector(), Profile(@"ZZZQA\svc-doku", CredentialPurpose.Virtualization)));
        Assert.True(CollectorCatalog.Fits(new Collectors.Windows.WindowsCollector(), Profile(@"ZZZQA\svc-doku")));

        // Ein lokales Windows-Konto nur für Virtualisierung würde nirgends verwendet.
        Assert.False(CollectorCatalog.IsUsable(Profile(@".\Administrator", CredentialPurpose.Virtualization)));
        Assert.Contains("vCenter", CollectorCatalog.UnusableProfileText(CredentialPurpose.Virtualization), StringComparison.Ordinal);
        Assert.True(CollectorCatalog.IsUsable(Profile("root", CredentialPurpose.Virtualization)));
    }

    // ---------- ESXi nach vCenter ----------

    [Fact]
    public void Host_known_to_a_vcenter_is_skipped_others_are_read()
    {
        var shared = new RunShared();
        shared.Publish(VsphereReader.ManagedHostsKey, "esx01.zzzqa.local", "vc.zzzqa.local");
        shared.Publish(VsphereReader.ManagedHostsKey, "10.0.0.21", "vc.zzzqa.local");
        var esxi = new EsxiCollector();

        Assert.Contains("vc.zzzqa.local", esxi.SkipReason(new Target { Address = "10.0.0.99", HostName = "ESX01.zzzqa.local" }, shared), StringComparison.Ordinal);
        Assert.NotNull(esxi.SkipReason(new Target { Address = "10.0.0.21" }, shared));
        // vCenter führt den Host unter dem Kurznamen, die Suche fand den vollen Namen.
        shared.Publish(VsphereReader.ManagedHostsKey, "esx03", "vc.zzzqa.local");
        Assert.NotNull(esxi.SkipReason(new Target { Address = "10.0.0.23", HostName = "esx03.zzzqa.local" }, shared));
        // Gegenprobe: Ein Host, den das vCenter nicht kennt, wird gelesen.
        Assert.Null(esxi.SkipReason(new Target { Address = "10.0.0.22", HostName = "esx02.zzzqa.local" }, shared));
        // Gegenprobe: Ohne ein gelesenes vCenter wird jeder Host gelesen.
        Assert.Null(esxi.SkipReason(new Target { Address = "10.0.0.21" }, new RunShared()));
    }

    private sealed class FakeVsphere(string name, Func<CollectContext, Task> body, string? runsAfter = null) : ICollector
    {
        public readonly List<string> Read = [];
        public readonly List<string> Attempts = [];
        public string Name => name;
        public string DisplayName => name;
        public CollectorCategory Category => CollectorCategory.Virtualization;
        public CredentialPurpose Purpose => CredentialPurpose.Virtualization;
        public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.UserPassword };
        public bool AppliesTo(Target target) => true;
        public string? RunsAfter => runsAfter;
        public string? SkipReason(Target target, RunShared shared) => runsAfter is null ? null : new EsxiCollector().SkipReason(target, shared);
        public async Task CollectAsync(CollectContext context, CancellationToken ct)
        {
            lock (Read)
            {
                Read.Add(context.Target.Address);
                Attempts.Add($"{context.Target.Address}:{context.Credential?.Name}");
            }
            await body(context);
        }
    }

    private CollectionRunner Runner(int parallelism, out RunStore store)
    {
        store = RunStore.Create(_dir, "ZZZ QA Kunde", DateTimeOffset.Now);
        var transport = new TransportSettings(ScopePolicy.Parse(["10.0.0.0/24"]), new MemoryAuditSink());
        return new CollectionRunner(transport, store, new SyncProgress<RunEvent>(_ => { }), new RunOptions { Parallelism = parallelism });
    }

    [Fact]
    public async Task Esxi_waits_for_vcenter_with_one_slot_and_skips_only_managed_hosts()
    {
        // Ein Platz, ESXi-Aufträge zuerst: Hielte der wartende ESXi-Auftrag seinen Platz, käme das vCenter nie dran.
        var vcenter = new FakeVsphere("vcenter", async ctx =>
        {
            await Task.Delay(200, Ct);
            ctx.Publish(VsphereReader.ManagedHostsKey, "10.0.0.21");
        });
        var esxi = new FakeVsphere("esxi", _ => Task.CompletedTask, runsAfter: "vcenter");
        var runner = Runner(parallelism: 1, out var store);
        using var _s = store;
        using var guard = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        guard.CancelAfter(TimeSpan.FromSeconds(30));

        var results = await runner.RunAsync(
        [
            new CollectJob(new Target { Address = "10.0.0.21" }, esxi, [Profile("root")]),
            new CollectJob(new Target { Address = "10.0.0.22" }, esxi, [Profile("root")]),
            new CollectJob(new Target { Address = "10.0.0.10" }, vcenter, [Profile()]),
        ], guard.Token);

        // Kein Misserfolg: anderweitig dokumentiert, und die Zusammenfassung zählt es so.
        Assert.Equal(CollectStatus.Covered, results[0].Status);
        Assert.Equal("2 vollständig, 0 mit Hinweisen, 0 fehlgeschlagen, 0 übersprungen, 1 anderweitig dokumentiert.", CollectSummary.Text(results));
        Assert.Contains(results[0].Warnings, w => w.Contains("vCenter 10.0.0.10", StringComparison.Ordinal));
        // Gegenprobe: Der freie Host wird gelesen, der verwaltete bekommt keine Anmeldung.
        Assert.Equal(CollectStatus.Ok, results[1].Status);
        Assert.Equal(["10.0.0.22"], esxi.Read);
        Assert.Equal(CollectStatus.Ok, results[2].Status);
    }

    [Fact]
    public async Task Esxi_is_read_directly_when_its_vcenter_fails()
    {
        var vcenter = new FakeVsphere("vcenter", _ => throw new IOException("ZZZ QA vCenter nicht erreichbar"));
        var esxi = new FakeVsphere("esxi", _ => Task.CompletedTask, runsAfter: "vcenter");
        var runner = Runner(parallelism: 2, out var store);
        using var _s = store;
        using var guard = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        guard.CancelAfter(TimeSpan.FromSeconds(30));

        var results = await runner.RunAsync(
        [
            new CollectJob(new Target { Address = "10.0.0.21" }, esxi, [Profile("root")]),
            new CollectJob(new Target { Address = "10.0.0.10" }, vcenter, [Profile()]),
        ], guard.Token);

        Assert.Equal(CollectStatus.Failed, results[1].Status);
        Assert.Equal(CollectStatus.Ok, results[0].Status);
        Assert.Equal(["10.0.0.21"], esxi.Read);
    }

    private static CredentialProfile Named(string name, string user) =>
        new() { Name = name, Kind = CredentialKind.UserPassword, UserName = user, Secret = CredentialProfile.ToSecure("x") };

    [Fact]
    public async Task Accepted_login_frees_the_profile_for_the_next_host_without_confirming_it()
    {
        var profile = Named("ZZZ QA root", "root");
        var secondStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool? verifiedAfterLogin = null;
        var esxi = new FakeVsphere("esxi", async ctx =>
        {
            if (ctx.Target.Address == "10.0.0.22")
            {
                secondStarted.TrySetResult();
                return;
            }
            ctx.MarkLoginAccepted();
            verifiedAfterLogin = ctx.CredentialVerified;
            // Der zweite Host darf beginnen, während der erste noch liest.
            await secondStarted.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct);
        });
        var runner = Runner(parallelism: 2, out var store);
        using var _s = store;

        var results = await runner.RunAsync([new CollectJob(new Target { Address = "10.0.0.21" }, esxi, [profile]),
            new CollectJob(new Target { Address = "10.0.0.22" }, esxi, [profile])], Ct);

        Assert.All(results, r => Assert.Equal(CollectStatus.Ok, r.Status));
        // Freigegeben, aber nicht bestätigt: Das Zertifikat war ungeprüft.
        Assert.False(verifiedAfterLogin);
    }

    private async Task<CredentialProfile> RejectedOnThreeHosts(bool acceptedInBetween)
    {
        // B und C lehnen ab, dann nimmt A an (und liest noch), dann lehnt D ab. Die Reihenfolge legen
        // Hilfsaufträge fest, auf die A und D warten (RunsAfter).
        var profile = Named("ZZZ QA root", "root");
        var rejected = 0;
        var twoRejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thirdRejected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var accepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task Reject(CollectContext ctx)
        {
            var n = Interlocked.Increment(ref rejected);
            if (n == 2) twoRejected.TrySetResult();
            if (n == 3) thirdRejected.TrySetResult();
            throw AuthErrors.RejectedHere(ctx.Target.Address, "vSphere");
        }
        var bc = new FakeVsphere("esxi", Reject);
        var phase1 = new FakeVsphere("phase1", _ => twoRejected.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct));
        var a = new FakeVsphere("esxi", async ctx =>
        {
            ctx.MarkLoginAccepted();
            accepted.TrySetResult();
            await thirdRejected.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct);
        }, runsAfter: "phase1");
        var phase2 = new FakeVsphere("phase2", _ => (acceptedInBetween ? accepted.Task : twoRejected.Task).WaitAsync(TimeSpan.FromSeconds(20), Ct));
        var d = new FakeVsphere("esxi", Reject, runsAfter: "phase2");
        var runner = Runner(parallelism: 3, out var store);
        using var _s = store;
        var jobs = new List<CollectJob>
        {
            new(new Target { Address = "10.0.0.22" }, bc, [profile]),
            new(new Target { Address = "10.0.0.23" }, bc, [profile]),
            new(new Target { Address = "10.0.0.31" }, phase1, [null]),
            new(new Target { Address = "10.0.0.32" }, phase2, [null]),
            new(new Target { Address = "10.0.0.24" }, d, [profile]),
        };
        if (acceptedInBetween) jobs.Add(new(new Target { Address = "10.0.0.21" }, a, [profile]));
        await runner.RunAsync(jobs, Ct);
        Assert.Equal(3, rejected);
        return profile;
    }

    [Fact]
    public async Task An_accepted_login_resets_the_count_of_rejections_in_a_row()
    {
        // D lehnt ab, während A noch liest: Ohne Neubeginn der Zählung bei der Annahme wären das „3 in Folge“.
        Assert.False((await RejectedOnThreeHosts(acceptedInBetween: true)).IsDisabled);
        // Gegenprobe: Drei Ablehnungen ohne angenommene Anmeldung dazwischen sperren das Profil.
        Assert.True((await RejectedOnThreeHosts(acceptedInBetween: false)).IsDisabled);
    }

    [Fact]
    public async Task Without_accepted_login_the_profile_waits_for_the_first_host()
    {
        // Gegenprobe zum Test davor: Ohne Freigabe beginnt der zweite Host erst, wenn der erste fertig ist.
        var profile = Named("ZZZ QA root", "root");
        var secondStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var startedWhileFirstRan = false;
        var esxi = new FakeVsphere("esxi", async ctx =>
        {
            if (ctx.Target.Address == "10.0.0.22")
            {
                secondStarted.TrySetResult();
                return;
            }
            startedWhileFirstRan = await Task.WhenAny(secondStarted.Task, Task.Delay(300, Ct)) == secondStarted.Task;
        });
        var runner = Runner(parallelism: 2, out var store);
        using var _s = store;

        await runner.RunAsync([new CollectJob(new Target { Address = "10.0.0.21" }, esxi, [profile]),
            new CollectJob(new Target { Address = "10.0.0.22" }, esxi, [profile])], Ct);

        Assert.False(startedWhileFirstRan);
        Assert.True(secondStarted.Task.IsCompleted);
    }

    // ---------- Weitere Fehlerfälle am Dienst ----------

    private static string FixtureBody(string mode, string fileStart) =>
        File.ReadAllText(Directory.GetFiles(Path.Combine(VimReplay.FixtureRoot, mode), fileStart + "*.http").Single()).Split('\n', 3)[2];

    [Fact]
    public async Task Esxi_without_a_role_counts_only_for_this_host()
    {
        var (error, replay, profile) = await ReadFailing("esxi", r => r.Overrides["Login"] = (500, VimReplay.Fault("NoPermission", "Permission to perform this operation was denied.")));

        var ex = Assert.IsType<AuthenticationFailedException>(error);
        Assert.True(ex.TargetOnly);
        Assert.False(profile.IsDisabled);
        Assert.Equal(["RetrieveServiceContent", "Login"], replay.Calls);
    }

    [Fact]
    public async Task Hosts_the_vcenter_cannot_reach_are_not_marked_as_documented()
    {
        const string connected = "HostSystemConnectionState\">connected";
        var (_, _, _, shared) = await Read("vcenter", r =>
        {
            foreach (var file in new[] { "RetrievePropertiesEx-Datacenter", "ContinueRetrievePropertiesEx-" })
            {
                var body = FixtureBody("vcenter", file);
                var key = file.EndsWith('-') ? "ContinueRetrievePropertiesEx-" + Directory.GetFiles(Path.Combine(VimReplay.FixtureRoot, "vcenter"), file + "*.http")
                    .Single().Split("ContinueRetrievePropertiesEx-")[1][..^5] : file;
                r.Overrides[key] = (200, body.Replace(connected, "HostSystemConnectionState\">notResponding", StringComparison.Ordinal));
            }
        });

        // Gegenprobe steht im ersten Test: Verbundene Hosts werden gemeldet.
        Assert.Empty(shared.Published(VsphereReader.ManagedHostsKey));
    }

    [Fact]
    public async Task Session_cookie_is_sent_only_after_login()
    {
        var (_, _, replay, _) = await Read("vcenter");

        var cookies = replay.Cookies.ToList();
        Assert.Equal(("RetrieveServiceContent", ""), cookies[0]);
        Assert.Equal(("Login", ""), cookies[1]);
        Assert.All(cookies.Skip(2), c => Assert.Equal("vmware_soap_session=\"zzzqa-sitzung\"", c.Cookie));
    }

    [Fact]
    public async Task Endless_paging_stops_at_the_limit_cancels_and_keeps_what_was_read()
    {
        // Ein Dienst, der immer wieder dasselbe Token liefert (fehlerhaft oder böswillig).
        var first = FixtureBody("vcenter", "RetrievePropertiesEx-Datacenter");
        var token = System.Text.RegularExpressions.Regex.Match(first, "<token>([^<]+)</token>").Groups[1].Value;
        var (data, output, replay, _) = await Read("vcenter", r => r.Overrides["ContinueRetrievePropertiesEx-" + token] = (200, first.Replace("RetrievePropertiesExResponse", "ContinueRetrievePropertiesExResponse", StringComparison.Ordinal)));

        Assert.Equal(SafeVim.MaxPages - 1, replay.Calls.Count(c => c.StartsWith("ContinueRetrievePropertiesEx-", StringComparison.Ordinal)));
        Assert.Contains("CancelRetrievePropertiesEx-" + token, replay.Calls);
        Assert.Equal(true, (bool?)data["truncated"]);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("Umgebung zu groß", StringComparison.Ordinal));
        // Doppelt gelieferte Objekte zählen einmal.
        Assert.Equal(6, data["vms"]!.AsArray().Count);
        Assert.Equal("Logout", replay.Calls.Last());
    }

    [Fact]
    public async Task Logout_follows_when_the_run_is_cancelled_while_reading()
    {
        var replay = new VimReplay("vcenter");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        replay.OnCall = key =>
        {
            if (key.StartsWith("ContinueRetrievePropertiesEx-", StringComparison.Ordinal)) cts.Cancel();
        };
        await using var server = TestHttpServer.ForRequests(replay.Respond, tls: true);
        var profile = Profile();
        var (ctx, _, _) = Context(profile);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            VsphereReader.ReadAsync(ctx, profile, "VirtualCenter", deviceAccounts: false, cts.Token, server.Port));

        Assert.Equal("Logout", replay.Calls.Last());
    }

    [Fact]
    public async Task Password_with_a_character_not_allowed_in_xml_is_not_sent()
    {
        var profile = new CredentialProfile { Name = "ZZZ QA", Kind = CredentialKind.UserPassword, UserName = "zzzqa@vsphere.local", Secret = CredentialProfile.ToSecure("zz\u0001qa") };
        var replay = new VimReplay("vcenter");
        await using var server = TestHttpServer.ForRequests(replay.Respond, tls: true);
        var (ctx, _, _) = Context(profile);

        var ex = await Assert.ThrowsAsync<IOException>(() => VsphereReader.ReadAsync(ctx, profile, "VirtualCenter", deviceAccounts: false, Ct, server.Port));

        Assert.DoesNotContain("zz", ex.Message, StringComparison.Ordinal);
        Assert.Equal(["RetrieveServiceContent"], replay.Calls);
        Assert.False(profile.IsDisabled);
    }

    // ---------- Dokument ----------

    private static ItDoku.Report.Section VsphereDoc(DateTimeOffset date, params CollectorOutput[] outputs) =>
        ItDoku.Report.DocumentBuilder.Build("ZZZ QA Kunde", outputs, date).Sections.Single(s => s.Title == "Virtualisierung (VMware vSphere)");

    private static List<string> Notes(ItDoku.Report.Section s) =>
        s.Blocks.Concat(s.Subsections.SelectMany(x => x.Blocks)).OfType<ItDoku.Report.ParagraphBlock>().Where(p => p.IsNote).Select(p => p.Text).ToList();

    [Fact]
    public async Task Document_shows_inventory_snapshots_notes_and_masked_licenses()
    {
        var (data, output, _, _) = await Read("vcenter");
        var vm = Find(data["vms"], "DC0_H0_VM0");
        vm["guestHostName"] = "zzzqa-app01.zzzqa.local";
        var windows = new CollectorOutput { Collector = "windows", Target = "10.0.0.20", Category = CollectorCategory.Windows };
        windows.Data["os"] = new JsonObject { ["Caption"] = "Windows Server 2022" };
        windows.Data["computerSystem"] = new JsonObject { ["DNSHostName"] = "zzzqa-app01" };
        var created = DateTimeOffset.Parse((string)vm["snapshots"]![0]!["created"]!, System.Globalization.CultureInfo.InvariantCulture);

        // Das Snapshot-Alter gilt zum Zeitpunkt des Lesens (nicht des Dokuments): live ist das derselbe Lauf.
        var json = System.Text.Json.JsonSerializer.SerializeToNode(output, RunStore.Json)!;
        json["CollectedAt"] = created.AddDays(10).AddHours(1);
        output = System.Text.Json.JsonSerializer.Deserialize<CollectorOutput>(json, RunStore.Json)!;
        var section = VsphereDoc(created.AddDays(40), output, windows);
        var texts = WindowsDetailsTests.Texts(section).ToList();
        var source = Assert.Single(section.Subsections, s => s.Title.StartsWith("vCenter ", StringComparison.Ordinal));

        Assert.Equal(["Cluster", "Hosts", "Datastores", "Netzwerk", "Virtuelle Maschinen", "Snapshots", "Notizen zu VMs", "Lizenzen"],
            source.Subsections.Select(s => s.Title));
        Assert.Contains("DC0_C0_H2", texts);
        Assert.Contains("LocalDS_0", texts);
        Assert.Contains("DC0_DVPG1", texts);
        Assert.DoesNotContain(texts, t => t.Contains("-DVUplinks-", StringComparison.Ordinal));
        // Die VM ist dem gelesenen Windows-Server zugeordnet.
        var vmRow = ((ItDoku.Report.TableBlock)source.Subsections.Single(s => s.Title == "Virtuelle Maschinen").Blocks.Single()).Rows
            .Single(r => r[0] == "DC0_H0_VM0");
        Assert.Equal("zzzqa-app01", vmRow[^1]);
        // Gegenprobe: Eine andere VM ist keinem Server zugeordnet.
        Assert.Equal("", ((ItDoku.Report.TableBlock)source.Subsections.Single(s => s.Title == "Virtuelle Maschinen").Blocks.Single()).Rows
            .Single(r => r[0] == "DC0_H0_VM1")[^1]);
        Assert.Contains("ZZZ QA vor Update", texts);
        Assert.Contains("10 Tage", texts);
        Assert.Contains("ZZZ QA Notiz: Testserver", texts);
        Assert.Contains("…00000", texts);
        Assert.DoesNotContain(texts, t => t.Contains("00000-00000", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Document_points_out_only_clear_problems()
    {
        var (clean, cleanOutput, _, _) = await Read("vcenter");
        // vcsim meldet an allen eingeschalteten VMs „Tools nicht installiert“ (zu Recht ein Hinweis).
        Assert.Contains(Notes(VsphereDoc(DateTimeOffset.Now, cleanOutput)), n => n.Contains("VMware Tools fehlen", StringComparison.Ordinal));
        foreach (var v in clean["vms"]!.AsArray()) v!["toolsStatus"] = "toolsOk";
        // Gegenprobe: Ohne Tools-Befund hat die Aufnahme keinen der Befunde.
        var date = DateTimeOffset.Now;
        Assert.DoesNotContain(Notes(VsphereDoc(date, cleanOutput)), n => n.StartsWith("Auffällig", StringComparison.Ordinal));

        Find(clean["hosts"], "DC0_C0_H1")["connectionState"] = "notResponding";
        Find(clean["hosts"], "DC0_C0_H2")["maintenance"] = true;
        Find(clean["clusters"], "DC0_C0")["ha"] = false;
        var vm = Find(clean["vms"], "DC0_H0_VM1");
        vm["powerState"] = "poweredOn";
        vm["toolsStatus"] = "toolsNotInstalled";
        var ds = clean["datastores"]![0]!;
        ds["freeBytes"] = (long)ds["capacityBytes"]! / 20;
        clean["licenses"]!.AsArray().Add(new JsonObject { ["name"] = "ZZZ QA Lizenz", ["keyEnd"] = "…ABCDE", ["expiration"] = date.AddDays(-1).ToString("o") });

        var note = Assert.Single(Notes(VsphereDoc(date, cleanOutput)), n => n.StartsWith("Auffällig", StringComparison.Ordinal));
        Assert.Contains("Host DC0_C0_H1 reagiert nicht", note, StringComparison.Ordinal);
        Assert.Contains("Host DC0_C0_H2 im Wartungsmodus", note, StringComparison.Ordinal);
        Assert.Contains("HA im Cluster DC0_C0 ausgeschaltet", note, StringComparison.Ordinal);
        Assert.Contains("VMware Tools fehlen oder laufen nicht: DC0_H0_VM1", note, StringComparison.Ordinal);
        Assert.Contains("Datastore LocalDS_0: weniger als 10 % frei", note, StringComparison.Ordinal);
        Assert.Contains("Lizenz ZZZ QA Lizenz abgelaufen", note, StringComparison.Ordinal);
    }

    [Fact]
    public void Document_lists_hosts_documented_through_vcenter_and_unread_systems()
    {
        var skipped = new CollectorOutput { Collector = "esxi", Target = "10.0.0.21", Category = CollectorCategory.Virtualization, Status = CollectStatus.Covered };
        skipped.Warnings.Add("Wird über vCenter 10.0.0.10 dokumentiert (keine eigene Anmeldung am Host)");
        var failed = new CollectorOutput { Collector = "vcenter", Target = "10.0.0.10", Category = CollectorCategory.Virtualization, Status = CollectStatus.Failed };
        failed.Errors.Add("ZZZ QA nicht erreichbar");

        var section = VsphereDoc(DateTimeOffset.Now, skipped, failed);
        var texts = WindowsDetailsTests.Texts(section).ToList();

        Assert.Contains("Die Virtualisierung konnte an keinem vCenter oder ESXi-Host gelesen werden.", texts);
        Assert.Contains(texts, t => t.StartsWith("Wird über vCenter 10.0.0.10", StringComparison.Ordinal));
        // Im Abfrageprotokoll als anderweitig dokumentiert, nicht als übersprungen.
        var protocol = WindowsDetailsTests.Texts(ItDoku.Report.DocumentBuilder.Build("ZZZ QA Kunde", [skipped, failed], DateTimeOffset.Now)
            .Sections.Single(s => s.Title == "Abfrageprotokoll")).ToList();
        Assert.Contains("anderweitig dokumentiert", protocol);
        Assert.DoesNotContain("übersprungen", protocol);
        Assert.Contains("ZZZ QA nicht erreichbar", texts);
        // Angemeldet, aber das Inventar scheiterte: zählt nicht als gelesen.
        var loginOnly = new CollectorOutput { Collector = "vcenter", Target = "10.0.0.11", Category = CollectorCategory.Virtualization, Status = CollectStatus.Failed };
        loginOnly.Data["vsphere"] = new JsonObject { ["about"] = new JsonObject { ["apiType"] = "VirtualCenter" } };
        loginOnly.Errors.Add("ZZZ QA Inventar nicht lesbar");
        Assert.Contains("Die Virtualisierung konnte an keinem vCenter oder ESXi-Host gelesen werden.", WindowsDetailsTests.Texts(VsphereDoc(DateTimeOffset.Now, loginOnly)));
        // Gegenprobe: Ohne vSphere-Ergebnisse gibt es das Kapitel nicht.
        Assert.DoesNotContain(ItDoku.Report.DocumentBuilder.Build("ZZZ QA Kunde", [], DateTimeOffset.Now).Sections,
            s => s.Title.StartsWith("Virtualisierung", StringComparison.Ordinal));
    }

    // ---------- Aufnahme ----------

    /// <summary>
    /// Nimmt die Fixtures neu auf. Nur auf Zuruf: vcsim lokal starten
    /// (<c>vcsim -l 127.0.0.1:18989 -username zzzqa -password zzzqa-pw</c>, für ESXi zusätzlich <c>-esx</c>),
    /// dann ITDOKU_VCSIM_URL=https://127.0.0.1:18989/sdk und ITDOKU_VCSIM_MODE=vcenter bzw. esxi setzen.
    /// </summary>
    [Fact(Explicit = true)]
    public async Task Record_fixtures_from_vcsim()
    {
        var url = Environment.GetEnvironmentVariable("ITDOKU_VCSIM_URL") ?? throw new InvalidOperationException("ITDOKU_VCSIM_URL fehlt");
        var mode = Environment.GetEnvironmentVariable("ITDOKU_VCSIM_MODE") ?? "vcenter";
        await using var server = TestHttpServer.ForRequests(VimReplay.Recorder(new Uri(url), mode), tls: true);
        var profile = new CredentialProfile { Name = "vcsim", Kind = CredentialKind.UserPassword, UserName = "zzzqa", Secret = CredentialProfile.ToSecure("zzzqa-pw") };
        var (ctx, output, _) = Context(profile, mode);
        // Kleine Seiten, damit die Aufnahme Folgeseiten enthält, ohne eine große Umgebung zu speichern.
        SafeVim.PageSize = 10;
        try
        {
            await VsphereReader.ReadAsync(ctx, profile, mode == "esxi" ? "HostAgent" : "VirtualCenter", deviceAccounts: mode == "esxi", Ct, server.Port);
        }
        finally
        {
            SafeVim.PageSize = 100;
        }
        Assert.Empty(output.Errors);
    }
}
