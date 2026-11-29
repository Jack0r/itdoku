using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Redfish;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// Redfish gegen einen HTTPS-Testserver mit den öffentlichen DMTF-Beispielen (Fixtures/Redfish, BSD-3):
/// „public-localstorage“ (älteres Power/Thermal, RAID mit Laufwerken) und „public-rackmount1“ (PowerSubsystem,
/// ThermalSubsystem, Firmware-Inventar). Beides sind erfundene Server, keine Mitschnitte echter BMCs.
/// </summary>
public sealed class RedfishTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly string FixtureRoot = Path.Combine(AppContext.BaseDirectory, "Fixtures", "Redfish");

    private static CredentialProfile Profile(string user = "zzzqa-root") =>
        new() { Name = "ZZZ QA BMC", Kind = CredentialKind.UserPassword, UserName = user, Secret = CredentialProfile.ToSecure("geheim") };

    private static string Fixture(string mockup, string path) =>
        File.ReadAllText(Path.Combine(FixtureRoot, mockup, path.Replace('/', Path.DirectorySeparatorChar), "index.json"));

    /// <summary>
    /// Antwortet wie ein BMC aus den Beispieldaten. <paramref name="overrides"/> ersetzt einzelne Pfade (mit oder
    /// ohne Abfrageteil). Folgeseiten (mit Abfrageteil) sind ohne Ersatz leer.
    /// </summary>
    private static Func<string, string> Bmc(string mockup, Dictionary<string, (int Status, string Body)>? overrides = null) => line =>
    {
        var target = line.Split(' ')[1];
        var path = target.Split('?')[0].TrimEnd('/');
        if (overrides is not null && (overrides.TryGetValue(target, out var o) || overrides.TryGetValue(path, out o)))
            return TestHttpServer.Response(o.Status, o.Body);
        if (target.Contains('?', StringComparison.Ordinal)) return TestHttpServer.Response(200, """{"Members":[]}""");
        if (path != "/redfish/v1" && !path.StartsWith("/redfish/v1/", StringComparison.Ordinal)) return TestHttpServer.Response(404, "{}");
        var file = Path.Combine(FixtureRoot, mockup, path.Length > 11 ? path[12..].Replace('/', Path.DirectorySeparatorChar) : "", "index.json");
        return File.Exists(file) ? TestHttpServer.Response(200, File.ReadAllText(file)) : TestHttpServer.Response(404, "{}");
    };

    private static (CollectContext Ctx, CollectorOutput Output) Context(CredentialProfile profile)
    {
        var transport = new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()) { Timeout = TimeSpan.FromSeconds(10) };
        var output = new CollectorOutput { Collector = "redfish", Target = "127.0.0.1", Category = CollectorCategory.Hardware };
        return (new CollectContext(new Target { Address = "127.0.0.1" }, profile, transport, output, _ => { }, Ct), output);
    }

    private static async Task<(JsonObject Data, CollectorOutput Output, TestHttpServer Server)> Read(string mockup, Dictionary<string, (int, string)>? overrides = null)
    {
        var server = new TestHttpServer(Bmc(mockup, overrides), tls: true);
        var profile = Profile();
        var (ctx, output) = Context(profile);
        var data = await RedfishReader.ReadAsync(ctx, profile, server.BaseUri, Ct);
        Assert.Same(data, output.Data["redfish"]);
        return (data, output, server);
    }

    private static string[] Paths(TestHttpServer server) => server.RequestLines.Select(l => l.Split(' ')[1]).ToArray();

    // ---------- Lesen ----------

    [Fact]
    public async Task Reads_system_storage_and_legacy_power_and_thermal()
    {
        var (data, output, server) = await Read("public-localstorage");
        await using var _s = server;

        var sys = Assert.Single(data["systems"]!.AsArray())!;
        Assert.Equal("Contoso", (string?)sys["manufacturer"]);
        Assert.Equal("3500RX", (string?)sys["model"]);
        Assert.Equal("437XR1138R2", (string?)sys["serialNumber"]);
        Assert.Equal("P79 v1.33 (02/28/2015)", (string?)sys["biosVersion"]);
        // CPU2 und DIMM4 sind leere Steckplätze („Absent“) und fehlen deshalb.
        Assert.Single(sys["processors"]!.AsArray());
        Assert.Equal(3, sys["memory"]!.AsArray().Count);
        var storage = Assert.Single(sys["storage"]!.AsArray())!;
        Assert.Equal("1.0.0.7", (string?)storage["controllers"]![0]!["firmwareVersion"]);
        Assert.Equal(4, storage["drives"]!.AsArray().Count);
        Assert.Equal(3, storage["volumes"]!.AsArray().Count);
        Assert.Equal("RAID1", (string?)storage["volumes"]![0]!["raidType"]);

        var chassis = Assert.Single(data["chassis"]!.AsArray())!;
        Assert.Equal("Warning", (string?)chassis["powerSupplies"]![0]!["health"]);
        Assert.Equal(344, (int?)chassis["powerConsumedWatts"]);
        Assert.Contains(chassis["temperatures"]!.AsArray(), t => (string?)t!["name"] == "CPU1 Temp" && (decimal?)t["celsius"] == 41 && (decimal?)t["upperCritical"] == 45);
        Assert.NotEmpty(chassis["fans"]!.AsArray());
        Assert.NotEmpty(data["managers"]![0]!["ethernet"]!.AsArray());

        // Nur GET, nur unter /redfish/v1, die Anmeldeprobe zuerst, Kennwort nur im Basic-Header.
        Assert.All(server.RequestLines, l => Assert.StartsWith("GET /redfish/v1", l, StringComparison.Ordinal));
        Assert.Equal("/redfish/v1/Systems", Paths(server)[0]);
        Assert.Contains("Authorization: Basic ", server.Requests.First(), StringComparison.Ordinal);
        Assert.Equal(CollectStatus.Ok, output.Status);
    }

    [Fact]
    public async Task Reads_power_subsystem_firmware_and_falls_back_to_thermal_metrics()
    {
        // Ohne das ältere Thermal: Lüfter und Temperaturen aus ThermalSubsystem.
        var chassis = JsonNode.Parse(Fixture("public-rackmount1", "Chassis/1U"))!.AsObject();
        Assert.True(chassis.Remove("Thermal"));
        var (data, _, server) = await Read("public-rackmount1", new() { ["/redfish/v1/Chassis/1U"] = (200, chassis.ToJsonString()) });
        await using var _s = server;

        var ch = data["chassis"]![0]!;
        var bay1 = ch["powerSupplies"]!.AsArray().Single(p => (string?)p!["name"] == "Power Supply Bay 1")!;
        Assert.Equal("Warning", (string?)bay1["health"]);
        Assert.Contains("predicted failure", (string?)bay1["conditions"]![0], StringComparison.Ordinal);
        Assert.Contains(ch["fans"]!.AsArray(), f => (string?)f!["name"] == "Fan Bay 1" && (int?)f["reading"] == 2200 && (string?)f["unit"] == "RPM");
        Assert.Contains(ch["temperatures"]!.AsArray(), t => (string?)t!["name"] == "Intake" && (decimal?)t["celsius"] == 24.8m);
        Assert.DoesNotContain("/redfish/v1/Chassis/1U/Thermal", Paths(server));
        Assert.Equal(3, data["firmware"]!.AsArray().Count);
        Assert.Contains(data["firmware"]!.AsArray(), f => (string?)f!["version"] == "1.45.455b66-rev4");
        // Kein Speicher in diesem Beispiel: leere Liste, kein Fehler.
        Assert.Empty(data["systems"]![0]!["storage"]!.AsArray());
    }

    [Fact]
    public async Task Legacy_thermal_is_preferred_when_both_exist()
    {
        // Gegenprobe zum Test oben: mit Thermal kommen Schwellwerte, ThermalSubsystem wird nicht gelesen.
        var (data, _, server) = await Read("public-rackmount1");
        await using var _s = server;
        Assert.Contains("/redfish/v1/Chassis/1U/Thermal", Paths(server));
        Assert.DoesNotContain("/redfish/v1/Chassis/1U/ThermalSubsystem", Paths(server));
        Assert.Contains(data["chassis"]![0]!["temperatures"]!.AsArray(), t => t!["upperCritical"] is not null);
    }

    [Fact]
    public async Task Failing_part_becomes_a_warning_and_the_rest_is_kept()
    {
        var (data, output, server) = await Read("public-localstorage", new() { ["/redfish/v1/Systems/437XR1138R2/Processors"] = (403, "{}") });
        await using var _s = server;
        Assert.Null(data["systems"]![0]!["processors"]);
        Assert.Equal(3, data["systems"]![0]!["memory"]!.AsArray().Count);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith("Prozessoren lesen", StringComparison.Ordinal) && w.Contains("403", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Device_without_systems_is_no_failure()
    {
        var (data, output, server) = await Read("public-localstorage", new() { ["/redfish/v1/Systems"] = (404, "{}") });
        await using var _s = server;
        Assert.Empty(data["systems"]!.AsArray());
        Assert.NotEmpty(data["chassis"]!.AsArray());
        Assert.Contains(output.Warnings, w => w.Contains("keine Server-Systeme", StringComparison.Ordinal));
        Assert.Contains("Die gelesenen Management-Boards melden keine Server (siehe Hinweise zur Abfrage).", HardwareTexts(output));
    }

    [Fact]
    public async Task Broken_system_or_member_costs_only_itself()
    {
        var systems = """{"@odata.id":"/redfish/v1/Systems","Members":[{"@odata.id":"/redfish/v1/Systems/kaputt"},{"@odata.id":"/redfish/v1/Systems/437XR1138R2","@odata.type":"#ComputerSystem.v1_29_0.ComputerSystem"}]}""";
        var sys = JsonNode.Parse(Fixture("public-localstorage", "Systems/437XR1138R2"))!;
        sys["Oem"] = new JsonArray(); // kein Objekt: darf nicht abstürzen
        var (data, output, server) = await Read("public-localstorage", new()
        {
            ["/redfish/v1/Systems"] = (200, systems),
            ["/redfish/v1/Systems/kaputt"] = (500, "{}"),
            ["/redfish/v1/Systems/437XR1138R2"] = (200, sys.ToJsonString()),
            ["/redfish/v1/Chassis/1U/Drives/35D38F11ACEF7BD3"] = (500, "{}"),
        });
        await using var _s = server;

        // Der Verweis mit @odata.type wurde verfolgt (kein leerer Stub), das defekte System fehlt mit Hinweis.
        var only = Assert.Single(data["systems"]!.AsArray())!;
        Assert.Equal("3500RX", (string?)only["model"]);
        Assert.Contains(output.Warnings, w => w.Contains("/redfish/v1/Systems/kaputt", StringComparison.Ordinal));
        // Ein defektes Laufwerk kostet nur sich selbst.
        Assert.Equal(3, only["storage"]![0]!["drives"]!.AsArray().Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("Laufwerk /redfish/v1/Chassis/1U/Drives/35D38F11ACEF7BD3 nicht lesbar", StringComparison.Ordinal));
        Assert.NotEmpty(data["chassis"]!.AsArray());
        Assert.Equal(CollectStatus.Partial, output.Status);
    }

    [Fact]
    public async Task Storage_controllers_given_as_a_collection_are_read()
    {
        var storage = JsonNode.Parse(Fixture("public-localstorage", "Systems/437XR1138R2/Storage/1"))!.AsObject();
        storage.Remove("StorageControllers");
        storage["Controllers"] = new JsonObject { ["@odata.id"] = "/redfish/v1/Systems/437XR1138R2/Storage/1/Controllers" };
        var (data, _, server) = await Read("public-localstorage", new()
        {
            ["/redfish/v1/Systems/437XR1138R2/Storage/1"] = (200, storage.ToJsonString()),
            ["/redfish/v1/Systems/437XR1138R2/Storage/1/Controllers"] = (200, """{"Members":[{"@odata.id":"/redfish/v1/Systems/437XR1138R2/Storage/1/Controllers/0"}]}"""),
            ["/redfish/v1/Systems/437XR1138R2/Storage/1/Controllers/0"] = (200, """{"Id":"0","Name":"ZZZ QA RAID","FirmwareVersion":"9.9.9","Status":{"Health":"OK"}}"""),
        });
        await using var _s = server;
        Assert.Equal("9.9.9", (string?)data["systems"]![0]!["storage"]![0]!["controllers"]![0]!["firmwareVersion"]);
    }

    // ---------- Anmeldung ----------

    [Fact]
    public async Task Rejected_login_stops_after_one_request_and_does_not_disable_the_profile()
    {
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(401, "{}"), tls: true);
        var profile = Profile();
        var (ctx, _) = Context(profile);

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => RedfishReader.ReadAsync(ctx, profile, server.BaseUri, Ct));

        Assert.True(ex.TargetOnly);
        Assert.Single(server.RequestLines);
        Assert.False(profile.IsDisabled);
    }

    [Fact]
    public async Task Rejection_without_device_accounts_still_disables_the_profile()
    {
        // Gegenprobe: Der übliche HTTP-Weg (z. B. Veeam) sperrt weiter für den ganzen Lauf.
        await using var server = new TestHttpServer(_ => TestHttpServer.Response(401, "{}"), tls: true);
        var profile = Profile();
        using var http = new SafeHttp(new TransportSettings(ScopePolicy.Parse(["127.0.0.1"]), new MemoryAuditSink()), basicAuth: profile);

        var ex = await Assert.ThrowsAsync<AuthenticationFailedException>(() => http.GetJsonAsync(new Uri(server.BaseUri, "redfish/v1/Systems"), Ct));

        Assert.False(ex.TargetOnly);
        Assert.True(profile.IsDisabled);
    }

    [Fact]
    public void Collector_takes_only_local_profiles_and_only_redfish_targets()
    {
        var bmc = new Target { Address = "10.0.0.5", OpenPorts = [443] };
        bmc.Fingerprints["redfish.version"] = "1.15.0";
        var local = Profile("root");
        var domain = Profile(@"ZZZQA\svc-doku");
        var upn = Profile("svc-doku@zzzqa.local");

        var windowsLocal = Profile(@".\Administrator");
        var localhost = Profile(@"LOCALHOST\Administrator");
        var job = Assert.Single(CollectorCatalog.Plan([bmc], [domain, local, upn, windowsLocal, localhost]), j => j.Collector.Name == "redfish");
        Assert.Equal([local], job.Credentials);
        // Nur Domänenprofile: kein Auftrag (auch kein Versuch ohne Anmeldung).
        Assert.DoesNotContain(CollectorCatalog.Plan([bmc], [domain, upn]), j => j.Collector.Name == "redfish");
        // Ohne Redfish-Merkmal aus der Erkennung: kein Auftrag, auch wenn 443 offen ist.
        Assert.DoesNotContain(CollectorCatalog.Plan([new Target { Address = "10.0.0.6", OpenPorts = [443] }], [local]), j => j.Collector.Name == "redfish");
    }

    [Fact]
    public void Profile_purpose_decides_where_a_profile_is_tried()
    {
        var bmc = new Target { Address = "10.0.0.5", OpenPorts = [443] };
        bmc.Fingerprints["redfish.version"] = "1.15.0";
        var server = new Target { Address = "10.0.0.10", OpenPorts = [135, 445, 5985] };
        var all = Profile("zzzqa-alle");
        var windowsOnly = new CredentialProfile { Name = "w", Kind = CredentialKind.UserPassword, UserName = "zzzqa-admin", Secret = CredentialProfile.ToSecure("x"), Purpose = CredentialPurpose.Windows };
        var bmcOnly = new CredentialProfile { Name = "b", Kind = CredentialKind.UserPassword, UserName = "root", Secret = CredentialProfile.ToSecure("x"), Purpose = CredentialPurpose.Bmc };

        var jobs = CollectorCatalog.Plan([bmc, server], [all, windowsOnly, bmcOnly]);

        // „Alle“ geht wie bisher überall hin; die anderen nur an ihren Zweck.
        Assert.Equal([all, bmcOnly], jobs.Single(j => j.Collector.Name == "redfish").Credentials);
        Assert.Equal([all, windowsOnly], jobs.Single(j => j.Collector.Name == "windows" && j.Target == server).Credentials);
        // Nur ein BMC-Profil: Windows fällt auf das angemeldete Konto zurück, statt root zu versuchen.
        Assert.Equal([null], CollectorCatalog.Plan([server], [bmcOnly]).Single(j => j.Collector.Name == "windows").Credentials);
        // Ein BMC-Profil mit Domänenkonto geht trotzdem nie an ein BMC.
        var domainBmc = new CredentialProfile { Name = "d", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\svc", Secret = CredentialProfile.ToSecure("x"), Purpose = CredentialPurpose.Bmc };
        Assert.DoesNotContain(CollectorCatalog.All, c => CollectorCatalog.Fits(c, domainBmc));
    }

    [Theory]
    [InlineData(null, CredentialPurpose.All)]
    [InlineData("alle", CredentialPurpose.All)]
    [InlineData(" BMC ", CredentialPurpose.Bmc)]
    [InlineData("Windows", CredentialPurpose.Windows)]
    [InlineData("bmcs", null)]
    [InlineData("Virtualisierung", CredentialPurpose.Virtualization)]
    [InlineData("vsphere", CredentialPurpose.Virtualization)]
    [InlineData("domäne", null)]
    public void Purpose_names_on_the_command_line(string? text, CredentialPurpose? expected) =>
        Assert.Equal(expected, CredentialPurposes.Parse(text));

    [Fact]
    public void Connects_to_the_discovered_address_not_the_reverse_dns_name()
    {
        var target = new Target { Address = "10.0.0.5", HostName = "zzzqa-web483.zzzqa.local" };
        Assert.Equal(new Uri("https://10.0.0.5/"), RedfishCollector.BaseUri(target));
        Assert.Equal("[fd00::5]", RedfishCollector.BaseUri(new Target { Address = "fd00::5", HostName = "x" }).Host);
    }

    [Fact]
    public async Task Later_401_on_one_resource_keeps_the_data_and_the_profile()
    {
        var profile = Profile();
        await using var server = new TestHttpServer(Bmc("public-localstorage", new() { ["/redfish/v1/Systems/437XR1138R2/Memory"] = (401, "{}") }), tls: true);
        var (ctx, output) = Context(profile);

        var data = await RedfishReader.ReadAsync(ctx, profile, server.BaseUri, Ct);

        Assert.False(profile.IsDisabled);
        Assert.Null(data["systems"]![0]!["memory"]);
        Assert.Single(data["systems"]![0]!["processors"]!.AsArray());
        Assert.Contains(output.Warnings, w => w.StartsWith("Arbeitsspeicher lesen", StringComparison.Ordinal) && w.Contains("401", StringComparison.Ordinal));
        // Nach der Ablehnung keine weitere Anfrage (jede wäre am BMC ein weiterer Fehlversuch).
        Assert.Equal("GET /redfish/v1/Systems/437XR1138R2/Memory HTTP/1.1", server.RequestLines.Last());
        Assert.Null(data["chassis"]);
        Assert.Equal(CollectStatus.Partial, output.Status);
    }

    [Fact]
    public async Task Long_texts_from_the_device_are_cut()
    {
        var sys = JsonNode.Parse(Fixture("public-localstorage", "Systems/437XR1138R2"))!;
        sys["Model"] = new string('x', RedfishReader.MaxTextLength * 3);
        var (data, _, server) = await Read("public-localstorage", new() { ["/redfish/v1/Systems/437XR1138R2"] = (200, sys.ToJsonString()) });
        await using var _s = server;
        Assert.Equal(RedfishReader.MaxTextLength + 1, ((string?)data["systems"]![0]!["model"])!.Length);
        // Gegenprobe: normale Texte bleiben unverändert.
        Assert.Equal("437XR1138R2", (string?)data["systems"]![0]!["serialNumber"]);
    }

    // ---------- Verweise ----------

    [Theory]
    [InlineData("/redfish/v1/Systems/1", true)]
    [InlineData("/redfish/v1", true)]
    [InlineData("/redfish/v1/Chassis/1U/Power#/PowerSupplies/0", true)]
    [InlineData("/redfish/v1/Systems/1/LogServices/Log/Entries?$skip=50", true)]
    [InlineData("https://127.0.0.1:1/redfish/v1/Systems/1", false)]
    [InlineData("https://10.0.0.9/redfish/v1/Systems/1", false)]
    [InlineData("//10.0.0.9/redfish/v1/Systems/1", false)]
    [InlineData("/redfish/v1/../../cgi-bin/x", false)]
    [InlineData("/redfish/v1/%2e%2e/%2e%2e/x", false)]
    [InlineData("/redfish/v1/..\\..\\x", false)]
    [InlineData("/redfish/v1x/Systems", false)]
    [InlineData("/api/x", false)]
    [InlineData("Systems/1", false)]
    public void Only_relative_links_below_the_service_are_followed(string link, bool followed)
    {
        var baseUri = new Uri("https://127.0.0.1:8443/");
        var uri = RedfishReader.Resolve(baseUri, link);
        Assert.Equal(followed, uri is not null);
        if (uri is not null) Assert.Equal("127.0.0.1:8443", uri.Authority);
    }

    [Fact]
    public async Task Link_to_another_host_in_scope_gets_no_request()
    {
        await using var other = new TestHttpServer(_ => TestHttpServer.Response(200, """{"Id":"x"}"""), tls: true);
        var systems = $$"""{"Members":[{"@odata.id":"https://127.0.0.1:{{other.Port}}/redfish/v1/Systems/x"},{"@odata.id":"/redfish/v1/Systems/437XR1138R2"}]}""";
        var (data, output, server) = await Read("public-localstorage", new() { ["/redfish/v1/Systems"] = (200, systems) });
        await using var _s = server;

        Assert.Empty(other.RequestLines);
        Assert.Equal(0, other.Connections);
        Assert.Contains(output.Warnings, w => w.Contains("außerhalb des Redfish-Dienstes", StringComparison.Ordinal));
        // Positivkontrolle: Der relative Verweis daneben wird gelesen.
        Assert.Equal("437XR1138R2", (string?)Assert.Single(data["systems"]!.AsArray())!["id"]);
    }

    [Fact]
    public async Task Pages_are_followed_once_and_a_looping_next_link_ends()
    {
        var page1 = """{"Members":[{"@odata.id":"/redfish/v1/Systems/437XR1138R2"}],"Members@odata.nextLink":"/redfish/v1/Systems?page=2"}""";
        // Seite 2 bettet ihr Mitglied ein und verweist auf sich selbst.
        var page2 = """{"Members":[{"@odata.id":"/redfish/v1/Systems/zzzqa-2","Id":"zzzqa-2","Model":"ZZZ QA Zwei"}],"Members@odata.nextLink":"/redfish/v1/Systems?page=2"}""";
        var (data, _, server) = await Read("public-localstorage", new()
        {
            ["/redfish/v1/Systems"] = (200, page1),
            ["/redfish/v1/Systems?page=2"] = (200, page2),
        });
        await using var _s = server;

        Assert.Equal(["437XR1138R2", "zzzqa-2"], data["systems"]!.AsArray().Select(s => (string?)s!["id"]));
        Assert.Single(Paths(server), p => p == "/redfish/v1/Systems?page=2");
    }

    // ---------- Ereignisprotokolle ----------

    [Fact]
    public async Task Events_keep_only_warnings_and_errors_newest_first_and_skip_lifecycle_logs()
    {
        const string services = """{"Members":[{"@odata.id":"/redfish/v1/Managers/BMC/LogServices/Log"},{"@odata.id":"/redfish/v1/Managers/BMC/LogServices/Lclog"}]}""";
        const string lclog = """{"Id":"Lclog","Name":"Lifecycle Log","Entries":{"@odata.id":"/redfish/v1/Managers/BMC/LogServices/Lclog/Entries"}}""";
        const string entries = """
            {"Members":[
              {"@odata.id":"/e/1","Severity":"OK","Created":"2026-11-20T10:00:00Z","Message":"ZZZ QA Info"},
              {"@odata.id":"/e/2","Severity":"Warning","Created":"2026-11-21T10:00:00Z","Message":"ZZZ QA Warnung"},
              {"@odata.id":"/e/3","Severity":"Critical","Created":"2026-11-25T10:00:00Z","Message":"ZZZ QA Fehler"},
              {"@odata.id":"/e/4","Severity":"Warning","Created":"2026-11-26T10:00:00Z","Message":"Login failed for user zzzqa-root from 10.0.0.9","MessageId":"USR0031"},
              {"@odata.id":"/e/5","Severity":"Warning","Created":"2026-11-26T11:00:00Z","Message":"ZZZ QA Remote session started","MessageId":"Base.1.0.Info"},
              {"@odata.id":"/e/6","Severity":"Critical","Created":"2026-11-24T10:00:00Z","Message":"ZZZ QA Event catalog initialized with errors"}
            ]}
            """;
        var (data, _, server) = await Read("public-localstorage", new()
        {
            ["/redfish/v1/Systems/437XR1138R2/LogServices"] = (200, """{"Members":[]}"""),
            ["/redfish/v1/Managers/BMC/LogServices"] = (200, services),
            ["/redfish/v1/Managers/BMC/LogServices/Lclog"] = (200, lclog),
            ["/redfish/v1/Managers/BMC/LogServices/Log/Entries"] = (200, entries),
        });
        await using var _s = server;

        var events = data["events"]!;
        // Anmelde- und Sitzungsmeldungen fehlen (Benutzernamen, Adressen); „catalog initialized“ ist keine Anmeldung (Gegenprobe).
        Assert.Equal(["ZZZ QA Fehler", "ZZZ QA Event catalog initialized with errors", "ZZZ QA Warnung"],
            events["entries"]!.AsArray().Select(e => (string?)e!["message"]));
        Assert.Equal(2L, (long?)events["critical"]);
        Assert.Equal(1L, (long?)events["warning"]);
        Assert.DoesNotContain(Paths(server), p => p.Contains("Lclog/Entries", StringComparison.Ordinal));
        // Gegenprobe: Das normale Protokoll daneben wurde gelesen.
        Assert.Contains("/redfish/v1/Managers/BMC/LogServices/Log/Entries", Paths(server));
    }

    [Fact]
    public async Task Log_entries_given_only_as_links_are_not_fetched_one_by_one()
    {
        var (data, output, server) = await Read("public-localstorage", new()
        {
            ["/redfish/v1/Systems/437XR1138R2/LogServices"] = (200, """{"Members":[]}"""),
            ["/redfish/v1/Managers/BMC/LogServices/Log/Entries"] = (200, """{"Members":[{"@odata.id":"/redfish/v1/Managers/BMC/LogServices/Log/Entries/1"}]}"""),
        });
        await using var _s = server;
        Assert.DoesNotContain("/redfish/v1/Managers/BMC/LogServices/Log/Entries/1", Paths(server));
        Assert.Contains(output.Warnings, w => w.Contains("nur als Verweise", StringComparison.Ordinal));
        Assert.Empty(data["events"]!["entries"]!.AsArray());
    }

    // ---------- Dokument ----------

    private static List<string> HardwareTexts(params CollectorOutput[] outputs) =>
        DocumentBuilder.Build("ZZZ QA Kunde", outputs, DateTimeOffset.Now).Sections.SingleOrDefault(s => s.Title == "Server-Hardware") is { } s
            ? WindowsDetailsTests.Texts(s).ToList()
            : [];

    [Fact]
    public async Task Document_shows_hardware_problems_and_links_the_windows_server()
    {
        var (_, output, server) = await Read("public-rackmount1");
        await using var _s = server;
        var windows = new CollectorOutput { Collector = "windows", Target = "10.0.0.20", Category = CollectorCategory.Windows };
        windows.Data["os"] = new JsonObject { ["Caption"] = "Windows Server 2022" };
        windows.Data["computerSystem"] = new JsonObject { ["DNSHostName"] = "zzzqa-web483" };
        windows.Data["bios"] = new JsonObject { ["SerialNumber"] = "437XR1138R2" };

        var texts = HardwareTexts(output, windows);

        Assert.Contains("Contoso 3500 (437XR1138R2)", texts);
        Assert.Contains("zzzqa-web483", texts);
        Assert.Contains(texts, t => t.StartsWith("Komponenten mit Warnung oder Fehler:", StringComparison.Ordinal) && t.Contains("Power Supply Bay 1 (Warnung)", StringComparison.Ordinal));
        Assert.Contains(texts, t => t.Contains("predicted failure", StringComparison.Ordinal));
        Assert.Contains("1.45.455b66-rev4", texts);
        Assert.Contains(texts, t => t.StartsWith("Keine Speicher-Controller über den Redfish-Standard gemeldet", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Document_assigns_chassis_per_server_and_marks_unread_parts()
    {
        // Zwei Server an einem BMC: der zweite in einem eigenen (nicht gemeldeten) Gehäuse; Firmware nicht lesbar.
        var systems = """{"Members":[{"@odata.id":"/redfish/v1/Systems/437XR1138R2"},{"@odata.id":"/redfish/v1/Systems/zzzqa-2","Id":"zzzqa-2","Manufacturer":"ZZZ QA","Model":"Blade","SerialNumber":"ZZZQA2","Links":{"Chassis":[{"@odata.id":"/redfish/v1/Chassis/Blade2"}]}}]}""";
        var (_, output, server) = await Read("public-rackmount1", new()
        {
            ["/redfish/v1/Systems"] = (200, systems),
            ["/redfish/v1/UpdateService/FirmwareInventory"] = (500, "{}"),
        });
        await using var _s = server;

        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [output], DateTimeOffset.Now).Sections.Single(s => s.Title == "Server-Hardware");
        var first = doc.Subsections.Single(s => s.Title == "Contoso 3500 (437XR1138R2)");
        var blade = doc.Subsections.Single(s => s.Title == "ZZZ QA Blade (ZZZQA2)");
        Assert.Contains(first.Subsections, s => s.Title == "Stromversorgung und Kühlung");
        // Das Netzteil mit Warnung gehört zum ersten Gehäuse, nicht zum Blade.
        Assert.DoesNotContain(blade.Subsections, s => s.Title == "Stromversorgung und Kühlung");
        Assert.DoesNotContain(WindowsDetailsTests.Texts(blade), t => t.Contains("Power Supply Bay 1", StringComparison.Ordinal));
        Assert.Contains(WindowsDetailsTests.Texts(blade), t => t.StartsWith("Firmware und Ereignisprotokoll des BMC stehen beim ersten Server", StringComparison.Ordinal));
        Assert.Contains(WindowsDetailsTests.Texts(first.Subsections.Single(s => s.Title == "Firmware")), t => t.StartsWith("nicht gelesen", StringComparison.Ordinal));
        Assert.Contains("2 Server wurden über ihr Management-Board (BMC, Redfish) gelesen.", WindowsDetailsTests.Texts(doc));
    }

    [Fact]
    public async Task Document_without_problems_has_no_problem_note()
    {
        // Gegenprobe: Ohne gestörte Teile kein Hinweis (Netzteil-Warnung der Beispieldaten entfernt).
        var power = JsonNode.Parse(Fixture("public-localstorage", "Chassis/1U/Power"))!;
        foreach (var p in power["PowerSupplies"]!.AsArray()) p!["Status"]!["Health"] = "OK";
        var (_, output, server) = await Read("public-localstorage", new() { ["/redfish/v1/Chassis/1U/Power"] = (200, power.ToJsonString()) });
        await using var _s = server;

        var texts = HardwareTexts(output);
        Assert.Contains("Contoso 3500RX (437XR1138R2)", texts);
        Assert.DoesNotContain(texts, t => t.StartsWith("Komponenten mit Warnung oder Fehler:", StringComparison.Ordinal));
    }
}
