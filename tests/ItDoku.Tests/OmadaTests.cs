using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Wlan;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// Omada über die Open API (API-Schlüssel oder Client-ID und Secret) gegen einen nachgebauten Controller: Abbildung ins
/// gemeinsame WLAN-Modell, keine Geheimnisse in Daten, Hinweisen, Dokument und Audit, Erkennung ohne Zugangsdaten, Token,
/// Fehlercodes im Rumpf. Nicht lokal testbar: ein echter Controller (ob /api/info ohne Anmeldung antwortet, Form des
/// Schlüssel-Headers, Antworten bei fehlenden Rechten, Hardware-Controller auf 443).
/// </summary>
public sealed class OmadaTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal static CredentialProfile KeyProfile(string secret = OmadaFake.Key) => new()
    {
        Name = "ZZZ QA Omada-Schlüssel", Kind = CredentialKind.ApiKey, UserName = "omada", Purpose = CredentialPurpose.Wlan, Secret = CredentialProfile.ToSecure(secret),
    };

    internal static CredentialProfile ClientProfile(string secret = OmadaFake.ClientSecret) => KeyProfile($"{OmadaFake.ClientId}:{secret}");

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(OmadaFake fake, CredentialProfile profile, string suffix = "")
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"omada:{server.Port}{suffix}")]).Single();
        var output = new CollectorOutput { Collector = "wlan", Target = target.Address, Category = CollectorCategory.Network, CollectedAt = DateTimeOffset.Now };
        var audit = new MemoryAuditSink();
        var ctx = new CollectContext(target, profile, Settings(audit), output, _ => { }, Ct);
        try
        {
            await new WlanCollector().CollectAsync(ctx, Ct);
            return (output, null, audit);
        }
        catch (Exception ex)
        {
            return (output, ex, audit);
        }
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string name) => d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, "name") == name);

    private static string J(JsonNode? node) => node is null ? "" : string.Join(",", node.AsArray().Select(x => x!.ToString()));

    private static string DocumentText(CollectorOutput output) =>
        string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections));

    /// <summary>Kein Geheimnis in Daten, Hinweisen, Dokument oder Audit; Gegenprobe: die Antworten enthalten sie.</summary>
    private static void NoSecrets(OmadaFake fake, CollectorOutput output, MemoryAuditSink audit)
    {
        var everything = new StringBuilder()
            .Append(output.Data.ToJsonString())
            .AppendJoin("\n", output.Warnings).AppendJoin("\n", output.Errors)
            .AppendJoin("\n", audit.Entries.Select(e => $"{e.Target} {e.Operation} {e.Outcome} {e.Detail}"))
            .Append(DocumentText(output))
            .ToString();
        foreach (var secret in OmadaFake.Secrets.Append(OmadaFake.Key).Append(OmadaFake.ClientSecret).Append("AT-zzzqa-token"))
            Assert.DoesNotContain(secret, everything, StringComparison.OrdinalIgnoreCase);
        var responses = string.Join("\n", fake.Responses);
        Assert.All(OmadaFake.Secrets.Where(s => !s.Contains('@', StringComparison.Ordinal)), s => Assert.Contains(s, responses, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Key_reads_a_controller_into_the_common_model()
    {
        var fake = new OmadaFake();
        var (output, error, audit) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Empty(output.Errors);
        var d = output.Data["wlan"]!;
        Assert.Equal(("omada", "TP-Link", "Omada Hardware-Controller OC200", "6.4.0.12", "Open API (API-Schlüssel)", "zzzqa-omada"),
            (Str(d, "platform"), Str(d, "vendor"), Str(d["system"], "controller"), Str(d["system"], "version"), Str(d["system"], "api"), Str(d["system"], "hostname")));
        Assert.Equal(("ZZZQA Zentrale", "Office"), (Str(d["sites"]![0], "name"), Str(d["sites"]![0], "reference")));

        var ap = Named(d, "devices", "ZZZQA AP Flur");
        Assert.Equal(("Access Point", "EAP245(EU) v3.0", "192.0.2.21", "02-00-00-00-00-01", "5.1.0", "verbunden", "true"),
            (Str(ap, "type"), Str(ap, "model"), Str(ap, "ip"), Str(ap, "mac"), Str(ap, "firmware"), Str(ap, "state"), Str(ap, "connected")));
        Assert.Equal(("getrennt", "false"), (Str(Named(d, "devices", "ZZZQA Switch"), "state"), Str(Named(d, "devices", "ZZZQA Switch"), "connected")));
        // Wartet auf Übernahme: kein Ausfall, also kein „verbunden“-Wert.
        var router = Named(d, "devices", "ZZZQA Router");
        Assert.Equal(("Gateway", "wartet auf Übernahme", null), (Str(router, "type"), Str(router, "state"), Str(router, "connected")));

        var lan = Named(d, "networks", "ZZZQA LAN");
        Assert.Equal(("1", "192.0.2.1/24", "Gateway-Schnittstelle", "true"), (Str(lan, "vlan"), Str(lan, "subnet"), Str(lan, "purpose"), Str(lan, "dhcp")));
        Assert.Equal(("40-41", "nur VLAN (ohne Gateway-Schnittstelle)"), (Str(Named(d, "networks", "ZZZQA Kameras"), "vlan"), Str(Named(d, "networks", "ZZZQA Kameras"), "purpose")));

        var nps = Named(d, "radius", "ZZZQA NPS");
        Assert.Equal(("192.0.2.10:1812", "192.0.2.10:1813"), (J(nps["servers"]), J(nps["accounting"])));
        Assert.Equal("eingebauter RADIUS-Server des Controllers", J(Named(d, "radius", "ZZZQA Intern")["servers"]));

        var office = Named(d, "ssids", "ZZZQA Büro");
        Assert.Equal(("true", "WPA-Personal", "personal", "2,4 GHz,5 GHz", "false", "false"),
            (Str(office, "enabled"), Str(office, "security"), Str(office, "securityClass"), J(office["bands"]), Str(office, "hidden"), Str(office, "guest")));
        var guest = Named(d, "ssids", "ZZZQA Gast");
        Assert.Equal(("offen", "30", "ZZZQA Gast", "true", "5 GHz"), (Str(guest, "security"), Str(guest, "vlan"), Str(guest, "network"), Str(guest, "guest"), J(guest["bands"])));
        var radius = Named(d, "ssids", "ZZZQA Radius");
        Assert.Equal(("false", "WPA-Enterprise", "true", "2,4 GHz,5 GHz,6 GHz"), (Str(radius, "enabled"), Str(radius, "security"), Str(radius, "hidden"), J(radius["bands"])));

        // Administratoren: nur Name und Rolle, keine E-Mail.
        var admin = Assert.Single(d["admins"]!.AsArray())!;
        Assert.Equal(["name", "role"], admin.AsObject().Select(p => p.Key).Order());
        Assert.Equal(("zzzqa-admin", "Master Administrator"), (Str(admin, "name"), Str(admin, "role")));

        var findings = J(d["findings"]);
        Assert.Contains("SSID „ZZZQA Gast“ (Site ZZZQA Zentrale) ist offen", findings, StringComparison.Ordinal);
        Assert.Contains("1 Gerät ist nicht mit dem Controller verbunden: ZZZQA Switch.", findings, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA Router", findings, StringComparison.Ordinal);
        Assert.Contains(output.Warnings, w => w.Contains("WPA-Version", StringComparison.Ordinal));
        NoSecrets(fake, output, audit);
        Assert.Contains(fake.Responses, r => r.Contains("zzzqa@example.invalid", StringComparison.Ordinal));

        // Erkennung ohne Schlüssel, danach nur mit Schlüssel; nie die Einzelansicht einer SSID, nie ein POST.
        var first = fake.Requests.First();
        Assert.Equal("/api/info", first.Path);
        Assert.DoesNotContain("Authorization", first.Raw, StringComparison.OrdinalIgnoreCase);
        Assert.All(fake.Requests.Where(r => r.Path.StartsWith("/openapi/", StringComparison.Ordinal)),
            r => Assert.Contains("Authorization: Bearer " + OmadaFake.Key, r.Raw, StringComparison.Ordinal));
        Assert.All(fake.Requests, r => Assert.Equal("GET", r.Method));
        Assert.DoesNotContain(fake.Requests, r => r.Path.Contains("/ssids/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Document_shows_the_controller_chapter()
    {
        var (output, error, _) = await Collect(new OmadaFake(), KeyProfile());
        Assert.Null(error);
        var text = DocumentText(output);
        Assert.Contains("zzzqa-omada", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Gast | ja | offen | ZZZQA Gast (VLAN 30) | 5 GHz", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA NPS | 192.0.2.10:1812 | 192.0.2.10:1813", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA AP Flur | Access Point | EAP245(EU) v3.0 | 192.0.2.21 | 02-00-00-00-00-01 | 5.1.0 | verbunden", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-admin | Master Administrator", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Client_credentials_get_a_token_and_read_without_admins()
    {
        var fake = new OmadaFake(version: "5.15.20.18");
        var (output, error, audit) = await Collect(fake, ClientProfile());
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Equal("Open API (Client-ID und Secret)", Str(d["system"], "api"));
        Assert.Equal(3, d["devices"]!.AsArray().Count);
        // Die Benutzerliste gibt es nicht mit Client-ID und Secret: keine leere Liste, sondern ein Hinweis.
        Assert.Null(d["admins"]);
        Assert.Contains(output.Warnings, w => w.StartsWith("Administratoren:", StringComparison.Ordinal));
        NoSecrets(fake, output, audit);

        var token = Assert.Single(fake.Requests, r => r.Method == "POST");
        Assert.Equal(("/openapi/authorize/token", "grant_type=client_credentials"), (token.Path, token.Query));
        var body = System.Text.Json.JsonDocument.Parse(token.Raw.Split("\r\n\r\n", 2)[1]).RootElement;
        Assert.Equal((OmadaFake.Id, OmadaFake.ClientId, OmadaFake.ClientSecret),
            (body.GetProperty("omadacId").GetString(), body.GetProperty("client_id").GetString(), body.GetProperty("client_secret").GetString()));
        Assert.All(fake.Requests.Where(r => r.Method == "GET" && r.Path.StartsWith("/openapi/", StringComparison.Ordinal)),
            r => Assert.Contains("Authorization: AccessToken=AT-zzzqa-token-1", r.Raw, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Wrong_client_secret_is_rejected_here_after_the_token_request_only()
    {
        var fake = new OmadaFake();
        var (_, error, _) = await Collect(fake, ClientProfile("zzzqa-falsch"));
        Assert.True(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.Single(fake.Requests, r => r.Method == "POST");
        Assert.DoesNotContain(fake.Requests, r => r.Path.StartsWith("/openapi/v", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Wrong_key_is_rejected_here_after_one_request()
    {
        var fake = new OmadaFake();
        var (_, error, _) = await Collect(fake, KeyProfile("AK-zzzqa-falsch"));
        Assert.True(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.Single(fake.Requests, r => r.Path.StartsWith("/openapi/", StringComparison.Ordinal));
        // Ebenso, wenn der Controller mit 401 statt mit einem Fehlercode antwortet.
        var http401 = new OmadaFake { Override = (_, _) => TestHttpServer.Response(401, "{}") };
        var (_, error401, _) = await Collect(http401, KeyProfile());
        Assert.True(Assert.IsType<AuthenticationFailedException>(error401).TargetOnly);
    }

    [Theory]
    [InlineData("6.3.0.8", true, "erst ab Controller 6.4")]
    [InlineData("5.9.31", true, "noch keine Open API")]
    [InlineData("5.9.31", false, "noch keine Open API")]
    public async Task Too_old_controllers_get_no_credentials_and_hand_over(string version, bool key, string hint)
    {
        var fake = new OmadaFake(version);
        var (_, error, _) = await Collect(fake, key ? KeyProfile() : ClientProfile());
        Assert.Contains(hint, Assert.IsType<ProfileNotSuitableException>(error).Message, StringComparison.Ordinal);
        Assert.Equal(["/api/info"], fake.Requests.Select(r => r.Path));
    }

    [Fact]
    public async Task Key_on_an_older_controller_hands_over_to_the_client_profile_through_the_runner()
    {
        var fake = new OmadaFake(version: "6.3.0.8");
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var store = RunStore.Create(dir, "ZZZ QA Kunde", DateTimeOffset.Now);
            var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"omada:{server.Port}")]).Single();
            var runner = new CollectionRunner(Settings(new MemoryAuditSink()), store, new SyncProgress<RunEvent>(_ => { }), new RunOptions { Parallelism = 1 });
            var key = KeyProfile();
            var client = ClientProfile();
            var output = Assert.Single(await runner.RunAsync([new CollectJob(target, new WlanCollector(), [key, client])], Ct));
            Assert.Equal(CollectStatus.Ok, output.Status);
            Assert.Equal("Open API (Client-ID und Secret)", Str(output.Data["wlan"]!["system"], "api"));
            Assert.False(key.IsDisabled);
            Assert.False(client.IsDisabled);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Other_service_on_the_port_gets_no_credentials_unless_the_omada_id_is_listed()
    {
        var fake = new OmadaFake { NoInfo = true };
        var (_, error, _) = await Collect(fake, KeyProfile());
        Assert.Contains("omada@<Omada-ID>", Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        Assert.Equal(["/api/info"], fake.Requests.Select(r => r.Path));
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains(OmadaFake.Key, StringComparison.Ordinal));

        // Gegenprobe: Mit eingetragener Omada-ID liest ITDoku auch ohne /api/info.
        var listed = new OmadaFake { NoInfo = true };
        var (output, listedError, _) = await Collect(listed, ClientProfile(), "@" + OmadaFake.Id);
        Assert.Null(listedError);
        Assert.Equal(3, output.Data["wlan"]!["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task A_listed_omada_id_wins_over_the_one_from_api_info()
    {
        var fake = new OmadaFake();
        var (_, error, _) = await Collect(fake, KeyProfile(), "@ffffffffffffffffffffffffffffffff");
        Assert.Contains("kennt die Omada-ID", Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        Assert.Contains(fake.Requests, r => r.Path.StartsWith("/openapi/v1/ffffffffffffffffffffffffffffffff/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Older_controllers_without_v2_are_read_through_the_v1_lists()
    {
        var fake = new OmadaFake(version: "5.13.30.8") { NoV2 = true };
        var (output, error, _) = await Collect(fake, ClientProfile());
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Equal(3, d["ssids"]!.AsArray().Count);
        Assert.Equal(3, d["networks"]!.AsArray().Count);
        Assert.Contains(fake.Requests, r => r.Path.EndsWith($"/wlans/{OmadaFake.WlanGroup}/ssids", StringComparison.Ordinal));
        Assert.Contains(fake.Requests, r => r.Path == $"/openapi/v1/{OmadaFake.Id}/sites/{OmadaFake.Site}/lan-networks");
        Assert.DoesNotContain(output.Warnings, w => w.Contains("nicht lesbar", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_expired_token_is_renewed_once()
    {
        var fake = new OmadaFake { ExpireOnce = true };
        var (output, error, _) = await Collect(fake, ClientProfile());
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Equal(2, fake.Requests.Count(r => r.Method == "POST"));
        Assert.Equal("zzzqa-omada", Str(output.Data["wlan"]!["system"], "hostname"));
    }

    [Fact]
    public async Task An_expired_key_after_the_first_answer_costs_only_that_section()
    {
        var fake = new OmadaFake { ExpireOnce = true };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, e => e.Contains("-44112", StringComparison.Ordinal));
        Assert.Null(Str(output.Data["wlan"]!["system"], "hostname"));
        Assert.Equal(3, output.Data["wlan"]!["devices"]!.AsArray().Count);
    }

    [Theory]
    [InlineData("""{"errorCode":-1505,"msg":"no permission"}""", 200)]
    [InlineData("""{"errorCode":-1005,"msg":"Operation forbidden"}""", 200)]
    [InlineData("{}", 403)]
    public async Task Missing_rights_cost_only_that_section(string body, int status)
    {
        var fake = new OmadaFake { Override = (p, _) => p.EndsWith("/devices", StringComparison.Ordinal) ? TestHttpServer.Response(status, body) : null };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Empty(output.Data["wlan"]!["devices"]!.AsArray());
        Assert.Equal(3, output.Data["wlan"]!["ssids"]!.AsArray().Count);
        Assert.Contains(output.Warnings, w => w.StartsWith("Geräte: nicht lesbar", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_401_after_the_first_answer_costs_only_that_section()
    {
        var fake = new OmadaFake { Override = (p, _) => p.EndsWith("/profiles/radius", StringComparison.Ordinal) ? TestHttpServer.Response(401, "{}") : null };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, e => e.Contains("HTTP 401", StringComparison.Ordinal));
        Assert.Equal(3, output.Data["wlan"]!["ssids"]!.AsArray().Count);
    }

    [Fact]
    public async Task Device_text_in_error_messages_has_no_control_characters()
    {
        var fake = new OmadaFake { Override = (p, _) => p.EndsWith("/devices", StringComparison.Ordinal)
            ? TestHttpServer.Response(200, """{"errorCode":-39999,"msg":"kaputt\u001b[2J‮umgedreht"}""") : null };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        var message = Assert.Single(output.Warnings, e => e.Contains("-39999", StringComparison.Ordinal));
        Assert.DoesNotContain(message, c => char.IsControl(c) || c == '‮');
        Assert.Contains("kaputt", message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Paging_stops_although_the_total_count_is_wrong()
    {
        var fake = new OmadaFake { LyingTotal = true };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Equal(3, output.Data["wlan"]!["devices"]!.AsArray().Count);
        Assert.Equal(["page=1&pageSize=1000", "page=2&pageSize=1000", "page=3&pageSize=1000", "page=4&pageSize=1000"],
            fake.Requests.Where(r => r.Path.EndsWith("/devices", StringComparison.Ordinal)).Select(r => r.Query));
    }

    [Fact]
    public async Task A_missing_follow_up_page_is_reported_as_incomplete()
    {
        var fake = new OmadaFake
        {
            LyingTotal = true,
            Override = (p, q) => p.EndsWith("/devices", StringComparison.Ordinal) && q.StartsWith("page=2&", StringComparison.Ordinal)
                ? TestHttpServer.Response(404, "{}") : null,
        };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Single(output.Data["wlan"]!["devices"]!.AsArray());
        Assert.Contains(output.Warnings, w => w.StartsWith("Geräte: Liste nicht vollständig", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Ids_in_an_unexpected_form_stop_with_a_clear_message()
    {
        var fake = new OmadaFake { Override = (p, _) => p == "sites" ? TestHttpServer.Response(200, """{"errorCode":0,"result":{"totalRows":1,"data":[{"siteId":"../x","name":"ZZZQA"}]}}""") : null };
        var (_, error, _) = await Collect(fake, KeyProfile());
        Assert.Contains("unerwarteter Form", Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        Assert.DoesNotContain(fake.Requests, r => r.Path.Contains("/sites/", StringComparison.Ordinal));
    }

    // ---------- Geräteliste und Profile ----------

    [Fact]
    public void Listing_with_port_and_omada_id()
    {
        Assert.Equal((WlanPlatforms.All.Single(p => p.Id == "omada"), 8043), WlanPlatforms.Parse("omada"));
        Assert.Equal(443, WlanPlatforms.Parse("omada:443")!.Value.Port);
        Assert.Equal(OmadaFake.Id, WlanPlatforms.ControllerId("omada:443@" + OmadaFake.Id));
        Assert.Equal(OmadaFake.Id, WlanPlatforms.ControllerId("omada@" + OmadaFake.Id));
        Assert.Null(WlanPlatforms.ControllerId("omada:443"));
        // Gegenproben: Kennung nur bei Omada und nur aus Buchstaben und Ziffern.
        Assert.Null(WlanPlatforms.Parse("unifi@" + OmadaFake.Id));
        Assert.Null(WlanPlatforms.Parse("omada@../x"));
        Assert.Null(WlanPlatforms.Parse("omada@"));
        Assert.Null(DeviceList.EntryProblem("192.0.2.7", "omada:443@" + OmadaFake.Id));
        Assert.Contains("nur bei Omada", DeviceList.EntryProblem("192.0.2.7", "unifi@abc"), StringComparison.Ordinal);
        Assert.Contains("Port", DeviceList.EntryProblem("192.0.2.7", "omada:0"), StringComparison.Ordinal);

        var t = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.7", "omada@" + OmadaFake.Id)]).Single();
        Assert.Equal(OmadaFake.Id, WlanPlatforms.ListedControllerId(t));
        // Ein späterer Eintrag ohne Kennung nimmt die alte nicht mit.
        Assert.Null(WlanPlatforms.ListedControllerId(DeviceList.Apply([t], [new NetworkDeviceEntry("192.0.2.7", "omada")]).Single()));
    }

    [Fact]
    public void Only_omada_keys_go_to_omada_controllers()
    {
        var omada = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.7", "omada")]).Single();
        var unifi = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.5", "unifi")]).Single();
        var collector = new WlanCollector();
        Assert.True(CollectorCatalog.Fits(collector, KeyProfile(), omada));
        Assert.True(CollectorCatalog.Fits(collector, ClientProfile(), omada));
        // Kein UniFi-Konto oder -Schlüssel an Omada und umgekehrt (Gegenprobe: an ihre eigene Plattform schon).
        Assert.False(CollectorCatalog.Fits(collector, UniFiTests.LoginProfile(), omada));
        Assert.False(CollectorCatalog.Fits(collector, UniFiTests.KeyProfile(), omada));
        Assert.False(CollectorCatalog.Fits(collector, KeyProfile(), unifi));
        Assert.True(CollectorCatalog.Fits(collector, UniFiTests.LoginProfile(), unifi));
        Assert.DoesNotContain(CollectorCatalog.All.Where(c => c is not WlanCollector), c => CollectorCatalog.Fits(c, KeyProfile(), omada));
    }

    [Fact]
    public void Command_line_hint_for_omada_needs_its_key()
    {
        var entries = RunPlanning.ParseNetworkDevices("192.0.2.7=omada:443@" + OmadaFake.Id + " 192.0.2.5=unifi");
        // Ein WLAN-Konto (--user) deckt UniFi ab, Omada nicht: Dort hilft nur der Schlüssel.
        var hint = Assert.Single(RunPlanning.ListingsWithoutProfile(entries, [], CredentialPurpose.Wlan));
        Assert.StartsWith("192.0.2.7 (TP-Link Omada)", hint, StringComparison.Ordinal);
        Assert.Contains("--wlan-key omada)", hint, StringComparison.Ordinal);
        Assert.DoesNotContain("--user", hint, StringComparison.Ordinal);
        Assert.Empty(RunPlanning.ListingsWithoutProfile(entries, ["omada"], CredentialPurpose.Wlan));
        Assert.Empty(RunPlanning.Validate(new ProjectDefinition { Customer = "ZZZ QA", OutputDirectory = "x", Ranges = ["192.0.2.0/24"], NetworkDevices = entries }, []));
    }

    [Fact]
    public void Profile_checks_for_omada_keys()
    {
        Assert.Null(CollectorCatalog.ProfileProblem(KeyProfile()));
        Assert.Null(CollectorCatalog.ProfileProblem(ClientProfile()));
        Assert.NotNull(CollectorCatalog.ProfileProblem(KeyProfile("AK zzzqa")));
        Assert.NotNull(CollectorCatalog.ProfileProblem(KeyProfile("zzzqa/client:secret")));
        Assert.NotNull(CollectorCatalog.ProfileProblem(KeyProfile("zzzqaclient:")));
        Assert.NotNull(CollectorCatalog.ProfileProblem(KeyProfile("zzzqaä")));
        Assert.Contains(ApiKeyPlatforms.All, p => p.Id == "omada" && p.Purpose == CredentialPurpose.Wlan);
        // Die UniFi-Prüfung bleibt (Gegenprobe: ein UniFi-Schlüssel darf einen Doppelpunkt enthalten).
        Assert.Null(CollectorCatalog.ProfileProblem(UniFiTests.KeyProfile("zzzqa:unifi")));
    }

    [Fact]
    public void Discovery_settings_never_reach_a_controller_with_credentials()
    {
        var discovery = Settings(new MemoryAuditSink()).ForDiscovery(TimeSpan.FromSeconds(3));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeOmadaApi(discovery, KeyProfile(), "127.0.0.1", 8043, null));
        Assert.Throws<ArgumentException>(() => new SafeOmadaApi(Settings(new MemoryAuditSink()), UniFiTests.LoginProfile(), "127.0.0.1", 8043, null));
        Assert.Throws<ArgumentException>(() => new SafeOmadaApi(Settings(new MemoryAuditSink()), KeyProfile(), "127.0.0.1", 8043, "../x"));
        // Positivkontrolle: mit geprüften Zertifikaten geht es.
        using var ok = new SafeOmadaApi(Settings(new MemoryAuditSink()), KeyProfile(), "127.0.0.1", 8043, OmadaFake.Id);
    }

    // ---------- Befunde aus dem Review ----------

    private static string Err(int code, string msg) =>
        TestHttpServer.Response(200, JsonSerializer.Serialize(new Dictionary<string, object> { ["errorCode"] = code, ["msg"] = msg }));

    private static string Ssids(params string[] items) =>
        OmadaFake.Ok($"{{\"totalRows\":{items.Length},\"currentPage\":1,\"currentSize\":1000,\"data\":[{string.Join(",", items)}]}}");

    [Fact]
    public void Omada_id_keeps_its_case_in_the_listing()
    {
        const string upper = "0A1B2C3D4E5F60718293A4B5C6D7E8F9";
        var entry = Assert.Single(RunPlanning.ParseNetworkDevices("192.0.2.7=OMADA:443@" + upper));
        // Plattform klein (Gegenprobe), Kennung wie eingegeben.
        Assert.Equal("omada:443@" + upper, entry.Platform);
        Assert.Equal(upper, WlanPlatforms.ControllerId(entry.Platform));
        Assert.Equal("unifi:8443", Assert.Single(RunPlanning.ParseNetworkDevices("192.0.2.5=UniFi:8443")).Platform);
    }

    [Fact]
    public async Task Device_messages_never_repeat_key_secret_or_token()
    {
        // Ein Gerät, das den Schlüssel in der Fehlermeldung wiederholt.
        var key = new OmadaFake { Override = (p, _) => p.EndsWith("/devices", StringComparison.Ordinal) ? Err(-39999, "bad key " + OmadaFake.Key + " here") : null };
        var (keyOutput, keyError, keyAudit) = await Collect(key, KeyProfile());
        Assert.Null(keyError);
        var message = Assert.Single(keyOutput.Warnings, w => w.Contains("-39999", StringComparison.Ordinal));
        Assert.Contains("bad key *** here", message, StringComparison.Ordinal);
        Assert.Contains(key.Responses, r => r.Contains(OmadaFake.Key, StringComparison.Ordinal));
        NoSecrets(key, keyOutput, keyAudit);

        var client = new OmadaFake
        {
            Override = (p, _) => p.EndsWith("/devices", StringComparison.Ordinal)
                ? Err(-39999, $"client {OmadaFake.ClientId} secret {OmadaFake.ClientSecret} token AT-zzzqa-token-1") : null,
        };
        var (clientOutput, clientError, clientAudit) = await Collect(client, ClientProfile());
        Assert.Null(clientError);
        var clientMessage = Assert.Single(clientOutput.Warnings, w => w.Contains("-39999", StringComparison.Ordinal));
        Assert.DoesNotContain(OmadaFake.ClientId, clientMessage, StringComparison.Ordinal);
        Assert.Contains("secret ***", clientMessage, StringComparison.Ordinal);
        NoSecrets(client, clientOutput, clientAudit);
    }

    [Theory]
    [InlineData("""{"errorCode":-1,"msg":"Not Found"}""")]
    [InlineData("<html>Omada</html>")]
    public async Task V2_answering_otherwise_than_404_falls_back_to_v1(string body)
    {
        var fake = new OmadaFake(version: "5.13.30.8") { V2Response = TestHttpServer.Response(200, body) };
        var (output, error, _) = await Collect(fake, ClientProfile());
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Equal((3, 3), (d["ssids"]!.AsArray().Count, d["networks"]!.AsArray().Count));
        Assert.Contains(fake.Requests, r => r.Path == $"/openapi/v1/{OmadaFake.Id}/sites/{OmadaFake.Site}/lan-networks");
        Assert.DoesNotContain(output.Warnings, w => w.Contains("nicht lesbar", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Unknown_security_types_are_reported_and_wpa_hint_only_for_wpa()
    {
        var odd = new OmadaFake
        {
            Override = (p, _) => p.EndsWith("/wireless-network/ssids", StringComparison.Ordinal)
                ? Ssids("""{"id":"s9","name":"ZZZQA Alt","description":true,"security":1,"broadcast":true}""",
                        """{"id":"s2","name":"ZZZQA Gast","description":true,"security":0,"broadcast":true}""")
                : null,
        };
        var (output, error, _) = await Collect(odd, KeyProfile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.Contains("unbekannte Sicherheitsart (Typ 1)", StringComparison.Ordinal));
        // Nur offene und unbekannte SSIDs: kein Hinweis auf die WPA-Version.
        Assert.DoesNotContain(output.Warnings, w => w.Contains("WPA-Version", StringComparison.Ordinal));

        // Gegenprobe: die normalen SSIDs (WPA-Personal, -Enterprise) mit WPA-Hinweis und ohne unbekannte Art.
        var (normal, _, _) = await Collect(new OmadaFake(), KeyProfile());
        Assert.DoesNotContain(normal.Warnings, w => w.Contains("unbekannte Sicherheitsart", StringComparison.Ordinal));
        Assert.Contains(normal.Warnings, w => w.Contains("WPA-Version", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Without_total_rows_full_pages_are_followed()
    {
        var full = string.Join(",", Enumerable.Range(0, 1000).Select(i => $$"""{"mac":"02-00-00-00-{{i / 256:x2}}-{{i % 256:x2}}","name":"ZZZQA {{i}}","type":"ap"}"""));
        var fake = new OmadaFake
        {
            Override = (p, q) => !p.EndsWith("/devices", StringComparison.Ordinal) ? null
                : q.StartsWith("page=1&", StringComparison.Ordinal) ? OmadaFake.Ok($"{{\"data\":[{full}]}}")
                : OmadaFake.Ok("""{"data":[{"mac":"02-00-00-00-ff-01","name":"ZZZQA letzte","type":"ap"}]}"""),
        };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Equal(["page=1&pageSize=1000", "page=2&pageSize=1000"], fake.Requests.Where(r => r.Path.EndsWith("/devices", StringComparison.Ordinal)).Select(r => r.Query));
        Assert.Contains(output.Data["wlan"]!["devices"]!.AsArray(), x => Str(x, "name") == "ZZZQA letzte");
        Assert.DoesNotContain(output.Warnings, w => w.Contains("nicht vollständig", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Total_rows_as_text_and_a_null_result_are_understood()
    {
        var fake = new OmadaFake
        {
            Override = (p, _) =>
                p.EndsWith("/devices", StringComparison.Ordinal) ? OmadaFake.Ok("""{"totalRows":"1","data":[{"mac":"02-00-00-00-00-01","name":"ZZZQA AP","type":"ap"}]}""")
                : p.EndsWith("/profiles/radius", StringComparison.Ordinal) ? TestHttpServer.Response(200, """{"errorCode":0,"msg":"Success.","result":null}""")
                : null,
        };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Single(fake.Requests, r => r.Path.EndsWith("/devices", StringComparison.Ordinal));
        Assert.Single(output.Data["wlan"]!["devices"]!.AsArray());
        // result: null heißt „keine“, nicht „nicht lesbar“.
        Assert.Empty(output.Data["wlan"]!["radius"]?.AsArray() ?? []);
        Assert.DoesNotContain(output.Warnings, w => w.Contains("RADIUS", StringComparison.Ordinal));

        // „totalRows“ als Text zählt: nennt er mehr, als kommt, ist die Liste unvollständig.
        var more = new OmadaFake
        {
            Override = (p, q) => !p.EndsWith("/devices", StringComparison.Ordinal) ? null
                : q.StartsWith("page=1&", StringComparison.Ordinal) ? OmadaFake.Ok("""{"totalRows":"5","data":[{"mac":"02-00-00-00-00-01","name":"ZZZQA AP","type":"ap"}]}""")
                : OmadaFake.Ok("""{"totalRows":"5","data":[]}"""),
        };
        var (moreOutput, _, _) = await Collect(more, KeyProfile());
        Assert.Equal(2, more.Requests.Count(r => r.Path.EndsWith("/devices", StringComparison.Ordinal)));
        Assert.Contains(moreOutput.Warnings, w => w.StartsWith("Geräte: Liste nicht vollständig", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_lying_total_is_reported_as_incomplete()
    {
        var fake = new OmadaFake { LyingTotal = true };
        var (output, _, _) = await Collect(fake, KeyProfile());
        Assert.Contains(output.Warnings, w => w.StartsWith("Geräte: Liste nicht vollständig", StringComparison.Ordinal));
        // Gegenprobe: mit stimmender Gesamtzahl kein Hinweis.
        var (normal, _, _) = await Collect(new OmadaFake(), KeyProfile());
        Assert.DoesNotContain(normal.Warnings, w => w.Contains("nicht vollständig", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_401_in_client_mode_renews_the_token_once()
    {
        var calls = 0;
        var fake = new OmadaFake
        {
            Override = (p, _) => p == "system/setting/controller-status" && Interlocked.Increment(ref calls) == 1 ? TestHttpServer.Response(401, "{}") : null,
        };
        var (output, error, _) = await Collect(fake, ClientProfile());
        Assert.Null(error);
        Assert.Equal(2, fake.Requests.Count(r => r.Method == "POST"));
        Assert.Equal("zzzqa-omada", Str(output.Data["wlan"]!["system"], "hostname"));

        // Gegenprobe: bleibt es bei 401, nur ein neues Token und nur dieser Abschnitt fehlt (keine Schleife).
        var always = new OmadaFake { Override = (p, _) => p == "system/setting/controller-status" ? TestHttpServer.Response(401, "{}") : null };
        var (alwaysOutput, alwaysError, _) = await Collect(always, ClientProfile());
        Assert.Null(alwaysError);
        Assert.Equal(2, always.Requests.Count(r => r.Method == "POST"));
        Assert.Contains(alwaysOutput.Warnings, w => w.Contains("HTTP 401", StringComparison.Ordinal));
        Assert.Equal(3, alwaysOutput.Data["wlan"]!["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task A_token_that_expires_again_costs_one_section_without_a_loop()
    {
        var fake = new OmadaFake { Override = (p, _) => p == "system/setting/controller-status" ? Err(-44112, "The access token has expired.") : null };
        var (output, error, _) = await Collect(fake, ClientProfile());
        Assert.Null(error);
        Assert.Equal(2, fake.Requests.Count(r => r.Method == "POST"));
        Assert.Contains(output.Warnings, w => w.Contains("-44112", StringComparison.Ordinal));
        Assert.Equal(3, output.Data["wlan"]!["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task Unknown_omada_id_at_the_token_stops_with_a_hint()
    {
        var fake = new OmadaFake();
        var (output, error, _) = await Collect(fake, ClientProfile(), "@ffffffffffffffffffffffffffffffff");
        Assert.Contains("kennt die Omada-ID", Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        Assert.Single(fake.Requests, r => r.Method == "POST");
        Assert.DoesNotContain(fake.Requests, r => r.Path.StartsWith("/openapi/v", StringComparison.Ordinal));
        // Eingetragene und gemeldete Omada-ID weichen ab: Hinweis.
        Assert.Contains(output.Warnings, w => w.Contains("weicht von der des Controllers", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_listed_id_equal_to_the_reported_one_gives_no_hint()
    {
        var fake = new OmadaFake();
        var (output, error, audit) = await Collect(fake, ClientProfile(), "@" + OmadaFake.Id);
        Assert.Null(error);
        Assert.DoesNotContain(output.Warnings, w => w.Contains("weicht", StringComparison.Ordinal));
        NoSecrets(fake, output, audit);
    }

    [Theory]
    [InlineData(429, "{}", "HTTP 429")]
    [InlineData(200, "<html>Wartung</html>", "kein JSON")]
    public async Task Rate_limit_and_non_json_cost_only_that_section(int status, string body, string hint)
    {
        var fake = new OmadaFake { Override = (p, _) => p.EndsWith("/devices", StringComparison.Ordinal) ? TestHttpServer.Response(status, body) : null };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Contains(output.Warnings, w => w.Contains(hint, StringComparison.Ordinal));
        Assert.Equal(3, output.Data["wlan"]!["ssids"]!.AsArray().Count);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("6.4.0.0", true)]
    [InlineData("5.12.0", false)]
    public async Task Versions_at_the_limit_or_unknown_are_read(string? version, bool key)
    {
        var fake = new OmadaFake(version);
        var (output, error, _) = await Collect(fake, key ? KeyProfile() : ClientProfile());
        Assert.Null(error);
        Assert.Equal(3, output.Data["wlan"]!["devices"]!.AsArray().Count);
        if (key) Assert.Contains(fake.Requests, r => r.Raw.Contains("Authorization: Bearer " + OmadaFake.Key, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Unreadable_sites_hand_over_to_the_next_profile()
    {
        var fake = new OmadaFake { Override = (p, _) => p == "sites" ? Err(-1005, "Operation forbidden") : null };
        var (_, error, _) = await Collect(fake, KeyProfile());
        Assert.Contains("Siteliste nicht lesbar", Assert.IsType<ProfileNotSuitableException>(error).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Admin_hint_depends_on_the_kind_of_access()
    {
        var fake = new OmadaFake { Override = (p, _) => p == "users" ? Err(-1005, "Operation forbidden") : null };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        var hint = Assert.Single(output.Warnings, w => w.StartsWith("Administratoren:", StringComparison.Ordinal));
        Assert.Contains("API-Schlüssel hat keine Rechte", hint, StringComparison.Ordinal);
        // Gegenprobe: mit Client-ID und Secret der Hinweis auf „Authorization Code“.
        var (client, _, _) = await Collect(new OmadaFake(), ClientProfile());
        Assert.Contains("Authorization Code", Assert.Single(client.Warnings, w => w.StartsWith("Administratoren:", StringComparison.Ordinal)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Legacy_groups_report_unreadable_ssids_and_are_capped_and_deduplicated()
    {
        var denied = new OmadaFake(version: "5.13.30.8")
        {
            NoV2 = true,
            Override = (p, _) => p.EndsWith($"/wlans/{OmadaFake.WlanGroup}/ssids", StringComparison.Ordinal) ? Err(-1005, "Operation forbidden") : null,
        };
        var (deniedOutput, deniedError, _) = await Collect(denied, ClientProfile());
        Assert.Null(deniedError);
        Assert.Contains(deniedOutput.Warnings, w => w.Contains("SSIDs", StringComparison.Ordinal) && w.Contains("nicht lesbar", StringComparison.Ordinal));

        // Dieselbe Gruppe zweimal gemeldet: nur eine Anfrage.
        var twice = new OmadaFake(version: "5.13.30.8")
        {
            NoV2 = true,
            Override = (p, _) => p.EndsWith("/wireless-network/wlans", StringComparison.Ordinal)
                ? OmadaFake.Ok("""[{"id":"@Wlan@","name":"A"},{"id":"@Wlan@","name":"B"}]""") : null,
        };
        var (twiceOutput, twiceError, _) = await Collect(twice, ClientProfile());
        Assert.Null(twiceError);
        Assert.Single(twice.Requests, r => r.Path.EndsWith($"/wlans/{OmadaFake.WlanGroup}/ssids", StringComparison.Ordinal));
        Assert.Equal(3, twiceOutput.Data["wlan"]!["ssids"]!.AsArray().Count);

        var groups = Enumerable.Range(0, 101).Select(i => $"c{i:x23}").ToList();
        var json = "[" + string.Join(",", groups.Append(groups[0]).Select(g => $$"""{"id":"{{g}}","name":"G"}""")) + "]";
        var many = new OmadaFake(version: "5.13.30.8")
        {
            NoV2 = true,
            Override = (p, _) => p.EndsWith("/wireless-network/wlans", StringComparison.Ordinal) ? OmadaFake.Ok(json)
                : p.Contains("/wireless-network/wlans/", StringComparison.Ordinal) ? Ssids() : null,
        };
        var (manyOutput, manyError, _) = await Collect(many, ClientProfile());
        Assert.Null(manyError);
        var perGroup = many.Requests.Where(r => r.Path.Contains("/wireless-network/wlans/", StringComparison.Ordinal)).Select(r => r.Path).ToList();
        Assert.Equal(OmadaReader.MaxWlanGroups, perGroup.Count);
        Assert.Equal(perGroup.Count, perGroup.Distinct().Count());
        Assert.Contains(manyOutput.Warnings, w => w.Contains($"mehr als {OmadaReader.MaxWlanGroups} WLAN-Gruppen", StringComparison.Ordinal));
    }
}
