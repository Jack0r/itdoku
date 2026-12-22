using System.Text;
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
/// UniFi via integration API (key) and old session API (user and password) against a simulated controller: mapping into the
/// common Wi-Fi model, notes, no secrets in data, notes, document and audit, only approved requests, detection of the variant
/// without credentials. Not testable locally: a real controller (response formats of other versions, name of the key header,
/// status page under UniFi OS, permissions of a read account, two-factor accounts).
/// </summary>
public sealed class UniFiTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    internal static CredentialProfile KeyProfile(string key = UniFiFake.Key) => new()
    {
        Name = "ZZZ QA UniFi key", Kind = CredentialKind.ApiKey, UserName = "unifi", Purpose = CredentialPurpose.Wlan, Secret = CredentialProfile.ToSecure(key),
    };

    internal static CredentialProfile LoginProfile(string password = UniFiFake.Password) => new()
    {
        Name = "ZZZ QA UniFi account", Kind = CredentialKind.UserPassword, UserName = UniFiFake.User, Purpose = CredentialPurpose.Wlan,
        Secret = CredentialProfile.ToSecure(password),
    };

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(UniFiFake fake, CredentialProfile profile)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"unifi:{server.Port}")]).Single();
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

    private static string J(JsonNode? node) => string.Join(",", node!.AsArray().Select(x => x!.ToString()));

    /// <summary>No secret from the responses in data, notes, document or audit; counter-check: the responses contain
    /// them.</summary>
    private static void NoSecrets(UniFiFake fake, CollectorOutput output, MemoryAuditSink audit)
    {
        var everything = new StringBuilder()
            .Append(output.Data.ToJsonString())
            .AppendJoin("\n", output.Warnings).AppendJoin("\n", output.Errors)
            .AppendJoin("\n", audit.Entries.Select(e => $"{e.Target} {e.Operation} {e.Outcome} {e.Detail}"))
            .Append(string.Join("\n", Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections)))
            .ToString();
        foreach (var secret in UniFiFake.Secrets)
            Assert.DoesNotContain(secret, everything, StringComparison.OrdinalIgnoreCase);
        var responses = string.Join("\n", fake.Requests.Select(r => fake.Respond(r.Raw)));
        Assert.Contains(UniFiFake.Secrets, s => responses.Contains(s, StringComparison.Ordinal));
    }

    internal static IEnumerable<string> Texts(IEnumerable<Section> sections)
    {
        foreach (var s in sections)
        {
            yield return s.Title;
            foreach (var b in s.Blocks)
                switch (b)
                {
                    case ParagraphBlock p: yield return p.Text; break;
                    case TableBlock t:
                        foreach (var row in t.Header is null ? t.Rows : t.Rows.Prepend(t.Header)) yield return string.Join(" | ", row);
                        if (t.Caption is not null) yield return t.Caption;
                        break;
                }
            foreach (var t in Texts(s.Subsections)) yield return t;
        }
    }

    [Fact]
    public async Task Document_shows_the_controller_chapter()
    {
        var fake = new UniFiFake(unifiOs: false, version: "8.6.9");
        var (output, error, _) = await Collect(fake, LoginProfile());
        Assert.Null(error);
        var text = string.Join("\n", Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections));
        Assert.Contains("WLAN controllers", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Office | yes | WPA2-Personal | ZZZQA LAN | 2.4 GHz, 5 GHz", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA Guest | yes | open | ZZZQA Guest (VLAN 30)", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA NPS | 192.0.2.10:1812 | 192.0.2.10:1813", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-admin | Super administrator", text, StringComparison.Ordinal);
        Assert.Contains("ZZZQA AP Hallway | Access Point | U7PG2 | 192.0.2.21 | 02:00:00:00:00:01 | 6.6.77 (update available) | connected", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Key_reads_a_unifi_os_controller_into_the_common_model()
    {
        var fake = new UniFiFake(unifiOs: true);
        var (output, error, audit) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Equal(("unifi", "UniFi OS", "10.0.162", "Integration API (API key)"),
            (Str(d, "platform"), Str(d["system"], "controller"), Str(d["system"], "version"), Str(d["system"], "api")));
        Assert.Equal(("ZZZQA Head Office", "default"), (Str(d["sites"]![0], "name"), Str(d["sites"]![0], "reference")));

        var ap = Named(d, "devices", "ZZZQA AP Hallway");
        Assert.Equal(("Access Point", "U7 Pro", "192.0.2.21", "7.0.83", "connected", "true"),
            (Str(ap, "type"), Str(ap, "model"), Str(ap, "ip"), Str(ap, "firmware"), Str(ap, "state"), Str(ap, "updateAvailable")));
        Assert.Equal("2.4 GHz channel 6 (20 MHz), 802.11be; 5 GHz channel 36 (80 MHz), 802.11be", Str(ap, "radios"));
        var gw = Named(d, "devices", "ZZZQA Gateway");
        Assert.Equal(("Gateway, Switch", "disconnected", "false"), (Str(gw, "type"), Str(gw, "state"), Str(gw, "connected")));

        Assert.Equal(("1", "192.0.2.1/24"), (Str(Named(d, "networks", "ZZZQA LAN"), "vlan"), Str(Named(d, "networks", "ZZZQA LAN"), "subnet")));
        Assert.Equal(("30", "198.51.100.1/24"), (Str(Named(d, "networks", "ZZZQA Guest"), "vlan"), Str(Named(d, "networks", "ZZZQA Guest"), "subnet")));
        Assert.Equal("192.0.2.10:1812", J(Named(d, "radius", "ZZZQA NPS")["servers"]));

        var office = Named(d, "ssids", "ZZZQA Office");
        Assert.Equal(("WPA2-Personal", "Default network", "2.4 GHz,5 GHz", "false"), (Str(office, "security"), Str(office, "network"), J(office["bands"]), Str(office, "hidden")));
        var guest = Named(d, "ssids", "ZZZQA Guest");
        Assert.Equal(("open", "ZZZQA Guest", "30", "true", "true"), (Str(guest, "security"), Str(guest, "network"), Str(guest, "vlan"), Str(guest, "guest"), Str(guest, "isolation")));
        var radius = Named(d, "ssids", "ZZZQA Radius");
        Assert.Equal(("WPA2-Enterprise", "ZZZQA NPS", "ZZZQA LAN", "true"), (Str(radius, "security"), Str(radius, "radiusProfile"), Str(radius, "network"), Str(radius, "hidden")));

        var findings = d["findings"]!.AsArray().Select(f => f!.ToString()).ToList();
        Assert.Contains(findings, f => f.StartsWith("SSID \"ZZZQA Guest\" (site ZZZQA Head Office) is open", StringComparison.Ordinal) && f.Contains("guest network", StringComparison.Ordinal));
        Assert.Contains("1 device is not connected to the controller: ZZZQA Gateway.", findings);
        Assert.Contains("The controller reports a firmware update for 1 device: ZZZQA AP Hallway.", findings);
        Assert.Null(d["admins"]);
        Assert.Contains(output.Warnings, w => w.StartsWith("Administrators: the Integration API does not provide", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Ok, output.Status);

        // Detection without key; the key goes only to the integration API, never to the SSID detail view, clients or hotspot.
        var requests = fake.Requests.ToList();
        Assert.All(requests.Where(r => r.Path.EndsWith("/status", StringComparison.Ordinal)), r => Assert.DoesNotContain(UniFiFake.Key, r.Raw, StringComparison.Ordinal));
        Assert.All(requests.Where(r => r.Raw.Contains(UniFiFake.Key, StringComparison.Ordinal)),
            r => Assert.StartsWith("/proxy/network/integration/v1/", r.Path, StringComparison.Ordinal));
        Assert.DoesNotContain(requests, r => r.Path.Contains("/wifi/broadcasts/", StringComparison.Ordinal) || r.Path.Contains("client", StringComparison.Ordinal)
                                             || r.Path.Contains("hotspot", StringComparison.Ordinal) || r.Method != "GET");
        NoSecrets(fake, output, audit);
    }

    [Fact]
    public async Task Key_on_network_9_reads_devices_and_says_what_is_missing()
    {
        var fake = new UniFiFake(unifiOs: false, version: "9.0.114");
        foreach (var p in new[] { "networks", "radius/profiles", "wifi/broadcasts" }) fake.Missing.Add($"sites/{UniFiFake.Site}/{p}");
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Equal(("UniFi Network Application (self-hosted)", 2), (Str(d["system"], "controller"), d["devices"]!.AsArray().Count));
        Assert.Empty(d["ssids"]!.AsArray());
        var hint = Assert.Single(output.Warnings, w => w.Contains("only from UniFi Network 10", StringComparison.Ordinal));
        Assert.Contains("Networks, RADIUS profiles, SSIDs", hint, StringComparison.Ordinal);
        Assert.Contains("(here 9.0.114)", hint, StringComparison.Ordinal);
        // Self-hosted: without /proxy/network.
        Assert.Contains(fake.Requests, r => r.Path == "/integration/v1/info");
        Assert.DoesNotContain(fake.Requests, r => r.Path.StartsWith("/proxy/network/integration", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Wrong_key_is_rejected_on_this_controller_only_after_one_request()
    {
        var fake = new UniFiFake(unifiOs: true);
        var (_, error, _) = await Collect(fake, KeyProfile("zzzqa-wrong-key"));
        var auth = Assert.IsType<AuthenticationFailedException>(error);
        Assert.True(auth.TargetOnly);
        Assert.Single(fake.Requests, r => r.Path.Contains("/integration/", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Paging_stops_although_the_total_count_is_wrong()
    {
        var fake = new UniFiFake(unifiOs: true) { LyingTotal = true };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Equal(2, output.Data["wlan"]!["devices"]!.AsArray().Count);
        // Three pages: two with one device each, one empty.
        Assert.Equal(["offset=0&limit=200", "offset=1&limit=200", "offset=2&limit=200"],
            fake.Requests.Where(r => r.Path.EndsWith("/devices", StringComparison.Ordinal)).Select(r => r.Raw.Split(' ')[1].Split('?')[1]));
    }

    [Fact]
    public async Task Password_reads_a_classic_controller_with_the_old_session_api()
    {
        var fake = new UniFiFake(unifiOs: false, version: "8.6.9");
        var (output, error, audit) = await Collect(fake, LoginProfile());
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Equal(("UniFi Network Application (self-hosted)", "8.6.9", "zzzqa-unifi", "Session (user and password)"),
            (Str(d["system"], "controller"), Str(d["system"], "version"), Str(d["system"], "hostname"), Str(d["system"], "api")));
        var ap = Named(d, "devices", "ZZZQA AP Hallway");
        Assert.Equal(("Access Point", "6.6.77", "ZZZQA0001", "2.4 GHz channel 6 (20 MHz); 5 GHz channel 36 (80 MHz)"),
            (Str(ap, "type"), Str(ap, "firmware"), Str(ap, "serial"), Str(ap, "radios")));
        Assert.Equal(("Switch", "disconnected"), (Str(Named(d, "devices", "ZZZQA Switch"), "type"), Str(Named(d, "devices", "ZZZQA Switch"), "state")));
        Assert.Equal(("guest network", "30", "198.51.100.1/24"), (Str(Named(d, "networks", "ZZZQA Guest"), "purpose"), Str(Named(d, "networks", "ZZZQA Guest"), "vlan"), Str(Named(d, "networks", "ZZZQA Guest"), "subnet")));
        Assert.Null(Named(d, "networks", "ZZZQA LAN")["vlan"]); // VLAN off: no VLAN
        Assert.Equal(("192.0.2.10:1812", "192.0.2.10:1813"), (J(Named(d, "radius", "ZZZQA NPS")["servers"]), J(Named(d, "radius", "ZZZQA NPS")["accounting"])));
        Assert.Equal(("WPA2-Personal", "ZZZQA LAN", "2.4 GHz,5 GHz"), (Str(Named(d, "ssids", "ZZZQA Office"), "security"), Str(Named(d, "ssids", "ZZZQA Office"), "network"), J(Named(d, "ssids", "ZZZQA Office")["bands"])));
        Assert.Equal(("WPA/WPA2-Personal", "true"), (Str(Named(d, "ssids", "ZZZQA Legacy"), "security"), Str(Named(d, "ssids", "ZZZQA Legacy"), "legacyWpa")));
        Assert.Equal("false", Str(Named(d, "ssids", "ZZZQA Office"), "legacyWpa"));
        Assert.Equal(("ZZZQA NPS", "false"), (Str(Named(d, "ssids", "ZZZQA Radius"), "radiusProfile"), Str(Named(d, "ssids", "ZZZQA Radius"), "enabled")));
        Assert.Equal(("zzzqa-admin", "Super administrator"), (Str(d["admins"]![0], "name"), Str(d["admins"]![0], "role")));
        Assert.Equal(2, d["admins"]![0]!.AsObject().Count); // only name and role

        var findings = d["findings"]!.AsArray().Select(f => f!.ToString()).ToList();
        Assert.Contains("SSID \"ZZZQA Legacy\" (site ZZZQA Head Office) allows WPA (version 1) or TKIP (outdated).", findings);
        // Disabled SSIDs give no note (counter-check to the open guest SSID).
        Assert.DoesNotContain(findings, f => f.Contains("ZZZQA Radius", StringComparison.Ordinal));
        Assert.Contains(findings, f => f.Contains("\"ZZZQA Guest\"", StringComparison.Ordinal) && f.Contains("open", StringComparison.Ordinal));
        Assert.Empty(output.Warnings);

        // Exactly one logon, the password only there (masked in JSON), logged out at the end.
        var requests = fake.Requests.ToList();
        var login = Assert.Single(requests, r => r.Method == "POST" && r.Path == "/api/login");
        Assert.Contains("\"username\":\"zzzqa-reader\"", login.Raw, StringComparison.Ordinal);
        Assert.Contains(@"\u0022Pw\u0022", login.Raw, StringComparison.Ordinal); // masked, no string concatenation
        Assert.Equal("/api/logout", requests[^1].Path);
        Assert.DoesNotContain(requests.Where(r => r.Path != "/api/login"), r => r.Raw.Contains(@"Pw\u0022", StringComparison.Ordinal));
        Assert.DoesNotContain(requests, r => r.Path.Contains("stat/sta", StringComparison.Ordinal) || r.Path.Contains("/cmd/", StringComparison.Ordinal));
        NoSecrets(fake, output, audit);
    }

    [Fact]
    public async Task Password_on_unifi_os_uses_the_proxy_paths_and_logs_out_with_csrf()
    {
        var fake = new UniFiFake(unifiOs: true);
        var (output, error, _) = await Collect(fake, LoginProfile());
        Assert.Null(error);
        Assert.Equal("UniFi OS", Str(output.Data["wlan"]!["system"], "controller"));
        var requests = fake.Requests.ToList();
        Assert.Single(requests, r => r.Path == "/api/auth/login");
        Assert.Contains(requests, r => r.Path == "/proxy/network/api/s/default/rest/wlanconf");
        var logout = requests[^1];
        Assert.Equal("/api/auth/logout", logout.Path);
        Assert.Contains("X-CSRF-Token: zzzqa-csrf-456", logout.Raw, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(4, output.Data["wlan"]!["ssids"]!.AsArray().Count);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Wrong_password_is_rejected_here_after_one_login_and_nothing_else(bool unifiOs)
    {
        var fake = new UniFiFake(unifiOs);
        var (_, error, _) = await Collect(fake, LoginProfile("zzzqa-wrong"));
        Assert.True(Assert.IsType<AuthenticationFailedException>(error).TargetOnly);
        Assert.Single(fake.Requests, r => r.Method == "POST");
        Assert.DoesNotContain(fake.Requests, r => r.Path.Contains("/api/s/", StringComparison.Ordinal) || r.Path.Contains("logout", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Two_factor_account_gives_a_hint_not_a_lockout()
    {
        var fake = new UniFiFake(unifiOs: false) { LoginResponse = TestHttpServer.Response(400, """{"meta":{"rc":"error","msg":"api.err.Ubic2faTokenRequired"},"data":[]}""") };
        var (_, error, _) = await Collect(fake, LoginProfile());
        // Not a logon failure: the runner tries the next profile (e.g. a key) and disables nothing.
        var unsuitable = Assert.IsType<ProfileNotSuitableException>(error);
        Assert.Contains("two-factor", unsuitable.Message, StringComparison.Ordinal);
    }

    // ---------- Review findings: profile switch, errors after logon, partial errors ----------

    private static async Task<(CollectorOutput Output, string? Disabled)> RunWithRunner(UniFiFake fake, params CredentialProfile[] profiles)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var store = RunStore.Create(dir, "ZZZ QA Customer", DateTimeOffset.Now);
            var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"unifi:{server.Port}")]).Single();
            var runner = new CollectionRunner(Settings(new MemoryAuditSink()), store, new SyncProgress<RunEvent>(_ => { }), new RunOptions { Parallelism = 1 });
            var output = Assert.Single(await runner.RunAsync([new CollectJob(target, new WlanCollector(), profiles)], Ct));
            return (output, profiles.FirstOrDefault(p => p.IsDisabled)?.Name);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task Key_on_a_controller_without_integration_api_hands_over_to_the_password_profile()
    {
        var fake = new UniFiFake(unifiOs: false, version: "8.6.9");
        fake.Missing.Add("info");
        var (output, disabled) = await RunWithRunner(fake, KeyProfile(), LoginProfile());
        Assert.Equal((CollectStatus.Ok, "ZZZ QA UniFi account", (string?)null), (output.Status, output.CredentialProfile, disabled));
        Assert.Equal(4, output.Data["wlan"]!["ssids"]!.AsArray().Count);
        Assert.Contains(output.Warnings, w => w.Contains("'ZZZ QA UniFi key' does not fit here", StringComparison.Ordinal));

        // Counter-check: only the key – failed with the note, but not disabled.
        var alone = new UniFiFake(unifiOs: false, version: "8.6.9");
        alone.Missing.Add("info");
        var (failed, disabledAlone) = await RunWithRunner(alone, KeyProfile());
        Assert.Equal((CollectStatus.Failed, (string?)null), (failed.Status, disabledAlone));
        Assert.Contains(failed.Errors, e => e.Contains("Integration API not found", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Wrong_password_still_counts_as_rejected_through_the_runner()
    {
        // Positive control for the profile switch: a real rejection stays a rejection (only on this device, not disabled).
        var fake = new UniFiFake(unifiOs: true);
        var (output, disabled) = await RunWithRunner(fake, LoginProfile("zzzqa-wrong"));
        Assert.Equal((CollectStatus.Failed, (string?)null), (output.Status, disabled));
        Assert.Contains(output.Warnings, w => w.Contains("rejected on this device", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(401, "HTTP 401")]
    [InlineData(403, "super administrator")]
    [InlineData(200, "super administrator")] // api.err.NoPermission
    public async Task Missing_rights_after_login_cost_only_that_section(int status, string hint)
    {
        var fake = new UniFiFake(unifiOs: false, version: "8.6.9")
        {
            Override = (p, _) => p != "stat/admin" ? null
                : status == 200 ? TestHttpServer.Response(200, """{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}""")
                : TestHttpServer.Response(status, """{"meta":{"rc":"error","msg":"api.err.LoginRequired"},"data":[]}"""),
        };
        var (output, error, _) = await Collect(fake, LoginProfile());
        Assert.Null(error);
        Assert.Equal(4, output.Data["wlan"]!["ssids"]!.AsArray().Count);
        Assert.Null(output.Data["wlan"]!["admins"]);
        Assert.Contains(output.Warnings, w => w.Contains(hint, StringComparison.Ordinal));
        Assert.Equal("/api/logout", fake.Requests.Last().Path);
    }

    [Fact]
    public async Task Logout_runs_after_an_error_in_the_session()
    {
        var fake = new UniFiFake(unifiOs: true);
        fake.Missing.Add("self/sites");
        var (_, error, _) = await Collect(fake, LoginProfile());
        Assert.Contains("sites not readable", Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        var logout = fake.Requests.Last();
        Assert.Equal("/api/auth/logout", logout.Path);
        Assert.Contains("X-CSRF-Token: zzzqa-csrf-456", logout.Raw, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Device_text_in_error_messages_has_no_control_characters()
    {
        var fake = new UniFiFake(unifiOs: false, version: "8.6.9")
        {
            Override = (p, _) => p == "s/default/rest/wlanconf"
                ? TestHttpServer.Response(200, """{"meta":{"rc":"err\u001b]0;zzzqa\u0007","msg":"zzzqa\u202e\u001b[31mred"},"data":[]}""")
                : null,
        };
        var (output, error, _) = await Collect(fake, LoginProfile());
        Assert.Null(error);
        var warning = Assert.Single(output.Warnings, w => w.Contains("wlanconf", StringComparison.Ordinal));
        // Counter-check: the device's text arrives, just without control and format characters.
        Assert.Contains("zzzqa", warning, StringComparison.Ordinal);
        Assert.DoesNotContain(warning, c => char.IsControl(c) || System.Globalization.CharUnicodeInfo.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.Format);
    }

    [Fact]
    public async Task A_failing_detail_keeps_the_rest_of_the_list()
    {
        var fake = new UniFiFake(unifiOs: true)
        {
            Override = (p, _) => p == $"sites/{UniFiFake.Site}/devices/{UniFiFake.Ap}" ? TestHttpServer.Response(500, """{"message":"zzzqa broken"}""") : null,
        };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        var d = output.Data["wlan"]!;
        Assert.Equal(2, d["devices"]!.AsArray().Count);
        Assert.Null(Named(d, "devices", "ZZZQA AP Hallway")["radios"]); // without the detail view, no radios
        Assert.Equal("192.0.2.1/24", Str(Named(d, "networks", "ZZZQA LAN"), "subnet")); // the networks after it have been read
        Assert.Single(output.Warnings, w => w.Contains("Detail view of 1", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("\"5\"")]
    public async Task A_total_count_that_is_no_number_is_ignored(string total)
    {
        var fake = new UniFiFake(unifiOs: true)
        {
            Override = (p, _) => p == "sites"
                ? TestHttpServer.Response(200, "{\"offset\":0,\"limit\":200,\"count\":1,\"totalCount\":" + total
                                               + ",\"data\":[{\"id\":\"" + UniFiFake.Site + "\",\"name\":\"ZZZQA Head Office\"}]}")
                : null,
        };
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Single(output.Data["wlan"]!["sites"]!.AsArray());
        Assert.Equal(2, output.Data["wlan"]!["devices"]!.AsArray().Count);
    }

    [Fact]
    public async Task A_missing_follow_up_page_is_reported_as_incomplete()
    {
        var fake = new UniFiFake(unifiOs: true) { LyingTotal = true };
        fake.Override = (p, query) => p == $"sites/{UniFiFake.Site}/devices" && query.StartsWith("offset=1&", StringComparison.Ordinal)
            ? TestHttpServer.Response(404, """{"message":"Not found"}""")
            : null;
        var (output, error, _) = await Collect(fake, KeyProfile());
        Assert.Null(error);
        Assert.Single(output.Data["wlan"]!["devices"]!.AsArray());
        Assert.Single(output.Warnings, w => w.StartsWith("Devices: list not complete", StringComparison.Ordinal) && w.Contains("only the first 1", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Other_service_on_the_port_gets_no_credentials(bool key)
    {
        var fake = new UniFiFake(unifiOs: true) { NotUniFi = true };
        var (_, error, _) = await Collect(fake, key ? KeyProfile() : LoginProfile());
        Assert.Contains("does not respond like a UniFi controller", Assert.IsType<IOException>(error).Message, StringComparison.Ordinal);
        Assert.Equal(["/status", "/proxy/network/status", "/"], fake.Requests.Select(r => r.Path));
        Assert.All(fake.Requests, r => Assert.Equal("GET", r.Method));
        Assert.DoesNotContain(fake.Requests, r => r.Raw.Contains(UniFiFake.Key, StringComparison.Ordinal) || r.Raw.Contains("zzzqa-reader", StringComparison.Ordinal));
    }

    // ---------- Matching of profiles and device list ----------

    [Fact]
    public void Keys_and_accounts_go_only_to_listed_controllers_of_their_platform()
    {
        var unifi = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.5", "unifi")]).Single();
        var forti = DeviceList.Apply([], [new NetworkDeviceEntry("192.0.2.1", "fortigate")]).Single();
        var plain = new Target { Address = "192.0.2.9" };
        var collector = new WlanCollector();
        var fortiKey = new CredentialProfile { Name = "F", Kind = CredentialKind.ApiKey, UserName = "fortigate", Purpose = CredentialPurpose.Firewall, Secret = CredentialProfile.ToSecure("k") };
        var all = new CredentialProfile { Name = "A", Kind = CredentialKind.UserPassword, UserName = "admin", Purpose = CredentialPurpose.All, Secret = CredentialProfile.ToSecure("k") };

        Assert.True(CollectorCatalog.Fits(collector, KeyProfile(), unifi));
        Assert.True(CollectorCatalog.Fits(collector, LoginProfile(), unifi));
        Assert.False(CollectorCatalog.Fits(collector, fortiKey, unifi));
        Assert.False(CollectorCatalog.Fits(collector, all, unifi));
        Assert.False(collector.AppliesTo(plain));
        Assert.False(collector.AppliesTo(forti));
        // A UniFi key never goes to a firewall (counter-check: the FortiGate key does).
        var firewall = new Collectors.Firewall.FirewallCollector();
        Assert.False(CollectorCatalog.Fits(firewall, KeyProfile(), forti));
        Assert.True(CollectorCatalog.Fits(firewall, fortiKey, forti));
        // Fits no other collector.
        Assert.DoesNotContain(CollectorCatalog.All.Where(c => c is not WlanCollector), c => CollectorCatalog.Fits(c, KeyProfile(), unifi) || CollectorCatalog.Fits(c, LoginProfile(), unifi));
    }

    [Fact]
    public void Listing_a_controller_keeps_the_target_kind_and_other_listings()
    {
        var server = new Target { Address = "192.0.2.5", Kind = TargetKind.Windows, OpenPorts = new SortedSet<int> { 135, 445, 8443 } };
        var listed = DeviceList.Apply([server], [new NetworkDeviceEntry("192.0.2.5", "unifi:8443")]).Single();
        Assert.Equal(TargetKind.Windows, listed.Kind);
        Assert.Equal((WlanPlatforms.All[0], 8443), WlanPlatforms.Listed(listed));
        Assert.Null(WlanPlatforms.Listed(server)); // original unchanged
        // Together with a network device: both entries remain, in any order.
        foreach (var entries in new[] { new[] { ("192.0.2.6", "unifi"), ("192.0.2.6", "cisco-ios") }, [("192.0.2.6", "cisco-ios"), ("192.0.2.6", "unifi")] })
        {
            var t = DeviceList.Apply([], [.. entries.Select(e => new NetworkDeviceEntry(e.Item1, e.Item2))]).Single();
            Assert.Equal((TargetKind.NetworkDevice, "cisco-ios", "unifi"),
                (t.Kind, t.Fingerprint(Collectors.NetCli.NetPlatforms.ListedFingerprint), t.Fingerprint(WlanPlatforms.ListedFingerprint)));
        }
        Assert.Null(DeviceList.EntryProblem("192.0.2.5", "unifi:8443"));
        Assert.NotNull(DeviceList.EntryProblem("192.0.2.5", "unifi:0"));
        Assert.NotNull(DeviceList.EntryProblem("192.0.2.5", "cisco-ios:22"));
    }

    [Fact]
    public void A_controller_may_share_its_address_with_one_other_listing()
    {
        static IReadOnlyList<string> Check(string list) => RunPlanning.Validate(
            new ProjectDefinition { Customer = "ZZZ QA", OutputDirectory = "x", Ranges = ["192.0.2.0/24"], NetworkDevices = RunPlanning.ParseNetworkDevices(list) }, []);
        Assert.Empty(Check("192.0.2.6=cisco-ios 192.0.2.6=unifi"));
        Assert.Empty(Check("192.0.2.6=unifi:8443 192.0.2.6=cisco-ios"));
        // Counter-checks: two other entries or two controller entries remain duplicates.
        Assert.Contains(Check("192.0.2.6=cisco-ios 192.0.2.6=fortigate"), e => e.Contains("listed twice", StringComparison.Ordinal));
        Assert.Contains(Check("192.0.2.6=unifi 192.0.2.6=UNIFI:8443"), e => e.Contains("listed twice", StringComparison.Ordinal));
    }

    [Fact]
    public void Command_line_hints_for_listings_without_a_profile()
    {
        var entries = RunPlanning.ParseNetworkDevices("192.0.2.5=unifi 192.0.2.1=fortigate 192.0.2.2=sophos 192.0.2.9=cisco-ios");
        Assert.Equal(["192.0.2.5", "192.0.2.1", "192.0.2.2"], RunPlanning.ListingsWithoutProfile(entries, [], null).Select(h => h.Split(' ')[0]));
        Assert.Contains("--wlan-key unifi", RunPlanning.ListingsWithoutProfile(entries, [], null).First(), StringComparison.Ordinal);
        // With matching profiles no hint; a profile for one kind does not cover the other.
        Assert.Equal(["192.0.2.1", "192.0.2.2"], RunPlanning.ListingsWithoutProfile(entries, ["unifi"], null).Select(h => h.Split(' ')[0]));
        Assert.Equal(["192.0.2.1", "192.0.2.2"], RunPlanning.ListingsWithoutProfile(entries, [], CredentialPurpose.Wlan).Select(h => h.Split(' ')[0]));
        Assert.Equal(["192.0.2.5"], RunPlanning.ListingsWithoutProfile(entries, ["fortigate"], CredentialPurpose.Firewall).Select(h => h.Split(' ')[0]));
        Assert.Empty(RunPlanning.ListingsWithoutProfile(entries, ["fortigate", "unifi"], CredentialPurpose.Firewall));
    }

    [Fact]
    public void A_local_controller_account_may_go_to_a_controller_on_a_domain_controller()
    {
        var dc = new Target { Address = "192.0.2.5", Kind = TargetKind.Windows, OpenPorts = new SortedSet<int> { 88, 389, 445, 8443 } };
        var listed = DeviceList.Apply([dc], [new NetworkDeviceEntry("192.0.2.5", "unifi:8443")]).Single();
        Assert.True(CollectorCatalog.Fits(new WlanCollector(), LoginProfile(), listed));
        // Counter-check: for Windows on the DC the rule still applies (a local account would hit the domain account there).
        var local = new CredentialProfile { Name = "L", Kind = CredentialKind.UserPassword, UserName = "admin", Purpose = CredentialPurpose.All, Secret = CredentialProfile.ToSecure("k") };
        var windows = CollectorCatalog.All.Single(c => c.Name == "windows");
        Assert.False(CollectorCatalog.Fits(windows, local, listed));
        Assert.True(CollectorCatalog.Fits(windows, local, new Target { Address = "192.0.2.7", Kind = TargetKind.Windows, OpenPorts = new SortedSet<int> { 445 } }));
    }

    [Fact]
    public void Profile_checks_for_wlan_controllers()
    {
        Assert.Null(CollectorCatalog.ProfileProblem(KeyProfile()));
        Assert.Null(CollectorCatalog.ProfileProblem(LoginProfile()));
        var wrongPlatform = new CredentialProfile { Name = "X", Kind = CredentialKind.ApiKey, UserName = "fortigate", Purpose = CredentialPurpose.Wlan };
        Assert.Contains("unifi", CollectorCatalog.ProfileProblem(wrongPlatform), StringComparison.Ordinal);
        var unifiAsFirewall = new CredentialProfile { Name = "X", Kind = CredentialKind.ApiKey, UserName = "unifi", Purpose = CredentialPurpose.Firewall };
        Assert.NotNull(CollectorCatalog.ProfileProblem(unifiAsFirewall));
        var ssh = new CredentialProfile { Name = "X", Kind = CredentialKind.SshKey, UserName = "a", Purpose = CredentialPurpose.Wlan };
        Assert.NotNull(CollectorCatalog.ProfileProblem(ssh));
        Assert.NotNull(CollectorCatalog.ProfileProblem(new CredentialProfile { Name = "X", Kind = CredentialKind.UserPassword, Purpose = CredentialPurpose.Wlan }));
        Assert.Equal(CredentialPurpose.Wlan, CredentialPurposes.Parse("wlan"));
        Assert.Equal(CredentialPurpose.Wlan, CredentialPurposes.Values[^1]);
        // Stored profiles carry the numeric value: the new purpose is appended at the end.
        Assert.Equal(7, (int)CredentialPurpose.Firewall);
        Assert.Equal(8, (int)CredentialPurpose.Wlan);
    }

    [Fact]
    public void Discovery_settings_never_reach_a_controller_with_credentials()
    {
        var discovery = Settings(new MemoryAuditSink()).ForDiscovery(TimeSpan.FromSeconds(3));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeUniFiApi(discovery, KeyProfile(), "127.0.0.1", 443));
        Assert.Throws<ReadOnlyViolationException>(() => new SafeUniFiApi(discovery, LoginProfile(), "127.0.0.1", 443));
        // Positive control: with verified certificates it works.
        using var ok = new SafeUniFiApi(Settings(new MemoryAuditSink()), KeyProfile(), "127.0.0.1", 443);
    }
}
