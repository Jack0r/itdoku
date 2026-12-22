using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.StorageApi;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Report;
using ItDoku.Tests.Support;
using ItDoku.Transports;
using ItDoku.Transports.Http;

namespace ItDoku.Tests;

/// <summary>
/// Dell PowerStore via the REST API against a simulated system: guard (password only on the logon, only GET from the list, POST
/// only to log off), mapping into the model, no secrets in data, notes, document and audit, rejection, session end, missing
/// permissions and truncated lists. Not testable locally: a real PowerStore (field names per version, permissions of the
/// Operator role, whether an unknown field really returns 400).
/// </summary>
public sealed class PowerStoreTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static CredentialProfile Profile(string password = PowerStoreFake.Password, string user = PowerStoreFake.User) => new()
    {
        Name = "ZZZ QA PowerStore", Kind = CredentialKind.UserPassword, UserName = user, Purpose = CredentialPurpose.Storage,
        Secret = CredentialProfile.ToSecure(password),
    };

    private static TransportSettings Settings(MemoryAuditSink audit) =>
        new(ScopePolicy.Parse(["127.0.0.1"]), audit) { Timeout = TimeSpan.FromSeconds(10) };

    private static Target Listed(int port) => DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"dell-powerstore:{port}")]).Single();

    private static Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> Collect(PowerStoreFake fake, CredentialProfile? profile = null,
        Action? loginAccepted = null, RunShared? shared = null) => CollectUntil(fake, Ct, profile, loginAccepted, shared);

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> CollectUntil(PowerStoreFake fake, CancellationToken token,
        CredentialProfile? profile = null, Action? loginAccepted = null, RunShared? shared = null)
    {
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = Listed(server.Port);
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var audit = new MemoryAuditSink();
        var ctx = new CollectContext(target, profile ?? Profile(), Settings(audit), output, _ => { }, token, loginAccepted: loginAccepted, shared: shared);
        try
        {
            await new StorageApiCollector().CollectAsync(ctx, token);
            return (output, null, audit);
        }
        catch (Exception ex)
        {
            return (output, ex, audit);
        }
    }

    private static string? Str(JsonNode? node, string key) => node?[key] is JsonValue v ? v.ToString() : null;

    private static JsonObject Named(JsonNode d, string list, string key, string value) =>
        d[list]!.AsArray().OfType<JsonObject>().Single(x => Str(x, key) == value);

    private static string Everything(CollectorOutput output, MemoryAuditSink audit, Exception? error = null) => new StringBuilder()
        .Append(output.Data.ToJsonString())
        .AppendJoin("\n", output.Warnings).AppendJoin("\n", output.Errors)
        .AppendJoin("\n", audit.Entries.Select(e => $"{e.Target} {e.Operation} {e.Outcome} {e.Detail}"))
        .Append(string.Join("\n", UniFiTests.Texts(DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now).Sections)))
        .Append(error?.ToString())
        .ToString();

    private static string Target(string path, string query) => path + (query.Length > 0 ? "?" + query : "");

    // ---------- Guard ----------

    private static string? Check(HttpMethod method, string pathAndQuery, string? body = null, bool password = false)
    {
        using var request = new HttpRequestMessage(method, "https://192.0.2.9" + pathAndQuery)
        {
            Content = body is null ? null : new StringContent(body, Encoding.UTF8, "application/json"),
        };
        if (password) request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", "WlpaUUE6eA==");
        return StorageApiPolicy.Check(StorageApiKind.PowerStore, request);
    }

    public static TheoryData<string> Allowed => [.. StorageApiPolicy.PowerStoreRequests];

    [Theory]
    [MemberData(nameof(Allowed))]
    public void Requests_on_the_list_pass_unchanged(string request)
    {
        Assert.Null(Check(HttpMethod.Get, request));
        Assert.Equal(request, new Uri(new Uri("https://192.0.2.9:443"), request).PathAndQuery);
        // Fixed fields, never "*"; lists with their own upper limit (accounts and roles have no paging according to the spec).
        Assert.Contains("?select=", request, StringComparison.Ordinal);
        Assert.DoesNotContain("*", request, StringComparison.Ordinal);
        if (request is not StorageApiPolicy.PowerStoreUsers and not StorageApiPolicy.PowerStoreRoles)
            Assert.EndsWith("&limit=2000", request, StringComparison.Ordinal);
        // The password goes out with no read request, only with the logon.
        Assert.NotNull(Check(HttpMethod.Get, request, password: true));
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Patch, HttpMethod.Delete, HttpMethod.Head, HttpMethod.Options })
            Assert.NotNull(Check(method, request));
        Assert.NotNull(Check(HttpMethod.Get, request, "{}"));
    }

    [Fact]
    public void Login_and_logout_are_the_only_exceptions()
    {
        // Logon: GET with password; logoff: POST without body and without password.
        Assert.Null(Check(HttpMethod.Get, StorageApiPolicy.PowerStoreLogin, password: true));
        Assert.Null(Check(HttpMethod.Post, StorageApiPolicy.PowerStoreLogout));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.PowerStoreLogout, "{}"));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.PowerStoreLogout, password: true));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.PowerStoreLogin));
        Assert.NotNull(Check(HttpMethod.Delete, StorageApiPolicy.PowerStoreLogout));
        Assert.NotNull(Check(HttpMethod.Get, StorageApiPolicy.PowerStoreLogout));
        Assert.NotNull(Check(HttpMethod.Get, StorageApiPolicy.PowerStoreLogin + "?select=*", password: true));
        Assert.NotNull(Check(HttpMethod.Post, StorageApiPolicy.PowerStoreLogout + "?x=1"));
        Assert.NotNull(Check(HttpMethod.Post, "/api/rest/volume"));
        Assert.NotNull(Check(HttpMethod.Post, "/api/rest/metrics/generate"));
    }

    [Theory]
    // Downloads with secrets and areas that are not on the list
    [InlineData("/api/rest/file_kerberos/zzzqa/download_keytab")]
    [InlineData("/api/rest/nas_server/zzzqa/download/passwd")]
    [InlineData("/api/rest/file_ldap/zzzqa/download_config")]
    [InlineData("/api/rest/keystore_archive/zzzqa.tgz")]
    [InlineData("/api/rest/snmp_server?select=*")]
    [InlineData("/api/rest/snmp_server?select=id,trap_community")]
    [InlineData("/api/rest/audit_event?select=id,message_l10n")]
    // Allowed paths without or with different fields, continuations and variations
    [InlineData("/api/rest/volume")]
    [InlineData("/api/rest/volume?select=*")]
    [InlineData(StorageApiPolicy.PowerStoreVolumes + "&offset=2000")]
    [InlineData(StorageApiPolicy.PowerStoreUsers + ",password")]
    [InlineData(StorageApiPolicy.PowerStoreCluster + "#x")]
    [InlineData("/API/rest/cluster?select=id,name,global_id,management_address,state,compatibility_level,appliance_count,system_time,is_encryption_enabled&limit=2000")]
    [InlineData("/api/rest/volume/zzzqa")]
    [InlineData("/api/rest")]
    [InlineData("/")]
    public void Everything_else_is_rejected(string request) => Assert.NotNull(Check(HttpMethod.Get, request));

    [Fact]
    public async Task Guard_stops_everything_else_before_it_reaches_the_system()
    {
        await using var server = new TestHttpServer(tls: true);
        var audit = new MemoryAuditSink();
        // Even a SafeHttp not built via SafePowerStoreApi: the guard checks itself, including the password.
        using var http = new SafeHttp(Settings(audit), HttpWritePolicy.ForStorage(StorageApiKind.PowerStore), basicAuth: Profile(), target: "127.0.0.1");
        var b = server.BaseUri;
        foreach (var (method, path) in new[]
                 {
                     (HttpMethod.Get, StorageApiPolicy.PowerStoreCluster.TrimStart('/')), // with Basic: only the logon may do that
                     (HttpMethod.Get, "api/rest/nas_server/zzzqa/download/passwd"),
                     (HttpMethod.Post, "api/rest/volume"),
                     (HttpMethod.Delete, "api/rest/volume/zzzqa"),
                     (HttpMethod.Post, StorageApiPolicy.PowerStoreLogout.TrimStart('/')), // Logoff with password
                 })
            await Assert.ThrowsAsync<ReadOnlyViolationException>(() => http.SendAsync(new HttpRequestMessage(method, new Uri(b, path)), Ct));
        Assert.Empty(server.Requests);
        Assert.Equal(5, audit.Entries.Count(e => e.Outcome == "blockiert"));
        // Positive control: the logon with password goes out.
        (await http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(b, StorageApiPolicy.PowerStoreLogin.TrimStart('/'))), Ct)).Dispose();
        Assert.Single(server.Requests);
    }

    [Fact]
    public void Api_only_accepts_listed_requests_and_proper_credentials()
    {
        using var api = new SafePowerStoreApi(Settings(new MemoryAuditSink()), Profile(), "127.0.0.1", 443);
        Assert.Throws<ArgumentException>(() => api.GetAsync("/api/rest/volume?select=*", Ct).GetAwaiter().GetResult());
        // No read request without logon.
        Assert.Throws<InvalidOperationException>(() => api.GetAsync(StorageApiPolicy.PowerStoreCluster, Ct).GetAwaiter().GetResult());
        Assert.Throws<ArgumentException>(() => new SafePowerStoreApi(Settings(new MemoryAuditSink()), Profile(user: "zzzqa:ro"), "127.0.0.1", 443));
        Assert.Throws<ArgumentException>(() => new SafePowerStoreApi(Settings(new MemoryAuditSink()), Profile(password: "Kennwört"), "127.0.0.1", 443));
        var discovery = Settings(new MemoryAuditSink()).ForDiscovery(TimeSpan.FromSeconds(3));
        Assert.Throws<ReadOnlyViolationException>(() => new SafePowerStoreApi(discovery, Profile(), "127.0.0.1", 443));
        Assert.Null(StorageApiCredentials.Problem(Profile()));
    }

    // ---------- Reading ----------

    [Fact]
    public async Task Reads_a_cluster_into_the_storage_model()
    {
        var fake = new PowerStoreFake();
        var accepted = 0;
        var (output, error, audit) = await Collect(fake, loginAccepted: () => accepted++);
        Assert.Null(error);
        Assert.Empty(output.Errors);
        Assert.Empty(output.Warnings);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Equal(1, accepted);
        var d = output.Data["storageapi"]!;
        var s = d["system"];
        Assert.Equal(("dell-powerstore", "Dell", "PowerStore"), (Str(d, "platform"), Str(d, "vendor"), Str(d, "family")));
        Assert.Equal(("zzzqa-ps01", PowerStoreFake.GlobalId, "PowerStoreOS 3.6.0.0", "PowerStore 1200T", "ZZZQA01", "192.0.2.90", "ja"),
            (Str(s, "name"), Str(s, "uuid"), Str(s, "firmware"), Str(s, "model"), Str(s, "serial"), Str(s, "managementIp"), Str(s, "encryption")));
        Assert.Equal(("192.0.2.123", "192.0.2.53", "Probleme gemeldet"), (Str(s, "ntpServers"), Str(s, "dnsServers"), Str(s, "health")));

        Assert.Equal(("3.6.0.0", "Single"), (Str(Named(d, "controllers", "name", "ZZZQA-appliance-1"), "version"), Str(Named(d, "controllers", "name", "ZZZQA-appliance-1"), "faultTolerance")));
        Assert.Equal(("Node", "Intel Xeon ZZZQA", "Healthy"), (Str(Named(d, "hardware", "name", "BaseEnclosure-NodeA"), "type"),
            Str(Named(d, "hardware", "name", "BaseEnclosure-NodeA"), "model"), Str(Named(d, "hardware", "name", "BaseEnclosure-NodeA"), "status")));
        Assert.Equal(("Basisgehäuse", "Base_Enclosure_2U_25_Drives"), (Str(Named(d, "shelves", "name", "BaseEnclosure"), "type"), Str(Named(d, "shelves", "name", "BaseEnclosure"), "model")));
        // The empty bay (Drive-1, "Empty") is not a drive.
        var drive = Assert.Single(d["disks"]!.AsArray())!;
        Assert.Equal("BaseEnclosure-Drive-0", Str(drive, "location"));
        Assert.Equal(("NVMe_SSD", "3,5 TB", "ZZ01", "Healthy"), (Str(drive, "type"), Str(drive, "size"), Str(drive, "firmware"), Str(drive, "status")));
        var vol = Named(d, "volumes", "name", "zzzqa-vmfs01");
        Assert.Equal(("2 TB", "512 GB", "25 %", "zzzqa-taeglich", "Ready"), (Str(vol, "size"), Str(vol, "used"), Str(vol, "usedPercent"), Str(vol, "snapshotPolicy"), Str(vol, "status")));
        Assert.Equal(("zzzqa-cluster", "ESXi", "iqn.1998-01.com.vmware:zzzqa-esx01"),
            (Str(Named(d, "hosts", "name", "zzzqa-esx01"), "group"), Str(Named(d, "hosts", "name", "zzzqa-esx01"), "type"), Str(Named(d, "hosts", "name", "zzzqa-esx01"), "ids")));
        var map = Assert.Single(d["mappings"]!.AsArray())!;
        Assert.Equal(("zzzqa-vmfs01", "zzzqa-cluster (Hostgruppe)", "1"), (Str(map, "volume"), Str(map, "host"), Str(map, "lun")));
        Assert.Equal(("zzzqa-nas01", "1 TB", "25 %"), (Str(Named(d, "filesystems", "name", "zzzqa-daten"), "svm"),
            Str(Named(d, "filesystems", "name", "zzzqa-daten"), "size"), Str(Named(d, "filesystems", "name", "zzzqa-daten"), "usedPercent")));
        Assert.Equal(("ja", "nein"), (Str(Named(d, "shares", "name", "zzzqa-daten"), "abe"), Str(Named(d, "shares", "name", "zzzqa-daten"), "encryption")));
        Assert.Equal("rw 192.0.2.0/24", Str(Named(d, "exports", "name", "zzzqa-nfs"), "rules"));
        Assert.Equal(("192.0.2.91/24", "20", "Storage_Iscsi_Target"), (Str(Named(d, "interfaces", "name", "zzzqa-iscsi-a"), "ip"),
            Str(Named(d, "interfaces", "name", "zzzqa-iscsi-a"), "vlan"), Str(Named(d, "interfaces", "name", "zzzqa-iscsi-a"), "services")));
        Assert.Equal(("25 Gbps", "verbunden"), (Str(Named(d, "ports", "type", "Ethernet"), "speed"), Str(Named(d, "ports", "type", "Ethernet"), "status")));
        Assert.Equal("zzzqa-stuendlich (stündlich) 48 h aufbewahren", Str(Named(d, "snapshotPolicies", "name", "zzzqa-taeglich"), "copies"));
        Assert.Equal(("Administrator", "ja"), (Str(Named(d, "accounts", "name", "admin"), "role"), Str(Named(d, "accounts", "name", "admin"), "defaultPassword")));
        Assert.All(d["accounts"]!.AsArray(), a => Assert.Subset(new HashSet<string> { "name", "role", "locked", "builtIn", "defaultPassword" },
            a!.AsObject().Select(p => p.Key).ToHashSet()));
        // Only Major and Critical go into the alerts.
        var ev = Assert.Single(d["events"]!.AsArray())!;
        Assert.Equal(("Major", "hardware BaseEnclosure-NodeB-PSU0"), (Str(ev, "severity"), Str(ev, "node")));

        var problems = string.Join("\n", d["problems"]!.AsArray().Select(p => p!.ToString()));
        Assert.Contains("1 Hardware-Komponente(n) nicht in Ordnung: BaseEnclosure-NodeB-PSU0 (Failed)", problems, StringComparison.Ordinal);
        Assert.Contains("1 Volume(s) nicht in Ordnung: zzzqa-alt (Offline)", problems, StringComparison.Ordinal);
        Assert.Contains("1 Replikation(en) nicht in Ordnung: zzzqa-ps-dr (Fractured)", problems, StringComparison.Ordinal);
        Assert.Contains("1 Konto/Konten mit Standardkennwort: admin", problems, StringComparison.Ordinal);
        Assert.Contains("1 aktive Alarme", problems, StringComparison.Ordinal);
        // Counter-check: empty slot and healthy parts are not a problem.
        Assert.DoesNotContain("Laufwerk", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("Gehäuse", problems, StringComparison.Ordinal);
        Assert.DoesNotContain("NAS-Server", problems, StringComparison.Ordinal);

        var all = Everything(output, audit);
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{PowerStoreFake.User}:{PowerStoreFake.Password}"));
        foreach (var secret in PowerStoreFake.Secrets.Append(PowerStoreFake.Password).Append(basic).Append(PowerStoreFake.Cookie).Append(PowerStoreFake.Token))
            Assert.DoesNotContain(secret, all, StringComparison.Ordinal);
        // Counter-check: the decoys really did arrive.
        var responses = string.Join("\n", fake.Responses);
        Assert.All(PowerStoreFake.Secrets.Where(x => x != "ZZZQA-echo-geheim"), x => Assert.Contains(x, responses, StringComparison.Ordinal));

        // Sequence: logon with password, then each read request once without password with cookie, finally the logoff with
        // token.
        var requests = fake.Requests.ToList();
        Assert.Equal(("GET", StorageApiPolicy.PowerStoreLogin), (requests[0].Method, requests[0].Path));
        Assert.Contains("Authorization: Basic " + basic, requests[0].Raw, StringComparison.Ordinal);
        Assert.Equal(("POST", StorageApiPolicy.PowerStoreLogout), (requests[^1].Method, requests[^1].Path));
        Assert.Contains("DELL-EMC-TOKEN: " + PowerStoreFake.Token, requests[^1].Raw, StringComparison.Ordinal);
        var reads = requests.Skip(1).SkipLast(1).ToList();
        Assert.All(reads, r =>
        {
            Assert.Equal("GET", r.Method);
            Assert.DoesNotContain("Authorization", r.Raw, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Cookie: auth_cookie=" + PowerStoreFake.Cookie, r.Raw, StringComparison.Ordinal);
        });
        Assert.Equal(StorageApiPolicy.PowerStoreRequests.Where(r => r != StorageApiPolicy.PowerStoreVolumes).Order(StringComparer.Ordinal),
            reads.Select(r => Target(r.Path, r.Query)).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Version_2_reads_volumes_without_used_space()
    {
        var fake = new PowerStoreFake { Release = "2.1.1.0" };
        var (output, error, _) = await Collect(fake);
        Assert.Null(error);
        var sent = fake.Requests.Select(r => Target(r.Path, r.Query)).ToList();
        Assert.Contains(StorageApiPolicy.PowerStoreVolumes, sent);
        Assert.DoesNotContain(StorageApiPolicy.PowerStoreVolumesUsed, sent);
        Assert.Equal("PowerStoreOS 2.1.1.0", Str(output.Data["storageapi"]!["system"], "firmware"));
        // Counter-check in the main run (3.6): there the request with usage.
        Assert.True(PowerStoreReader.AtLeast("3.0.0.0", 3));
        Assert.False(PowerStoreReader.AtLeast("2.1.1.0", 3));
        Assert.False(PowerStoreReader.AtLeast(null, 3));
        Assert.False(PowerStoreReader.AtLeast("x.1", 3));
    }

    [Fact]
    public async Task A_rejected_login_locks_the_profile_and_sends_nothing_else()
    {
        var fake = new PowerStoreFake();
        var profile = Profile(password: "ZZZQA-falsch");
        var logins = 0;
        var (output, error, audit) = await Collect(fake, profile, loginAccepted: () => logins++);
        var auth = Assert.IsType<AuthenticationFailedException>(error);
        Assert.False(auth.TargetOnly);
        Assert.False(auth.AccessDenied);
        Assert.True(profile.IsDisabled);
        Assert.Equal(0, logins);
        // A single request, no logoff without a session.
        Assert.Single(fake.Requests);
        Assert.Null(output.Data["storageapi"]);
        Assert.DoesNotContain("ZZZQA-falsch", Everything(output, audit, error), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_login_without_rights_is_access_denied_and_the_runner_decides()
    {
        // 403 with PowerStore error code: account known but without permission. The transport level does not disable the
        // profile, the runner decides.
        var fake = new PowerStoreFake { Override = key => key == "login_session" ? PowerStoreFake.Error(403, "0xE09040040002") : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        var auth = Assert.IsType<AuthenticationFailedException>(error);
        Assert.True(auth.AccessDenied);
        Assert.False(profile.IsDisabled);
        Assert.Single(fake.Requests);
        Assert.Null(output.Data["storageapi"]);
        // Counter-check: 403 without a PowerStore error response (another service at the address) is no verdict on the account.
        var foreign = new PowerStoreFake { Override = key => key == "login_session" ? TestHttpServer.Response(403, "<html>verboten</html>") : null };
        var other = Profile();
        var (_, error2, _) = await Collect(foreign, other);
        Assert.IsType<IOException>(error2);
        Assert.False(other.IsDisabled);
        Assert.Single(foreign.Requests);
    }

    [Theory]
    [InlineData("ZZZQA;token", PowerStoreFake.Cookie)]
    [InlineData("ZZZQA token", PowerStoreFake.Cookie)]
    [InlineData(PowerStoreFake.Token, "ZZZQA,sitzung")]
    [InlineData("long", PowerStoreFake.Cookie)]
    public async Task A_login_with_odd_session_values_is_not_used(string token, string cookie)
    {
        // The positive control is the other tests (token and cookie from PowerStoreFake are accepted).
        if (token == "long") token = new string('Z', 4097);
        var fake = new PowerStoreFake
        {
            Override = key => key == "login_session"
                ? TestHttpServer.Response(200, """[{"id":"zzzqa-session-1"}]""", "Content-Type: application/json", "DELL-EMC-TOKEN: " + token,
                    $"Set-Cookie: auth_cookie={cookie}; Path=/; Secure; HttpOnly")
                : null,
        };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Single(fake.Requests);
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task A_rejected_logout_is_not_an_error()
    {
        var fake = new PowerStoreFake { Override = key => key == "logout" ? PowerStoreFake.Error(401, "0xE09040040001") : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Ok, output.Status);
        Assert.Empty(output.Warnings);
        Assert.False(profile.IsDisabled);
        // Counter-check: the logoff really did go out and was rejected.
        Assert.Equal("POST", fake.Requests.Last().Method);
        Assert.Contains(" 401 ", fake.Responses.Last().Split("\r\n")[0] + " ", StringComparison.Ordinal);
    }

    [Fact]
    public async Task Logout_follows_even_after_cancellation()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var fake = new PowerStoreFake
        {
            Override = key =>
            {
                if (key == "cluster") cts.Cancel();
                return null;
            },
        };
        var (_, error, _) = await CollectUntil(fake, cts.Token);
        Assert.IsAssignableFrom<OperationCanceledException>(error);
        var requests = fake.Requests.ToList();
        Assert.Equal(("POST", StorageApiPolicy.PowerStoreLogout), (requests[^1].Method, requests[^1].Path));
        // Counter-check: it really was aborted in the middle of reading (not all read requests went out).
        Assert.True(requests.Count < StorageApiPolicy.PowerStoreRequests.Count, $"{requests.Count} Anfragen");
    }

    [Theory]
    [InlineData(200, "[{\"id\":\"x\"}]", false, true)] // without token and cookie
    [InlineData(200, "<html>Anmeldung</html>", true, true)]
    [InlineData(200, "[]", true, true)]
    [InlineData(404, "<html>nicht hier</html>", false, false)]
    [InlineData(302, "", false, false)]
    public async Task A_foreign_service_is_not_read(int status, string body, bool withSession, bool _)
    {
        var headers = withSession
            ? new[] { "DELL-EMC-TOKEN: " + PowerStoreFake.Token, $"Set-Cookie: auth_cookie={PowerStoreFake.Cookie}; Path=/" }
            : [];
        var fake = new PowerStoreFake { Override = key => key == "login_session" ? TestHttpServer.Response(status, body, headers) : null };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.IsType<IOException>(error);
        Assert.False(profile.IsDisabled);
        Assert.Single(fake.Requests);
        Assert.Null(output.Data["storageapi"]);
    }

    [Fact]
    public async Task A_session_ending_while_reading_stops_without_new_login_and_without_locking()
    {
        // Request 1 logon, 2–4 read, rejected from 5 on (session expired).
        var fake = new PowerStoreFake { RejectFrom = 5 };
        var profile = Profile();
        var (output, error, _) = await Collect(fake, profile);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.Contains("HTTP 401 nach der Anmeldung", StringComparison.Ordinal));
        Assert.False(profile.IsDisabled);
        // No read request after the 401, no second logon; the logoff is attempted anyway.
        var requests = fake.Requests.ToList();
        Assert.Equal(6, requests.Count);
        Assert.Single(requests, r => r.Path == StorageApiPolicy.PowerStoreLogin);
        Assert.Equal("POST", requests[^1].Method);
        Assert.NotEmpty(output.Data["storageapi"]!["controllers"]!.AsArray());
    }

    [Theory]
    [InlineData(403, "Volumes: keine Leserechte (HTTP 403, Code 0xE0101001000C")]
    [InlineData(400, "Volumes: Anfrage von dieser PowerStore-Version nicht angenommen (HTTP 400, Code 0xE0101001000C")]
    [InlineData(404, "Volumes: in dieser PowerStore-Version nicht vorhanden (HTTP 404, Code 0xE0101001000C)")]
    public async Task A_section_without_rights_or_fields_costs_only_that_section(int status, string warning)
    {
        var fake = new PowerStoreFake { Override = key => key == "volume" ? PowerStoreFake.Error(status, "0xE0101001000C") : null };
        var (output, error, audit) = await Collect(fake);
        Assert.Null(error);
        Assert.Equal(CollectStatus.Partial, output.Status);
        Assert.Contains(output.Warnings, w => w.StartsWith(warning, StringComparison.Ordinal));
        Assert.Empty(output.Data["storageapi"]!["volumes"]!.AsArray());
        Assert.NotEmpty(output.Data["storageapi"]!["hosts"]!.AsArray());
        Assert.DoesNotContain("ZZZQA-echo-geheim", Everything(output, audit), StringComparison.Ordinal);
        Assert.NotEqual("OK", Str(output.Data["storageapi"]!["system"], "health"));
    }

    [Fact]
    public async Task More_alerts_are_normal_but_more_volumes_are_not()
    {
        var alerts = new PowerStoreFake
        {
            Override = key => key == "alert" ? PowerStoreFake.List("""{"id":"a","severity":"Critical","state":"ACTIVE","generated_timestamp":"2026-11-30T10:00:00Z"}""", 206, "Content-Range: 0-0/3000") : null,
        };
        var (output, error, _) = await Collect(alerts);
        Assert.Null(error);
        Assert.DoesNotContain(output.Warnings, w => w.Contains("mehr als", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Ok, output.Status);
        // Counter-check: 206 on the volumes is a truncated list, and nothing is fetched afterwards.
        var volumes = new PowerStoreFake
        {
            Override = key => key == "volume" ? PowerStoreFake.List("""{"id":"v","name":"zzzqa-v1","state":"Ready"}""", 206, "Content-Range: 0-0/3000") : null,
        };
        var (cut, error2, _) = await Collect(volumes);
        Assert.Null(error2);
        Assert.Contains(cut.Warnings, w => w.StartsWith("Volumes: mehr als 2000 Einträge", StringComparison.Ordinal));
        Assert.Equal(CollectStatus.Partial, cut.Status);
        Assert.Single(volumes.Requests, r => r.Path == "/api/rest/volume");
        Assert.DoesNotContain(volumes.Requests, r => r.Query.Contains("offset", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_same_cluster_under_a_second_address_is_documented_once()
    {
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new PowerStoreFake(), shared: shared);
        var (second, e2, _) = await Collect(new PowerStoreFake(), shared: shared);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.NotNull(first.Data["storageapi"]);
        Assert.Equal(CollectStatus.Covered, second.Status);
        // Counter-check: an ONTAP with its own identifier in the same run remains documented separately (keys per platform).
        var (ontap, e3, _) = await OntapCollect(shared);
        Assert.Null(e3);
        Assert.NotNull(ontap.Data["storageapi"]);
    }

    [Fact]
    public async Task An_ontap_with_the_same_id_stays_its_own_system()
    {
        // Keys per platform: even an identical identifier on ONTAP and PowerStore hides nothing.
        var shared = new RunShared();
        var cluster = PowerStoreFake.List($$"""{"id":"0","name":"zzzqa-ps01","global_id":"{{OntapFake.ClusterUuid}}"}""");
        var (first, e1, _) = await Collect(new PowerStoreFake { Override = key => key == "cluster" ? cluster : null }, shared: shared);
        Assert.Null(e1);
        Assert.Equal(OntapFake.ClusterUuid, Str(first.Data["storageapi"]!["system"], "uuid"));
        var (ontap, e2, _) = await OntapCollect(shared);
        Assert.Null(e2);
        Assert.NotEqual(CollectStatus.Covered, ontap.Status);
        Assert.NotNull(ontap.Data["storageapi"]);
    }

    [Fact]
    public async Task Without_cluster_id_the_service_tags_recognise_the_same_system()
    {
        static PowerStoreFake NoCluster(string tag) => new()
        {
            Override = key => key switch
            {
                "cluster" => PowerStoreFake.Error(403, "0xE0101001000C"),
                "appliance" => PowerStoreFake.List($$"""{"id":"A1","name":"ZZZQA-appliance-1","model":"PowerStore 1200T","service_tag":"{{tag}}"}"""),
                _ => null,
            },
        };
        var shared = new RunShared();
        var (first, e1, _) = await Collect(NoCluster("ZZZQA01"), shared: shared);
        var (second, e2, _) = await Collect(NoCluster("ZZZQA01"), shared: shared);
        Assert.Null(e1);
        Assert.Null(e2);
        Assert.Null(Str(first.Data["storageapi"]!["system"], "uuid"));
        Assert.Equal(CollectStatus.Covered, second.Status);
        // Counter-check: a different service tag is a different system (at the same test address, so the tag counts).
        var (third, e3, _) = await Collect(NoCluster("ZZZQA02"), shared: shared);
        Assert.Null(e3);
        Assert.NotEqual(CollectStatus.Covered, third.Status);
        Assert.NotNull(third.Data["storageapi"]);
    }

    [Fact]
    public async Task After_a_stopped_read_a_second_address_is_still_read()
    {
        // An aborted read (partial result) does not claim the system.
        var shared = new RunShared();
        var (first, e1, _) = await Collect(new PowerStoreFake { RejectFrom = 5 }, shared: shared);
        Assert.Null(e1);
        Assert.Equal(CollectStatus.Partial, first.Status);
        var (second, e2, _) = await Collect(new PowerStoreFake(), shared: shared);
        Assert.Null(e2);
        Assert.Equal(CollectStatus.Ok, second.Status);
        Assert.NotNull(second.Data["storageapi"]);
    }

    [Theory]
    [InlineData("Five_Minutes", "alle 5 Minuten")]
    [InlineData("One_Hour", "stündlich")]
    [InlineData("Twelve_Hours", "alle 12 Stunden")]
    [InlineData("One_Day", "täglich")]
    [InlineData("Ninety_Minutes", "alle Ninety Minutes")]
    public void Snapshot_intervals_are_german(string value, string text) => Assert.Equal(text, PowerStoreReader.Interval(value));

    private static async Task<(CollectorOutput Output, Exception? Error, MemoryAuditSink Audit)> OntapCollect(RunShared shared)
    {
        var fake = new OntapFake();
        await using var server = TestHttpServer.ForRequests(fake.Respond, tls: true);
        var target = DeviceList.Apply([], [new NetworkDeviceEntry("127.0.0.1", $"netapp-ontap:{server.Port}")]).Single();
        var output = new CollectorOutput { Collector = "storageapi", Target = target.Address, Category = CollectorCategory.Storage, CollectedAt = DateTimeOffset.Now };
        var audit = new MemoryAuditSink();
        var ctx = new CollectContext(target, OntapTests.Profile(), Settings(audit), output, _ => { }, Ct, shared: shared);
        try
        {
            await new StorageApiCollector().CollectAsync(ctx, Ct);
            return (output, null, audit);
        }
        catch (Exception ex)
        {
            return (output, ex, audit);
        }
    }

    [Theory]
    [InlineData("""{"messages":[{"code":"0xE0101001000C","message_l10n":"x"}]}""", "0xE0101001000C")]
    [InlineData("""{"messages":[{"code":"0xE01; rm"}]}""", null)]
    [InlineData("""{"messages":[{"code":"6"}]}""", null)]
    [InlineData("""{"error":{"code":"6"}}""", null)]
    [InlineData("<html>0xE01</html>", null)]
    public void Only_hex_error_codes_of_powerstore_count(string body, string? code) => Assert.Equal(code, StorageApiPolicy.PowerStoreErrorCode(body));

    // ---------- Planning and document ----------

    [Fact]
    public void Only_listed_systems_and_storage_profiles_are_planned()
    {
        var collector = new StorageApiCollector();
        var listed = Listed(443);
        Assert.Equal(TargetKind.Storage, listed.Kind);
        Assert.True(collector.AppliesTo(listed));
        Assert.True(CollectorCatalog.Fits(collector, Profile(), listed));
        Assert.Equal((StorageApiPlatforms.PowerStore, 443), (StorageApiPlatforms.Listed(listed)!.Value.Platform.Id, StorageApiPlatforms.Listed(listed)!.Value.Port));
        Assert.Equal("storage-device", DeviceList.CliOption("dell-powerstore")?.Option);
        Assert.Contains("dell-powerstore", DeviceList.Ids);
        // Counter-check: a system that is not listed gets no password.
        Assert.False(collector.AppliesTo(new Target { Address = "192.0.2.90", Kind = TargetKind.Storage, OpenPorts = new SortedSet<int> { 443 } }));
    }

    [Fact]
    public async Task Document_shows_the_system_with_powerstore_terms()
    {
        var (output, error, _) = await Collect(new PowerStoreFake());
        Assert.Null(error);
        var doc = DocumentBuilder.Build("ZZZ QA", [output], DateTimeOffset.Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Speichersysteme (API)");
        var text = string.Join("\n", UniFiTests.Texts([chapter]));
        Assert.Contains("zzzqa-ps01 | Dell PowerStore | PowerStore 1200T | ZZZQA01 | PowerStoreOS 3.6.0.0 | Probleme gemeldet", text, StringComparison.Ordinal);
        var titles = chapter.Subsections.Single().Subsections.Select(s => s.Title).ToList();
        foreach (var title in new[] { "Appliances", "Gehäuse", "Hardware", "Laufwerke", "Volumes", "Hosts", "Zuordnungen (Volume-Mapping)", "NAS-Server",
                     "Dateisysteme", "SMB-Freigaben", "NFS-Exporte", "Schutzrichtlinien", "Replikation", "Netzwerkadressen", "Ports", "Konten",
                     "Alarme (aktiv, Major und Critical)" })
            Assert.Contains(title, titles);
        Assert.Contains("Verschlüsselung ruhender Daten", text, StringComparison.Ordinal);
        // Counter-check: no ONTAP terms.
        Assert.DoesNotContain("Aggregates", titles);
        Assert.DoesNotContain("SVMs (Storage VMs)", titles);
        // Counter-check against Unity: its terms and rows do not appear for PowerStore.
        Assert.DoesNotContain("Storage-Prozessoren", text, StringComparison.Ordinal);
        Assert.DoesNotContain("All-Flash", text, StringComparison.Ordinal);
        Assert.Contains("Vom System gemeldet: 1 Hardware-Komponente(n) nicht in Ordnung", text, StringComparison.Ordinal);
    }
}
