using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class StorageApiPolicy
{
    // ---------- Dell PowerStore (REST from PowerStoreOS 2.0) ----------
    // Fields according to Dell's OpenAPI spec 4.1, only those that exist from 2.0 (PowerStore answers an unknown field in
    // "select" with 400); "logical_used" (used space of a volume) only from 3.0, with a separate request for it.

    /// <summary>Maximum number per list (PowerStore caps larger values); PowerStore reports more with 206, ITDoku does not read
    /// the rest.</summary>
    public const int PowerStoreMaxRecords = 2000;

    private const string PsPage = "&limit=2000";

    /// <summary>Logon: the only GET with a password (Basic); the response sets the session cookie and the token.</summary>
    public const string PowerStoreLogin = "/api/rest/login_session";

    /// <summary>Logout: the only POST, without content and without password (cookie and token of the session).</summary>
    public const string PowerStoreLogout = "/api/rest/logout";

    public const string PowerStoreSoftware = "/api/rest/software_installed?select=id,release_version,build_version,is_cluster,appliance(name)" + PsPage;

    public const string PowerStoreCluster = "/api/rest/cluster?select=id,name,global_id,management_address,state,compatibility_level,appliance_count,"
        + "system_time,is_encryption_enabled" + PsPage;

    public const string PowerStoreAppliances = "/api/rest/appliance?select=id,name,model,service_tag,express_service_code,drive_failure_tolerance_level"
        + PsPage;

    /// <summary>Hardware (nodes, enclosures, drives, power supplies, fans …); from "extra_details" the reader takes only named
    /// fields.</summary>
    public const string PowerStoreHardware = "/api/rest/hardware?select=id,name,type,lifecycle_state,serial_number,part_number,slot,parent_id,"
        + "extra_details,appliance(name)" + PsPage;

    /// <summary>Volumes without usage (PowerStoreOS 2.x).</summary>
    public const string PowerStoreVolumes = "/api/rest/volume?select=id,name,type,size,wwn,state,is_replication_destination,appliance(name),"
        + "protection_policy(name)&type=eq.Primary" + PsPage;

    /// <summary>Volumes with usage (from PowerStoreOS 3.0).</summary>
    public const string PowerStoreVolumesUsed = "/api/rest/volume?select=id,name,type,size,logical_used,wwn,state,is_replication_destination,"
        + "appliance(name),protection_policy(name)&type=eq.Primary" + PsPage;

    /// <summary>Hosts with initiators (the reader takes only their names; PowerStore does not return CHAP passwords when
    /// reading).</summary>
    public const string PowerStoreHosts = "/api/rest/host?select=id,name,os_type,host_initiators,host_group(name)" + PsPage;

    public const string PowerStoreMappings = "/api/rest/host_volume_mapping?select=id,logical_unit_number,host(name),host_group(name),volume(name)"
        + PsPage;

    public const string PowerStoreNasServers = "/api/rest/nas_server?select=id,name,operational_status" + PsPage;

    public const string PowerStoreFileSystems = "/api/rest/file_system?select=id,name,size_total,size_used,access_policy,nas_server(name),"
        + "protection_policy(name)&filesystem_type=eq.Primary" + PsPage;

    public const string PowerStoreSmbShares = "/api/rest/smb_share?select=id,name,path,description,is_ABE_enabled,is_encryption_enabled,"
        + "file_system(name)" + PsPage;

    public const string PowerStoreNfsExports = "/api/rest/nfs_export?select=id,name,path,default_access,min_security,read_write_hosts,"
        + "read_only_hosts,read_write_root_hosts,read_only_root_hosts,no_access_hosts,file_system(name)" + PsPage;

    public const string PowerStoreAddresses = "/api/rest/ip_pool_address?select=id,name,address,purposes,network(name,vlan_id,prefix_length,gateway),"
        + "appliance(name)" + PsPage;

    public const string PowerStoreEthPorts = "/api/rest/eth_port?select=id,name,current_speed,is_link_up,current_mtu,appliance(name)" + PsPage;

    public const string PowerStoreFcPorts = "/api/rest/fc_port?select=id,name,wwn,current_speed,is_link_up,appliance(name)" + PsPage;

    public const string PowerStoreReplication = "/api/rest/replication_session?select=id,state,role,resource_type,last_sync_timestamp,"
        + "remote_system(name)" + PsPage;

    public const string PowerStorePolicies = "/api/rest/policy?select=id,name,description,snapshot_rules(name,interval,time_of_day,"
        + "desired_retention),replication_rules(name)&type=eq.Protection" + PsPage;

    /// <summary>Accounts: name, role, locked, built in, default password (without paging, according to the spec).</summary>
    public const string PowerStoreUsers = "/api/rest/local_user?select=id,name,role_id,is_locked,is_built_in,is_default_password";

    public const string PowerStoreRoles = "/api/rest/role?select=id,name";

    /// <summary>Active alerts of severity Major and Critical (the reader filters additionally in case a device ignores the
    /// filter).</summary>
    public const string PowerStoreAlerts = "/api/rest/alert?select=id,severity,state,description_l10n,resource_type,resource_name,"
        + "generated_timestamp,is_acknowledged&state=eq.ACTIVE&severity=in.(Major,Critical)" + PsPage;

    public const string PowerStoreNtp = "/api/rest/ntp?select=id,addresses" + PsPage;

    public const string PowerStoreDns = "/api/rest/dns?select=id,addresses" + PsPage;

    /// <summary>
    /// The only read requests to PowerStore, literally including parameters. Deliberately not: any request without "select" or
    /// with "select=*" (then e.g. the SNMP community from snmp_server would come), downloads (Kerberos keytab, passwd/group of
    /// the NAS servers, LDAP configuration, key archive), metrics (only by POST), audit events and any continuation via
    /// offset/Range.
    /// </summary>
    public static FrozenSet<string> PowerStoreRequests { get; } = new[]
    {
        PowerStoreSoftware, PowerStoreCluster, PowerStoreAppliances, PowerStoreHardware, PowerStoreVolumes, PowerStoreVolumesUsed, PowerStoreHosts,
        PowerStoreMappings, PowerStoreNasServers, PowerStoreFileSystems, PowerStoreSmbShares, PowerStoreNfsExports, PowerStoreAddresses,
        PowerStoreEthPorts, PowerStoreFcPorts, PowerStoreReplication, PowerStorePolicies, PowerStoreUsers, PowerStoreRoles, PowerStoreAlerts,
        PowerStoreNtp, PowerStoreDns,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Error code from a PowerStore error response ({"messages":[{"code":"0xE…"}]}), only the hex form; null without
    /// such a response.</summary>
    internal static string? PowerStoreErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("messages", out var messages) && messages.ValueKind == JsonValueKind.Array)
                foreach (var m in messages.EnumerateArray())
                    if (m.ValueKind == JsonValueKind.Object && m.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String
                        && code.GetString() is { } value && PowerStoreCode().IsMatch(value))
                        return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }

    [GeneratedRegex(@"^0x[0-9A-Fa-f]{1,16}$", RegexOptions.CultureInvariant)]
    private static partial Regex PowerStoreCode();
}

/// <summary>
/// Dell PowerStore via the REST API, read-only: logon with Basic exactly once (GET login_session), after that only the session
/// cookie; logout at the end by POST. Only requests from the allow list (<see cref="StorageApiPolicy.PowerStoreRequests"/>).
/// Without detection before the password: it goes only to entered systems, with the certificate stored at first contact.
/// If PowerStore rejects the logon with 401, the profile is disabled for this run; a 403 with a PowerStore error code means
/// "access denied" (the runner decides about disabling). A 401 in the middle of reading (session expired or ended) ends reading
/// without a new logon.
/// </summary>
public sealed partial class SafePowerStoreApi : IDisposable
{
    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private readonly string _host;
    private bool _accepted;
    private bool _stopped;
    private bool _loggedOut;

    public SafePowerStoreApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("PowerStore requires user and password"), nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Deliberately without basicAuth: only LoginAsync sets the password, on the single logon request (the guard checks
        // this too).
        // With basicAuth, SafeHttp would treat every 401 as a logon error and disable the profile, also while reading and
        // logging out.
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.PowerStore), target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Whether PowerStore accepted the logon (session with cookie and token).</summary>
    public bool Accepted => _accepted;

    /// <summary>Whether reading was aborted after a 401 (then no further read request goes out).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// Log on: GET login_session with Basic. 401 disables the profile (with an AD account every further attempt counts toward
    /// the lockout); 403 with a PowerStore error code is "access denied"; any other response without a session is not a
    /// PowerStore.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_accepted) return;
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.PowerStoreLogin));
        request.Headers.Authorization = StorageApiCredentials.Basic(_credential);
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // Treat 403 as a rejection of the account only with a PowerStore error response; another service at the address
        // disables nothing.
        if (response.StatusCode == HttpStatusCode.Forbidden && StorageApiPolicy.PowerStoreErrorCode(text) is not null)
            throw AuthErrors.Denied(_host, "HTTP");
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException(Tr($"PowerStore: logon: HTTP {(int)response.StatusCode} (does not respond like PowerStore)"));
        var token = response.Headers.TryGetValues(SafeHttp.PowerStoreTokenHeader, out var tokens) ? tokens.FirstOrDefault()?.Trim() : null;
        var cookie = SessionCookie(response);
        if (token is null || !SessionValue().IsMatch(token) || cookie is null || !IsLoginSession(text))
            throw new IOException(Tr("PowerStore: logon without a session (does not respond like PowerStore)"));
        _http.SetStorageHeader("Cookie", "auth_cookie=" + cookie);
        _http.SetStorageHeader(SafeHttp.PowerStoreTokenHeader, token);
        _accepted = true;
    }

    /// <summary>
    /// GET of a request from the allow list. Missing permissions (403), unknown fields (400) and missing endpoints (404) cost
    /// only the section, if PowerStore answers with its own error response; 206 means "more entries, not read further".
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.PowerStoreRequests.Contains(request)) throw new ArgumentException(Tr("Request is not on the allow list"), nameof(request));
        if (!_accepted) throw new InvalidOperationException(Tr("Call LoginAsync first"));
        if (_stopped) throw new IOException(Tr("PowerStore: reading canceled (session expired or ended)"));
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // With a session, 401 means "session expired or ended", not "wrong password" (that only went out with the logon): no
        // new logon, do not read on.
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException(Tr("PowerStore: HTTP 401 after logon (session expired or ended); no further requests sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Only the code in messages, never the device's text.
            if (StorageApiPolicy.PowerStoreErrorCode(text) is not { } code)
                throw new IOException(Tr($"PowerStore: {Short(request)}: HTTP {(int)response.StatusCode} without a PowerStore error "
                                         + $"response"));
            return response.StatusCode switch
            {
                HttpStatusCode.Forbidden => new StorageApiReply(null, false, Tr($"no read permissions (HTTP 403, code {code}; check the "
                                                                         + $"account's role)")),
                HttpStatusCode.NotFound => new(null, false, Tr($"not available in this PowerStore version (HTTP 404, code {code})")),
                HttpStatusCode.BadRequest => new(null, false, Tr($"request not accepted by this PowerStore version (HTTP 400, code "
                                                                 + $"{code}; unknown field?)")),
                _ => throw new IOException($"PowerStore: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code}"),
            };
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
                return new(doc.RootElement.Clone(), response.StatusCode == HttpStatusCode.PartialContent, null);
        }
        catch (JsonException)
        {
        }
        throw new IOException(Tr($"PowerStore: {Short(request)}: response is not a JSON list (does not respond like PowerStore)"));
    }

    /// <summary>Log out (frees the session); errors here are not an error of the run and disable nothing.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (!_accepted || _loggedOut) return;
        _loggedOut = true;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.PowerStoreLogout));
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Deliberately everything: logout runs in the finally block and must not hide the actual error; the attempt is in
            // the audit log.
        }
    }

    /// <summary>Short name of the request for messages: path without /api/rest/ and without parameters.</summary>
    internal static string Short(string request) => request.Split('?', 2)[0]["/api/rest/".Length..];

    /// <summary>Only the cookie "auth_cookie", only with harmless characters.</summary>
    private static string? SessionCookie(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return null;
        foreach (var line in values)
        {
            var pair = line.Split(';', 2)[0].Split('=', 2);
            if (pair.Length == 2 && pair[0].Trim() == "auth_cookie" && SessionValue().IsMatch(pair[1].Trim())) return pair[1].Trim();
        }
        return null;
    }

    /// <summary>Response of the logon: list with one object with a session ID (shows that PowerStore answers here).</summary>
    private static bool IsLoginSession(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            return doc.RootElement.ValueKind == JsonValueKind.Array
                   && doc.RootElement.EnumerateArray().Any(e => e.ValueKind == JsonValueKind.Object
                                                                && e.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // \z instead of $: $ would let a line break at the end through.
    [GeneratedRegex(@"^[A-Za-z0-9._~+/=\-]{1,4096}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SessionValue();

    public void Dispose() => _http.Dispose();
}
