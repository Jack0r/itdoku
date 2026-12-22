using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>Storage APIs that ITDoku may read.</summary>
public enum StorageApiKind { Ontap, PowerStore, Unity, HpeWsapi, Santricity, Synology }

/// <summary>
/// Allow lists of the storage APIs. Allowed is only what is listed here literally (path including parameters, only GET; with
/// session APIs additionally the logon as the only GET with password and logout as the only POST: with PowerStore without
/// content, with Unity only with <see cref="UnityLogoutContent"/>; with HPE WSAPI the logon by POST with <see
/// cref="HpeLoginContent"/> and logout by DELETE on the own session; with SANtricity detection only without password; with
/// Synology DSM the logon by POST with <see cref="SynologyLoginContent"/> and the calls with API, method and fixed parameters,
/// the version within the range). The guard in <see cref="SafeHttp"/> checks every request against it, even if it was not built
/// via <see cref="SafeOntapApi"/>, <see cref="SafePowerStoreApi"/>, <see cref="SafeUnityApi"/>, <see cref="SafeHpeApi"/> or
/// <see cref="SafeSantricityApi"/> or <see cref="SafeSynologyApi"/>.
/// </summary>
public static partial class StorageApiPolicy
{
    // ---------- NetApp ONTAP (REST from 9.8; also Lenovo ThinkSystem DM/DG and Fujitsu ETERNUS AX/HX) ----------

    /// <summary>
    /// Maximum number per list. ONTAP delivers more only via "_links.next" with a continuation formed by the device; we do not
    /// follow it (it would not be on the list), the list then counts as truncated.
    /// </summary>
    public const int OntapMaxRecords = 5000;

    /// <summary>How long ONTAP collects a list at most (default 15 s, after that only a part with "next" would come).</summary>
    public const int OntapReturnTimeout = 60;

    private const string Paging = "&max_records=5000&return_timeout=60";

    public const string OntapCluster = "/api/cluster?fields=name,uuid,version.full,location,contact,timezone.name,dns_domains,name_servers,ntp_servers,management_interfaces.ip.address";

    public const string OntapNodes = "/api/cluster/nodes?fields=name,uuid,serial_number,model,system_id,version.full,state,location,uptime,ha.enabled,ha.partners.name,"
        + "management_interfaces.ip.address,service_processor.ipv4_interface.address,service_processor.state,vendor_serial_number" + Paging;

    public const string OntapAggregates = "/api/storage/aggregates?fields=name,uuid,node.name,state,space.block_storage.size,space.block_storage.used,"
        + "space.block_storage.available,block_storage.primary.raid_type,block_storage.primary.disk_count,block_storage.primary.disk_class" + Paging;

    public const string OntapVolumes = "/api/storage/volumes?fields=name,uuid,svm.name,state,type,style,is_svm_root,space.size,space.used,space.available,"
        + "aggregates.name,snapshot_policy.name,nas.path,nas.security_style,guarantee.type,efficiency.compression,efficiency.dedupe" + Paging;

    public const string OntapLuns = "/api/storage/luns?fields=name,svm.name,os_type,serial_number,space.size,space.used,status.state,status.mapped,"
        + "lun_maps.igroup.name,lun_maps.logical_unit_number" + Paging;

    public const string OntapIgroups = "/api/protocols/san/igroups?fields=name,svm.name,os_type,protocol,initiators.name" + Paging;

    public const string OntapSvms = "/api/svm/svms?fields=name,uuid,state,subtype,cifs.enabled,cifs.name,cifs.ad_domain.fqdn,nfs.enabled,iscsi.enabled,"
        + "fcp.enabled,nvme.enabled" + Paging;

    public const string OntapCifsShares = "/api/protocols/cifs/shares?fields=name,svm.name,path,volume.name,comment,acls.user_or_group,acls.permission,"
        + "acls.type,encryption,access_based_enumeration" + Paging;

    public const string OntapExportPolicies = "/api/protocols/nfs/export-policies?fields=name,svm.name,rules.clients.match,rules.ro_rule,rules.rw_rule,"
        + "rules.superuser,rules.protocols,rules.anonymous_user" + Paging;

    public const string OntapInterfaces = "/api/network/ip/interfaces?fields=name,svm.name,scope,ip.address,ip.netmask,location.home_node.name,"
        + "location.home_port.name,location.node.name,location.port.name,state,enabled,services" + Paging;

    public const string OntapPorts = "/api/network/ethernet/ports?fields=name,node.name,type,speed,state,mtu,enabled,broadcast_domain.name,vlan.tag,"
        + "vlan.base_port.name,lag.member_ports.name" + Paging;

    public const string OntapSnapMirror = "/api/snapmirror/relationships?fields=source.path,destination.path,state,healthy,unhealthy_reason,lag_time,"
        + "policy.name,policy.type" + Paging;

    public const string OntapSnapshotPolicies = "/api/storage/snapshot-policies?fields=name,svm.name,enabled,comment,copies.count,copies.schedule.name,"
        + "copies.prefix" + Paging;

    public const string OntapDisks = "/api/storage/disks?fields=name,model,serial_number,vendor,type,class,container_type,state,usable_size,bay,shelf.uid,"
        + "home_node.name,aggregates.name,firmware_version" + Paging;

    public const string OntapShelves = "/api/storage/shelves?fields=name,uid,model,serial_number,state,module_type,disk_count" + Paging;

    public const string OntapLicenses = "/api/cluster/licensing/licenses?fields=name,scope,state,licenses.owner,licenses.active,licenses.expiry_time,"
        + "licenses.compliance.state" + Paging;

    /// <summary>Accounts: name, role, locked, logon methods. The API returns no passwords; the reader nevertheless takes only
    /// these fields.</summary>
    public const string OntapAccounts = "/api/security/accounts?fields=name,owner.name,role.name,locked,applications.application,"
        + "applications.authentication_methods,applications.second_authentication_method" + Paging;

    /// <summary>The last 50 events of the severities emergency, alert and error.</summary>
    public const string OntapEvents = "/api/support/ems/events?fields=time,node.name,message.severity,message.name,log_message"
        + "&message.severity=emergency%7Calert%7Cerror&order_by=time%20desc&max_records=50&return_timeout=60";

    /// <summary>
    /// The only requests to ONTAP, literally including parameters (only GET). Deliberately not: /api/private/cli (passes CLI
    /// commands through), key management (/api/security/key-managers), SNMP users, AutoSupport (proxy address with password),
    /// queries without "fields" or with "fields=*" and any continuation via "_links.next".
    /// </summary>
    public static FrozenSet<string> OntapRequests { get; } = new[]
    {
        OntapCluster, OntapNodes, OntapAggregates, OntapVolumes, OntapLuns, OntapIgroups, OntapSvms, OntapCifsShares, OntapExportPolicies,
        OntapInterfaces, OntapPorts, OntapSnapMirror, OntapSnapshotPolicies, OntapDisks, OntapShelves, OntapLicenses, OntapAccounts, OntapEvents,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Method fits the API in principle (fine check in <see cref="Check"/>): ONTAP and SANtricity only GET (Basic per request);
    /// APIs with a session additionally POST, but only for the literally defined logout (HPE WSAPI and Synology DSM: logon);
    /// HPE WSAPI also DELETE, only for the own session.
    /// </summary>
    internal static bool MethodAllowed(StorageApiKind kind, HttpMethod method) =>
        method == HttpMethod.Get
        || (kind is (StorageApiKind.PowerStore or StorageApiKind.Unity or StorageApiKind.HpeWsapi or StorageApiKind.Synology) && method == HttpMethod.Post)
        || (kind == StorageApiKind.HpeWsapi && method == HttpMethod.Delete);

    /// <summary>Reason for rejecting a request, or null if it is on the allow list.</summary>
    internal static string? Check(StorageApiKind kind, HttpRequestMessage request) => kind switch
    {
        StorageApiKind.Ontap => CheckLiteral("ONTAP", OntapRequests, request),
        StorageApiKind.PowerStore => CheckSession("PowerStore", PowerStoreRequests, PowerStoreLogin, PowerStoreLogout, c => c is null, request),
        // Unity: logout only with the fixed content, recognized by the class (an identical text of other origin is not enough).
        StorageApiKind.Unity => CheckSession("Unity", UnityRequests, UnityLogin, UnityLogout, c => c is UnityLogoutContent, request),
        StorageApiKind.HpeWsapi => CheckHpe(request),
        StorageApiKind.Santricity => CheckSantricity(request),
        StorageApiKind.Synology => CheckSynology(request),
        _ => Tr("unknown storage API"),
    };

    /// <summary>
    /// APIs with a session: GET only from the list or to the logon; the password (Authorization) goes out only with the logon,
    /// after that the session cookie carries it. POST only to logout, without password and only with the content that <paramref
    /// name="logoutContent"/> permits (PowerStore: none, Unity: <see cref="UnityLogoutContent"/>).
    /// </summary>
    private static string? CheckSession(string name, FrozenSet<string> requests, string login, string logout, Func<HttpContent?, bool> logoutContent,
        HttpRequestMessage request)
    {
        var uri = request.RequestUri!;
        if (uri.Fragment.Length > 0) return Tr($"{name}: address with fragment");
        var withPassword = request.Headers.NonValidated.Contains("Authorization");
        if (request.Method == HttpMethod.Post)
        {
            if (uri.PathAndQuery != logout) return Tr($"{name}: POST {uri.AbsolutePath} is not allowed (logoff only)");
            if (!logoutContent(request.Content)) return Tr($"{name}: logoff with content that is not permitted");
            return withPassword ? Tr($"{name}: logoff without a password") : null;
        }
        if (request.Method != HttpMethod.Get) return Tr($"{name}: {request.Method} {uri.AbsolutePath} is not allowed");
        if (request.Content is not null) return Tr($"{name}: GET without content");
        if (uri.PathAndQuery == login) return null;
        if (withPassword) return Tr($"{name}: password only with the logon");
        return requests.Contains(uri.PathAndQuery) ? null : Tr($"{name}: GET {uri.AbsolutePath} is not on the allow list in this form");
    }

    private static string? CheckLiteral(string name, FrozenSet<string> requests, HttpRequestMessage request)
    {
        var uri = request.RequestUri!;
        if (request.Method != HttpMethod.Get) return Tr($"{name}: {request.Method} {uri.AbsolutePath} is not allowed (GET only)");
        if (request.Content is not null) return Tr($"{name}: GET without content");
        // Raw and literal (no second reading after decoding); the reason names only the path, no values from the address.
        return requests.Contains(uri.PathAndQuery) && uri.Fragment.Length == 0
            ? null
            : Tr($"{name}: GET {uri.AbsolutePath} is not on the allow list in this form");
    }

    /// <summary>
    /// Error code from an ONTAP error response ({"error":{"code":"…"}}), digits only; null without such a response. The
    /// reference names the code as a number, real responses (NetApp KB) carry it as text: both count.
    /// </summary>
    internal static string? OntapErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("code", out var code)
                && (code.ValueKind == JsonValueKind.String ? code.GetString() : code.ValueKind == JsonValueKind.Number ? code.GetRawText() : null) is { } value
                && ErrorCode().IsMatch(value))
                return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }

    [GeneratedRegex(@"^\d{1,10}$", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCode();
}

/// <summary>Response to a request to a storage API.</summary>
/// <param name="Body">JSON object of the response; null if the section was not readable (then the reason is in <paramref
/// name="Problem"/>).</param>
/// <param name="Truncated">The response points to further entries ("_links.next") that ITDoku does not follow.</param>
/// <param name="Problem">Fixed text why the section is missing (never the device's text).</param>
public sealed record StorageApiReply(JsonElement? Body, bool Truncated, string? Problem);

/// <summary>
/// The only way to NetApp ONTAP (REST on port 443): only GET on the requests of the allow list (<see
/// cref="StorageApiPolicy.OntapRequests"/>), user and password via Basic on every request (no session). Without detection
/// before the password: it goes only to entered systems, with the certificate stored at first contact (after that a different
/// certificate aborts before sending; at first contact it is unchecked). A rejection disables the profile for this run as with
/// the SSH CLI: storage accounts are often AD accounts, and Basic sends the password with every request. A 401 after an
/// accepted request ends reading immediately, so that a meanwhile locked account does not accumulate further failed attempts.
/// </summary>
public sealed class SafeOntapApi : IDisposable
{
    /// <summary>ITDoku waits at least this long for a response: ONTAP collects lists for up to <see
    /// cref="StorageApiPolicy.OntapReturnTimeout"/> seconds.</summary>
    internal static readonly TimeSpan MinTimeout = TimeSpan.FromSeconds(StorageApiPolicy.OntapReturnTimeout + 30);

    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private bool _accepted;
    private bool _stopped;

    public SafeOntapApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("ONTAP requires user and password"), nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        if (settings.Timeout < MinTimeout) settings = settings.WithTimeout(MinTimeout);
        // No device accounts in the sense of BMCs: accounts often go to AD via the tunnel. A rejection disables the profile
        // for this run, and the runner tries no other one on this system (StopAfterRejection).
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Ontap), basicAuth: credential, target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Whether ONTAP accepted the account (data or an ONTAP error response to an authenticated request).</summary>
    public bool Accepted => _accepted;

    /// <summary>Whether reading was aborted after a 401 on a later request (then no further request goes out).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// GET of a request from the allow list. Missing permissions (403, code 6), unknown fields (400) and missing endpoints
    /// (404) cost only the section, if ONTAP answers with its own error response. If something else answers (another web
    /// server), this aborts.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.OntapRequests.Contains(request)) throw new ArgumentException(Tr("Request is not on the allow list"), nameof(request));
        if (_stopped) throw new IOException(Tr("ONTAP: reading canceled (the system rejected the account after an accepted request)"));
        // If another system has meanwhile rejected the same profile (parallel run), this is not a rejection here: partial
        // result instead of "logon rejected", and no further request with the disabled profile.
        if (_accepted && _credential.IsDisabled)
        {
            _stopped = true;
            throw new IOException(Tr("ONTAP: profile meanwhile rejected on another system and disabled for this run; no further "
                                     + "requests sent"));
        }
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Before the first accepted request, 401 means "password wrong or no access via http": rethrow (profile disabled).
        // After that it is not a wrong password; further requests would send the password again though: abort (the profile
        // stays disabled, the account has presumably been locked or changed meanwhile).
        catch (AuthenticationFailedException) when (_accepted)
        {
            _stopped = true;
            throw new IOException(Tr("ONTAP: HTTP 401 after an accepted request (account locked or changed in the meantime?); no "
                                     + "further requests sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Only an error response from ONTAP shows that the system checked the account; HTML from another service does not.
            // In messages only the numeric code, never the device's text (it can echo parts of the request).
            if (StorageApiPolicy.OntapErrorCode(text) is not { } code)
                throw new IOException(Tr($"ONTAP: {Short(request)}: HTTP {(int)response.StatusCode} without an ONTAP error response "
                                         + $"(does not respond like ONTAP)"));
            var denied = response.StatusCode == HttpStatusCode.Forbidden || (response.StatusCode == HttpStatusCode.BadRequest && code == "6");
            // Before acceptance, only "no permissions" proves that ONTAP checked and accepted the account; a 404 or 400 on the
            // first request (the cluster data exists in every version) does not fit ONTAP, a 5xx says nothing about the
            // account.
            if (!_accepted && !denied)
                throw new IOException(Tr($"ONTAP: {Short(request)}: HTTP {(int)response.StatusCode}, code {code} on the first request"));
            var reply = response.StatusCode switch
            {
                HttpStatusCode.Forbidden => new StorageApiReply(null, false, Tr($"no read permissions (HTTP 403, code {code}; check the "
                                                                         + $"account's role)")),
                HttpStatusCode.NotFound => new(null, false, Tr($"not available in this ONTAP version (HTTP 404, code {code})")),
                HttpStatusCode.BadRequest when code == "6" => new(null, false, Tr("no read permissions (code 6; check the account's role)")),
                HttpStatusCode.BadRequest => new(null, false, Tr($"request not accepted by this ONTAP version (HTTP 400, code {code}; "
                                                                 + $"unknown field?)")),
                _ => throw new IOException($"ONTAP: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code}"),
            };
            _accepted = true;
            return reply;
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                _accepted = true;
                var body = doc.RootElement.Clone();
                return new(body, HasNext(body), null);
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException(Tr($"ONTAP: {Short(request)}: response is not a JSON object (does not respond like ONTAP)"));
    }

    private static bool HasNext(JsonElement body) =>
        body.TryGetProperty("_links", out var links) && links.ValueKind == JsonValueKind.Object
        && links.TryGetProperty("next", out var next) && next.ValueKind == JsonValueKind.Object;

    /// <summary>Short name of the request for messages: path without /api/ and without parameters.</summary>
    internal static string Short(string request) => request.Split('?', 2)[0]["/api/".Length..];

    public void Dispose() => _http.Dispose();
}

/// <summary>
/// Rules for user and password on storage APIs (Basic): only printable ASCII characters (how the systems compare umlauts in the
/// Basic header is not documented), user without ":" (separates user and password) and without surrounding spaces. Otherwise
/// every logon would be a certain failed attempt, which counts toward the lockout with an AD account. Without a password
/// (command line before the prompt) only the user.
/// </summary>
public static class StorageApiCredentials
{
    public static string? Problem(CredentialProfile profile)
    {
        if (profile.Kind != CredentialKind.UserPassword) return Tr("Storage APIs require user and password.");
        var user = profile.UserName;
        if (string.IsNullOrWhiteSpace(user)) return Tr("User for the storage system is missing.");
        if (user.Contains(':', StringComparison.Ordinal)) return Tr("User for the storage system must not contain a colon.");
        if (user.Trim() != user) return Tr("User for the storage system must not begin or end with a space.");
        if (!PrintableAscii(user)) return Tr("User for the storage system may only contain ASCII characters (letters without accents "
                                             + "or umlauts, digits, punctuation).");
        if (profile.Secret is null) return null;
        var secret = profile.RevealSecret();
        return secret.Length == 0 ? Tr("Password is missing.")
            : secret.Length > SafeFirewallApi.MaxSecretLength ? Tr($"Password longer than {SafeFirewallApi.MaxSecretLength} "
                                                                   + $"characters.")
            : !PrintableAscii(secret) ? Tr("Password for the storage system may only contain ASCII characters (letters without "
                                           + "accents or umlauts, digits, punctuation).")
            : null;
    }

    /// <summary>Basic header "user:password" (ASCII only after <see cref="Problem"/>).</summary>
    internal static System.Net.Http.Headers.AuthenticationHeaderValue Basic(CredentialProfile profile) =>
        new("Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{profile.UserName}:{profile.RevealSecret()}")));

    private static bool PrintableAscii(string text) => text.All(c => c is >= ' ' and <= '~');
}
