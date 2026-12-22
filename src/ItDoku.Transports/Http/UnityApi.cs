using System.Collections.Frozen;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class StorageApiPolicy
{
    // ---------- Dell Unity / Unity XT (Unisphere Management REST API, Unity OE from 5.0) ----------
    // Fields according to Dell's REST API Reference Guide 5.4. "fields" names every field (without "fields" only the ID would
    // come, Unity rejects an unknown field with an error response); nested fields such as "pool.name" are documented.
    // Spaces in filters are already encoded (%20): the address is compared literally.

    /// <summary>Maximum number per list (Unity: per_page at most 2000); Unity reports more with "links" rel=next, ITDoku does
    /// not read the rest.</summary>
    public const int UnityMaxRecords = 2000;

    private const string UnityPage = "&compact=true&per_page=2000";

    /// <summary>Readable without logon: shows before the password that a Unity answers here.</summary>
    public const string UnityBasicInfo = "/api/types/basicSystemInfo/instances?fields=model,name,softwareVersion,apiVersion&compact=true";

    /// <summary>Logon: the only GET with a password (Basic); the response sets the session cookies and the CSRF token.</summary>
    public const string UnityLogin = "/api/types/loginSessionInfo/instances?compact=true";

    /// <summary>Logout: the only POST, with fixed content (<see cref="UnityLogoutContent"/>), cookies and CSRF token.</summary>
    public const string UnityLogout = "/api/types/loginSessionInfo/action/logout";

    public const string UnitySystem = "/api/types/system/instances?fields=id,name,model,serialNumber,platform,isAllFlash,health" + UnityPage;

    public const string UnitySoftware = "/api/types/installedSoftwareVersion/instances?fields=id,version,fullVersion,releaseDate" + UnityPage;

    public const string UnityStorageProcessors = "/api/types/storageProcessor/instances?fields=id,name,model,emcSerialNumber,memorySize,"
        + "needsReplacement,health" + UnityPage;

    public const string UnityDpes = "/api/types/dpe/instances?fields=id,name,model,emcSerialNumber,emcPartNumber,needsReplacement,health" + UnityPage;

    public const string UnityDaes = "/api/types/dae/instances?fields=id,name,model,emcSerialNumber,emcPartNumber,needsReplacement,health" + UnityPage;

    public const string UnityDisks = "/api/types/disk/instances?fields=id,name,model,size,tierType,rpm,version,emcSerialNumber,pool.name,"
        + "needsReplacement,health" + UnityPage;

    public const string UnityPowerSupplies = "/api/types/powerSupply/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityFans = "/api/types/fan/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityBatteries = "/api/types/battery/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityIoModules = "/api/types/ioModule/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityPools = "/api/types/pool/instances?fields=id,name,raidType,sizeTotal,sizeUsed,sizeFree,sizeSubscribed,health" + UnityPage;

    public const string UnityLuns = "/api/types/lun/instances?fields=id,name,sizeTotal,sizeAllocated,pool.name,wwn,isThinEnabled,"
        + "isReplicationDestination,snapSchedule.name,health" + UnityPage;

    public const string UnityHosts = "/api/types/host/instances?fields=id,name,osType,health" + UnityPage;

    public const string UnityHostInitiators = "/api/types/hostInitiator/instances?fields=id,initiatorId,parentHost.id" + UnityPage;

    /// <summary>Assignments of LUNs and LUN snapshots to hosts.</summary>
    public const string UnityHostLuns = "/api/types/hostLUN/instances?fields=id,hlu,host.name,lun.name,snap.name" + UnityPage;

    public const string UnityNasServers = "/api/types/nasServer/instances?fields=id,name,homeSP.name,pool.name,isReplicationDestination,health"
        + UnityPage;

    public const string UnityFileSystems = "/api/types/filesystem/instances?fields=id,name,sizeTotal,sizeUsed,nasServer.name,pool.name,health"
        + UnityPage;

    public const string UnityCifsShares = "/api/types/cifsShare/instances?fields=id,name,path,description,isABEEnabled,isEncryptionEnabled,"
        + "isContinuousAvailabilityEnabled,filesystem.name" + UnityPage;

    public const string UnityNfsShares = "/api/types/nfsShare/instances?fields=id,name,path,defaultAccess,minSecurity,filesystem.name" + UnityPage;

    public const string UnityFileInterfaces = "/api/types/fileInterface/instances?fields=id,name,ipAddress,netmask,v6PrefixLength,gateway,vlanId,"
        + "nasServer.name" + UnityPage;

    public const string UnityIscsiPortals = "/api/types/iscsiPortal/instances?fields=id,ipAddress,netmask,v6PrefixLength,gateway,vlanId,"
        + "ethernetPort.name" + UnityPage;

    public const string UnityMgmtInterfaces = "/api/types/mgmtInterface/instances?fields=id,ipAddress,netmask,v6PrefixLength,gateway,"
        + "ethernetPort.name" + UnityPage;

    public const string UnityEthernetPorts = "/api/types/ethernetPort/instances?fields=id,name,speed,mtu,isLinkUp,storageProcessor.name,health"
        + UnityPage;

    public const string UnityFcPorts = "/api/types/fcPort/instances?fields=id,name,wwn,currentSpeed,storageProcessor.name,health" + UnityPage;

    public const string UnityReplication = "/api/types/replicationSession/instances?fields=id,name,localRole,lastSyncTime,remoteSystem.name,health"
        + UnityPage;

    /// <summary>Accounts: name and role (the role ID is its name, e.g. "operator").</summary>
    public const string UnityUsers = "/api/types/user/instances?fields=id,name,role.id" + UnityPage;

    public const string UnityLicenses = "/api/types/license/instances?fields=id,name,isInstalled,isValid,isPermanent,expires" + UnityPage;

    /// <summary>
    /// Active alerts of severity error and worse (severity 0–3; state 0 and 1 are active), the newest 50. The reader filters
    /// additionally in case a device ignores the filter.
    /// </summary>
    public const string UnityAlerts = "/api/types/alert/instances?fields=id,timestamp,severity,message,isAcknowledged,state"
        + "&filter=severity%20le%203%20and%20state%20lt%202&orderby=timestamp%20DESC&compact=true&per_page=50";

    public const string UnityNtp = "/api/types/ntpServer/instances?fields=id,addresses" + UnityPage;

    public const string UnityDns = "/api/types/dnsServer/instances?fields=id,domain,addresses" + UnityPage;

    /// <summary>
    /// The only read requests to Unity, literally including parameters. Deliberately not: requests without "fields", downloads
    /// (keystore, configuration of the NAS servers, certificates), settings with secrets (SNMP targets with community, CHAP,
    /// LDAP, Kerberos), metrics and any continuation via "page".
    /// </summary>
    public static FrozenSet<string> UnityRequests { get; } = new[]
    {
        UnityBasicInfo, UnitySystem, UnitySoftware, UnityStorageProcessors, UnityDpes, UnityDaes, UnityDisks, UnityPowerSupplies, UnityFans,
        UnityBatteries, UnityIoModules, UnityPools, UnityLuns, UnityHosts, UnityHostInitiators, UnityHostLuns, UnityNasServers,
        UnityFileSystems, UnityCifsShares, UnityNfsShares, UnityFileInterfaces, UnityIscsiPortals, UnityMgmtInterfaces, UnityEthernetPorts,
        UnityFcPorts, UnityReplication, UnityUsers, UnityLicenses, UnityAlerts, UnityNtp, UnityDns,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Error code from a Unity error response ({"error":{"errorCode":131149829,…}}), only as a number; null without
    /// such a response.</summary>
    internal static long? UnityErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("errorCode", out var code) && code.ValueKind == JsonValueKind.Number
                && code.TryGetInt64(out var value) && value is >= 0 and <= uint.MaxValue)
                return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }
}

/// <summary>
/// The fixed content of the logout on Unity. The guard recognizes it by the class (not the text): only this content may go out
/// with a POST, and only to <see cref="StorageApiPolicy.UnityLogout"/>. "localCleanupOnly" ends only this session.
/// </summary>
internal sealed class UnityLogoutContent : ByteArrayContent
{
    internal const string Body = """{"localCleanupOnly":"true"}""";

    internal UnityLogoutContent() : base(Encoding.UTF8.GetBytes(Body)) =>
        Headers.ContentType = new MediaTypeHeaderValue("application/json");
}

/// <summary>
/// Dell Unity via the REST API, read-only. Sequence: <see cref="StorageApiPolicy.UnityBasicInfo"/> without password (does a
/// Unity answer here?), then logon with Basic exactly once, after that only the session cookies; logout at the end by POST with
/// fixed content and CSRF token. Only requests from the allow list (<see cref="StorageApiPolicy.UnityRequests"/>). If Unity
/// rejects the logon with 401, the profile is disabled for this run; a 403 with a Unity error code means "access denied" (the
/// runner decides about disabling). A 401 in the middle of reading ends reading without a new logon.
/// </summary>
public sealed partial class SafeUnityApi : IDisposable
{
    internal const string ClientHeader = "X-EMC-REST-CLIENT";

    /// <summary>Maximum number of session cookies and their total length (according to Dell, Unity sets one,
    /// "mod_sec_emc").</summary>
    internal const int MaxCookies = 8;
    internal const int MaxCookieLength = 8192;

    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private readonly string _host;
    private readonly Dictionary<string, string> _cookies = new(StringComparer.Ordinal);
    private string? _csrf;
    private bool _identified;
    private bool _accepted;
    private bool _stopped;
    private bool _loggedOut;

    public SafeUnityApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("Unity requires user and password"), nameof(credential));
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
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Unity), target: host);
        _http.SetSessionHeader("Accept", "application/json");
        // Without this header Unity answers with a redirect to the logon page (already at detection).
        _http.SetSessionHeader(ClientHeader, "true");
    }

    /// <summary>Whether Unity accepted the logon (session with cookie).</summary>
    public bool Accepted => _accepted;

    /// <summary>Whether reading was aborted after a 401 (then no further read request goes out).</summary>
    public bool Stopped => _stopped;

    /// <summary>Whether logout is possible at the end (Unity sent a valid CSRF token); otherwise the session expires by
    /// itself.</summary>
    public bool CanLogOut => _accepted && _csrf is not null;

    /// <summary>Model, name and version from detection (without password), for the document.</summary>
    public (string? Model, string? Name, string? Version) Identity { get; private set; }

    /// <summary>
    /// Before the password: basicSystemInfo without logon. Only if the response looks like Unity (list with model and API
    /// version) does the password go out afterwards.
    /// </summary>
    public async Task IdentifyAsync(CancellationToken ct)
    {
        if (_identified) return;
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.UnityBasicInfo));
        HttpResponseMessage sent;
        try
        {
            sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        // Without a password a 401 is no verdict on an account, only: no Unity answers here (basicSystemInfo is open).
        catch (AuthenticationFailedException)
        {
            throw new IOException(Tr("Unity: identification: HTTP 401 (does not respond like Unity); no password sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || Entries(text) is not { } entries)
            throw new IOException(Tr($"Unity: identification: HTTP {(int)response.StatusCode} (does not respond like Unity); no "
                                     + $"password sent"));
        foreach (var e in entries)
            if (Str(e, "model") is { } model && Str(e, "apiVersion") is not null)
            {
                Identity = (model, Str(e, "name"), Str(e, "softwareVersion"));
                _identified = true;
                return;
            }
        throw new IOException(Tr("Unity: identification without model and API version (does not respond like Unity); no password sent"));
    }

    /// <summary>
    /// Log on: GET loginSessionInfo with Basic. 401 disables the profile (with an AD account every further attempt counts
    /// toward the lockout); 403 with a Unity error code is "access denied"; any other response without a session is not a
    /// Unity.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_accepted) return;
        if (!_identified) throw new InvalidOperationException(Tr("Call IdentifyAsync first"));
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.UnityLogin));
        request.Headers.Authorization = StorageApiCredentials.Basic(_credential);
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // Treat 403 as a rejection of the account only with a Unity error response; another service at the address disables
        // nothing.
        if (response.StatusCode == HttpStatusCode.Forbidden && StorageApiPolicy.UnityErrorCode(text) is not null)
            throw AuthErrors.Denied(_host, "HTTP");
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException(Tr($"Unity: logon: HTTP {(int)response.StatusCode} (does not respond like Unity)"));
        if (Entries(text) is not { } entries || !entries.Any(e => Str(e, "id") is not null))
            throw new IOException(Tr("Unity: logon without a session (does not respond like Unity)"));
        if (!TakeCookies(response, login: true))
            throw new IOException(Tr("Unity: logon without a valid session cookie (cookies are missing, invalid or too many)"));
        // The CSRF token is needed only for logout and goes out only with it; if it is missing, there is no logout (note in
        // the result).
        _csrf = response.Headers.TryGetValues(SafeHttp.UnityCsrfHeader, out var tokens) && tokens.FirstOrDefault()?.Trim() is { } t
                && SessionValue().IsMatch(t) ? t : null;
        _accepted = true;
    }

    /// <summary>
    /// GET of a request from the allow list. Missing permissions (403), unknown fields (400, 422) and missing types (404) cost
    /// only the section, if Unity answers with its own error response; "links" with rel=next means "more entries, not read
    /// further". The response is the list of "content" objects.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.UnityRequests.Contains(request) || request == StorageApiPolicy.UnityBasicInfo)
            throw new ArgumentException(Tr("Request is not on the allow list"), nameof(request));
        if (!_accepted) throw new InvalidOperationException(Tr("Call LoginAsync first"));
        if (_stopped) throw new IOException(Tr("Unity: reading canceled (session expired or ended)"));
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // With a session, 401 means "session expired or ended", not "wrong password" (that only went out with the logon).
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException(Tr("Unity: HTTP 401 after logon (session expired or ended); no further requests sent"));
        }
        using var response = sent;
        // Unity can renew the cookies of a session; invalid new values are ignored.
        TakeCookies(response, login: false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Only the code in messages, never the device's text.
            if (StorageApiPolicy.UnityErrorCode(text) is not { } code)
                throw new IOException(Tr($"Unity: {Short(request)}: HTTP {(int)response.StatusCode} without a Unity error response"));
            return (int)response.StatusCode switch
            {
                403 => new StorageApiReply(null, false, Tr($"no read permissions (HTTP 403, code {code}; check the account's role)")),
                404 => new(null, false, Tr($"not available in this Unity version (HTTP 404, code {code})")),
                400 or 422 => new(null, false, Tr($"request not accepted by this Unity version (HTTP {(int)response.StatusCode}, code "
                                                  + $"{code}; unknown field?)")),
                _ => throw new IOException($"Unity: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code}"),
            };
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("entries", out var entries) && entries.ValueKind == JsonValueKind.Array)
            {
                var list = new List<JsonElement>();
                foreach (var e in entries.EnumerateArray())
                    if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.Object)
                        list.Add(c);
                var body = JsonSerializer.SerializeToElement(list);
                // Truncated: link to a further page or (if "links" is missing) a full page.
                return new(body, HasNext(doc.RootElement) || list.Count >= StorageApiPolicy.UnityMaxRecords, null);
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException(Tr($"Unity: {Short(request)}: response is not a Unity list (does not respond like Unity)"));
    }

    /// <summary>Log out (frees the session); errors here are not an error of the run and disable nothing.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (!_accepted || _loggedOut || _csrf is null) return;
        _loggedOut = true;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.UnityLogout)) { Content = new UnityLogoutContent() };
            request.Headers.Add(SafeHttp.UnityCsrfHeader, _csrf);
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Deliberately everything: logout runs in the finally block and must not hide the actual error; the attempt is in
            // the audit log.
        }
    }

    /// <summary>Short name of the request for messages: type without /api/types/ and without parameters.</summary>
    internal static string Short(string request) => request.Split('?', 2)[0]["/api/types/".Length..].Split('/')[0];

    /// <summary>
    /// Take cookies from Set-Cookie: only valid names and values (RFC 6265), at most <see cref="MaxCookies"/> and <see
    /// cref="MaxCookieLength"/> characters in total. Invalid cookies (e.g. of a load balancer) are ignored; at logon at least
    /// one valid one must come.
    /// </summary>
    private bool TakeCookies(HttpResponseMessage response, bool login)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return !login;
        var taken = new Dictionary<string, string>(_cookies, StringComparer.Ordinal);
        foreach (var line in values)
        {
            var pair = line.Split(';', 2)[0].Split('=', 2);
            if (pair.Length != 2) continue;
            var (name, value) = (pair[0].Trim(), pair[1].Trim());
            if (CookieName().IsMatch(name) && CookieValue().IsMatch(value)) taken[name] = value;
        }
        var header = string.Join("; ", taken.Select(c => c.Key + "=" + c.Value));
        if (taken.Count == 0 || taken.Count > MaxCookies || header.Length > MaxCookieLength) return false;
        if (taken.Count == _cookies.Count && taken.All(c => _cookies.TryGetValue(c.Key, out var v) && v == c.Value)) return true;
        _cookies.Clear();
        foreach (var c in taken) _cookies[c.Key] = c.Value;
        _http.SetStorageHeader("Cookie", header);
        return true;
    }

    /// <summary>The "content" objects of a Unity list ({"entries":[{"content":{…}}]}); null if it is not such a list.</summary>
    private static List<Dictionary<string, JsonElement>>? Entries(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("entries", out var entries)
                || entries.ValueKind != JsonValueKind.Array) return null;
            var list = new List<Dictionary<string, JsonElement>>();
            foreach (var e in entries.EnumerateArray())
                if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.Object)
                    list.Add(c.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone(), StringComparer.Ordinal));
            return list;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? Str(Dictionary<string, JsonElement> e, string key) =>
        e.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s : null;

    private static bool HasNext(JsonElement root) =>
        root.TryGetProperty("links", out var links) && links.ValueKind == JsonValueKind.Array
        && links.EnumerateArray().Any(l => l.ValueKind == JsonValueKind.Object && l.TryGetProperty("rel", out var rel)
                                           && rel.ValueKind == JsonValueKind.String && rel.GetString() == "next");

    // RFC 6265: name a token, value of cookie-octets (without space, quotation mark, comma, semicolon, backslash, control
    // characters).
    [GeneratedRegex(@"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CookieName();

    // Also in quotation marks (RFC 6265 allows them around the value); they are sent back unchanged.
    [GeneratedRegex(@"^(?:[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]{1,4096}|""[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]{0,4094}"")\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex CookieValue();

    // CSRF token: Base64 (also the URL-safe form). \z instead of $: $ would let a line break at the end through.
    [GeneratedRegex(@"^[A-Za-z0-9+/=_\-]{1,4096}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SessionValue();

    public void Dispose() => _http.Dispose();
}
