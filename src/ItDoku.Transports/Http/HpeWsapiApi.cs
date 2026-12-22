using System.Collections.Frozen;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class StorageApiPolicy
{
    // ---------- HPE WSAPI v1 (3PAR StoreServ from 3PAR OS 3.1, Primera, Alletra 9000, Alletra MP B10000) ----------
    // Paths according to the HPE developer guides (WSAPI v1 for Primera/Alletra 9000 and B10000, 3PAR 1.2/1.3.1). WSAPI v1 has
    // no field selection and no paging: every request returns whole objects, the reader takes over only named fields (for
    // hosts the encrypted CHAP secrets thus never get into the result). Filters ("query=…") deliberately not: their encoding
    // is not documented, and an unknown field would silently yield an empty list.

    /// <summary>Version query without session (detection before the password; on B10000 from 10.3 answered with 403 and code
    /// 6).</summary>
    public const string HpeVersion = "/api";

    /// <summary>Log on (POST with <see cref="HpeLoginContent"/>) and log off (DELETE on this path with the own key).</summary>
    public const string HpeCredentials = "/api/v1/credentials";

    public const string HpeSystem = "/api/v1/system";

    /// <summary>WSAPI version as text ("1.7.0") and session limits.</summary>
    public const string HpeWsapiConfiguration = "/api/v1/wsapiconfiguration";

    public const string HpeCpgs = "/api/v1/cpgs";

    /// <summary>All volumes including snapshots and system volumes (the reader shows only base volumes and counts the
    /// snapshots).</summary>
    public const string HpeVolumes = "/api/v1/volumes";

    /// <summary>Hosts; the response also contains the encrypted CHAP secrets, the reader never takes them over.</summary>
    public const string HpeHosts = "/api/v1/hosts";

    /// <summary>Names of the host personas (the numbers differ per version and from those of the CLI).</summary>
    public const string HpeHostPersonas = "/api/v1/hostpersonas";

    public const string HpeHostSets = "/api/v1/hostsets";

    public const string HpeVluns = "/api/v1/vluns";

    public const string HpePorts = "/api/v1/ports";

    /// <summary>Drives (on 3PAR only from WSAPI 1.6.15, otherwise 404: only this section is missing).</summary>
    public const string HpeDisks = "/api/v1/disks";

    public const string HpeRemoteCopy = "/api/v1/remotecopy";

    public const string HpeRemoteCopyTargets = "/api/v1/remotecopytargets";

    public const string HpeRemoteCopyGroups = "/api/v1/remotecopygroups";

    public const string HpeRemoteCopyLinks = "/api/v1/remotecopylinks";

    /// <summary>Accounts with domain and role (WSAPI returns no passwords).</summary>
    public const string HpeUsers = "/api/v1/users";

    /// <summary>Events of the last 24 hours (without filter; the reader takes only Fatal, Critical and Major).</summary>
    public const string HpeEvents = "/api/v1/eventlog/minutes:1440";

    /// <summary>
    /// The only read requests to WSAPI, verbatim. Deliberately not: /snmpusers (SNMPv3 password in the collection), key-value
    /// pairs of the volumes (/volumes/…/objectKeyValues, where e.g. OpenStack drivers store CHAP passwords in plain text),
    /// /eventstream (persistent channel with its own session), /spacereporter and port actions (both POST), any query with
    /// "query".
    /// </summary>
    public static FrozenSet<string> HpeRequests { get; } = new[]
    {
        HpeSystem, HpeWsapiConfiguration, HpeCpgs, HpeVolumes, HpeHosts, HpeHostPersonas, HpeHostSets, HpeVluns, HpePorts, HpeDisks,
        HpeRemoteCopy, HpeRemoteCopyTargets, HpeRemoteCopyGroups, HpeRemoteCopyLinks, HpeUsers, HpeEvents,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Session key as ITDoku accepts it: only letters, digits, "-" and "_". No "/", ".", "%" or "?": the key is in the path
    /// when logging off, and a device should not be able to shift the target of the DELETE this way (dot segments, encoding).
    /// </summary>
    internal static bool IsHpeSessionKey(string? value) => value is not null && HpeKey().IsMatch(value);

    [GeneratedRegex(@"^[A-Za-z0-9_\-]{1,256}\z", RegexOptions.CultureInvariant)]
    private static partial Regex HpeKey();

    /// <summary>
    /// Path for audit and messages: on logout the session key is part of the path; it is replaced (the key works like a
    /// password as long as the session lives).
    /// </summary>
    internal static string AuditPath(StorageApiKind? kind, Uri uri) =>
        kind == StorageApiKind.HpeWsapi && uri.AbsolutePath.StartsWith(HpeCredentials + "/", StringComparison.OrdinalIgnoreCase)
            ? HpeCredentials + "/***"
            : uri.AbsolutePath;

    /// <summary>
    /// HPE WSAPI: GET only the version query and the list; POST only the logon with <see cref="HpeLoginContent"/> (without
    /// session and without Authorization); DELETE only on the own session, i.e. exactly on the key that the request carries as
    /// session header. Reasons name the path only via <see cref="AuditPath"/>.
    /// </summary>
    private static string? CheckHpe(HttpRequestMessage request)
    {
        const string name = "HPE WSAPI";
        var uri = request.RequestUri!;
        var path = AuditPath(StorageApiKind.HpeWsapi, uri);
        if (uri.Fragment.Length > 0) return Tr($"{name}: address with fragment");
        // WSAPI knows no Basic: the password goes out only in the content of the logon.
        if (request.Headers.NonValidated.Contains("Authorization")) return Tr($"{name}: no Authorization header");
        string? session = null;
        if (request.Headers.NonValidated.TryGetValues(SafeHttp.HpeSessionHeader, out var values))
        {
            if (values.Count != 1) return Tr($"{name}: session header given more than once");
            session = values.ToString();
        }
        if (request.Method == HttpMethod.Post)
        {
            if (uri.PathAndQuery != HpeCredentials) return Tr($"{name}: POST {path} is not allowed (logon only)");
            if (request.Content is not HpeLoginContent) return Tr($"{name}: logon with content that is not permitted");
            return session is null ? null : Tr($"{name}: logon without an existing session");
        }
        if (request.Method == HttpMethod.Delete)
        {
            if (request.Content is not null) return Tr($"{name}: logoff without content");
            if (!IsHpeSessionKey(session)) return Tr($"{name}: logoff only with a valid session header");
            return uri.PathAndQuery == HpeCredentials + "/" + session ? null : Tr($"{name}: DELETE {path} is not allowed (own session only)");
        }
        if (request.Method != HttpMethod.Get) return Tr($"{name}: {request.Method} {path} is not allowed");
        if (request.Content is not null) return Tr($"{name}: GET without content");
        if (uri.PathAndQuery == HpeVersion) return null;
        return HpeRequests.Contains(uri.PathAndQuery) ? null : Tr($"{name}: GET {path} is not on the allow list in this form");
    }

    /// <summary>Error code from a WSAPI error response ({"code":5,"desc":"…"}), only as a number; null without such a
    /// response.</summary>
    internal static int? HpeErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("code", out var code)
                && code.ValueKind == JsonValueKind.Number && code.TryGetInt32(out var value) && value is > 0 and < 100_000)
                return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }
}

/// <summary>
/// Content of the logon to WSAPI ({"user":…,"password":…}, serialized so that special characters are escaped). The guard
/// recognizes it by the class: only this content may go out with a POST, and only to <see
/// cref="StorageApiPolicy.HpeCredentials"/>.
/// </summary>
internal sealed class HpeLoginContent : ByteArrayContent
{
    // Characters such as "&", "<" or "'" in the password literally instead of as \u0026: it is not documented whether WSAPI
    // resolves the escapes. JSON still escapes quotes and backslashes.
    private static readonly JsonSerializerOptions Options = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    internal HpeLoginContent(CredentialProfile credential)
        : base(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string>
        {
            ["user"] = credential.UserName!,
            ["password"] = credential.RevealSecret(),
        }, Options)) =>
        // Like HPE's clients: without charset.
        Headers.ContentType = new MediaTypeHeaderValue("application/json");
}

/// <summary>
/// HPE 3PAR, Primera and Alletra 9000/MP via WSAPI v1, read-only. Sequence: <see cref="StorageApiPolicy.HpeVersion"/> without
/// password (does WSAPI answer here?), then logon by POST exactly once, after that only the session key in the header; at the
/// end DELETE on the own session. Only requests from the allow list (<see cref="StorageApiPolicy.HpeRequests"/>). WSAPI reports
/// a wrong password with 403 and code 5: this disables the profile for this run; code 13 means "access denied" (the runner
/// decides about disabling). An expired session (403 with code 6, or 401) ends reading without a new logon.
/// </summary>
public sealed class SafeHpeApi : IDisposable
{
    /// <summary>Fixed note for an unlicensed area (403 with code 70, e.g. Remote Copy without a license).</summary>
    public static string UnlicensedProblem => Tr("not licensed (HTTP 403, code 70)");

    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private readonly string _host;
    private string? _key;
    private bool _identified;
    private bool _stopped;
    private bool _loggedOut;

    public SafeHpeApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("WSAPI requires user and password"), nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Without basicAuth: the password goes out only in the content of the logon; so a 401 while reading disables nothing.
        // For the same reason never pass loginCredential to GetAsync or LogoutAsync: the end of a session would otherwise
        // disable the profile.
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.HpeWsapi), target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Whether WSAPI accepted the logon (session key received).</summary>
    public bool Accepted => _key is not null;

    /// <summary>Whether reading was aborted after the session ended (then no further read request goes out).</summary>
    public bool Stopped => _stopped;

    /// <summary>WSAPI version from detection ("1.7"); null if the system only names it after the logon (B10000 from
    /// 10.3).</summary>
    public string? Version { get; private set; }

    /// <summary>
    /// Before the password: GET /api without logon. Only if WSAPI answers (version with major and minor, or 403 with code 6,
    /// like B10000 from OS 10.3) does the password go out afterwards.
    /// </summary>
    public async Task IdentifyAsync(CancellationToken ct)
    {
        if (_identified) return;
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.HpeVersion));
        HttpResponseMessage sent;
        try
        {
            sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        // Without a password a 401 is no verdict on an account, only: no WSAPI v1 answers here (it knows no 401).
        catch (AuthenticationFailedException)
        {
            throw new IOException(Tr("HPE WSAPI: identification: HTTP 401 (does not respond like WSAPI); no password sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.OK && ApiVersion(text) is { } version)
        {
            Version = version;
            _identified = true;
            return;
        }
        if (response.StatusCode == HttpStatusCode.Forbidden && StorageApiPolicy.HpeErrorCode(text) == 6)
        {
            _identified = true;
            return;
        }
        throw new IOException(Tr($"HPE WSAPI: identification: HTTP {(int)response.StatusCode} (does not respond like WSAPI); no "
                                 + $"password sent"));
    }

    /// <summary>
    /// Log on: POST credentials with user and password. 403 with code 5 (user or password wrong) disables the profile, as does
    /// any other 403 with a WSAPI code except 6, 13 and 70, and a 401; 403 with code 13 is "access denied"; 503 with code 31
    /// means "all sessions in use". Any other response without a valid key is not WSAPI.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_key is not null) return;
        if (!_identified) throw new InvalidOperationException(Tr("Call IdentifyAsync first"));
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.HpeCredentials)) { Content = new HpeLoginContent(_credential) };
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var code = StorageApiPolicy.HpeErrorCode(text);
        // A verdict on the account only with a WSAPI error response; a 403 from another service disables nothing. According to
        // the manual a wrong password means code 5; in case of doubt every 403 with a WSAPI code disables (not verified on a
        // real system; deviating firmware should not accumulate further failed attempts on an AD account). Exceptions: 13
        // (account without permissions), 6 (session) and 70 (license) say nothing about the password.
        if (response.StatusCode == HttpStatusCode.Forbidden && code == 13) throw AuthErrors.Denied(_host, "HTTP");
        if (response.StatusCode == HttpStatusCode.Forbidden && code is { } rejected && rejected is not (6 or 70))
            throw AuthErrors.Fail(_credential, _host, "HTTP");
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable && code == 31)
            throw new IOException(Tr("HPE WSAPI: logon: all sessions of the system are in use (HTTP 503, code 31); try again later"));
        if (response.StatusCode is not (HttpStatusCode.Created or HttpStatusCode.OK))
            throw new IOException(Tr($"HPE WSAPI: logon: HTTP {(int)response.StatusCode}{(code is null ? "" : $", code {code}")} "
                                     + $"(does not respond like WSAPI)"));
        if (SessionKey(text) is not { } key)
            throw new IOException(Tr("HPE WSAPI: logon without a valid session key (does not respond like WSAPI); a session created "
                                     + "in the process stays open until it expires"));
        _http.SetStorageHeader(SafeHttp.HpeSessionHeader, key);
        _key = key;
    }

    /// <summary>
    /// GET of a request from the allow list. Missing permissions (403, code 13), a missing license (code 70), unknown endpoints
    /// (404) and requests not accepted (400) cost only the section, if WSAPI answers with its own error response. A collection
    /// with "total" greater than the number of "members" counts as truncated.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.HpeRequests.Contains(request)) throw new ArgumentException(Tr("Request is not on the allow list"), nameof(request));
        if (_key is null) throw new InvalidOperationException(Tr("Call LoginAsync first"));
        if (_stopped) throw new IOException(Tr("HPE WSAPI: reading canceled (session expired or ended)"));
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // With a session, a 401 is not a wrong password (that only went out with the logon): do not read on.
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException(Tr("HPE WSAPI: HTTP 401 after logon (session expired or ended); no further requests sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Only the code in messages, never the device's text.
            if (StorageApiPolicy.HpeErrorCode(text) is not { } code)
                throw new IOException(Tr($"HPE WSAPI: {Short(request)}: HTTP {(int)response.StatusCode} without a WSAPI error response"));
            if (response.StatusCode == HttpStatusCode.Forbidden && code == 6)
            {
                _stopped = true;
                throw new IOException(Tr("HPE WSAPI: session expired or ended (HTTP 403, code 6); no further requests sent"));
            }
            return (response.StatusCode, code) switch
            {
                (HttpStatusCode.Forbidden, 70) => new StorageApiReply(null, false, SafeHpeApi.UnlicensedProblem),
                (HttpStatusCode.Forbidden, _) => new(null, false, Tr($"no read permissions (HTTP 403, code {code}; check the "
                                                                     + $"account's role)")),
                (HttpStatusCode.NotFound, _) => new(null, false, Tr($"not available in this WSAPI version (HTTP 404, code {code})")),
                (HttpStatusCode.BadRequest, _) => new(null, false, Tr($"request not accepted by this WSAPI version (HTTP 400, code "
                                                                      + $"{code})")),
                _ => throw new IOException($"HPE WSAPI: {Short(request)}: HTTP {(int)response.StatusCode}, code {code}"),
            };
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                var body = doc.RootElement.Clone();
                return new(body, IsTruncated(body), null);
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException(Tr($"HPE WSAPI: {Short(request)}: response is not a JSON object (does not respond like WSAPI)"));
    }

    /// <summary>Log out (frees the session slot); errors here are not an error of the run and disable nothing.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (_key is null || _loggedOut) return;
        _loggedOut = true;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Delete, new Uri(_base, StorageApiPolicy.HpeCredentials + "/" + _key));
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Deliberately everything: logout runs in the finally block and must not hide the actual error; the attempt is in
            // the audit log (without the key).
        }
    }

    /// <summary>Short name of the request for messages: path without /api/v1/.</summary>
    internal static string Short(string request) => request["/api/v1/".Length..];

    /// <summary>Collection ("members") with more entries according to "total" than were delivered.</summary>
    private static bool IsTruncated(JsonElement body) =>
        body.TryGetProperty("members", out var members) && members.ValueKind == JsonValueKind.Array
        && body.TryGetProperty("total", out var total) && total.ValueKind == JsonValueKind.Number && total.TryGetInt64(out var n)
        && n > members.GetArrayLength();

    /// <summary>Response of GET /api: object with major and minor as numbers; ITDoku does not evaluate "build" (not reliable
    /// according to HPE).</summary>
    private static string? ApiVersion(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            return root.ValueKind == JsonValueKind.Object
                   && root.TryGetProperty("major", out var major) && major.ValueKind == JsonValueKind.Number && major.TryGetInt32(out var ma) && ma is >= 0 and < 1000
                   && root.TryGetProperty("minor", out var minor) && minor.ValueKind == JsonValueKind.Number && minor.TryGetInt32(out var mi) && mi is >= 0 and < 1000
                ? $"{ma}.{mi}"
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Key from {"key":"…"} (only with harmless characters, see <see
    /// cref="StorageApiPolicy.IsHpeSessionKey"/>).</summary>
    private static string? SessionKey(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("key", out var key)
                   && key.ValueKind == JsonValueKind.String && key.GetString() is { } value && StorageApiPolicy.IsHpeSessionKey(value)
                ? value
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public void Dispose() => _http.Dispose();
}
