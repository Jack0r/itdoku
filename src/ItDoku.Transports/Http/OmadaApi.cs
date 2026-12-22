using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class WlanApiPolicy
{
    // ---------- Omada ----------

    /// <summary>
    /// Open API (the vendor's "Omada Open API" specification): controller status, sites, users and per site devices, SSIDs (v2
    /// per site, v1 per WLAN group), LAN networks (v2, v1) and RADIUS profiles. Deliberately not: the single view of an SSID
    /// (pskSetting.securityKey is the WLAN password), clients, hotspot, the users of the built-in RADIUS server, global RADIUS
    /// settings, everything under "msp" and any search, sorting or filtering in the address.
    /// </summary>
    [GeneratedRegex(@"^/openapi/(?:v1/" + OmadaId + @"/(?:sites|system/setting/controller-status|users|sites/" + OmadaId
                    + @"/(?:devices|wireless-network/wlans|wireless-network/wlans/" + OmadaId + @"/ssids|lan-networks|profiles/radius))"
                    + @"|v2/" + OmadaId + @"/sites/" + OmadaId + @"/(?:wireless-network/ssids|lan-networks))\z", RegexOptions.CultureInvariant)]
    private static partial Regex OmadaReadPath();

    /// <summary>Identification without logon: Omada ID and version (detection before any credential goes out).</summary>
    public const string OmadaInfoPath = "/api/info";

    /// <summary>Token for client ID and secret; only this method, no logon with user and password, no refresh_token.</summary>
    public const string OmadaTokenPath = "/openapi/authorize/token";
    public const string OmadaTokenQuery = "?grant_type=client_credentials";

    /// <summary>Maximum number per page according to the specification (1–1000).</summary>
    public const int OmadaPageLimit = 1000;

    /// <summary>Omada ID, site, WLAN and network identifiers (hex identifiers), without dot and slash.</summary>
    private const string OmadaId = "[A-Za-z0-9]{1,64}";

    public static bool IsOmadaId(string? value) => value is not null && OmadaIdPattern().IsMatch(value);

    [GeneratedRegex("^" + OmadaId + @"\z", RegexOptions.CultureInvariant)]
    private static partial Regex OmadaIdPattern();

    /// <summary>
    /// Authorization header for Omada: only "Bearer &lt;API key&gt;" or "AccessToken=&lt;token&gt;", only printable characters
    /// without spaces and line breaks (otherwise a further header could be appended).
    /// </summary>
    public static bool IsOmadaAuthorization(string value) => OmadaAuthorization().IsMatch(value);

    [GeneratedRegex(@"^(?:Bearer [\x21-\x7E]{1,4096}|AccessToken=[\x21-\x7E]{1,4096})\z", RegexOptions.CultureInvariant)]
    private static partial Regex OmadaAuthorization();

    private static async Task<string?> CheckOmadaAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri!;
        var path = uri.AbsolutePath;
        if (request.Method == HttpMethod.Get)
        {
            if (request.Content is not null) return Tr("Omada: GET without content");
            if (OmadaReadPath().IsMatch(path)) return CheckPaging("Omada", uri.Query, ("page", 1, 999_999), ("pageSize", 1, OmadaPageLimit));
            if (path == OmadaInfoPath) return uri.Query.Length == 0 ? null : Tr($"Omada: {path} without parameters in the address");
            return Tr($"Omada: path {path} is not on the allow list");
        }
        if (request.Method == HttpMethod.Post && path == OmadaTokenPath && uri.Query == OmadaTokenQuery)
            return request.Content is null
                ? Tr("Omada: token request without content")
                : CheckStringObject(await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false), ["omadacId", "client_id", "client_secret"],
                    Tr("Omada: token request only with omadacId, client_id and client_secret"), Tr("Omada: token request is not valid JSON"));
        return Tr($"Omada: {request.Method} {path}{uri.Query} is not allowed (only the token with client ID and secret)");
    }

}

/// <summary>
/// The only way to an Omada controller (Open API): reads the Omada ID without credentials (or takes the entered one), logs on
/// with an API key ("View" permission, from controller 6.4) or client ID and secret (token, role of the client) and reads only
/// paths from the allow list (<see cref="WlanApiPolicy"/>), which the guard of <see cref="SafeHttp"/> checks on every request.
/// A rejection applies only to this controller. Omada usually reports errors with HTTP 200 and an "errorCode" other than 0.
/// </summary>
public sealed partial class SafeOmadaApi : IDisposable
{
    /// <summary>Maximum number of pages per list (1000 per page).</summary>
    public const int MaxPages = 50;

    /// <summary>According to the vendor, API keys exist from controller 6.4, the Open API from 5.12.</summary>
    public static readonly System.Version KeyMinimum = new(6, 4);
    public static readonly System.Version OpenApiMinimum = new(5, 12);

    // Error codes in the body (specification, chapter 1.2, and per interface).
    private const int InvalidClient = -44106;
    private const int TokenExpired = -44112;
    private const int TokenInvalid = -44113;
    private const int Forbidden = -1005;
    private const int NoSitePermission = -1505;
    private const int AuthorizationCodeOnly = -44118;
    private const int UnknownController = -7131;

    private readonly SafeHttp _http;
    private readonly SafeHttp _probe;
    private readonly CredentialProfile _credential;
    private readonly string _host;
    private readonly Uri _base;
    private readonly string? _listedId;
    private readonly bool _clientMode;
    private string? _token;
    private bool _authorized;
    private bool _accepted;

    /// <param name="controllerId">Omada ID from the device list ("omada@…") or null (then from /api/info).</param>
    public SafeOmadaApi(TransportSettings settings, CredentialProfile credential, string host, int port, string? controllerId)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.ApiKey) throw new ArgumentException(Tr("Omada requires an API key or client ID:secret"), nameof(credential));
        if (SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (controllerId is not null && !WlanApiPolicy.IsOmadaId(controllerId)) throw new ArgumentException(Tr("Omada ID with characters that are not permitted"), nameof(controllerId));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _host = host;
        _listedId = controllerId;
        _clientMode = SplitClient(credential.RevealSecret()) is not null;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.Omada), basicAuth: null, target: host, deviceAccounts: true);
        _probe = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.Omada), basicAuth: null, target: host);
    }

    /// <summary>
    /// Check of the key (wizard, command line, here): either an API key or "client ID:client secret". ITDoku recognizes the
    /// type by the colon: Omada API keys ("AK-…") and client IDs contain none. Error text or null.
    /// </summary>
    public static string? SecretProblem(CredentialProfile profile)
    {
        if (profile.Secret is null) return null;
        var secret = profile.RevealSecret();
        if (SafeFirewallApi.SecretProblem(secret) is { } problem) return problem;
        if (secret.Contains(' ', StringComparison.Ordinal)) return Tr("Omada: key without spaces (API key or client ID:client "
                                                                      + "secret).");
        if (SplitClient(secret) is not { } client) return null;
        return ClientIdPattern().IsMatch(client.Id) && client.Secret.Length > 0
            ? null
            : Tr("Omada: client ID:client secret expected (client ID of letters, digits, - and _ only).");
    }

    private static (string Id, string Secret)? SplitClient(string secret)
    {
        var i = secret.IndexOf(':', StringComparison.Ordinal);
        return i < 0 ? null : (secret[..i], secret[(i + 1)..]);
    }

    /// <summary>Client ID and secret instead of API key.</summary>
    public bool UsesClientCredentials => _clientMode;

    public string? ControllerId { get; private set; }

    /// <summary>Omada ID that the controller names without logon (null if it names none); for comparison with the entered
    /// one.</summary>
    public string? ProbedControllerId { get; private set; }

    /// <summary>Version of the controller from /api/info (null if it does not name it).</summary>
    public string? Version { get; private set; }

    /// <summary>
    /// Omada ID and version without credentials via /api/info (own connection without key). If the controller does not answer
    /// like Omada, no credential goes out without an entered Omada ID.
    /// </summary>
    public async Task DetectAsync(CancellationToken ct)
    {
        var (status, _, body) = await _probe.ProbeAsync(new Uri(_base, WlanApiPolicy.OmadaInfoPath), ct).ConfigureAwait(false);
        string? probed = null;
        if (status == 200 && body is not null)
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (Result(doc.RootElement) is { ValueKind: JsonValueKind.Object } r && ErrorCode(doc.RootElement) == 0)
                {
                    probed = Str(r, "omadacId") is { } id && WlanApiPolicy.IsOmadaId(id) ? id : null;
                    if (Str(r, "controllerVer") is { } v && VersionText().IsMatch(v)) Version = v;
                }
            }
            catch (JsonException)
            {
            }
        }
        ProbedControllerId = probed;
        ControllerId = _listedId ?? probed
                       ?? throw new IOException(Tr("Omada: does not respond like an Omada controller (/api/info without Omada ID); "
                                                   + "no credentials sent. If it is one, enter the Omada ID (Settings > Platform "
                                                   + "Integration > Open API > View) in the device list: address=omada@<Omada ID> or "
                                                   + "omada:<port>@<Omada ID>"));
    }

    /// <summary>
    /// Set the access: API key as "Bearer", client ID and secret as token. A controller below 6.4 (key) or 5.12 (Open API) gets
    /// nothing: the runner then tries the next profile without counting a rejection.
    /// </summary>
    public async Task AuthorizeAsync(CancellationToken ct)
    {
        if (ControllerId is null) throw new InvalidOperationException(Tr("Call DetectAsync first"));
        AuthErrors.EnsureUsable(_credential);
        var version = System.Version.TryParse(Version, out var v) ? v : null;
        if (version is not null && version < OpenApiMinimum)
            throw new ProfileNotSuitableException(Tr($"Omada: controller {Version} has no Open API yet (from {OpenApiMinimum}); "
                                                     + $"update the controller"));
        if (UsesClientCredentials)
            await RequestTokenAsync(ct).ConfigureAwait(false);
        else
        {
            if (version is not null && version < KeyMinimum)
                throw new ProfileNotSuitableException(Tr($"Omada: API keys exist only from controller {KeyMinimum} (here {Version}); "
                                                         + $"use client ID:secret of an Open API application"));
            _http.SetWlanAuthorization("Bearer " + _credential.RevealSecret());
        }
        _authorized = true;
    }

    private async Task RequestTokenAsync(CancellationToken ct)
    {
        AuthErrors.EnsureUsable(_credential);
        var (id, secret) = SplitClient(_credential.RevealSecret())!.Value;
        // Serialized instead of concatenated: special characters in the secret are escaped.
        var body = JsonSerializer.Serialize(new Dictionary<string, string> { ["omadacId"] = ControllerId!, ["client_id"] = id, ["client_secret"] = secret });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, WlanApiPolicy.OmadaTokenPath + WlanApiPolicy.OmadaTokenQuery))
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = Parse(text) ?? throw new IOException(Tr($"Omada: token request HTTP {(int)response.StatusCode}, response is "
                                                                + $"not JSON (does not respond like the Omada Open API)"));
        var code = ErrorCode(doc.RootElement);
        if (code == InvalidClient) throw AuthErrors.RejectedHere(_host, Tr("HTTPS (Omada token)"));
        if (code == UnknownController) throw UnknownControllerError();
        if (!response.IsSuccessStatusCode || code != 0)
            throw new IOException(Tr($"Omada: token request {Describe(response, code, doc.RootElement)}"));
        var token = Result(doc.RootElement) is { ValueKind: JsonValueKind.Object } r ? Str(r, "accessToken") : null;
        if (token is null || !TokenPattern().IsMatch(token)) throw new IOException(Tr("Omada: token request without a valid token (does not "
                                                                         + "respond like the Omada Open API)"));
        _token = token;
        _http.SetWlanAuthorization("AccessToken=" + token);
    }

    /// <summary>
    /// GET to the Open API, e.g. ("v1", "system/setting/controller-status"): "result" of the response; null if the path does
    /// not exist (404) or the account may not read it (403, -1005, -1505, -44118), so that only this section is missing.
    /// </summary>
    public async Task<JsonElement?> GetAsync(string version, string path, CancellationToken ct, string query = "")
    {
        if (!_authorized) throw new InvalidOperationException(Tr("Call AuthorizeAsync first"));
        for (var attempt = 0; ; attempt++)
        {
            AuthErrors.EnsureUsable(_credential);
            var uri = new Uri(_base, $"/openapi/{version}/{ControllerId}/{path}{query}");
            HttpResponseMessage sent;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
            }
            catch (AuthenticationFailedException ex) when (ex.TargetOnly && _accepted)
            {
                // After the access has been accepted, a 401 is not a wrong key: in the client method fetch a new token once,
                // otherwise only this section is missing.
                if (_clientMode && attempt == 0)
                {
                    await RequestTokenAsync(ct).ConfigureAwait(false);
                    continue;
                }
                throw new IOException(Tr($"Omada: {path}: HTTP 401 (no permissions for this section or token expired)"));
            }
            using var response = sent;
            if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden) return null;
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
                throw new IOException(Tr($"Omada: {path}: too many requests (HTTP 429), the controller limits the Open API; try again "
                                         + $"later"));
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = Parse(text) ?? throw new IOException(Tr($"Omada: {path}: HTTP {(int)response.StatusCode}, response is not "
                                                                    + $"a JSON object (does not respond like the Omada Open API)"));
            var code = ErrorCode(doc.RootElement);
            switch (code)
            {
                case 0 when response.IsSuccessStatusCode:
                    _accepted = true;
                    // "result": null at Omada means "nothing there" (e.g. no RADIUS profiles).
                    return Result(doc.RootElement)?.Clone() ?? NullResult;
                case TokenExpired or TokenInvalid when !_accepted:
                    throw AuthErrors.RejectedHere(_host, "HTTPS (Omada Open API)");
                // Expired token (2 hours) in the client method: fetch a new one once, after that it counts as an error of the
                // section.
                case TokenExpired or TokenInvalid when _clientMode && attempt == 0:
                    await RequestTokenAsync(ct).ConfigureAwait(false);
                    continue;
                case Forbidden or NoSitePermission or AuthorizationCodeOnly:
                    return null;
                case UnknownController:
                    throw UnknownControllerError();
                default:
                    throw new IOException($"Omada: {path}: {Describe(response, code, doc.RootElement)}");
            }
        }
    }

    /// <summary>
    /// All entries of a paged list (page from 1, pageSize 1000); null as with <see cref="GetAsync"/>. Truncated: more than <see
    /// cref="MaxPages"/> pages, or a following page is missing or empty although "totalRows" names more. Without "totalRows",
    /// paging continues as long as a page is full.
    /// </summary>
    public async Task<(IReadOnlyList<JsonElement> Items, bool Truncated)?> ListAsync(string version, string path, CancellationToken ct)
    {
        var items = new List<JsonElement>();
        for (var page = 1; page <= MaxPages; page++)
        {
            var result = await GetAsync(version, path, ct, $"?page={page.ToString(CultureInfo.InvariantCulture)}&pageSize={WlanApiPolicy.OmadaPageLimit.ToString(CultureInfo.InvariantCulture)}")
                .ConfigureAwait(false);
            if (result is not { } r) return page == 1 ? null : (items, true);
            if (r.ValueKind == JsonValueKind.Null) return (items, false);
            if (r.ValueKind != JsonValueKind.Object || !r.TryGetProperty("data", out var data) || data.ValueKind is not (JsonValueKind.Array or JsonValueKind.Null))
                throw new IOException(Tr($"Omada: {path}: response without a list (does not respond like the Omada Open API)"));
            var count = data.ValueKind == JsonValueKind.Array ? data.GetArrayLength() : 0;
            if (count > 0) items.AddRange(data.EnumerateArray().Select(e => e.Clone()));
            var total = TotalRows(r);
            if (total is { } all)
            {
                if (items.Count >= all) return (items, false);
                if (count == 0) return (items, true);
            }
            else if (count < WlanApiPolicy.OmadaPageLimit) return (items, false);
        }
        return (items, true);
    }

    /// <summary>"totalRows" as number or text; null if it is missing.</summary>
    private static long? TotalRows(JsonElement r)
    {
        if (!r.TryGetProperty("totalRows", out var t)) return null;
        if (t.ValueKind == JsonValueKind.Number && t.TryGetInt64(out var n)) return n;
        return t.ValueKind == JsonValueKind.String && long.TryParse(t.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var s) ? s : null;
    }

    private static readonly JsonElement NullResult = JsonDocument.Parse("null").RootElement.Clone();

    private IOException UnknownControllerError() =>
        new(Tr($"Omada: the controller does not know the Omada ID {ControllerId} (error {UnknownController}). Check the Omada ID "
               + $"under Settings > Platform Integration > Open API > View and enter it in the device list (omada@<Omada ID>)"));

    /// <summary>Error text with the device's message; key, client ID, secret and token removed from it (the device could repeat
    /// them).</summary>
    private string Describe(HttpResponseMessage response, int? code, JsonElement root) =>
        (code is { } c && c != 0 ? Tr($"Error {c.ToString(CultureInfo.InvariantCulture)}") : $"HTTP {(int)response.StatusCode}")
        + (Str(root, "msg") is { } msg ? ": " + WlanApiPolicy.DeviceText(Redact(msg)) : "");

    private string Redact(string text)
    {
        var secret = _credential.RevealSecret();
        var parts = new List<string> { secret };
        if (SplitClient(secret) is { } client) parts.AddRange([client.Id, client.Secret]);
        if (_token is not null) parts.Add(_token);
        foreach (var p in parts.Where(p => p.Length > 0).OrderByDescending(p => p.Length))
            text = text.Replace(p, "***", StringComparison.Ordinal);
        return text;
    }

    private static JsonDocument? Parse(string text)
    {
        try
        {
            var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object) return doc;
            doc.Dispose();
        }
        catch (JsonException)
        {
        }
        return null;
    }

    private static int? ErrorCode(JsonElement root) =>
        root.TryGetProperty("errorCode", out var c) && c.ValueKind == JsonValueKind.Number && c.TryGetInt32(out var n) ? n : null;

    private static JsonElement? Result(JsonElement root) =>
        root.TryGetProperty("result", out var r) && r.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) ? r : null;

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    [GeneratedRegex(@"^[A-Za-z0-9_-]{1,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ClientIdPattern();

    [GeneratedRegex(@"^[A-Za-z0-9._~+/=\-]{1,4096}\z", RegexOptions.CultureInvariant)]
    private static partial Regex TokenPattern();

    [GeneratedRegex(@"^[0-9]{1,3}(?:\.[0-9]{1,5}){0,3}\z", RegexOptions.CultureInvariant)]
    private static partial Regex VersionText();

    public void Dispose()
    {
        _http.Dispose();
        _probe.Dispose();
    }
}
