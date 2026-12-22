using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>WLAN controller APIs that ITDoku may read.</summary>
public enum WlanApiKind { UniFi, Omada, ArubaOs8, ArubaInstant, CiscoRestconf }

/// <summary>Type of a UniFi controller: UniFi OS (console, paths under /proxy/network) or self-hosted Network
/// Application.</summary>
public enum UniFiFlavor { UniFiOs, Classic }

/// <summary>
/// Allow lists of the WLAN controller APIs. Allowed is only what is listed here literally (or with a fixed form of the
/// identifiers): method, path, parameters and, on logon, the content. The guard in <see cref="SafeHttp"/> checks every request
/// against it, even if it was not built via <see cref="SafeUniFiApi"/>.
/// </summary>
public static partial class WlanApiPolicy
{
    // ---------- UniFi ----------

    /// <summary>Path prefix under UniFi OS; the self-hosted controller has none.</summary>
    public const string UniFiOsPrefix = "/proxy/network";

    /// <summary>
    /// Integration API (API key): application, sites, devices (list and single), networks (list and single), SSIDs only as a
    /// list and RADIUS profiles. Deliberately not: the single view of an SSID (contains the passphrase), clients, hotspot
    /// (vouchers, guests), statistics, pending devices and everything with "actions".
    /// </summary>
    [GeneratedRegex(@"^(?:/proxy/network)?/integration/v1/(?:info|sites|sites/" + Uuid + @"/(?:devices|networks|wifi/broadcasts|radius/profiles)"
                    + @"|sites/" + Uuid + @"/devices/" + Uuid + @"|sites/" + Uuid + @"/networks/" + Uuid + @")$", RegexOptions.CultureInvariant)]
    private static partial Regex UniFiIntegrationPath();

    /// <summary>
    /// Old session API (user and password, for controllers before Network 10): sites, system info, devices, SSIDs, networks,
    /// RADIUS profiles and administrators. The responses contain secrets (x_passphrase, x_secret, x_authkey); the reader takes
    /// only selected fields. Deliberately not: clients (stat/sta), events, vouchers, cmd/* (commands).
    /// </summary>
    [GeneratedRegex(@"^(?:/proxy/network)?/api/(?:self/sites|stat/admin|s/" + SiteName + @"/(?:stat/device|stat/sysinfo|rest/wlanconf|rest/networkconf|rest/radiusprofile))$",
        RegexOptions.CultureInvariant)]
    private static partial Regex UniFiSessionPath();

    /// <summary>Status pages without logon (detection of the type before the first credential).</summary>
    internal static IReadOnlySet<string> UniFiProbePaths { get; } = new HashSet<string>(StringComparer.Ordinal) { "/status", UniFiOsPrefix + "/status", "/" };

    public const string UniFiOsLogin = "/api/auth/login";
    public const string UniFiOsLogout = "/api/auth/logout";
    public const string UniFiClassicLogin = "/api/login";
    public const string UniFiClassicLogout = "/api/logout";

    /// <summary>Maximum number per page of the integration API (200 according to the specification).</summary>
    public const int UniFiPageLimit = 200;

    private const string Uuid = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
    /// <summary>Short name of a site ("default" or a random identifier), without dot: no ".." in the path.</summary>
    private const string SiteName = "[A-Za-z0-9_-]{1,64}";

    public static bool IsUuid(string? value) => value is not null && UuidPattern().IsMatch(value);

    public static bool IsSiteName(string? value) => value is not null && SiteNamePattern().IsMatch(value);

    [GeneratedRegex("^" + Uuid + "$", RegexOptions.CultureInvariant)]
    private static partial Regex UuidPattern();

    [GeneratedRegex("^" + SiteName + "$", RegexOptions.CultureInvariant)]
    private static partial Regex SiteNamePattern();

    /// <summary>Method fits the API in principle (fine check in <see cref="CheckAsync"/>).</summary>
    internal static bool MethodAllowed(WlanApiKind kind, HttpMethod method) =>
        method == HttpMethod.Get || (method == HttpMethod.Post && kind != WlanApiKind.CiscoRestconf); // RESTCONF: only GET, no logon

    /// <summary>Reason for rejecting a request, or null if it is on the allow list.</summary>
    internal static async Task<string?> CheckAsync(WlanApiKind kind, HttpRequestMessage request, CancellationToken ct) => kind switch
    {
        WlanApiKind.UniFi => await CheckUniFiAsync(request, ct).ConfigureAwait(false),
        WlanApiKind.Omada => await CheckOmadaAsync(request, ct).ConfigureAwait(false),
        WlanApiKind.ArubaOs8 => CheckArubaOs8(request, await BodyAsync(request, ct).ConfigureAwait(false)),
        WlanApiKind.ArubaInstant => CheckArubaInstant(request, await BodyAsync(request, ct).ConfigureAwait(false)),
        WlanApiKind.CiscoRestconf => CheckCisco(request),
        _ => Tr("unknown WLAN controller API"),
    };

    private static async Task<string?> BodyAsync(HttpRequestMessage request, CancellationToken ct) =>
        request.Content is null ? null : await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

    private static async Task<string?> CheckUniFiAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri!;
        var path = uri.AbsolutePath;
        if (request.Method == HttpMethod.Get)
        {
            if (request.Content is not null) return Tr("UniFi: GET without content");
            if (UniFiIntegrationPath().IsMatch(path)) return CheckPaging("UniFi", uri.Query, ("offset", 0, 999_999), ("limit", 0, UniFiPageLimit));
            if (uri.Query.Length > 0) return Tr($"UniFi: {path} without parameters in the address");
            return UniFiSessionPath().IsMatch(path) || UniFiProbePaths.Contains(path) ? null : Tr($"UniFi: path {path} is not on the allow list");
        }
        if (uri.Query.Length > 0) return Tr("UniFi: POST without parameters in the address");
        if (path is UniFiOsLogout or UniFiClassicLogout)
            return request.Content is null ? null : Tr("UniFi: logoff without content");
        if (path is UniFiOsLogin or UniFiClassicLogin)
            return request.Content is null
                ? Tr("UniFi: logon without content")
                : CheckStringObject(await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false), ["password", "username"], Tr("UniFi: logon only with username and password"),
                    Tr("UniFi: logon is not valid JSON"));
        return Tr($"UniFi: POST {path} is not allowed (logon and logoff only)");
    }

    /// <summary>
    /// Paging parameters: only the named ones, each at most once, as a number in the allowed range; no search, no filter.
    /// </summary>
    private static string? CheckPaging(string vendor, string query, params (string Name, int Min, int Max)[] allowed)
    {
        if (query.Length == 0) return null;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var pair in query.TrimStart('?').Split('&'))
        {
            var parts = pair.Split('=', 2);
            var rule = allowed.FirstOrDefault(a => a.Name == parts[0]);
            if (parts.Length != 2 || rule.Name is null || !seen.Add(parts[0]) || !Digits().IsMatch(parts[1]))
                return Tr($"{vendor}: parameter \"{parts[0]}\" is not allowed (only "
                          + $"{string.Join(Tr(" and "), allowed.Select(a => a.Name))})");
            var n = int.Parse(parts[1], CultureInfo.InvariantCulture);
            if (n < rule.Min || n > rule.Max) return Tr($"{vendor}: {rule.Name} from {rule.Min} to {rule.Max}");
        }
        return null;
    }

    /// <summary>Exactly one JSON object with exactly these keys, all as text, nothing else (logon, token).</summary>
    internal static string? CheckStringObject(string body, string[] names, string wrongShape, string noJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var props = doc.RootElement.ValueKind == JsonValueKind.Object ? doc.RootElement.EnumerateObject().ToList() : null;
            return props is not null && props.Select(p => p.Name).Order(StringComparer.Ordinal).SequenceEqual(names.Order(StringComparer.Ordinal))
                                     && props.All(p => p.Value.ValueKind == JsonValueKind.String)
                ? null
                : wrongShape;
        }
        catch (JsonException)
        {
            return noJson;
        }
    }

    [GeneratedRegex(@"^[0-9]{1,6}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Digits();

    /// <summary>Device text for messages: without control and format characters (terminal escapes, direction override),
    /// shortened.</summary>
    internal static string DeviceText(string text)
    {
        var clean = new string(text.Select(c => char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format ? ' ' : c).ToArray());
        var t = Regex.Replace(clean.Trim(), @"\s+", " ");
        return TextLimit.Shorten(t, 160);
    }
}

/// <summary>
/// The only way to a UniFi controller: detects the type without credentials, reads via the integration API (API key) or the old
/// session API (user and password) and logs out again. The guard of <see cref="SafeHttp"/> still checks the allow list (<see
/// cref="WlanApiPolicy"/>) on every request. A rejection applies only to this controller (own accounts as with BMCs).
/// </summary>
public sealed partial class SafeUniFiApi : IDisposable
{
    /// <summary>Maximum number of pages per list (200 per page): a wrong total thus does not lead to endless reading.</summary>
    public const int MaxPages = 50;

    private readonly SafeHttp _http;
    private readonly SafeHttp _probe;
    private readonly CredentialProfile _credential;
    private readonly string _host;
    private readonly Uri _base;
    private bool _loggedIn;

    public SafeUniFiApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind is not (CredentialKind.ApiKey or CredentialKind.UserPassword))
            throw new ArgumentException(Tr("UniFi requires an API key or user and password"), nameof(credential));
        if (SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        // As with SafeHttp with password: credentials only to a device with a checked certificate, never with the settings of
        // discovery.
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.UniFi), basicAuth: null, target: host, deviceAccounts: true);
        // Separate connection without credentials for detection: a key never goes out there.
        _probe = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.UniFi), basicAuth: null, target: host);
    }

    /// <summary>Check of the profile (wizard, command line, here): error text or null.</summary>
    public static string? SecretProblem(CredentialProfile profile)
    {
        if (profile.Kind == CredentialKind.UserPassword && (string.IsNullOrWhiteSpace(profile.UserName) || profile.UserName.Any(char.IsControl)))
            return Tr("User for the controller is missing or contains control characters.");
        if (profile.Secret is null) return null;
        var secret = profile.RevealSecret();
        // The key ends up unchanged in a header; the password only escaped in the JSON body.
        if (profile.Kind == CredentialKind.ApiKey) return SafeFirewallApi.SecretProblem(secret);
        return secret.Length == 0 ? Tr("Password is missing.")
            : secret.Length > SafeFirewallApi.MaxSecretLength ? Tr($"Password longer than {SafeFirewallApi.MaxSecretLength} "
                                                                   + $"characters.")
            : secret.Any(char.IsControl) ? Tr("Password must not contain control characters.")
            : null;
    }

    public UniFiFlavor? Flavor { get; private set; }

    /// <summary>Version of the Network Application from the status page (UniFi OS does not always deliver it there).</summary>
    public string? Version { get; private set; }

    private string Prefix => Flavor == UniFiFlavor.UniFiOs ? WlanApiPolicy.UniFiOsPrefix : "";

    /// <summary>
    /// Detect the type without credentials: status page of the self-hosted controller (/status), then the one under UniFi OS
    /// (/proxy/network/status), finally the start page of UniFi OS (200 instead of redirect). If none of these answers like
    /// UniFi, no credential goes out.
    /// </summary>
    public async Task DetectAsync(CancellationToken ct)
    {
        if (await StatusVersion("/status", ct).ConfigureAwait(false) is { } classic)
        {
            (Flavor, Version) = (UniFiFlavor.Classic, classic.Length == 0 ? null : classic);
            return;
        }
        if (await StatusVersion(WlanApiPolicy.UniFiOsPrefix + "/status", ct).ConfigureAwait(false) is { } os)
        {
            (Flavor, Version) = (UniFiFlavor.UniFiOs, os.Length == 0 ? null : os);
            return;
        }
        var (status, _, body) = await _probe.ProbeAsync(new Uri(_base, "/"), ct).ConfigureAwait(false);
        if (status == 200 && body?.Contains("UniFi", StringComparison.OrdinalIgnoreCase) == true)
        {
            Flavor = UniFiFlavor.UniFiOs;
            return;
        }
        throw new IOException(Tr("UniFi: does not respond like a UniFi controller (neither UniFi OS nor Network Application "
                                 + "detected); no credentials sent"));
    }

    /// <summary>Version from {"meta":{"rc":"ok","server_version":…}}; "" for a status page without version, null without a
    /// UniFi response.</summary>
    private async Task<string?> StatusVersion(string path, CancellationToken ct)
    {
        var (status, _, body) = await _probe.ProbeAsync(new Uri(_base, path), ct).ConfigureAwait(false);
        if (status != 200 || body is null) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("meta", out var meta) || meta.ValueKind != JsonValueKind.Object)
                return null;
            var version = meta.TryGetProperty("server_version", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var up = meta.TryGetProperty("up", out var u) && u.ValueKind == JsonValueKind.True;
            return version is not null && VersionText().IsMatch(version) ? version : up ? "" : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // ---------- Integration API (API key) ----------

    /// <summary>
    /// GET to the integration API, e.g. "info" or "sites/{id}/devices/{id}": the JSON object of the response; null if the path
    /// does not exist in this version (404). The key goes out only after detection.
    /// </summary>
    public async Task<JsonElement?> IntegrationGetAsync(string path, CancellationToken ct)
    {
        RequireKind(CredentialKind.ApiKey);
        using var doc = await IntegrationDocument(path, ct).ConfigureAwait(false);
        return doc?.RootElement.Clone();
    }

    /// <summary>
    /// All entries of a list of the integration API (pages of 200); null if the list does not exist in this version.
    /// Truncated: there were more than <see cref="MaxPages"/> pages.
    /// </summary>
    public async Task<(IReadOnlyList<JsonElement> Items, bool Truncated)?> IntegrationListAsync(string path, CancellationToken ct)
    {
        RequireKind(CredentialKind.ApiKey);
        var items = new List<JsonElement>();
        for (var page = 0; page < MaxPages; page++)
        {
            using var doc = await IntegrationDocument($"{path}?offset={items.Count}&limit={WlanApiPolicy.UniFiPageLimit}", ct).ConfigureAwait(false);
            // If a following page is missing, the list is incomplete, not empty.
            if (doc is null) return page == 0 ? null : (items, true);
            if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array)
                throw new IOException(Tr($"UniFi: {path}: response without a list (does not respond like the UniFi Integration API)"));
            var before = items.Count;
            items.AddRange(data.EnumerateArray().Select(e => e.Clone()));
            var total = doc.RootElement.TryGetProperty("totalCount", out var t) && t.ValueKind == JsonValueKind.Number && t.TryGetInt64(out var n)
                ? n : items.Count;
            // Empty page or total reached: done, even if the total is wrong.
            if (items.Count == before || items.Count >= total) return (items, false);
        }
        return (items, true);
    }

    private async Task<JsonDocument?> IntegrationDocument(string path, CancellationToken ct)
    {
        var flavor = Flavor ?? throw new InvalidOperationException(Tr("Call DetectAsync first"));
        // If another job disables the profile, the key no longer goes out from now on.
        AuthErrors.EnsureUsable(_credential);
        _http.SetWlanHeader(SafeHttp.UniFiKeyHeader, _credential.RevealSecret());
        var uri = new Uri(_base, (flavor == UniFiFlavor.UniFiOs ? WlanApiPolicy.UniFiOsPrefix : "") + "/integration/v1/" + path);
        using var response = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, uri), ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Forbidden)
            throw new IOException(Tr($"UniFi: {PathOnly(path)}: no permissions (HTTP 403){MessageSuffix(text)}"));
        if (!response.IsSuccessStatusCode)
            throw new IOException($"UniFi: {PathOnly(path)}: HTTP {(int)response.StatusCode}{MessageSuffix(text)}");
        try
        {
            var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object) return doc;
            doc.Dispose();
        }
        catch (JsonException)
        {
        }
        throw new IOException(Tr($"UniFi: {PathOnly(path)}: response is not a JSON object (does not respond like the UniFi "
                                 + $"Integration API)"));
    }

    // ---------- Session API (user and password) ----------

    /// <summary>
    /// Log on (UniFi OS: /api/auth/login, otherwise /api/login). A rejection applies only to this controller; an account with
    /// two-factor logon or a cloud account (UI account) cannot log on here.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        RequireKind(CredentialKind.UserPassword);
        var flavor = Flavor ?? throw new InvalidOperationException(Tr("Call DetectAsync first"));
        AuthErrors.EnsureUsable(_credential);
        var path = flavor == UniFiFlavor.UniFiOs ? WlanApiPolicy.UniFiOsLogin : WlanApiPolicy.UniFiClassicLogin;
        // Serialized instead of concatenated: special characters in the password are escaped.
        var body = JsonSerializer.Serialize(new Dictionary<string, string> { ["username"] = _credential.UserName!.Trim(), ["password"] = _credential.RevealSecret() });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, path)) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var msg = MetaMessage(text);
        if (msg?.Contains("2fa", StringComparison.OrdinalIgnoreCase) == true || msg?.Contains("mfa", StringComparison.OrdinalIgnoreCase) == true
            || (int)response.StatusCode == 499)
            throw new ProfileNotSuitableException(Tr("UniFi: the account requires two-factor authentication; create a local "
                                                     + "read-only account without 2FA"));
        if (response.StatusCode == HttpStatusCode.TooManyRequests)
            throw new IOException(Tr("UniFi: too many logon attempts, the controller is temporarily not accepting any; try again "
                                     + "later"));
        // Wrong password: UniFi OS 401 (caught by SafeHttp) or 403, the old controller 400 with api.err.Invalid.
        if (response.StatusCode == HttpStatusCode.Forbidden || msg == "api.err.Invalid")
            throw AuthErrors.RejectedHere(_host, Tr("HTTPS (UniFi logon)"));
        if (!response.IsSuccessStatusCode)
            throw new IOException(Tr($"UniFi: logon HTTP {(int)response.StatusCode}{(msg is null ? "" : ": " + WlanApiPolicy.DeviceText(msg))}"));

        var cookies = SessionCookies(response, flavor);
        if (cookies.Count == 0) throw new IOException(Tr("UniFi: logon without a session (does not respond like a UniFi controller)"));
        _http.SetWlanHeader("Cookie", string.Join("; ", cookies.Select(c => $"{c.Key}={c.Value}")));
        // For logout (POST) the controller requires the CSRF token.
        var csrf = response.Headers.TryGetValues("X-CSRF-Token", out var h) ? h.FirstOrDefault()
            : response.Headers.TryGetValues("X-Updated-CSRF-Token", out var u) ? u.FirstOrDefault()
            : cookies.GetValueOrDefault("csrf_token");
        if (csrf is not null && CookieValue().IsMatch(csrf)) _http.SetWlanHeader("X-CSRF-Token", csrf);
        _loggedIn = true;
    }

    /// <summary>
    /// GET to the session API, e.g. "self/sites" or "s/default/rest/wlanconf": the list "data"; null on 404 or without
    /// permission (api.err.NoPermission), so that only this section is missing.
    /// </summary>
    public async Task<IReadOnlyList<JsonElement>?> SessionListAsync(string path, CancellationToken ct)
    {
        if (!_loggedIn) throw new InvalidOperationException(Tr("Call LoginAsync first"));
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            sent = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(_base, Prefix + "/api/" + path)), ct).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException ex) when (ex.TargetOnly)
        {
            // After an accepted logon, a 401 is not a wrong password (no permissions for this path or session expired):
            // only this section is missing, the profile does not count as rejected.
            throw new IOException(Tr($"UniFi: {path}: HTTP 401 (no permissions for this section or session expired)"));
        }
        using var response = sent;
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var msg = MetaMessage(text);
        if (response.StatusCode == HttpStatusCode.Forbidden || msg == "api.err.NoPermission") return null;
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(text);
        }
        catch (JsonException)
        {
            throw new IOException(Tr($"UniFi: {path}: response is not JSON (does not respond like a UniFi controller)"));
        }
        using (doc)
        {
            var root = doc.RootElement;
            var rc = root.ValueKind == JsonValueKind.Object && root.TryGetProperty("meta", out var meta) && meta.ValueKind == JsonValueKind.Object
                     && meta.TryGetProperty("rc", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null;
            if (!response.IsSuccessStatusCode || rc != "ok")
                throw new IOException($"UniFi: {path}: {(rc is null ? $"HTTP {(int)response.StatusCode}" : WlanApiPolicy.DeviceText(rc))}{(msg is null ? "" : ": " + WlanApiPolicy.DeviceText(msg))}");
            return root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Array
                ? [.. data.EnumerateArray().Select(e => e.Clone())]
                : throw new IOException(Tr($"UniFi: {path}: response without a list"));
        }
    }

    /// <summary>Log out (frees the session); errors here are not an error of the run.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (!_loggedIn) return;
        _loggedIn = false;
        var path = Flavor == UniFiFlavor.UniFiOs ? WlanApiPolicy.UniFiOsLogout : WlanApiPolicy.UniFiClassicLogout;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, path));
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Deliberately everything: logout runs in the finally block and must not hide the job's actual error; a blocked
            // attempt is still in the audit log.
        }
    }

    /// <summary>Only the session cookies (UniFi OS: TOKEN; old controller: unifises, csrf_token), only with harmless
    /// characters.</summary>
    private static Dictionary<string, string> SessionCookies(HttpResponseMessage response, UniFiFlavor flavor)
    {
        var names = flavor == UniFiFlavor.UniFiOs ? new[] { "TOKEN" } : ["unifises", "csrf_token"];
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return result;
        foreach (var line in values)
        {
            var pair = line.Split(';', 2)[0].Split('=', 2);
            if (pair.Length == 2 && names.Contains(pair[0].Trim(), StringComparer.Ordinal) && CookieValue().IsMatch(pair[1].Trim()))
                result[pair[0].Trim()] = pair[1].Trim();
        }
        return result;
    }

    /// <summary>Message text of a response: meta.msg (session API) or message (integration API); never further fields.</summary>
    private static string? MetaMessage(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            if (root.TryGetProperty("meta", out var meta) && meta.ValueKind == JsonValueKind.Object && meta.TryGetProperty("msg", out var m) && m.ValueKind == JsonValueKind.String)
                return m.GetString();
            return root.TryGetProperty("message", out var msg) && msg.ValueKind == JsonValueKind.String ? msg.GetString() : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string MessageSuffix(string text) => MetaMessage(text) is { } m ? ": " + WlanApiPolicy.DeviceText(m) : "";

    private static string PathOnly(string path) => path.Split('?', 2)[0];


    private void RequireKind(CredentialKind kind)
    {
        if (_credential.Kind != kind) throw new InvalidOperationException(Tr($"Connection is for {_credential.Kind}, not for {kind}"));
    }

    [GeneratedRegex(@"^[A-Za-z0-9._~+/=\-]{1,4096}$", RegexOptions.CultureInvariant)]
    private static partial Regex CookieValue();

    [GeneratedRegex(@"^[0-9]{1,3}(?:\.[0-9]{1,5}){0,3}$", RegexOptions.CultureInvariant)]
    private static partial Regex VersionText();

    public void Dispose()
    {
        _http.Dispose();
        _probe.Dispose();
    }
}
