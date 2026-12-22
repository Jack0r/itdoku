using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>A read call of the Synology DSM Web API: API, method, fixed additional parameters and the preferred
/// version.</summary>
/// <param name="Version">Preferred version; it is sent within the range that SYNO.API.Info reports for the API.</param>
public sealed record SynologyCall(string Api, string Method, string Extra, int Version)
{
    /// <summary>Form on the allow list: version as placeholder, without session.</summary>
    internal string Template => $"api={Api}&version={{v}}&method={Method}{Extra}";

    internal string PathAndQuery(int version, string sid) =>
        $"{StorageApiPolicy.SynologyEntry}?api={Api}&version={version.ToString(System.Globalization.CultureInfo.InvariantCulture)}&method={Method}{Extra}&_sid={sid}";
}

public static partial class StorageApiPolicy
{
    // ---------- Synology DSM Web API (from DSM 7; logon via SYNO.API.Auth at entry.cgi) ----------
    // Only SYNO.API.Info and SYNO.API.Auth are officially described (DSM Login Web API Guide). Synology does not document the
    // SYNO.Core APIs: names, methods and parameters follow widespread clients (py-synologydsm-api behind Home Assistant, N4S4
    // synology-api). Besides get/list every API also knows set/delete: the list therefore checks API, method and parameters
    // together.

    public const string SynologyEntry = "/webapi/entry.cgi";

    /// <summary>Detection without logon: all APIs with path and version range.</summary>
    public const string SynologyInfo = SynologyEntry + "?api=SYNO.API.Info&version=1&method=query&query=all";

    internal const string SynologyAuthApi = "SYNO.API.Auth";

    /// <summary>Versions of SYNO.API.Auth with which ITDoku logs on (6 recommended; 3 to 7 according to the guide).</summary>
    internal const int SynologyAuthMin = 3, SynologyAuthMax = 7;

    // JSON arrays encoded in parameters, as DSM expects them with requestFormat JSON ("additional=[...]").
    private static string JsonList(params string[] values) => Uri.EscapeDataString(JsonSerializer.Serialize(values));

    public static readonly SynologyCall SynologyDsmInfo = new("SYNO.DSM.Info", "getinfo", "", 2);
    public static readonly SynologyCall SynologySystem = new("SYNO.Core.System", "info", "", 1);
    public static readonly SynologyCall SynologyStorage = new("SYNO.Storage.CGI.Storage", "load_info", "", 1);

    /// <summary>Shared folders with fixed additional fields (never keys; only SYNO.Core.Share.KeyManager delivers
    /// those).</summary>
    public static readonly SynologyCall SynologyShares = new("SYNO.Core.Share", "list",
        "&shareType=all&additional=" + JsonList("hidden", "encryption", "recyclebin", "share_quota", "support_snapshot"), 1);

    /// <summary>Local users: name, description, disabled. Never email or password fields.</summary>
    public static readonly SynologyCall SynologyUsers = new("SYNO.Core.User", "list",
        "&offset=0&limit=" + SynologyMaxRows + "&additional=" + JsonList("description", "expired"), 1);

    public static readonly SynologyCall SynologyGroups = new("SYNO.Core.Group", "list", "&offset=0&limit=" + SynologyMaxRows + "&name_only=false&type=local", 1);
    public static readonly SynologyCall SynologyPackages = new("SYNO.Core.Package", "list", "", 1);
    public static readonly SynologyCall SynologyNetwork = new("SYNO.DSM.Network", "list", "", 1);

    /// <summary>Hyper Backup jobs, only the list (the single view "get" can contain credentials of the destination).</summary>
    public static readonly SynologyCall SynologyBackupTasks = new("SYNO.Backup.Task", "list", "", 1);

    public static readonly SynologyCall SynologySmb = new("SYNO.Core.FileServ.SMB", "get", "", 1);
    public static readonly SynologyCall SynologyNfs = new("SYNO.Core.FileServ.NFS", "get", "", 1);

    /// <summary>SSH and Telnet on or off.</summary>
    public static readonly SynologyCall SynologyTerminal = new("SYNO.Core.Terminal", "get", "", 1);

    public static readonly SynologyCall SynologyFirewall = new("SYNO.Core.Security.Firewall", "get", "", 1);

    /// <summary>Enforcement of two-factor logon (for nobody, administrators, everyone).</summary>
    public static readonly SynologyCall SynologyOtpPolicy = new("SYNO.Core.OTP.EnforcePolicy", "get", "", 1);

    public static readonly SynologyCall SynologyAutoBlock = new("SYNO.Core.Security.AutoBlock", "get", "", 1);

    /// <summary>Result of the last run of the security advisor (starts no new one).</summary>
    public static readonly SynologyCall SynologySecurityScan = new("SYNO.Core.SecurityScan.Status", "system_get", "", 1);

    /// <summary>Maximum number per list for users and groups; the reader reports more as truncated.</summary>
    public const int SynologyMaxRows = 1000;

    /// <summary>
    /// The only read calls to DSM. Deliberately not: set/delete/start and any other method, SYNO.Core.Share.KeyManager (keys of
    /// folder encryption), SYNO.Core.Certificate (export with key), SYNO.Backup.Task get and SYNO.Backup.Repository
    /// (credentials of the destinations), SNMP, mail, LDAP and DDNS settings (passwords), SYNO.Core.TrustDevice, online checks
    /// (SYNO.Core.Upgrade.Server, SYNO.Core.Package.Server), logged-on sessions (SYNO.Core.CurrentConnection) and batch calls
    /// (SYNO.Entry.Request), which would pass unchecked sub-calls through.
    /// </summary>
    public static IReadOnlyList<SynologyCall> SynologyCalls { get; } =
    [
        SynologyDsmInfo, SynologySystem, SynologyStorage, SynologyShares, SynologyUsers, SynologyGroups, SynologyPackages, SynologyNetwork,
        SynologyBackupTasks, SynologySmb, SynologyNfs, SynologyTerminal, SynologyFirewall, SynologyOtpPolicy, SynologyAutoBlock, SynologySecurityScan,
    ];

    /// <summary>Log out the own session (GET with _sid).</summary>
    internal static readonly SynologyCall SynologyLogout = new(SynologyAuthApi, "logout", "", 6);

    private static readonly FrozenSet<string> SynologyTemplates =
        SynologyCalls.Append(SynologyLogout).Select(c => c.Template).ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Log on: POST to entry.cgi, only api, version and method in the address; user and password in the
    /// content.</summary>
    internal static string SynologyLoginPath(int version) =>
        $"{SynologyEntry}?api={SynologyAuthApi}&version={version.ToString(System.Globalization.CultureInfo.InvariantCulture)}&method=login";

    /// <summary>Session ID as ITDoku accepts it: only letters, digits, "-" and "_" (it is in the address).</summary>
    internal static bool IsSynologySid(string? value) => value is not null && SynologySid().IsMatch(value);

    [GeneratedRegex(@"^[A-Za-z0-9_\-]{1,256}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SynologySid();

    [GeneratedRegex(@"^\?(?<head>api=[A-Za-z0-9._]{1,64}&version=)(?<v>[1-9][0-9]?)(?<tail>&method=[A-Za-z_]{1,32}(?:&[^&#]*)*?)&_sid=(?<sid>[A-Za-z0-9_\-]{1,256})\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex SynologyRead();

    [GeneratedRegex(@"^\?api=SYNO\.API\.Auth&version=(?<v>[1-9])&method=login\z", RegexOptions.CultureInvariant)]
    private static partial Regex SynologyLogin();

    /// <summary>
    /// Synology DSM: GET only detection (without session) and the calls of the list with exactly one session ID at the end;
    /// POST only the logon with <see cref="SynologyLoginContent"/> and without session. Never an Authorization header (DSM
    /// knows no Basic). Reasons name only the path, never the parameters (the session ID is there).
    /// </summary>
    private static string? CheckSynology(HttpRequestMessage request)
    {
        const string name = "Synology DSM";
        var uri = request.RequestUri!;
        if (uri.Fragment.Length > 0) return Tr($"{name}: address with fragment");
        if (request.Headers.NonValidated.Contains("Authorization")) return Tr($"{name}: no Authorization header");
        if (uri.AbsolutePath != SynologyEntry) return Tr($"{name}: {request.Method} {uri.AbsolutePath} is not allowed");
        // The session ID is in the address: only encrypted.
        if (uri.Scheme != Uri.UriSchemeHttps) return Tr($"{name}: HTTPS only");
        if (request.Method == HttpMethod.Post)
        {
            if (SynologyLogin().Match(uri.Query) is not { Success: true } login
                || int.Parse(login.Groups["v"].Value, System.Globalization.CultureInfo.InvariantCulture) is < SynologyAuthMin or > SynologyAuthMax)
                return Tr($"{name}: POST only for logon");
            return request.Content is SynologyLoginContent ? null : Tr($"{name}: logon with content that is not permitted");
        }
        if (request.Method != HttpMethod.Get) return Tr($"{name}: {request.Method} is not allowed");
        if (request.Content is not null) return Tr($"{name}: GET without content");
        if (uri.PathAndQuery == SynologyInfo) return null;
        if (SynologyRead().Match(uri.Query) is not { Success: true } read)
            return Tr($"{name}: GET {uri.AbsolutePath} is not on the allow list in this form");
        var template = read.Groups["head"].Value + "{v}" + read.Groups["tail"].Value;
        return SynologyTemplates.Contains(template) ? null : Tr($"{name}: GET {uri.AbsolutePath} is not on the allow list in this form");
    }

    /// <summary>Error code from a DSM response ({"success":false,"error":{"code":105}}); null if the response does not look
    /// like that.</summary>
    internal static int? SynologyErrorCode(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty("success", out var success) && success.ValueKind == JsonValueKind.False
        && root.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
        && error.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.Number && code.TryGetInt32(out var value) && value is > 0 and < 100_000
            ? value
            : null;
}

/// <summary>
/// Content of the logon to DSM (form with account, passwd and format=sid). The guard recognizes it by the class: only this
/// content may go out with a POST. Deliberately without enable_device_token (creates a permanently trusted device on the NAS)
/// and without otp_code.
/// </summary>
internal sealed class SynologyLoginContent(CredentialProfile credential) : FormUrlEncodedContent(
[
    new("account", credential.UserName!),
    new("passwd", credential.RevealSecret()),
    new("format", "sid"),
]);

/// <summary>
/// Synology DSM from 7 via the Web API, read-only. Sequence: SYNO.API.Info without password (does DSM answer here, and with
/// which versions?), then logon by POST exactly once (DSM blocks the address after failed attempts, Auto Block), after that
/// only the session ID in the address; logout at the end. Only calls from the allow list (<see
/// cref="StorageApiPolicy.SynologyCalls"/>).
/// DSM almost always answers with HTTP 200 and an error code in the JSON: 400 means "user or password wrong" and disables the
/// profile; 105 means "no permissions" and costs only the section.
/// </summary>
public sealed class SafeSynologyApi : IDisposable
{
    private static readonly JsonElement EmptyObject = JsonDocument.Parse("{}").RootElement.Clone();

    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private readonly string _host;
    private readonly Dictionary<string, (int Min, int Max)> _apis = new(StringComparer.Ordinal);
    private string? _sid;
    private bool _identified;
    private bool _stopped;
    private bool _loggedOut;

    public SafeSynologyApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("DSM requires user and password"), nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Without basicAuth: the password goes out only in the content of the logon.
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Synology), target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Whether DSM accepted the logon (session ID received).</summary>

    /// <summary>Whether reading was aborted after the session ended (then no further request goes out).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// Before the password: SYNO.API.Info without logon. Only if DSM answers (success and SYNO.API.Auth at entry.cgi with a
    /// version from 3 to 7) does the password go out afterwards.
    /// </summary>
    public async Task IdentifyAsync(CancellationToken ct)
    {
        if (_identified) return;
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.SynologyInfo));
        HttpResponseMessage sent;
        try
        {
            sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException)
        {
            throw new IOException(Tr("Synology DSM: identification: HTTP 401 (does not respond like DSM); no password sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || !ReadInfo(text))
            throw new IOException(Tr($"Synology DSM: identification: HTTP {(int)response.StatusCode} (does not respond like DSM 7 or "
                                     + $"later); no password sent"));
        _identified = true;
    }

    /// <summary>APIs at entry.cgi with their version range; true if SYNO.API.Auth is among them.</summary>
    private bool ReadInfo(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("success", out var ok) || ok.ValueKind != JsonValueKind.True
                || !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object)
                return false;
            foreach (var api in data.EnumerateObject())
            {
                // Only APIs at entry.cgi: another path would not be on the list (the guard would not let it through).
                if (api.Value.ValueKind == JsonValueKind.Object && api.Value.TryGetProperty("path", out var path) && path.ValueKind == JsonValueKind.String
                    && path.GetString() == "entry.cgi" && Number(api.Value, "minVersion") is { } min && Number(api.Value, "maxVersion") is { } max && min <= max)
                    _apis[api.Name] = (min, max);
            }
            return AuthVersion() is not null;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static int? Number(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) && n is >= 1 and <= 99 ? n : null;

    /// <summary>Version for a call: the preferred one, limited to the system's range; null if the system does not have the
    /// API.</summary>
    private int? VersionFor(string api, int preferred) =>
        _apis.TryGetValue(api, out var range) ? Math.Clamp(preferred, range.Min, range.Max) : null;

    private int? AuthVersion() => VersionFor(StorageApiPolicy.SynologyAuthApi, 6) is { } v
                                  && v is >= StorageApiPolicy.SynologyAuthMin and <= StorageApiPolicy.SynologyAuthMax ? v : null;

    /// <summary>
    /// Log on: POST with user and password, exactly once. Code 400 (user or password wrong) disables the profile; 401 (account
    /// disabled), 402 (access denied) and 408 to 410 (password expired) mean "access denied"; 403, 404 and 406 demand a second
    /// factor (405 is not a 2FA code and counts as "not accepted"); 407 means the NAS has blocked the address of this computer
    /// (Auto Block).
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_sid is not null) return;
        if (!_identified || AuthVersion() is not { } version) throw new InvalidOperationException(Tr("Call IdentifyAsync first"));
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.SynologyLoginPath(version)))
        {
            Content = new SynologyLoginContent(_credential),
        };
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException(Tr($"Synology DSM: logon: HTTP {(int)response.StatusCode} (does not respond like DSM)"));
        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(text);
            root = doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new IOException(Tr("Synology DSM: logon: response is not JSON (does not respond like DSM)"));
        }
        switch (StorageApiPolicy.SynologyErrorCode(root))
        {
            case 400:
                throw AuthErrors.Fail(_credential, _host, "HTTP");
            case 401 or 402 or 408 or 409 or 410:
                throw AuthErrors.Denied(_host, "HTTP");
            case 403 or 404 or 406:
                throw new IOException(Tr("Synology DSM: logon requires a second factor (2FA); use an account without 2FA for ITDoku"));
            case 407:
                throw new IOException(Tr("Synology DSM: the NAS has blocked this computer's address (code 407, Auto Block); no "
                                         + "further attempt"));
            case { } other:
                throw new IOException(Tr($"Synology DSM: logon not accepted (code {other})"));
        }
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("success", out var ok) || ok.ValueKind != JsonValueKind.True
            || !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object
            || !data.TryGetProperty("sid", out var sid) || sid.ValueKind != JsonValueKind.String || !StorageApiPolicy.IsSynologySid(sid.GetString()))
            throw new IOException(Tr("Synology DSM: logon without a valid session ID (does not respond like DSM); a session created "
                                     + "in the process stays open until it expires"));
        _sid = sid.GetString();
    }

    /// <summary>
    /// A call from the allow list. Missing permissions (code 105) and calls that this DSM version does not know (not in
    /// SYNO.API.Info, codes 102 to 104) cost only the section. An ended session (106, 107, 119, 150) ends reading without a new
    /// logon.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(SynologyCall call, CancellationToken ct)
    {
        if (!StorageApiPolicy.SynologyCalls.Contains(call)) throw new ArgumentException(Tr("Call is not on the allow list"), nameof(call));
        if (_sid is null) throw new InvalidOperationException(Tr("Call LoginAsync first"));
        if (_stopped) throw new IOException(Tr("Synology DSM: reading canceled (session ended)"));
        if (VersionFor(call.Api, call.Version) is not { } version)
            return new(null, false, Tr("not available in this DSM version (not in SYNO.API.Info)"));
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, call.PathAndQuery(version, _sid)));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException(Tr("Synology DSM: HTTP 401 after logon; no further requests sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException(Tr($"Synology DSM: {call.Api}: HTTP {(int)response.StatusCode} (does not respond like DSM)"));
        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(text);
            root = doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new IOException(Tr($"Synology DSM: {call.Api}: response is not JSON (does not respond like DSM)"));
        }
        // In messages only the number, never the device's text.
        switch (StorageApiPolicy.SynologyErrorCode(root))
        {
            case int code when code is 106 or 107 or 119 or 150:
                _stopped = true;
                throw new IOException(Tr($"Synology DSM: session ended (code {code}); no further requests sent"));
            case 105:
                return new(null, false, Tr("no permissions (code 105; is the account in the administrators group?)"));
            case int code when code is 102 or 103 or 104:
                return new(null, false, Tr($"not available in this DSM version (code {code})"));
            case { } code:
                return new(null, false, Tr($"not answered by the system (code {code})"));
        }
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.True)
        {
            // Some calls without a result return no "data": as an empty object.
            return new(root.TryGetProperty("data", out var data) && data.ValueKind is JsonValueKind.Object or JsonValueKind.Array ? data : EmptyObject, false, null);
        }
        throw new IOException(Tr($"Synology DSM: {call.Api}: response without \"success\" (does not respond like DSM)"));
    }

    /// <summary>Log out (ends the session); errors here are not an error of the run and disable nothing.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (_sid is null || _loggedOut) return;
        _loggedOut = true;
        try
        {
            var version = VersionFor(StorageApiPolicy.SynologyAuthApi, StorageApiPolicy.SynologyLogout.Version) ?? StorageApiPolicy.SynologyLogout.Version;
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.SynologyLogout.PathAndQuery(version, _sid)));
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Deliberately everything: logout runs in the finally block and must not hide the actual error.
        }
    }

    public void Dispose() => _http.Dispose();
}
