using System.Collections.Frozen;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class WlanApiPolicy
{
    // ---------- HPE Aruba ----------

    // Formats according to the vendor's manuals: "AOS-8.x API Guide" (2025) and "Instant AOS-8.12.0.x REST API Guide".

    public const string ArubaOs8Login = "/v1/api/login";
    public const string ArubaOs8Logout = "/v1/api/logout";
    public const string ArubaOs8Show = "/v1/configuration/showcommand";
    public const string ArubaInstantLogin = "/rest/login";
    public const string ArubaInstantLogout = "/rest/logout";
    public const string ArubaInstantShow = "/rest/show-cmd";

    /// <summary>
    /// Show commands on AOS-8 controllers, verbatim. The interface accepts any show command, so each one is listed individually
    /// here.
    /// Deliberately not: show local-userdb (passwords in plain text, see manual), show running-config, clients and users (show
    /// user, show user-table, show ap association) and any command with a name or an address as argument.
    /// </summary>
    public static FrozenSet<string> ArubaOs8Commands { get; } = new[]
    {
        "show version", "show hostname", "show switches", "show ap database long", "show ap essid", "show vlan",
        "show aaa authentication-server radius", "show mgmt-user",
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Show commands on the Instant virtual controller (selection from the vendor's list). Deliberately not: show clients, show
    /// client …, show running-config (passphrases and keys, encrypted), show summary (contains clients).
    /// </summary>
    public static FrozenSet<string> ArubaInstantCommands { get; } = new[] { "show version", "show aps", "show network" }.ToFrozenSet(StringComparer.Ordinal);

    private static string? CheckArubaOs8(HttpRequestMessage request, string? body)
    {
        var uri = request.RequestUri!;
        var path = uri.AbsolutePath;
        if (request.Method == HttpMethod.Get)
        {
            if (request.Content is not null) return Tr("Aruba: GET must not have a body");
            if (path == ArubaOs8Logout) return uri.Query.Length == 0 ? null : Tr("Aruba: logout must not have parameters in the address");
            if (path == ArubaOs8Show)
                return CheckArubaQuery(uri.Query, required: [("command", v => ArubaCommand(v, ArubaOs8CommandText(), "+", ArubaOs8Commands))],
                    optional: [("UIDARUBA", ArubaTokenParameter)]);
            return Tr($"Aruba: path {path} is not on the allow list");
        }
        if (request.Method == HttpMethod.Post && path == ArubaOs8Login && uri.Query.Length == 0)
            return body is null ? Tr("Aruba: logon has no body") : CheckArubaForm(body, ["username", "password"]);
        return Tr($"Aruba: {request.Method} {path} is not allowed (only logon, logout and allowed show commands)");
    }

    private static string? CheckArubaInstant(HttpRequestMessage request, string? body)
    {
        var uri = request.RequestUri!;
        var path = uri.AbsolutePath;
        if (request.Method == HttpMethod.Get)
        {
            if (request.Content is not null) return Tr("Aruba Instant: GET must not have a body");
            if (path != ArubaInstantShow) return Tr($"Aruba Instant: path {path} is not on the allow list");
            // iap_ip_addr only the address the request goes to: no command to other APs of the cluster.
            return CheckArubaQuery(uri.Query,
                required: [("iap_ip_addr", v => v == uri.Host && IPAddress.TryParse(v, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork),
                           ("cmd", v => ArubaCommand(v, ArubaInstantCommandText(), "%20", ArubaInstantCommands))],
                optional: [("sid", v => ArubaSid().IsMatch(v))]);
        }
        if (request.Method != HttpMethod.Post || uri.Query.Length > 0)
            return Tr($"Aruba Instant: {request.Method} {path} is not allowed (only logon, logout and allowed show commands)");
        return path switch
        {
            ArubaInstantLogin => body is null
                ? Tr("Aruba Instant: logon has no body")
                : CheckStringObject(body, ["user", "passwd"], Tr("Aruba Instant: logon only with user and passwd"), Tr("Aruba Instant: logon is not valid JSON")),
            ArubaInstantLogout => body is null
                ? Tr("Aruba Instant: logout has no body")
                : CheckStringObject(body, ["sid"], Tr("Aruba Instant: logout only with sid"), Tr("Aruba Instant: logout is not valid JSON")),
            _ => Tr($"Aruba Instant: POST {path} is not allowed (only logon and logout)"),
        };
    }

    /// <summary>
    /// Parameters of the address: exactly the mandatory names, plus at most the optional ones, each once and with a valid value
    /// (checked raw, i.e. still encoded: this way there is no second reading after decoding).
    /// </summary>
    private static string? CheckArubaQuery(string query, (string Name, Func<string, bool> Valid)[] required, (string Name, Func<string, bool> Valid)[] optional)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var pair in query.Length == 0 ? [] : query.TrimStart('?').Split('&'))
        {
            var parts = pair.Split('=', 2);
            var rule = required.Concat(optional).FirstOrDefault(r => r.Name == parts[0]);
            // Only names from the list in the reason (it is written to the audit): an unknown piece could be a value.
            if (rule.Name is null) return Tr("Aruba: parameter in the address is not allowed");
            if (parts.Length != 2 || !seen.Add(parts[0])) return Tr($"Aruba: parameter \"{rule.Name}\" has no value or occurs twice");
            if (!rule.Valid(parts[1])) return Tr($"Aruba: value of \"{rule.Name}\" is not allowed");
        }
        return required.FirstOrDefault(r => !seen.Contains(r.Name)) is { Name: { } missing } ? Tr($"Aruba: parameter \"{missing}\" is missing") : null;
    }

    /// <summary>Command raw only of lowercase letters, digits and hyphens, words with exactly this separator; then verbatim on
    /// the list.</summary>
    private static bool ArubaCommand(string raw, Regex form, string separator, FrozenSet<string> allowed) =>
        form.IsMatch(raw) && allowed.Contains(raw.Replace(separator, " ", StringComparison.Ordinal));

    [GeneratedRegex(@"^[a-z0-9-]{1,32}(?:\+[a-z0-9-]{1,32}){0,7}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaOs8CommandText();

    [GeneratedRegex(@"^[a-z0-9-]{1,32}(?:%20[a-z0-9-]{1,32}){0,7}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaInstantCommandText();

    /// <summary>UIDARUBA in the address (encoded): only the characters of a session ID, "+/=:" encoded; no other %XX.</summary>
    private static bool ArubaTokenParameter(string raw) => ArubaTokenRaw().IsMatch(raw);

    [GeneratedRegex(@"^(?:[A-Za-z0-9._~-]|%2[BbFf]|%3[AaDd]){1,768}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaTokenRaw();

    /// <summary>Instant session ID (vendor's examples: 20 letters and digits).</summary>
    public static bool IsArubaSid(string? value) => value is not null && ArubaSid().IsMatch(value);

    [GeneratedRegex(@"^[A-Za-z0-9]{8,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaSid();

    /// <summary>Form "a=…&amp;b=…" with exactly these names, each once.</summary>
    private static string? CheckArubaForm(string body, string[] names)
    {
        var keys = body.Split('&').Select(p => p.Split('=', 2)).ToList();
        return keys.All(k => k.Length == 2) && keys.Select(k => k[0]).Order(StringComparer.Ordinal).SequenceEqual(names.Order(StringComparer.Ordinal))
            ? null
            : Tr($"Aruba: logon only with {string.Join(Tr(" and "), names)}");
    }
}

/// <summary>
/// The only way to an Aruba controller with AOS 8 (Mobility Conductor or controller, REST API on port 4343): logs on with user
/// and password, reads only show commands of the allow list (<see cref="WlanApiPolicy.ArubaOs8Commands"/>) and logs off again
/// (the controller allows only 64 sessions, shared with web interface and CLI). Without detection before logon: the password
/// goes only to the entered controller with a verified TLS certificate (as with the firewalls).
/// </summary>
public sealed partial class SafeArubaOs8Api : IDisposable
{
    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly string _host;
    private readonly Uri _base;
    private string? _uid;
    private string? _csrf;
    private bool _renewed;
    private bool _renewFailed;

    public SafeArubaOs8Api(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("Aruba needs a user and password"), nameof(credential));
        if (SafeUniFiApi.SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.ArubaOs8), basicAuth: null, target: host, deviceAccounts: true);
    }

    /// <summary>
    /// Log on (form with username and password). According to the manual a wrong password reports status "1" with
    /// "authentication failed"; this applies only to this controller.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, WlanApiPolicy.ArubaOs8Login))
        {
            Content = new FormUrlEncodedContent([new("username", _credential.UserName!.Trim()), new("password", _credential.RevealSecret())]),
        };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = ArubaJson.Parse(text)
                        ?? throw new IOException(Tr($"Aruba: logon HTTP {(int)response.StatusCode}, response is not JSON (does not "
                                                    + $"respond like the AOS 8 REST API)"));
        var result = ArubaJson.Prop(doc.RootElement, "_global_result");
        var status = ArubaJson.Str(result, "status");
        var message = ArubaJson.Str(result, "status_str");
        if (status == "1" && message?.Contains("authentication failed", StringComparison.OrdinalIgnoreCase) == true)
            throw AuthErrors.RejectedHere(_host, Tr("HTTPS (Aruba logon)"));
        if (!response.IsSuccessStatusCode || status != "0")
            throw new IOException(Tr($"Aruba: logon {Describe(response, status, message)}"));
        var uid = ArubaJson.Str(result, "UIDARUBA");
        if (uid is null || !Token().IsMatch(uid)) throw new IOException(Tr("Aruba: logon without a valid session (does not respond "
                                                                         + "like the AOS 8 REST API)"));
        _uid = uid;
        // Session as cookie SESSION (as in the vendor's examples), from AOS 8.7 additionally the CSRF token in the header; a
        // token of an earlier session does not stay valid.
        _http.SetWlanHeader("Cookie", "SESSION=" + uid);
        _csrf = null;
        _http.RemoveWlanHeader("X-CSRF-Token");
        var csrf = ArubaJson.Str(result, "X-CSRF-Token");
        if (csrf is not null && Token().IsMatch(csrf))
        {
            _csrf = csrf;
            _http.SetWlanHeader("X-CSRF-Token", csrf);
        }
    }

    /// <summary>
    /// Show command of the allow list: the JSON object of the response (tables under their title, text under "_data"); null if
    /// the account may not execute it (403). If the session expires (401), ITDoku logs on again once.
    /// </summary>
    public async Task<JsonElement?> ShowAsync(string command, CancellationToken ct)
    {
        if (_renewFailed) throw new IOException(Tr($"Aruba: {command}: no session any more (logging on again failed)"));
        if (_uid is null) throw new InvalidOperationException(Tr("Call LoginAsync first"));
        if (!WlanApiPolicy.ArubaOs8Commands.Contains(command)) throw new ArgumentException(Tr("Command is not on the allow list"), nameof(command));
        while (true)
        {
            AuthErrors.EnsureUsable(_credential);
            var uri = new Uri(_base, $"{WlanApiPolicy.ArubaOs8Show}?command={command.Replace(' ', '+')}&UIDARUBA={Uri.EscapeDataString(_uid)}");
            HttpResponseMessage sent;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
            }
            // After an accepted logon, 401 means "session expired" (or no permissions), not "wrong password".
            catch (AuthenticationFailedException ex) when (ex.TargetOnly)
            {
                if (!_renewed)
                {
                    _renewed = true;
                    await RenewAsync(ct).ConfigureAwait(false);
                    continue;
                }
                throw new IOException(Tr($"Aruba: {command}: HTTP 401 (no permissions for this command or session expired)"));
            }
            using var response = sent;
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound) return null;
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = ArubaJson.Parse(text)
                            ?? throw new IOException(Tr($"Aruba: {command}: HTTP {(int)response.StatusCode}, response is not a JSON "
                                                        + $"object (does not respond like the AOS 8 REST API)"));
            var result = ArubaJson.Prop(doc.RootElement, "_global_result");
            var status = ArubaJson.Str(result, "status");
            if (!response.IsSuccessStatusCode || status is not (null or "0"))
                throw new IOException($"Aruba: {command}: {Describe(response, status, ArubaJson.Str(result, "status_str"))}");
            return doc.RootElement.Clone();
        }
    }

    /// <summary>
    /// New session after a 401. The old one is logged off first: if it was only a command without permission, it would
    /// otherwise occupy one of the 64 slots until expiry. A rejection now is not a wrong password (it has already been
    /// accepted).
    /// </summary>
    private async Task RenewAsync(CancellationToken ct)
    {
        await LogoutAsync(ct).ConfigureAwait(false);
        try
        {
            await LoginAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is AuthenticationFailedException or IOException)
        {
            _renewFailed = true;
            throw new IOException(Tr($"Aruba: session expired, logging on again failed{(ex is IOException ? $" ({ex.Message})" : "")}"));
        }
    }

    /// <summary>Log off (frees one of the 64 sessions); errors here are not errors of the run.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (_uid is null) return;
        _uid = null;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, WlanApiPolicy.ArubaOs8Logout));
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Deliberately catches everything: runs in the finally block and must not hide the actual error; the attempt is in
            // the audit log.
        }
    }

    /// <summary>Error text with the device's message, without password, session and CSRF token.</summary>
    private string Describe(HttpResponseMessage response, string? status, string? message) =>
        (status is { } s && s != "0" ? $"Status {s}" : $"HTTP {(int)response.StatusCode}")
        + (message is null ? "" : ": " + WlanApiPolicy.DeviceText(ArubaJson.Redact(message, _credential.RevealSecret(), _uid, _csrf)));

    [GeneratedRegex(@"^[A-Za-z0-9+/=_.:-]{8,256}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Token();

    public void Dispose() => _http.Dispose();
}

/// <summary>
/// The only way to the Aruba Instant virtual controller (REST API on port 4343, to be enabled by the customer with
/// "allow-rest-api"): detects the API without credentials, logs on with user and password, reads only show commands of the
/// allow list (<see cref="WlanApiPolicy.ArubaInstantCommands"/>, output as text) and logs off again.
/// </summary>
public sealed class SafeArubaInstantApi : IDisposable
{
    private readonly SafeHttp _http;
    private readonly SafeHttp _probe;
    private readonly CredentialProfile _credential;
    private readonly string _host;
    private readonly Uri _base;
    private string? _sid;
    private bool _detected;
    private bool _renewed;

    public SafeArubaInstantApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("Aruba needs a user and password"), nameof(credential));
        if (SafeUniFiApi.SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.ArubaInstant), basicAuth: null, target: host, deviceAccounts: true);
        _probe = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.ArubaInstant), basicAuth: null, target: host);
    }

    /// <summary>
    /// Detection without credentials: a show command without session. According to the manual Instant answers with JSON
    /// ("Invalid session id") or with "REST API Service is not enabled"; otherwise no password is sent.
    /// </summary>
    public async Task DetectAsync(CancellationToken ct)
    {
        if (!IPAddress.TryParse(_host, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            throw new IOException(Tr("Aruba Instant: the API requires the IPv4 address of the conductor AP or virtual controller; "
                                     + "enter it instead of a name"));
        // The API compares iap_ip_addr with its address: only the usual notation (not "192.0.2.04" or "10.1").
        if (ip.ToString() != _host)
            throw new IOException(Tr($"Aruba Instant: enter the address in the usual notation ({ip})"));
        var (status, _, body) = await _probe.ProbeAsync(ShowUri("show version", sid: null), ct).ConfigureAwait(false);
        if (body?.Contains("REST API Service is not enabled", StringComparison.OrdinalIgnoreCase) == true)
            throw new IOException(Tr("Aruba Instant: the REST API is disabled; the customer can enable it with \"allow-rest-api\" "
                                     + "and \"commit apply\". No credentials sent"));
        if (body?.Contains("only on the master", StringComparison.OrdinalIgnoreCase) == true)
            throw new IOException(Tr("Aruba Instant: the REST API exists only on the conductor AP (virtual controller); enter its "
                                     + "address. No credentials sent"));
        using var doc = status == 200 && body is not null ? ArubaJson.Parse(body) : null;
        var root = doc?.RootElement;
        // Strict: only the status code of the Instant REST API (in every response according to the manual), not any JSON.
        if (root is not { } r || ArubaJson.Code(r) is null)
            throw new IOException(Tr("Aruba Instant: does not respond like the Instant REST API (is \"allow-rest-api\" enabled?); no "
                                     + "credentials sent"));
        _detected = true;
    }

    /// <summary>Log on (JSON with user and passwd). "Login failed" applies only to this controller.</summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (!_detected) throw new InvalidOperationException(Tr("Call DetectAsync first"));
        AuthErrors.EnsureUsable(_credential);
        // Serialized instead of concatenated: special characters in the password are escaped.
        var body = JsonSerializer.Serialize(new Dictionary<string, string> { ["user"] = _credential.UserName!.Trim(), ["passwd"] = _credential.RevealSecret() });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, WlanApiPolicy.ArubaInstantLogin))
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = ArubaJson.Parse(text)
                        ?? throw new IOException(Tr($"Aruba Instant: logon HTTP {(int)response.StatusCode}, response is not JSON "
                                                    + $"(does not respond like the Instant REST API)"));
        var root = doc.RootElement;
        var status = ArubaJson.Str(root, "Status");
        var message = ArubaJson.Str(root, "Error message") ?? ArubaJson.Str(root, "message");
        if (status == "Failed" && message?.Contains("Login failed", StringComparison.OrdinalIgnoreCase) == true)
            throw AuthErrors.RejectedHere(_host, Tr("HTTPS (Aruba Instant logon)"));
        var sid = ArubaJson.Str(root, "sid");
        if (!response.IsSuccessStatusCode || status != "Success" || !WlanApiPolicy.IsArubaSid(sid))
            throw new IOException(Tr($"Aruba Instant: logon {Describe(response, ArubaJson.Code(root), message)}"));
        _sid = sid;
    }

    /// <summary>
    /// Show command of the allow list: the text output ("Command output"); null if the controller does not know the command
    /// (Status-code 6). If the session expires (Status-code 1, after 15 minutes without a request), ITDoku logs on again once.
    /// </summary>
    public async Task<string?> ShowAsync(string command, CancellationToken ct)
    {
        if (_sid is null) throw new InvalidOperationException(Tr("Call LoginAsync first"));
        if (!WlanApiPolicy.ArubaInstantCommands.Contains(command)) throw new ArgumentException(Tr("Command is not on the allow list"), nameof(command));
        while (true)
        {
            AuthErrors.EnsureUsable(_credential);
            HttpResponseMessage sent;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, ShowUri(command, _sid));
                sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
            }
            // After an accepted logon a 401 is not a wrong password.
            catch (AuthenticationFailedException ex) when (ex.TargetOnly)
            {
                throw new IOException(Tr($"Aruba Instant: {command}: HTTP 401 (no permissions for this command or session expired)"));
            }
            using var response = sent;
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound) return null;
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = ArubaJson.Parse(text)
                            ?? throw new IOException(Tr($"Aruba Instant: {command}: HTTP {(int)response.StatusCode}, response is not "
                                                        + $"a JSON object (does not respond like the Instant REST API)"));
            var root = doc.RootElement;
            var code = ArubaJson.Code(root);
            if (code == 1 && !_renewed)
            {
                _renewed = true;
                await RenewAsync(ct).ConfigureAwait(false);
                continue;
            }
            if (code == 6) return null;
            if (response.IsSuccessStatusCode && code is null or 0 && ArubaJson.Str(root, "Command output") is { } output) return output;
            throw new IOException($"Aruba Instant: {command}: {Describe(response, code, ArubaJson.Str(root, "Error message") ?? ArubaJson.Str(root, "message"))}");
        }
    }

    private async Task RenewAsync(CancellationToken ct)
    {
        try
        {
            await LoginAsync(ct).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException)
        {
            throw new IOException(Tr("Aruba Instant: session expired, logging on again was rejected"));
        }
    }

    /// <summary>Log off (JSON with sid); errors here are not errors of the run.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (_sid is not { } sid) return;
        _sid = null;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, WlanApiPolicy.ArubaInstantLogout))
            {
                Content = new StringContent(JsonSerializer.Serialize(new Dictionary<string, string> { ["sid"] = sid }), Encoding.UTF8, "application/json"),
            };
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Deliberately catches everything: runs in the finally block and must not hide the actual error; the attempt is in
            // the audit log.
        }
    }

    /// <summary>Show command to this controller: iap_ip_addr is always the entered address (no command to other APs).</summary>
    private Uri ShowUri(string command, string? sid) =>
        new(_base, $"{WlanApiPolicy.ArubaInstantShow}?iap_ip_addr={_base.Host}&cmd={command.Replace(" ", "%20", StringComparison.Ordinal)}{(sid is null ? "" : "&sid=" + sid)}");

    private string Describe(HttpResponseMessage response, int? code, string? message) =>
        (code is { } c && c != 0 ? $"Status-code {c.ToString(CultureInfo.InvariantCulture)}" : $"HTTP {(int)response.StatusCode}")
        + (message is null ? "" : ": " + WlanApiPolicy.DeviceText(ArubaJson.Redact(message, _credential.RevealSecret(), _sid)));

    public void Dispose()
    {
        _http.Dispose();
        _probe.Dispose();
    }
}

/// <summary>Read helpers for the responses of both Aruba APIs.</summary>
internal static class ArubaJson
{
    public static JsonDocument? Parse(string text)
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

    public static JsonElement? Prop(JsonElement? e, string name) =>
        e is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(name, out var v) ? v : null;

    /// <summary>Text or number as text (depending on the version, status comes as "0" or 0).</summary>
    public static string? Str(JsonElement? e, string name) => Prop(e, name) switch
    {
        { ValueKind: JsonValueKind.String } s => s.GetString(),
        { ValueKind: JsonValueKind.Number } n => n.GetRawText(),
        _ => null,
    };

    /// <summary>Instant's "Status-code" (number or text).</summary>
    public static int? Code(JsonElement root) =>
        int.TryParse(Str(root, "Status-code"), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var c) ? c : null;

    /// <summary>Remove secrets from a device text (the device could repeat the password or session).</summary>
    public static string Redact(string text, params string?[] secrets)
    {
        // Also the way a device could repeat it: URL, JSON and HTML encoded.
        var forms = secrets.OfType<string>().Where(s => s.Length > 0)
            .SelectMany(s => new[] { s, Uri.EscapeDataString(s), JsonEncodedText.Encode(s).ToString(), WebUtility.HtmlEncode(s) })
            .Distinct(StringComparer.Ordinal).OrderByDescending(s => s.Length);
        foreach (var s in forms)
            text = text.Replace(s, "***", StringComparison.Ordinal);
        return text;
    }
}
