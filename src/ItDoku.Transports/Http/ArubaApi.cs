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

    // Formate nach den Handbüchern des Herstellers: „AOS-8.x API Guide“ (2025) und „Instant AOS-8.12.0.x REST API Guide“.

    public const string ArubaOs8Login = "/v1/api/login";
    public const string ArubaOs8Logout = "/v1/api/logout";
    public const string ArubaOs8Show = "/v1/configuration/showcommand";
    public const string ArubaInstantLogin = "/rest/login";
    public const string ArubaInstantLogout = "/rest/logout";
    public const string ArubaInstantShow = "/rest/show-cmd";

    /// <summary>
    /// Show-Befehle an AOS-8-Controllern, wörtlich. Die Schnittstelle nimmt jeden Show-Befehl an, daher steht hier jeder einzeln.
    /// Bewusst nicht: show local-userdb (Kennwörter im Klartext, siehe Handbuch), show running-config, Clients und Benutzer
    /// (show user, show user-table, show ap association) und jeder Befehl mit einem Namen oder einer Adresse als Argument.
    /// </summary>
    public static FrozenSet<string> ArubaOs8Commands { get; } = new[]
    {
        "show version", "show hostname", "show switches", "show ap database long", "show ap essid", "show vlan",
        "show aaa authentication-server radius", "show mgmt-user",
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Show-Befehle am virtuellen Controller von Instant (Auswahl aus der Liste des Herstellers). Bewusst nicht: show clients,
    /// show client …, show running-config (Passphrasen und Schlüssel, verschlüsselt), show summary (enthält Clients).
    /// </summary>
    public static FrozenSet<string> ArubaInstantCommands { get; } = new[] { "show version", "show aps", "show network" }.ToFrozenSet(StringComparer.Ordinal);

    private static string? CheckArubaOs8(HttpRequestMessage request, string? body)
    {
        var uri = request.RequestUri!;
        var path = uri.AbsolutePath;
        if (request.Method == HttpMethod.Get)
        {
            if (request.Content is not null) return "Aruba: GET ohne Inhalt";
            if (path == ArubaOs8Logout) return uri.Query.Length == 0 ? null : "Aruba: Abmelden ohne Parameter in der Adresse";
            if (path == ArubaOs8Show)
                return CheckArubaQuery(uri.Query, required: [("command", v => ArubaCommand(v, ArubaOs8CommandText(), "+", ArubaOs8Commands))],
                    optional: [("UIDARUBA", ArubaTokenParameter)]);
            return $"Aruba: Pfad {path} steht nicht auf der Freigabeliste";
        }
        if (request.Method == HttpMethod.Post && path == ArubaOs8Login && uri.Query.Length == 0)
            return body is null ? "Aruba: Anmeldung ohne Inhalt" : CheckArubaForm(body, ["username", "password"]);
        return $"Aruba: {request.Method} {path} ist nicht erlaubt (nur Anmelden, Abmelden und freigegebene Show-Befehle)";
    }

    private static string? CheckArubaInstant(HttpRequestMessage request, string? body)
    {
        var uri = request.RequestUri!;
        var path = uri.AbsolutePath;
        if (request.Method == HttpMethod.Get)
        {
            if (request.Content is not null) return "Aruba Instant: GET ohne Inhalt";
            if (path != ArubaInstantShow) return $"Aruba Instant: Pfad {path} steht nicht auf der Freigabeliste";
            // iap_ip_addr nur die Adresse, an die die Anfrage geht: kein Befehl an andere APs des Verbunds.
            return CheckArubaQuery(uri.Query,
                required: [("iap_ip_addr", v => v == uri.Host && IPAddress.TryParse(v, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork),
                           ("cmd", v => ArubaCommand(v, ArubaInstantCommandText(), "%20", ArubaInstantCommands))],
                optional: [("sid", v => ArubaSid().IsMatch(v))]);
        }
        if (request.Method != HttpMethod.Post || uri.Query.Length > 0)
            return $"Aruba Instant: {request.Method} {path} ist nicht erlaubt (nur Anmelden, Abmelden und freigegebene Show-Befehle)";
        return path switch
        {
            ArubaInstantLogin => body is null
                ? "Aruba Instant: Anmeldung ohne Inhalt"
                : CheckStringObject(body, ["user", "passwd"], "Aruba Instant: Anmeldung nur mit user und passwd", "Aruba Instant: Anmeldung ist kein gültiges JSON"),
            ArubaInstantLogout => body is null
                ? "Aruba Instant: Abmelden ohne Inhalt"
                : CheckStringObject(body, ["sid"], "Aruba Instant: Abmelden nur mit sid", "Aruba Instant: Abmelden ist kein gültiges JSON"),
            _ => $"Aruba Instant: POST {path} ist nicht erlaubt (nur Anmelden und Abmelden)",
        };
    }

    /// <summary>
    /// Parameter der Adresse: genau die Pflichtnamen, dazu höchstens die optionalen, jeder einmal und mit gültigem Wert (roh, also
    /// noch kodiert geprüft: so gibt es keine zweite Lesart nach dem Dekodieren).
    /// </summary>
    private static string? CheckArubaQuery(string query, (string Name, Func<string, bool> Valid)[] required, (string Name, Func<string, bool> Valid)[] optional)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var pair in query.Length == 0 ? [] : query.TrimStart('?').Split('&'))
        {
            var parts = pair.Split('=', 2);
            var rule = required.Concat(optional).FirstOrDefault(r => r.Name == parts[0]);
            // Nur Namen der Liste in den Grund (er steht im Audit): ein unbekanntes Stück könnte ein Wert sein.
            if (rule.Name is null) return "Aruba: Parameter in der Adresse ist nicht erlaubt";
            if (parts.Length != 2 || !seen.Add(parts[0])) return $"Aruba: Parameter „{rule.Name}“ fehlt der Wert oder steht doppelt";
            if (!rule.Valid(parts[1])) return $"Aruba: Wert von „{rule.Name}“ ist nicht erlaubt";
        }
        return required.FirstOrDefault(r => !seen.Contains(r.Name)) is { Name: { } missing } ? $"Aruba: Parameter „{missing}“ fehlt" : null;
    }

    /// <summary>Befehl roh nur aus Kleinbuchstaben, Ziffern und Bindestrichen, Wörter mit genau diesem Trenner; dann wörtlich auf der Liste.</summary>
    private static bool ArubaCommand(string raw, Regex form, string separator, FrozenSet<string> allowed) =>
        form.IsMatch(raw) && allowed.Contains(raw.Replace(separator, " ", StringComparison.Ordinal));

    [GeneratedRegex(@"^[a-z0-9-]{1,32}(?:\+[a-z0-9-]{1,32}){0,7}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaOs8CommandText();

    [GeneratedRegex(@"^[a-z0-9-]{1,32}(?:%20[a-z0-9-]{1,32}){0,7}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaInstantCommandText();

    /// <summary>UIDARUBA in der Adresse (kodiert): nur die Zeichen einer Sitzungskennung, „+/=:“ kodiert; kein anderes %XX.</summary>
    private static bool ArubaTokenParameter(string raw) => ArubaTokenRaw().IsMatch(raw);

    [GeneratedRegex(@"^(?:[A-Za-z0-9._~-]|%2[BbFf]|%3[AaDd]){1,768}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaTokenRaw();

    /// <summary>Sitzungskennung von Instant (Beispiele des Herstellers: 20 Buchstaben und Ziffern).</summary>
    public static bool IsArubaSid(string? value) => value is not null && ArubaSid().IsMatch(value);

    [GeneratedRegex(@"^[A-Za-z0-9]{8,128}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ArubaSid();

    /// <summary>Formular „a=…&amp;b=…“ mit genau diesen Namen, jeder einmal.</summary>
    private static string? CheckArubaForm(string body, string[] names)
    {
        var keys = body.Split('&').Select(p => p.Split('=', 2)).ToList();
        return keys.All(k => k.Length == 2) && keys.Select(k => k[0]).Order(StringComparer.Ordinal).SequenceEqual(names.Order(StringComparer.Ordinal))
            ? null
            : $"Aruba: Anmeldung nur mit {string.Join(" und ", names)}";
    }
}

/// <summary>
/// Der einzige Weg zu einem Aruba-Controller mit AOS 8 (Mobility Conductor bzw. Controller, REST-API an Port 4343): meldet sich
/// mit Benutzer und Kennwort an, liest nur Show-Befehle der Freigabeliste (<see cref="WlanApiPolicy.ArubaOs8Commands"/>) und
/// meldet sich wieder ab (der Controller erlaubt nur 64 Sitzungen, gemeinsam mit Web-Oberfläche und CLI). Ohne Erkennung vor der
/// Anmeldung: Das Kennwort geht nur an den eingetragenen Controller mit geprüftem TLS-Zertifikat (wie bei den Firewalls).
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
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("Aruba braucht Benutzer und Kennwort", nameof(credential));
        if (SafeUniFiApi.SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.ArubaOs8), basicAuth: null, target: host, deviceAccounts: true);
    }

    /// <summary>
    /// Anmelden (Formular mit username und password). Laut Handbuch meldet ein falsches Kennwort status „1“ mit „authentication
    /// failed“; das gilt nur für diesen Controller.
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
                        ?? throw new IOException($"Aruba: Anmeldung HTTP {(int)response.StatusCode}, Antwort ist kein JSON (antwortet nicht wie die REST-API von AOS 8)");
        var result = ArubaJson.Prop(doc.RootElement, "_global_result");
        var status = ArubaJson.Str(result, "status");
        var message = ArubaJson.Str(result, "status_str");
        if (status == "1" && message?.Contains("authentication failed", StringComparison.OrdinalIgnoreCase) == true)
            throw AuthErrors.RejectedHere(_host, "HTTPS (Aruba-Anmeldung)");
        if (!response.IsSuccessStatusCode || status != "0")
            throw new IOException($"Aruba: Anmeldung {Describe(response, status, message)}");
        var uid = ArubaJson.Str(result, "UIDARUBA");
        if (uid is null || !Token().IsMatch(uid)) throw new IOException("Aruba: Anmeldung ohne gültige Sitzung (antwortet nicht wie die REST-API von AOS 8)");
        _uid = uid;
        // Sitzung als Cookie SESSION (so auch die Beispiele des Herstellers), ab AOS 8.7 zusätzlich das CSRF-Token im Header;
        // ein Token einer früheren Sitzung gilt nicht weiter.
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
    /// Show-Befehl der Freigabeliste: das JSON-Objekt der Antwort (Tabellen unter ihrem Titel, Text unter „_data“); null, wenn
    /// das Konto ihn nicht ausführen darf (403). Läuft die Sitzung ab (401), meldet sich ITDoku einmal neu an.
    /// </summary>
    public async Task<JsonElement?> ShowAsync(string command, CancellationToken ct)
    {
        if (_renewFailed) throw new IOException($"Aruba: {command}: keine Sitzung mehr (erneute Anmeldung gescheitert)");
        if (_uid is null) throw new InvalidOperationException("Erst LoginAsync");
        if (!WlanApiPolicy.ArubaOs8Commands.Contains(command)) throw new ArgumentException("Befehl steht nicht auf der Freigabeliste", nameof(command));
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
            // Nach angenommener Anmeldung heißt 401 „Sitzung abgelaufen“ (oder keine Rechte), nicht „falsches Kennwort“.
            catch (AuthenticationFailedException ex) when (ex.TargetOnly)
            {
                if (!_renewed)
                {
                    _renewed = true;
                    await RenewAsync(ct).ConfigureAwait(false);
                    continue;
                }
                throw new IOException($"Aruba: {command}: HTTP 401 (keine Rechte für diesen Befehl oder Sitzung abgelaufen)");
            }
            using var response = sent;
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound) return null;
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = ArubaJson.Parse(text)
                            ?? throw new IOException($"Aruba: {command}: HTTP {(int)response.StatusCode}, Antwort ist kein JSON-Objekt (antwortet nicht wie die REST-API von AOS 8)");
            var result = ArubaJson.Prop(doc.RootElement, "_global_result");
            var status = ArubaJson.Str(result, "status");
            if (!response.IsSuccessStatusCode || status is not (null or "0"))
                throw new IOException($"Aruba: {command}: {Describe(response, status, ArubaJson.Str(result, "status_str"))}");
            return doc.RootElement.Clone();
        }
    }

    /// <summary>
    /// Neue Sitzung nach einem 401. Die alte wird vorher abgemeldet: War es nur ein Befehl ohne Rechte, belegt sie sonst einen der
    /// 64 Plätze bis zum Ablauf. Eine Ablehnung jetzt ist kein falsches Kennwort (es wurde schon angenommen).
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
            throw new IOException("Aruba: Sitzung abgelaufen, die erneute Anmeldung ist gescheitert" + (ex is IOException ? $" ({ex.Message})" : ""));
        }
    }

    /// <summary>Abmelden (gibt eine der 64 Sitzungen frei); Fehler dabei sind kein Fehler des Laufs.</summary>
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
            // Bewusst alles: läuft im finally und darf den eigentlichen Fehler nicht verdecken; der Versuch steht im Audit-Log.
        }
    }

    /// <summary>Fehlertext mit der Meldung des Geräts, ohne Kennwort, Sitzung und CSRF-Token.</summary>
    private string Describe(HttpResponseMessage response, string? status, string? message) =>
        (status is { } s && s != "0" ? $"Status {s}" : $"HTTP {(int)response.StatusCode}")
        + (message is null ? "" : ": " + WlanApiPolicy.DeviceText(ArubaJson.Redact(message, _credential.RevealSecret(), _uid, _csrf)));

    [GeneratedRegex(@"^[A-Za-z0-9+/=_.:-]{8,256}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Token();

    public void Dispose() => _http.Dispose();
}

/// <summary>
/// Der einzige Weg zum virtuellen Controller von Aruba Instant (REST-API an Port 4343, vom Kunden mit „allow-rest-api“
/// einzuschalten): erkennt die API ohne Zugangsdaten, meldet sich mit Benutzer und Kennwort an, liest nur Show-Befehle der
/// Freigabeliste (<see cref="WlanApiPolicy.ArubaInstantCommands"/>, Ausgabe als Text) und meldet sich wieder ab.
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
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("Aruba braucht Benutzer und Kennwort", nameof(credential));
        if (SafeUniFiApi.SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.ArubaInstant), basicAuth: null, target: host, deviceAccounts: true);
        _probe = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.ArubaInstant), basicAuth: null, target: host);
    }

    /// <summary>
    /// Erkennung ohne Zugangsdaten: ein Show-Befehl ohne Sitzung. Instant antwortet laut Handbuch mit JSON („Invalid session id“)
    /// bzw. mit „REST API Service is not enabled“; sonst geht kein Kennwort hinaus.
    /// </summary>
    public async Task DetectAsync(CancellationToken ct)
    {
        if (!IPAddress.TryParse(_host, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            throw new IOException("Aruba Instant: Die API verlangt die IPv4-Adresse des Conductor-AP bzw. virtuellen Controllers; bitte sie statt eines Namens eintragen");
        // Die API vergleicht iap_ip_addr mit ihrer Adresse: nur die übliche Schreibweise (nicht „192.0.2.04“ oder „10.1“).
        if (ip.ToString() != _host)
            throw new IOException($"Aruba Instant: Adresse bitte in der üblichen Schreibweise eintragen ({ip})");
        var (status, _, body) = await _probe.ProbeAsync(ShowUri("show version", sid: null), ct).ConfigureAwait(false);
        if (body?.Contains("REST API Service is not enabled", StringComparison.OrdinalIgnoreCase) == true)
            throw new IOException("Aruba Instant: Die REST-API ist ausgeschaltet; der Kunde kann sie mit „allow-rest-api“ und „commit apply“ einschalten. Kein Zugang gesendet");
        if (body?.Contains("only on the master", StringComparison.OrdinalIgnoreCase) == true)
            throw new IOException("Aruba Instant: Die REST-API gibt es nur am Conductor-AP (virtueller Controller); bitte dessen Adresse eintragen. Kein Zugang gesendet");
        using var doc = status == 200 && body is not null ? ArubaJson.Parse(body) : null;
        var root = doc?.RootElement;
        // Streng: nur der Statuscode der REST-API von Instant (laut Handbuch bei jeder Antwort), kein beliebiges JSON.
        if (root is not { } r || ArubaJson.Code(r) is null)
            throw new IOException("Aruba Instant: antwortet nicht wie die REST-API von Instant (ist „allow-rest-api“ eingeschaltet?); kein Zugang gesendet");
        _detected = true;
    }

    /// <summary>Anmelden (JSON mit user und passwd). „Login failed“ gilt nur für diesen Controller.</summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (!_detected) throw new InvalidOperationException("Erst DetectAsync");
        AuthErrors.EnsureUsable(_credential);
        // Serialisiert statt zusammengesetzt: Sonderzeichen im Kennwort werden maskiert.
        var body = JsonSerializer.Serialize(new Dictionary<string, string> { ["user"] = _credential.UserName!.Trim(), ["passwd"] = _credential.RevealSecret() });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, WlanApiPolicy.ArubaInstantLogin))
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = ArubaJson.Parse(text)
                        ?? throw new IOException($"Aruba Instant: Anmeldung HTTP {(int)response.StatusCode}, Antwort ist kein JSON (antwortet nicht wie die REST-API von Instant)");
        var root = doc.RootElement;
        var status = ArubaJson.Str(root, "Status");
        var message = ArubaJson.Str(root, "Error message") ?? ArubaJson.Str(root, "message");
        if (status == "Failed" && message?.Contains("Login failed", StringComparison.OrdinalIgnoreCase) == true)
            throw AuthErrors.RejectedHere(_host, "HTTPS (Aruba-Instant-Anmeldung)");
        var sid = ArubaJson.Str(root, "sid");
        if (!response.IsSuccessStatusCode || status != "Success" || !WlanApiPolicy.IsArubaSid(sid))
            throw new IOException($"Aruba Instant: Anmeldung {Describe(response, ArubaJson.Code(root), message)}");
        _sid = sid;
    }

    /// <summary>
    /// Show-Befehl der Freigabeliste: die Textausgabe („Command output“); null, wenn der Controller den Befehl nicht kennt
    /// (Status-code 6). Läuft die Sitzung ab (Status-code 1, nach 15 Minuten ohne Anfrage), meldet sich ITDoku einmal neu an.
    /// </summary>
    public async Task<string?> ShowAsync(string command, CancellationToken ct)
    {
        if (_sid is null) throw new InvalidOperationException("Erst LoginAsync");
        if (!WlanApiPolicy.ArubaInstantCommands.Contains(command)) throw new ArgumentException("Befehl steht nicht auf der Freigabeliste", nameof(command));
        while (true)
        {
            AuthErrors.EnsureUsable(_credential);
            HttpResponseMessage sent;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, ShowUri(command, _sid));
                sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
            }
            // Nach angenommener Anmeldung ist ein 401 kein falsches Kennwort.
            catch (AuthenticationFailedException ex) when (ex.TargetOnly)
            {
                throw new IOException($"Aruba Instant: {command}: HTTP 401 (keine Rechte für diesen Befehl oder Sitzung abgelaufen)");
            }
            using var response = sent;
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound) return null;
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = ArubaJson.Parse(text)
                            ?? throw new IOException($"Aruba Instant: {command}: HTTP {(int)response.StatusCode}, Antwort ist kein JSON-Objekt (antwortet nicht wie die REST-API von Instant)");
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
            throw new IOException("Aruba Instant: Sitzung abgelaufen, die erneute Anmeldung wurde abgelehnt");
        }
    }

    /// <summary>Abmelden (JSON mit sid); Fehler dabei sind kein Fehler des Laufs.</summary>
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
            // Bewusst alles: läuft im finally und darf den eigentlichen Fehler nicht verdecken; der Versuch steht im Audit-Log.
        }
    }

    /// <summary>Show-Befehl an diesen Controller: iap_ip_addr ist immer die eingetragene Adresse (kein Befehl an andere APs).</summary>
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

/// <summary>Lesehilfen für die Antworten beider Aruba-APIs.</summary>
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

    /// <summary>Text oder Zahl als Text (status kommt je nach Version als "0" oder 0).</summary>
    public static string? Str(JsonElement? e, string name) => Prop(e, name) switch
    {
        { ValueKind: JsonValueKind.String } s => s.GetString(),
        { ValueKind: JsonValueKind.Number } n => n.GetRawText(),
        _ => null,
    };

    /// <summary>„Status-code“ von Instant (Zahl oder Text).</summary>
    public static int? Code(JsonElement root) =>
        int.TryParse(Str(root, "Status-code"), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var c) ? c : null;

    /// <summary>Geheimnisse aus einem Gerätetext entfernen (das Gerät könnte Kennwort oder Sitzung wiederholen).</summary>
    public static string Redact(string text, params string?[] secrets)
    {
        // Auch so, wie ein Gerät es wiederholen könnte: URL-, JSON- und HTML-kodiert.
        var forms = secrets.OfType<string>().Where(s => s.Length > 0)
            .SelectMany(s => new[] { s, Uri.EscapeDataString(s), JsonEncodedText.Encode(s).ToString(), WebUtility.HtmlEncode(s) })
            .Distinct(StringComparer.Ordinal).OrderByDescending(s => s.Length);
        foreach (var s in forms)
            text = text.Replace(s, "***", StringComparison.Ordinal);
        return text;
    }
}
