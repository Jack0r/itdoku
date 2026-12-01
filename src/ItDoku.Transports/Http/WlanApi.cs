using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>WLAN-Controller-APIs, die ITDoku lesen darf.</summary>
public enum WlanApiKind { UniFi, Omada, ArubaOs8, ArubaInstant, CiscoRestconf }

/// <summary>Bauart eines UniFi-Controllers: UniFi OS (Konsole, Pfade unter /proxy/network) oder selbst betriebene Network Application.</summary>
public enum UniFiFlavor { UniFiOs, Classic }

/// <summary>
/// Freigabelisten der WLAN-Controller-APIs. Erlaubt ist nur, was hier wörtlich (bzw. mit fester Form der Kennungen) steht:
/// Methode, Pfad, Parameter und beim Anmelden der Inhalt. Der Wächter in <see cref="SafeHttp"/> prüft jede Anfrage dagegen,
/// auch wenn sie nicht über <see cref="SafeUniFiApi"/> gebaut wurde.
/// </summary>
public static partial class WlanApiPolicy
{
    // ---------- UniFi ----------

    /// <summary>Pfadvorsatz unter UniFi OS; der selbst betriebene Controller hat keinen.</summary>
    public const string UniFiOsPrefix = "/proxy/network";

    /// <summary>
    /// Integration-API (API-Schlüssel): Anwendung, Sites, Geräte (Liste und einzeln), Netze (Liste und einzeln), SSIDs nur als
    /// Liste und RADIUS-Profile. Bewusst nicht: die Einzelansicht einer SSID (enthält die Passphrase), Clients, Hotspot
    /// (Gutscheine, Gäste), Statistiken, wartende Geräte und alles mit „actions“.
    /// </summary>
    [GeneratedRegex(@"^(?:/proxy/network)?/integration/v1/(?:info|sites|sites/" + Uuid + @"/(?:devices|networks|wifi/broadcasts|radius/profiles)"
                    + @"|sites/" + Uuid + @"/devices/" + Uuid + @"|sites/" + Uuid + @"/networks/" + Uuid + @")$", RegexOptions.CultureInvariant)]
    private static partial Regex UniFiIntegrationPath();

    /// <summary>
    /// Alte Sitzungs-API (Benutzer und Kennwort, für Controller vor Network 10): Sites, Systeminfo, Geräte, SSIDs, Netze,
    /// RADIUS-Profile und Administratoren. Die Antworten enthalten Geheimnisse (x_passphrase, x_secret, x_authkey); der Leser
    /// übernimmt nur ausgewählte Felder. Bewusst nicht: Clients (stat/sta), Ereignisse, Gutscheine, cmd/* (Befehle).
    /// </summary>
    [GeneratedRegex(@"^(?:/proxy/network)?/api/(?:self/sites|stat/admin|s/" + SiteName + @"/(?:stat/device|stat/sysinfo|rest/wlanconf|rest/networkconf|rest/radiusprofile))$",
        RegexOptions.CultureInvariant)]
    private static partial Regex UniFiSessionPath();

    /// <summary>Statusseiten ohne Anmeldung (Erkennung der Bauart vor dem ersten Zugangsdatum).</summary>
    internal static IReadOnlySet<string> UniFiProbePaths { get; } = new HashSet<string>(StringComparer.Ordinal) { "/status", UniFiOsPrefix + "/status", "/" };

    public const string UniFiOsLogin = "/api/auth/login";
    public const string UniFiOsLogout = "/api/auth/logout";
    public const string UniFiClassicLogin = "/api/login";
    public const string UniFiClassicLogout = "/api/logout";

    /// <summary>Höchstzahl je Seite der Integration-API (laut Spezifikation 200).</summary>
    public const int UniFiPageLimit = 200;

    private const string Uuid = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
    /// <summary>Kurzname einer Site („default“ oder eine Zufallskennung), ohne Punkt: kein „..“ im Pfad.</summary>
    private const string SiteName = "[A-Za-z0-9_-]{1,64}";

    public static bool IsUuid(string? value) => value is not null && UuidPattern().IsMatch(value);

    public static bool IsSiteName(string? value) => value is not null && SiteNamePattern().IsMatch(value);

    [GeneratedRegex("^" + Uuid + "$", RegexOptions.CultureInvariant)]
    private static partial Regex UuidPattern();

    [GeneratedRegex("^" + SiteName + "$", RegexOptions.CultureInvariant)]
    private static partial Regex SiteNamePattern();

    /// <summary>Methode passt grundsätzlich zur API (Feinprüfung in <see cref="CheckAsync"/>).</summary>
    internal static bool MethodAllowed(WlanApiKind kind, HttpMethod method) =>
        method == HttpMethod.Get || (method == HttpMethod.Post && kind != WlanApiKind.CiscoRestconf); // RESTCONF: nur GET, kein Anmelden

    /// <summary>Grund für die Ablehnung einer Anfrage oder null, wenn sie auf der Freigabeliste steht.</summary>
    internal static async Task<string?> CheckAsync(WlanApiKind kind, HttpRequestMessage request, CancellationToken ct) => kind switch
    {
        WlanApiKind.UniFi => await CheckUniFiAsync(request, ct).ConfigureAwait(false),
        WlanApiKind.Omada => await CheckOmadaAsync(request, ct).ConfigureAwait(false),
        WlanApiKind.ArubaOs8 => CheckArubaOs8(request, await BodyAsync(request, ct).ConfigureAwait(false)),
        WlanApiKind.ArubaInstant => CheckArubaInstant(request, await BodyAsync(request, ct).ConfigureAwait(false)),
        WlanApiKind.CiscoRestconf => CheckCisco(request),
        _ => "unbekannte WLAN-Controller-API",
    };

    private static async Task<string?> BodyAsync(HttpRequestMessage request, CancellationToken ct) =>
        request.Content is null ? null : await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

    private static async Task<string?> CheckUniFiAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri!;
        var path = uri.AbsolutePath;
        if (request.Method == HttpMethod.Get)
        {
            if (request.Content is not null) return "UniFi: GET ohne Inhalt";
            if (UniFiIntegrationPath().IsMatch(path)) return CheckPaging("UniFi", uri.Query, ("offset", 0, 999_999), ("limit", 0, UniFiPageLimit));
            if (uri.Query.Length > 0) return $"UniFi: {path} ohne Parameter in der Adresse";
            return UniFiSessionPath().IsMatch(path) || UniFiProbePaths.Contains(path) ? null : $"UniFi: Pfad {path} steht nicht auf der Freigabeliste";
        }
        if (uri.Query.Length > 0) return "UniFi: POST ohne Parameter in der Adresse";
        if (path is UniFiOsLogout or UniFiClassicLogout)
            return request.Content is null ? null : "UniFi: Abmelden ohne Inhalt";
        if (path is UniFiOsLogin or UniFiClassicLogin)
            return request.Content is null
                ? "UniFi: Anmeldung ohne Inhalt"
                : CheckStringObject(await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false), ["password", "username"], "UniFi: Anmeldung nur mit username und password",
                    "UniFi: Anmeldung ist kein gültiges JSON");
        return $"UniFi: POST {path} ist nicht erlaubt (nur Anmelden und Abmelden)";
    }

    /// <summary>
    /// Seitenparameter: nur die genannten Namen, je höchstens einmal, als Zahl im erlaubten Bereich; keine Suche, kein Filter.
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
                return $"{vendor}: Parameter „{parts[0]}“ ist nicht erlaubt (nur {string.Join(" und ", allowed.Select(a => a.Name))})";
            var n = int.Parse(parts[1], CultureInfo.InvariantCulture);
            if (n < rule.Min || n > rule.Max) return $"{vendor}: {rule.Name} von {rule.Min} bis {rule.Max}";
        }
        return null;
    }

    /// <summary>Genau ein JSON-Objekt mit genau diesen Schlüsseln, alle als Text, sonst nichts (Anmeldung, Token).</summary>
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

    /// <summary>Text des Geräts für Meldungen: ohne Steuer- und Formatzeichen (Terminal-Escapes, Richtungsumkehr), gekürzt.</summary>
    internal static string DeviceText(string text)
    {
        var clean = new string(text.Select(c => char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format ? ' ' : c).ToArray());
        var t = Regex.Replace(clean.Trim(), @"\s+", " ");
        return t.Length > 160 ? t[..160] + "…" : t;
    }
}

/// <summary>
/// Der einzige Weg zu einem UniFi-Controller: erkennt die Bauart ohne Zugangsdaten, liest über die Integration-API
/// (API-Schlüssel) oder die alte Sitzungs-API (Benutzer und Kennwort) und meldet sich wieder ab. Die Freigabeliste
/// (<see cref="WlanApiPolicy"/>) prüft der Wächter von <see cref="SafeHttp"/> trotzdem bei jeder Anfrage. Eine Ablehnung gilt nur
/// für diesen Controller (eigene Konten wie bei BMCs).
/// </summary>
public sealed partial class SafeUniFiApi : IDisposable
{
    /// <summary>Höchstzahl der Seiten je Liste (200 je Seite): Eine falsche Gesamtzahl führt so nicht zu endlosem Lesen.</summary>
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
            throw new ArgumentException("UniFi braucht einen API-Schlüssel oder Benutzer und Kennwort", nameof(credential));
        if (SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        // Wie bei SafeHttp mit Kennwort: Zugangsdaten nur an ein Gerät mit geprüftem Zertifikat, nie mit den Einstellungen der Suche.
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.UniFi), basicAuth: null, target: host, deviceAccounts: true);
        // Eigene Verbindung ohne Zugangsdaten für die Erkennung: Dort geht nie ein Schlüssel hinaus.
        _probe = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.UniFi), basicAuth: null, target: host);
    }

    /// <summary>Prüfung des Profils (Assistent, Befehlszeile, hier): Fehlertext oder null.</summary>
    public static string? SecretProblem(CredentialProfile profile)
    {
        if (profile.Kind == CredentialKind.UserPassword && (string.IsNullOrWhiteSpace(profile.UserName) || profile.UserName.Any(char.IsControl)))
            return "Benutzer für den Controller fehlt oder enthält Steuerzeichen.";
        if (profile.Secret is null) return null;
        var secret = profile.RevealSecret();
        // Der Schlüssel landet unverändert in einem Header; das Kennwort nur maskiert im JSON-Rumpf.
        if (profile.Kind == CredentialKind.ApiKey) return SafeFirewallApi.SecretProblem(secret);
        return secret.Length == 0 ? "Kennwort fehlt."
            : secret.Length > SafeFirewallApi.MaxSecretLength ? $"Kennwort länger als {SafeFirewallApi.MaxSecretLength} Zeichen."
            : secret.Any(char.IsControl) ? "Kennwort darf keine Steuerzeichen enthalten."
            : null;
    }

    public UniFiFlavor? Flavor { get; private set; }

    /// <summary>Version der Network Application aus der Statusseite (UniFi OS liefert sie dort nicht immer).</summary>
    public string? Version { get; private set; }

    private string Prefix => Flavor == UniFiFlavor.UniFiOs ? WlanApiPolicy.UniFiOsPrefix : "";

    /// <summary>
    /// Bauart erkennen, ohne Zugangsdaten: Statusseite des selbst betriebenen Controllers (/status), dann die unter UniFi OS
    /// (/proxy/network/status), zuletzt die Startseite von UniFi OS (200 statt Weiterleitung). Antwortet nichts davon wie
    /// UniFi, geht kein Zugangsdatum hinaus.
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
        throw new IOException("UniFi: antwortet nicht wie ein UniFi-Controller (weder UniFi OS noch Network Application erkannt); kein Zugang gesendet");
    }

    /// <summary>Version aus {"meta":{"rc":"ok","server_version":…}}; "" bei Statusseite ohne Version, null ohne UniFi-Antwort.</summary>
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

    // ---------- Integration-API (API-Schlüssel) ----------

    /// <summary>
    /// GET an die Integration-API, z. B. „info“ oder „sites/{id}/devices/{id}“: das JSON-Objekt der Antwort; null, wenn es den
    /// Pfad in dieser Version nicht gibt (404). Der Schlüssel geht erst nach der Erkennung hinaus.
    /// </summary>
    public async Task<JsonElement?> IntegrationGetAsync(string path, CancellationToken ct)
    {
        RequireKind(CredentialKind.ApiKey);
        using var doc = await IntegrationDocument(path, ct).ConfigureAwait(false);
        return doc?.RootElement.Clone();
    }

    /// <summary>
    /// Alle Einträge einer Liste der Integration-API (Seiten zu 200); null, wenn es die Liste in dieser Version nicht gibt.
    /// Truncated: Es gab mehr als <see cref="MaxPages"/> Seiten.
    /// </summary>
    public async Task<(IReadOnlyList<JsonElement> Items, bool Truncated)?> IntegrationListAsync(string path, CancellationToken ct)
    {
        RequireKind(CredentialKind.ApiKey);
        var items = new List<JsonElement>();
        for (var page = 0; page < MaxPages; page++)
        {
            using var doc = await IntegrationDocument($"{path}?offset={items.Count}&limit={WlanApiPolicy.UniFiPageLimit}", ct).ConfigureAwait(false);
            // Fehlt eine Folgeseite, ist die Liste unvollständig, nicht leer.
            if (doc is null) return page == 0 ? null : (items, true);
            if (!doc.RootElement.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Array)
                throw new IOException($"UniFi: {path}: Antwort ohne Liste (antwortet nicht wie die UniFi-Integration-API)");
            var before = items.Count;
            items.AddRange(data.EnumerateArray().Select(e => e.Clone()));
            var total = doc.RootElement.TryGetProperty("totalCount", out var t) && t.ValueKind == JsonValueKind.Number && t.TryGetInt64(out var n)
                ? n : items.Count;
            // Leere Seite oder Gesamtzahl erreicht: fertig, auch wenn die Gesamtzahl nicht stimmt.
            if (items.Count == before || items.Count >= total) return (items, false);
        }
        return (items, true);
    }

    private async Task<JsonDocument?> IntegrationDocument(string path, CancellationToken ct)
    {
        var flavor = Flavor ?? throw new InvalidOperationException("Erst DetectAsync");
        // Sperrt ein anderer Auftrag das Profil, geht der Schlüssel ab sofort nicht mehr hinaus.
        AuthErrors.EnsureUsable(_credential);
        _http.SetWlanHeader(SafeHttp.UniFiKeyHeader, _credential.RevealSecret());
        var uri = new Uri(_base, (flavor == UniFiFlavor.UniFiOs ? WlanApiPolicy.UniFiOsPrefix : "") + "/integration/v1/" + path);
        using var response = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, uri), ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Forbidden)
            throw new IOException($"UniFi: {PathOnly(path)}: keine Rechte (HTTP 403){MessageSuffix(text)}");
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
        throw new IOException($"UniFi: {PathOnly(path)}: Antwort ist kein JSON-Objekt (antwortet nicht wie die UniFi-Integration-API)");
    }

    // ---------- Sitzungs-API (Benutzer und Kennwort) ----------

    /// <summary>
    /// Anmelden (UniFi OS: /api/auth/login, sonst /api/login). Ablehnung gilt nur für diesen Controller; ein Konto mit
    /// Zwei-Faktor-Anmeldung oder ein Cloud-Konto (UI-Konto) kann sich hier nicht anmelden.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        RequireKind(CredentialKind.UserPassword);
        var flavor = Flavor ?? throw new InvalidOperationException("Erst DetectAsync");
        AuthErrors.EnsureUsable(_credential);
        var path = flavor == UniFiFlavor.UniFiOs ? WlanApiPolicy.UniFiOsLogin : WlanApiPolicy.UniFiClassicLogin;
        // Serialisiert statt zusammengesetzt: Sonderzeichen im Kennwort werden maskiert.
        var body = JsonSerializer.Serialize(new Dictionary<string, string> { ["username"] = _credential.UserName!.Trim(), ["password"] = _credential.RevealSecret() });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, path)) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var msg = MetaMessage(text);
        if (msg?.Contains("2fa", StringComparison.OrdinalIgnoreCase) == true || msg?.Contains("mfa", StringComparison.OrdinalIgnoreCase) == true
            || (int)response.StatusCode == 499)
            throw new ProfileNotSuitableException("UniFi: Das Konto verlangt eine Zwei-Faktor-Anmeldung; bitte ein lokales Lesekonto ohne 2FA anlegen");
        if (response.StatusCode == HttpStatusCode.TooManyRequests)
            throw new IOException("UniFi: zu viele Anmeldeversuche, der Controller nimmt vorübergehend keine an; später erneut versuchen");
        // Falsches Kennwort: UniFi OS 401 (fängt SafeHttp) oder 403, der alte Controller 400 mit api.err.Invalid.
        if (response.StatusCode == HttpStatusCode.Forbidden || msg == "api.err.Invalid")
            throw AuthErrors.RejectedHere(_host, "HTTPS (UniFi-Anmeldung)");
        if (!response.IsSuccessStatusCode)
            throw new IOException($"UniFi: Anmeldung HTTP {(int)response.StatusCode}{(msg is null ? "" : ": " + WlanApiPolicy.DeviceText(msg))}");

        var cookies = SessionCookies(response, flavor);
        if (cookies.Count == 0) throw new IOException("UniFi: Anmeldung ohne Sitzung (antwortet nicht wie ein UniFi-Controller)");
        _http.SetWlanHeader("Cookie", string.Join("; ", cookies.Select(c => $"{c.Key}={c.Value}")));
        // Für das Abmelden (POST) verlangt der Controller das CSRF-Token.
        var csrf = response.Headers.TryGetValues("X-CSRF-Token", out var h) ? h.FirstOrDefault()
            : response.Headers.TryGetValues("X-Updated-CSRF-Token", out var u) ? u.FirstOrDefault()
            : cookies.GetValueOrDefault("csrf_token");
        if (csrf is not null && CookieValue().IsMatch(csrf)) _http.SetWlanHeader("X-CSRF-Token", csrf);
        _loggedIn = true;
    }

    /// <summary>
    /// GET an die Sitzungs-API, z. B. „self/sites“ oder „s/default/rest/wlanconf“: die Liste „data“; null bei 404 bzw. ohne
    /// Recht (api.err.NoPermission), damit nur dieser Abschnitt fehlt.
    /// </summary>
    public async Task<IReadOnlyList<JsonElement>?> SessionListAsync(string path, CancellationToken ct)
    {
        if (!_loggedIn) throw new InvalidOperationException("Erst LoginAsync");
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            sent = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(_base, Prefix + "/api/" + path)), ct).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException ex) when (ex.TargetOnly)
        {
            // Nach angenommener Anmeldung ist ein 401 kein falsches Kennwort (keine Rechte für diesen Pfad oder Sitzung abgelaufen):
            // nur dieser Abschnitt fehlt, das Profil gilt nicht als abgelehnt.
            throw new IOException($"UniFi: {path}: HTTP 401 (keine Rechte für diesen Abschnitt oder Sitzung abgelaufen)");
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
            throw new IOException($"UniFi: {path}: Antwort ist kein JSON (antwortet nicht wie ein UniFi-Controller)");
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
                : throw new IOException($"UniFi: {path}: Antwort ohne Liste");
        }
    }

    /// <summary>Abmelden (gibt die Sitzung frei); Fehler dabei sind kein Fehler des Laufs.</summary>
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
            // Bewusst alles: Das Abmelden läuft im finally und darf den eigentlichen Fehler des Auftrags nicht verdecken;
            // ein blockierter Versuch steht trotzdem im Audit-Log.
        }
    }

    /// <summary>Nur die Sitzungs-Cookies (UniFi OS: TOKEN; alter Controller: unifises, csrf_token), nur mit unbedenklichen Zeichen.</summary>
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

    /// <summary>Meldungstext einer Antwort: meta.msg (Sitzungs-API) bzw. message (Integration-API); nie weitere Felder.</summary>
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
        if (_credential.Kind != kind) throw new InvalidOperationException($"Verbindung ist für {_credential.Kind}, nicht für {kind}");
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
