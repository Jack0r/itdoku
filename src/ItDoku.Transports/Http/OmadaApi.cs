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
    /// Open API (Spezifikation „Omada Open API“ des Herstellers): Controller-Status, Sites, Benutzer und je Site Geräte,
    /// SSIDs (v2 je Site, v1 je WLAN-Gruppe), LAN-Netze (v2, v1) und RADIUS-Profile. Bewusst nicht: die Einzelansicht einer SSID
    /// (pskSetting.securityKey ist das WLAN-Kennwort), Clients, Hotspot, die Benutzer des eingebauten RADIUS-Servers, globale
    /// RADIUS-Einstellungen, alles unter „msp“ und jede Suche, Sortierung oder Filterung in der Adresse.
    /// </summary>
    [GeneratedRegex(@"^/openapi/(?:v1/" + OmadaId + @"/(?:sites|system/setting/controller-status|users|sites/" + OmadaId
                    + @"/(?:devices|wireless-network/wlans|wireless-network/wlans/" + OmadaId + @"/ssids|lan-networks|profiles/radius))"
                    + @"|v2/" + OmadaId + @"/sites/" + OmadaId + @"/(?:wireless-network/ssids|lan-networks))\z", RegexOptions.CultureInvariant)]
    private static partial Regex OmadaReadPath();

    /// <summary>Kennung ohne Anmeldung: Omada-ID und Version (Erkennung, bevor ein Zugangsdatum hinausgeht).</summary>
    public const string OmadaInfoPath = "/api/info";

    /// <summary>Token für Client-ID und Secret; nur dieses Verfahren, keine Anmeldung mit Benutzer und Kennwort, kein refresh_token.</summary>
    public const string OmadaTokenPath = "/openapi/authorize/token";
    public const string OmadaTokenQuery = "?grant_type=client_credentials";

    /// <summary>Höchstzahl je Seite laut Spezifikation (1–1000).</summary>
    public const int OmadaPageLimit = 1000;

    /// <summary>Omada-ID, Site-, WLAN- und Netz-Kennungen (Hex-Kennungen), ohne Punkt und Schrägstrich.</summary>
    private const string OmadaId = "[A-Za-z0-9]{1,64}";

    public static bool IsOmadaId(string? value) => value is not null && OmadaIdPattern().IsMatch(value);

    [GeneratedRegex("^" + OmadaId + @"\z", RegexOptions.CultureInvariant)]
    private static partial Regex OmadaIdPattern();

    /// <summary>
    /// Authorization-Header für Omada: nur „Bearer &lt;API-Schlüssel&gt;“ oder „AccessToken=&lt;Token&gt;“, nur druckbare Zeichen ohne
    /// Leerzeichen und Zeilenumbruch (sonst ließe sich ein weiterer Header anhängen).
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
            if (request.Content is not null) return "Omada: GET ohne Inhalt";
            if (OmadaReadPath().IsMatch(path)) return CheckPaging("Omada", uri.Query, ("page", 1, 999_999), ("pageSize", 1, OmadaPageLimit));
            if (path == OmadaInfoPath) return uri.Query.Length == 0 ? null : $"Omada: {path} ohne Parameter in der Adresse";
            return $"Omada: Pfad {path} steht nicht auf der Freigabeliste";
        }
        if (request.Method == HttpMethod.Post && path == OmadaTokenPath && uri.Query == OmadaTokenQuery)
            return request.Content is null
                ? "Omada: Token-Anfrage ohne Inhalt"
                : CheckStringObject(await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false), ["omadacId", "client_id", "client_secret"],
                    "Omada: Token-Anfrage nur mit omadacId, client_id und client_secret", "Omada: Token-Anfrage ist kein gültiges JSON");
        return $"Omada: {request.Method} {path}{uri.Query} ist nicht erlaubt (nur das Token mit Client-ID und Secret)";
    }

}

/// <summary>
/// Der einzige Weg zu einem Omada-Controller (Open API): liest die Omada-ID ohne Zugangsdaten (oder nimmt die eingetragene),
/// meldet sich mit API-Schlüssel (Recht „View“, ab Controller 6.4) oder Client-ID und Secret (Token, Rolle des Clients) an und
/// liest nur Pfade der Freigabeliste (<see cref="WlanApiPolicy"/>), die der Wächter von <see cref="SafeHttp"/> bei jeder Anfrage
/// prüft. Eine Ablehnung gilt nur für diesen Controller. Fehler meldet Omada meist mit HTTP 200 und „errorCode“ ungleich 0.
/// </summary>
public sealed partial class SafeOmadaApi : IDisposable
{
    /// <summary>Höchstzahl der Seiten je Liste (1000 je Seite).</summary>
    public const int MaxPages = 50;

    /// <summary>API-Schlüssel gibt es laut Hersteller ab Controller 6.4, die Open API ab 5.12.</summary>
    public static readonly System.Version KeyMinimum = new(6, 4);
    public static readonly System.Version OpenApiMinimum = new(5, 12);

    // Fehlercodes im Rumpf (Spezifikation, Kapitel 1.2, und je Schnittstelle).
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

    /// <param name="controllerId">Omada-ID aus der Geräteliste („omada@…“) oder null (dann aus /api/info).</param>
    public SafeOmadaApi(TransportSettings settings, CredentialProfile credential, string host, int port, string? controllerId)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.ApiKey) throw new ArgumentException("Omada braucht einen API-Schlüssel oder Client-ID:Secret", nameof(credential));
        if (SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (controllerId is not null && !WlanApiPolicy.IsOmadaId(controllerId)) throw new ArgumentException("Omada-ID mit unzulässigen Zeichen", nameof(controllerId));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _listedId = controllerId;
        _clientMode = SplitClient(credential.RevealSecret()) is not null;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.Omada), basicAuth: null, target: host, deviceAccounts: true);
        _probe = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.Omada), basicAuth: null, target: host);
    }

    /// <summary>
    /// Prüfung des Schlüssels (Assistent, Befehlszeile, hier): entweder ein API-Schlüssel oder „Client-ID:Client-Secret“. Die Art
    /// erkennt ITDoku am Doppelpunkt: Omada-API-Schlüssel („AK-…“) und Client-IDs enthalten keinen. Fehlertext oder null.
    /// </summary>
    public static string? SecretProblem(CredentialProfile profile)
    {
        if (profile.Secret is null) return null;
        var secret = profile.RevealSecret();
        if (SafeFirewallApi.SecretProblem(secret) is { } problem) return problem;
        if (secret.Contains(' ', StringComparison.Ordinal)) return "Omada: Schlüssel ohne Leerzeichen (API-Schlüssel oder Client-ID:Client-Secret).";
        if (SplitClient(secret) is not { } client) return null;
        return ClientIdPattern().IsMatch(client.Id) && client.Secret.Length > 0
            ? null
            : "Omada: Client-ID:Client-Secret erwartet (Client-ID nur aus Buchstaben, Ziffern, - und _).";
    }

    private static (string Id, string Secret)? SplitClient(string secret)
    {
        var i = secret.IndexOf(':', StringComparison.Ordinal);
        return i < 0 ? null : (secret[..i], secret[(i + 1)..]);
    }

    /// <summary>Client-ID und Secret statt API-Schlüssel.</summary>
    public bool UsesClientCredentials => _clientMode;

    public string? ControllerId { get; private set; }

    /// <summary>Omada-ID, die der Controller ohne Anmeldung nennt (null, wenn er keine nennt); zum Vergleich mit der eingetragenen.</summary>
    public string? ProbedControllerId { get; private set; }

    /// <summary>Version des Controllers aus /api/info (null, wenn er sie nicht nennt).</summary>
    public string? Version { get; private set; }

    /// <summary>
    /// Omada-ID und Version ohne Zugangsdaten über /api/info (eigene Verbindung ohne Schlüssel). Antwortet der Controller nicht
    /// wie Omada, geht ohne eingetragene Omada-ID kein Zugangsdatum hinaus.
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
                       ?? throw new IOException("Omada: antwortet nicht wie ein Omada-Controller (/api/info ohne Omada-ID); kein Zugang gesendet. "
                                                + "Ist es einer, die Omada-ID (Einstellungen > Plattform-Integration > Open API > Ansicht) in der Geräteliste "
                                                + "angeben: Adresse=omada@<Omada-ID> bzw. omada:<Port>@<Omada-ID>");
    }

    /// <summary>
    /// Zugang setzen: API-Schlüssel als „Bearer“, Client-ID und Secret als Token. Ein Controller vor 6.4 (Schlüssel) bzw. 5.12
    /// (Open API) bekommt nichts: Dann versucht der Runner das nächste Profil, ohne eine Ablehnung zu zählen.
    /// </summary>
    public async Task AuthorizeAsync(CancellationToken ct)
    {
        if (ControllerId is null) throw new InvalidOperationException("Erst DetectAsync");
        AuthErrors.EnsureUsable(_credential);
        var version = System.Version.TryParse(Version, out var v) ? v : null;
        if (version is not null && version < OpenApiMinimum)
            throw new ProfileNotSuitableException($"Omada: Controller {Version} hat noch keine Open API (ab {OpenApiMinimum}); bitte den Controller aktualisieren");
        if (UsesClientCredentials)
            await RequestTokenAsync(ct).ConfigureAwait(false);
        else
        {
            if (version is not null && version < KeyMinimum)
                throw new ProfileNotSuitableException($"Omada: API-Schlüssel gibt es erst ab Controller {KeyMinimum} (hier {Version}); Client-ID:Secret einer Open-API-Anwendung verwenden");
            _http.SetWlanAuthorization("Bearer " + _credential.RevealSecret());
        }
        _authorized = true;
    }

    private async Task RequestTokenAsync(CancellationToken ct)
    {
        AuthErrors.EnsureUsable(_credential);
        var (id, secret) = SplitClient(_credential.RevealSecret())!.Value;
        // Serialisiert statt zusammengesetzt: Sonderzeichen im Secret werden maskiert.
        var body = JsonSerializer.Serialize(new Dictionary<string, string> { ["omadacId"] = ControllerId!, ["client_id"] = id, ["client_secret"] = secret });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, WlanApiPolicy.OmadaTokenPath + WlanApiPolicy.OmadaTokenQuery))
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        using var doc = Parse(text) ?? throw new IOException($"Omada: Token-Anfrage HTTP {(int)response.StatusCode}, Antwort ist kein JSON (antwortet nicht wie die Omada Open API)");
        var code = ErrorCode(doc.RootElement);
        if (code == InvalidClient) throw AuthErrors.RejectedHere(_host, "HTTPS (Omada-Token)");
        if (code == UnknownController) throw UnknownControllerError();
        if (!response.IsSuccessStatusCode || code != 0)
            throw new IOException($"Omada: Token-Anfrage {Describe(response, code, doc.RootElement)}");
        var token = Result(doc.RootElement) is { ValueKind: JsonValueKind.Object } r ? Str(r, "accessToken") : null;
        if (token is null || !TokenPattern().IsMatch(token)) throw new IOException("Omada: Token-Anfrage ohne gültiges Token (antwortet nicht wie die Omada Open API)");
        _token = token;
        _http.SetWlanAuthorization("AccessToken=" + token);
    }

    /// <summary>
    /// GET an die Open API, z. B. („v1“, „system/setting/controller-status“): „result“ der Antwort; null, wenn es den Pfad nicht gibt
    /// (404) oder das Konto ihn nicht lesen darf (403, -1005, -1505, -44118), damit nur dieser Abschnitt fehlt.
    /// </summary>
    public async Task<JsonElement?> GetAsync(string version, string path, CancellationToken ct, string query = "")
    {
        if (!_authorized) throw new InvalidOperationException("Erst AuthorizeAsync");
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
                // Nach angenommenem Zugang ist ein 401 kein falscher Schlüssel: im Client-Verfahren einmal ein neues Token holen,
                // sonst fehlt nur dieser Abschnitt.
                if (_clientMode && attempt == 0)
                {
                    await RequestTokenAsync(ct).ConfigureAwait(false);
                    continue;
                }
                throw new IOException($"Omada: {path}: HTTP 401 (keine Rechte für diesen Abschnitt oder Token abgelaufen)");
            }
            using var response = sent;
            if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden) return null;
            if (response.StatusCode == HttpStatusCode.TooManyRequests)
                throw new IOException($"Omada: {path}: zu viele Anfragen (HTTP 429), der Controller begrenzt die Open API; später erneut versuchen");
            var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = Parse(text) ?? throw new IOException($"Omada: {path}: HTTP {(int)response.StatusCode}, Antwort ist kein JSON-Objekt (antwortet nicht wie die Omada Open API)");
            var code = ErrorCode(doc.RootElement);
            switch (code)
            {
                case 0 when response.IsSuccessStatusCode:
                    _accepted = true;
                    // „result“: null heißt bei Omada „nichts vorhanden“ (z. B. keine RADIUS-Profile).
                    return Result(doc.RootElement)?.Clone() ?? NullResult;
                case TokenExpired or TokenInvalid when !_accepted:
                    throw AuthErrors.RejectedHere(_host, "HTTPS (Omada Open API)");
                // Abgelaufenes Token (2 Stunden) im Client-Verfahren: einmal ein neues holen, dann gilt es als Fehler des Abschnitts.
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
    /// Alle Einträge einer Liste mit Seiten (page ab 1, pageSize 1000); null wie bei <see cref="GetAsync"/>. Truncated: mehr als
    /// <see cref="MaxPages"/> Seiten, eine Folgeseite fehlt oder ist leer, obwohl „totalRows“ mehr nennt. Ohne „totalRows“ wird
    /// weitergeblättert, solange eine Seite voll ist.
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
                throw new IOException($"Omada: {path}: Antwort ohne Liste (antwortet nicht wie die Omada Open API)");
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

    /// <summary>„totalRows“ als Zahl oder Text; null, wenn es fehlt.</summary>
    private static long? TotalRows(JsonElement r)
    {
        if (!r.TryGetProperty("totalRows", out var t)) return null;
        if (t.ValueKind == JsonValueKind.Number && t.TryGetInt64(out var n)) return n;
        return t.ValueKind == JsonValueKind.String && long.TryParse(t.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var s) ? s : null;
    }

    private static readonly JsonElement NullResult = JsonDocument.Parse("null").RootElement.Clone();

    private IOException UnknownControllerError() =>
        new($"Omada: Der Controller kennt die Omada-ID {ControllerId} nicht (Fehler {UnknownController}). Die Omada-ID unter Einstellungen > "
            + "Plattform-Integration > Open API > Ansicht prüfen und in der Geräteliste angeben (omada@<Omada-ID>)");

    /// <summary>Fehlertext mit der Meldung des Geräts; Schlüssel, Client-ID, Secret und Token daraus entfernt (das Gerät könnte sie wiederholen).</summary>
    private string Describe(HttpResponseMessage response, int? code, JsonElement root) =>
        (code is { } c && c != 0 ? $"Fehler {c.ToString(CultureInfo.InvariantCulture)}" : $"HTTP {(int)response.StatusCode}")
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
