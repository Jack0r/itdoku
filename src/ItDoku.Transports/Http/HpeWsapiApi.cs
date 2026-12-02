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
    // ---------- HPE WSAPI v1 (3PAR StoreServ ab 3PAR OS 3.1, Primera, Alletra 9000, Alletra MP B10000) ----------
    // Pfade nach den HPE-Entwicklerhandbüchern (WSAPI v1 für Primera/Alletra 9000 und B10000, 3PAR 1.2/1.3.1). WSAPI v1 kennt
    // keine Feldauswahl und kein Paging: Jede Anfrage liefert ganze Objekte, der Leser übernimmt nur benannte Felder (bei Hosts
    // kommen so die verschlüsselten CHAP-Geheimnisse nie ins Ergebnis). Filter („query=…“) bewusst nicht: Ihre Kodierung ist
    // nicht dokumentiert, und ein unbekanntes Feld ergäbe still eine leere Liste.

    /// <summary>Versionsabfrage ohne Sitzung (Erkennung vor dem Kennwort; auf B10000 ab 10.3 mit 403 und Code 6 beantwortet).</summary>
    public const string HpeVersion = "/api";

    /// <summary>Anmelden (POST mit <see cref="HpeLoginContent"/>) und Abmelden (DELETE auf diesen Pfad mit dem eigenen Schlüssel).</summary>
    public const string HpeCredentials = "/api/v1/credentials";

    public const string HpeSystem = "/api/v1/system";

    /// <summary>WSAPI-Version als Text („1.7.0“) und Sitzungsgrenzen.</summary>
    public const string HpeWsapiConfiguration = "/api/v1/wsapiconfiguration";

    public const string HpeCpgs = "/api/v1/cpgs";

    /// <summary>Alle Volumes samt Snapshots und Systemvolumes (der Leser zeigt nur Basis-Volumes und zählt die Snapshots).</summary>
    public const string HpeVolumes = "/api/v1/volumes";

    /// <summary>Hosts; die Antwort enthält auch die verschlüsselten CHAP-Geheimnisse, der Leser übernimmt sie nie.</summary>
    public const string HpeHosts = "/api/v1/hosts";

    /// <summary>Namen der Host-Personas (die Nummern unterscheiden sich je Version und von denen der CLI).</summary>
    public const string HpeHostPersonas = "/api/v1/hostpersonas";

    public const string HpeHostSets = "/api/v1/hostsets";

    public const string HpeVluns = "/api/v1/vluns";

    public const string HpePorts = "/api/v1/ports";

    /// <summary>Laufwerke (bei 3PAR erst ab WSAPI 1.6.15, sonst 404: nur dieser Abschnitt fehlt).</summary>
    public const string HpeDisks = "/api/v1/disks";

    public const string HpeRemoteCopy = "/api/v1/remotecopy";

    public const string HpeRemoteCopyTargets = "/api/v1/remotecopytargets";

    public const string HpeRemoteCopyGroups = "/api/v1/remotecopygroups";

    public const string HpeRemoteCopyLinks = "/api/v1/remotecopylinks";

    /// <summary>Konten mit Domäne und Rolle (WSAPI liefert keine Kennwörter).</summary>
    public const string HpeUsers = "/api/v1/users";

    /// <summary>Ereignisse der letzten 24 Stunden (ohne Filter; der Leser nimmt nur Fatal, Critical und Major).</summary>
    public const string HpeEvents = "/api/v1/eventlog/minutes:1440";

    /// <summary>
    /// Die einzigen Leseanfragen an WSAPI, wörtlich. Bewusst nicht: /snmpusers (SNMPv3-Kennwort in der Sammlung), Schlüssel-Wert-Paare
    /// der Volumes (/volumes/…/objectKeyValues, dort legen z. B. OpenStack-Treiber CHAP-Kennwörter im Klartext ab), /eventstream
    /// (Dauerkanal mit eigener Sitzung), /spacereporter und Port-Aktionen (beides POST), jede Abfrage mit „query“.
    /// </summary>
    public static FrozenSet<string> HpeRequests { get; } = new[]
    {
        HpeSystem, HpeWsapiConfiguration, HpeCpgs, HpeVolumes, HpeHosts, HpeHostPersonas, HpeHostSets, HpeVluns, HpePorts, HpeDisks,
        HpeRemoteCopy, HpeRemoteCopyTargets, HpeRemoteCopyGroups, HpeRemoteCopyLinks, HpeUsers, HpeEvents,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Sitzungsschlüssel, wie ITDoku ihn annimmt: nur Buchstaben, Ziffern, „-“ und „_“. Kein „/“, „.“, „%“ oder „?“: Der Schlüssel steht
    /// beim Abmelden im Pfad, und ein Gerät soll so das Ziel des DELETE nicht verschieben können (Punkt-Segmente, Kodierung).
    /// </summary>
    internal static bool IsHpeSessionKey(string? value) => value is not null && HpeKey().IsMatch(value);

    [GeneratedRegex(@"^[A-Za-z0-9_\-]{1,256}\z", RegexOptions.CultureInvariant)]
    private static partial Regex HpeKey();

    /// <summary>
    /// Pfad für Audit und Meldungen: Beim Abmelden steht der Sitzungsschlüssel im Pfad, er wird ersetzt (der Schlüssel wirkt wie
    /// ein Kennwort, solange die Sitzung lebt).
    /// </summary>
    internal static string AuditPath(StorageApiKind? kind, Uri uri) =>
        kind == StorageApiKind.HpeWsapi && uri.AbsolutePath.StartsWith(HpeCredentials + "/", StringComparison.OrdinalIgnoreCase)
            ? HpeCredentials + "/***"
            : uri.AbsolutePath;

    /// <summary>
    /// HPE WSAPI: GET nur die Versionsabfrage und die Liste; POST nur das Anmelden mit <see cref="HpeLoginContent"/> (ohne Sitzung
    /// und ohne Authorization); DELETE nur auf die eigene Sitzung, also genau auf den Schlüssel, den die Anfrage als Sitzungs-Header
    /// trägt. Gründe nennen den Pfad nur über <see cref="AuditPath"/>.
    /// </summary>
    private static string? CheckHpe(HttpRequestMessage request)
    {
        const string name = "HPE WSAPI";
        var uri = request.RequestUri!;
        var path = AuditPath(StorageApiKind.HpeWsapi, uri);
        if (uri.Fragment.Length > 0) return $"{name}: Adresse mit Fragment";
        // WSAPI kennt kein Basic: Das Kennwort geht nur im Inhalt der Anmeldung hinaus.
        if (request.Headers.NonValidated.Contains("Authorization")) return $"{name}: kein Authorization-Header";
        string? session = null;
        if (request.Headers.NonValidated.TryGetValues(SafeHttp.HpeSessionHeader, out var values))
        {
            if (values.Count != 1) return $"{name}: Sitzungs-Header mehrfach";
            session = values.ToString();
        }
        if (request.Method == HttpMethod.Post)
        {
            if (uri.PathAndQuery != HpeCredentials) return $"{name}: POST {path} ist nicht erlaubt (nur Anmelden)";
            if (request.Content is not HpeLoginContent) return $"{name}: Anmeldung mit unzulässigem Inhalt";
            return session is null ? null : $"{name}: Anmeldung ohne bestehende Sitzung";
        }
        if (request.Method == HttpMethod.Delete)
        {
            if (request.Content is not null) return $"{name}: Abmelden ohne Inhalt";
            if (!IsHpeSessionKey(session)) return $"{name}: Abmelden nur mit gültigem Sitzungs-Header";
            return uri.PathAndQuery == HpeCredentials + "/" + session ? null : $"{name}: DELETE {path} ist nicht erlaubt (nur die eigene Sitzung)";
        }
        if (request.Method != HttpMethod.Get) return $"{name}: {request.Method} {path} ist nicht erlaubt";
        if (request.Content is not null) return $"{name}: GET ohne Inhalt";
        if (uri.PathAndQuery == HpeVersion) return null;
        return HpeRequests.Contains(uri.PathAndQuery) ? null : $"{name}: GET {path} steht so nicht auf der Freigabeliste";
    }

    /// <summary>Fehlercode aus einer WSAPI-Fehlerantwort ({"code":5,"desc":"…"}), nur als Zahl; null ohne solche Antwort.</summary>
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
/// Inhalt der Anmeldung an WSAPI ({"user":…,"password":…}, serialisiert, damit Sonderzeichen maskiert sind). Der Wächter erkennt ihn
/// an der Klasse: Nur dieser Inhalt darf mit einem POST hinaus, und nur an <see cref="StorageApiPolicy.HpeCredentials"/>.
/// </summary>
internal sealed class HpeLoginContent : ByteArrayContent
{
    // Zeichen wie „&“, „<“ oder „'“ im Kennwort wörtlich statt als \u0026: ob WSAPI die Escapes auflöst, ist nicht belegt.
    // Anführungszeichen und Backslash escapt JSON trotzdem.
    private static readonly JsonSerializerOptions Options = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    internal HpeLoginContent(CredentialProfile credential)
        : base(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string>
        {
            ["user"] = credential.UserName!,
            ["password"] = credential.RevealSecret(),
        }, Options)) =>
        // Wie die Clients von HPE: ohne charset.
        Headers.ContentType = new MediaTypeHeaderValue("application/json");
}

/// <summary>
/// HPE 3PAR, Primera und Alletra 9000/MP über WSAPI v1, nur lesend. Ablauf: <see cref="StorageApiPolicy.HpeVersion"/> ohne Kennwort
/// (antwortet hier WSAPI?), dann Anmelden per POST genau einmal, danach nur der Sitzungsschlüssel im Header; am Ende DELETE auf die
/// eigene Sitzung. Nur Anfragen der Freigabeliste (<see cref="StorageApiPolicy.HpeRequests"/>). WSAPI meldet ein falsches Kennwort mit
/// 403 und Code 5: Das sperrt das Profil für den Lauf; Code 13 heißt „Zugriff verweigert“ (der Runner entscheidet über die Sperre).
/// Eine abgelaufene Sitzung (403 mit Code 6, oder 401) beendet das Lesen ohne neue Anmeldung.
/// </summary>
public sealed class SafeHpeApi : IDisposable
{
    /// <summary>Fester Hinweis für einen nicht lizenzierten Bereich (403 mit Code 70, z. B. Remote Copy ohne Lizenz).</summary>
    public const string UnlicensedProblem = "nicht lizenziert (HTTP 403, Code 70)";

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
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("WSAPI braucht Benutzer und Kennwort", nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Ohne basicAuth: Das Kennwort geht nur im Inhalt der Anmeldung hinaus; ein 401 beim Lesen sperrt so nichts. Deshalb auch
        // nie loginCredential an GetAsync oder LogoutAsync geben: Ein Sitzungsende würde sonst das Profil sperren.
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.HpeWsapi), target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Ob WSAPI die Anmeldung angenommen hat (Sitzungsschlüssel erhalten).</summary>
    public bool Accepted => _key is not null;

    /// <summary>Ob das Lesen nach dem Ende der Sitzung abgebrochen ist (dann geht keine Leseanfrage mehr hinaus).</summary>
    public bool Stopped => _stopped;

    /// <summary>WSAPI-Version aus der Erkennung („1.7“); null, wenn das System sie erst nach der Anmeldung nennt (B10000 ab 10.3).</summary>
    public string? Version { get; private set; }

    /// <summary>
    /// Vor dem Kennwort: GET /api ohne Anmeldung. Nur wenn WSAPI antwortet (Version mit major und minor, oder 403 mit Code 6, wie
    /// B10000 ab OS 10.3), geht danach das Kennwort hinaus.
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
        // Ohne Kennwort ist ein 401 kein Urteil über ein Konto, nur: Hier antwortet kein WSAPI v1 (es kennt kein 401).
        catch (AuthenticationFailedException)
        {
            throw new IOException("HPE WSAPI: Erkennung: HTTP 401 (antwortet nicht wie WSAPI); kein Kennwort gesendet");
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
        throw new IOException($"HPE WSAPI: Erkennung: HTTP {(int)response.StatusCode} (antwortet nicht wie WSAPI); kein Kennwort gesendet");
    }

    /// <summary>
    /// Anmelden: POST credentials mit Benutzer und Kennwort. 403 mit Code 5 (Benutzer oder Kennwort falsch) sperrt das Profil, ebenso
    /// jedes andere 403 mit WSAPI-Code außer 6, 13 und 70 und ein 401; 403 mit Code 13 ist „Zugriff verweigert“; 503 mit Code 31 heißt „alle Sitzungen belegt“. Jede andere Antwort ohne
    /// gültigen Schlüssel ist kein WSAPI.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_key is not null) return;
        if (!_identified) throw new InvalidOperationException("Erst IdentifyAsync");
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.HpeCredentials)) { Content = new HpeLoginContent(_credential) };
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var code = StorageApiPolicy.HpeErrorCode(text);
        // Nur mit WSAPI-Fehlerantwort ein Urteil über das Konto; ein 403 eines anderen Dienstes sperrt nichts. Laut Handbuch heißt
        // ein falsches Kennwort Code 5; im Zweifel sperrt jedes 403 mit WSAPI-Code (an keinem echten System geprüft, eine
        // abweichende Firmware soll bei einem AD-Konto keine weiteren Fehlversuche sammeln). Ausgenommen: 13 (Konto ohne Rechte),
        // 6 (Sitzung) und 70 (Lizenz) sagen nichts über das Kennwort.
        if (response.StatusCode == HttpStatusCode.Forbidden && code == 13) throw AuthErrors.Denied(_host, "HTTP");
        if (response.StatusCode == HttpStatusCode.Forbidden && code is { } rejected && rejected is not (6 or 70))
            throw AuthErrors.Fail(_credential, _host, "HTTP");
        if (response.StatusCode == HttpStatusCode.ServiceUnavailable && code == 31)
            throw new IOException("HPE WSAPI: Anmeldung: alle Sitzungen des Systems belegt (HTTP 503, Code 31); später erneut versuchen");
        if (response.StatusCode is not (HttpStatusCode.Created or HttpStatusCode.OK))
            throw new IOException($"HPE WSAPI: Anmeldung: HTTP {(int)response.StatusCode}{(code is null ? "" : $", Code {code}")} (antwortet nicht wie WSAPI)");
        if (SessionKey(text) is not { } key)
            throw new IOException("HPE WSAPI: Anmeldung ohne gültigen Sitzungsschlüssel (antwortet nicht wie WSAPI); "
                                  + "eine dabei angelegte Sitzung bleibt bis zu ihrem Ablauf offen");
        _http.SetStorageHeader(SafeHttp.HpeSessionHeader, key);
        _key = key;
    }

    /// <summary>
    /// GET einer Anfrage der Freigabeliste. Fehlende Rechte (403, Code 13), fehlende Lizenz (Code 70), unbekannte Endpunkte (404) und
    /// nicht angenommene Anfragen (400) kosten nur den Abschnitt, wenn WSAPI mit einer eigenen Fehlerantwort antwortet. Eine Sammlung
    /// mit „total“ größer als die Zahl der „members“ gilt als gekürzt.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.HpeRequests.Contains(request)) throw new ArgumentException("Anfrage steht nicht auf der Freigabeliste", nameof(request));
        if (_key is null) throw new InvalidOperationException("Erst LoginAsync");
        if (_stopped) throw new IOException("HPE WSAPI: Lesen abgebrochen (Sitzung abgelaufen oder beendet)");
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Mit Sitzung ist ein 401 kein falsches Kennwort (das ging nur mit der Anmeldung hinaus): nicht weiterlesen.
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException("HPE WSAPI: HTTP 401 nach der Anmeldung (Sitzung abgelaufen oder beendet); weitere Anfragen nicht gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // In Meldungen nur der Code, nie der Text des Geräts.
            if (StorageApiPolicy.HpeErrorCode(text) is not { } code)
                throw new IOException($"HPE WSAPI: {Short(request)}: HTTP {(int)response.StatusCode} ohne WSAPI-Fehlerantwort");
            if (response.StatusCode == HttpStatusCode.Forbidden && code == 6)
            {
                _stopped = true;
                throw new IOException("HPE WSAPI: Sitzung abgelaufen oder beendet (HTTP 403, Code 6); weitere Anfragen nicht gesendet");
            }
            return (response.StatusCode, code) switch
            {
                (HttpStatusCode.Forbidden, 70) => new StorageApiReply(null, false, SafeHpeApi.UnlicensedProblem),
                (HttpStatusCode.Forbidden, _) => new(null, false, $"keine Leserechte (HTTP 403, Code {code}; Rolle des Kontos prüfen)"),
                (HttpStatusCode.NotFound, _) => new(null, false, $"in dieser WSAPI-Version nicht vorhanden (HTTP 404, Code {code})"),
                (HttpStatusCode.BadRequest, _) => new(null, false, $"Anfrage von dieser WSAPI-Version nicht angenommen (HTTP 400, Code {code})"),
                _ => throw new IOException($"HPE WSAPI: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code}"),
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
        throw new IOException($"HPE WSAPI: {Short(request)}: Antwort ist kein JSON-Objekt (antwortet nicht wie WSAPI)");
    }

    /// <summary>Abmelden (gibt den Sitzungsplatz frei); Fehler dabei sind kein Fehler des Laufs und sperren nichts.</summary>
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
            // Bewusst alles: Das Abmelden läuft im finally und darf den eigentlichen Fehler nicht verdecken; der Versuch steht
            // (ohne Schlüssel) im Audit-Log.
        }
    }

    /// <summary>Kurzname der Anfrage für Meldungen: Pfad ohne /api/v1/.</summary>
    internal static string Short(string request) => request["/api/v1/".Length..];

    /// <summary>Sammlung („members“) mit mehr Einträgen laut „total“, als geliefert wurden.</summary>
    private static bool IsTruncated(JsonElement body) =>
        body.TryGetProperty("members", out var members) && members.ValueKind == JsonValueKind.Array
        && body.TryGetProperty("total", out var total) && total.ValueKind == JsonValueKind.Number && total.TryGetInt64(out var n)
        && n > members.GetArrayLength();

    /// <summary>Antwort von GET /api: Objekt mit major und minor als Zahl; „build“ wertet ITDoku nicht aus (laut HPE nicht verlässlich).</summary>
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

    /// <summary>Schlüssel aus {"key":"…"} (nur mit unbedenklichen Zeichen, siehe <see cref="StorageApiPolicy.IsHpeSessionKey"/>).</summary>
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
