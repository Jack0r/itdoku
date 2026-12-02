using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>Ein Leseaufruf der Synology DSM Web API: API, Methode, feste Zusatzparameter und die bevorzugte Version.</summary>
/// <param name="Version">Bevorzugte Version; gesendet wird sie innerhalb der Spanne, die SYNO.API.Info für die API meldet.</param>
public sealed record SynologyCall(string Api, string Method, string Extra, int Version)
{
    /// <summary>Form auf der Freigabeliste: Version als Platzhalter, ohne Sitzung.</summary>
    internal string Template => $"api={Api}&version={{v}}&method={Method}{Extra}";

    internal string PathAndQuery(int version, string sid) =>
        $"{StorageApiPolicy.SynologyEntry}?api={Api}&version={version.ToString(System.Globalization.CultureInfo.InvariantCulture)}&method={Method}{Extra}&_sid={sid}";
}

public static partial class StorageApiPolicy
{
    // ---------- Synology DSM Web API (ab DSM 7; Anmeldung über SYNO.API.Auth an entry.cgi) ----------
    // Offiziell beschrieben sind nur SYNO.API.Info und SYNO.API.Auth (DSM Login Web API Guide). Die SYNO.Core-APIs dokumentiert
    // Synology nicht: Namen, Methoden und Parameter nach verbreiteten Clients (py-synologydsm-api hinter Home Assistant, N4S4
    // synology-api). Jede API kennt neben get/list auch set/delete: Die Liste prüft deshalb API, Methode und Parameter zusammen.

    public const string SynologyEntry = "/webapi/entry.cgi";

    /// <summary>Erkennung ohne Anmeldung: alle APIs mit Pfad und Versionsspanne.</summary>
    public const string SynologyInfo = SynologyEntry + "?api=SYNO.API.Info&version=1&method=query&query=all";

    internal const string SynologyAuthApi = "SYNO.API.Auth";

    /// <summary>Versionen von SYNO.API.Auth, mit denen ITDoku sich anmeldet (6 empfohlen; 3 bis 7 laut Guide).</summary>
    internal const int SynologyAuthMin = 3, SynologyAuthMax = 7;

    // JSON-Listen in Parametern kodiert, wie DSM sie bei requestFormat JSON erwartet ("additional=[...]").
    private static string JsonList(params string[] values) => Uri.EscapeDataString(JsonSerializer.Serialize(values));

    public static readonly SynologyCall SynologyDsmInfo = new("SYNO.DSM.Info", "getinfo", "", 2);
    public static readonly SynologyCall SynologySystem = new("SYNO.Core.System", "info", "", 1);
    public static readonly SynologyCall SynologyStorage = new("SYNO.Storage.CGI.Storage", "load_info", "", 1);

    /// <summary>Freigegebene Ordner mit festen Zusatzfeldern (nie Schlüssel; die liefert nur SYNO.Core.Share.KeyManager).</summary>
    public static readonly SynologyCall SynologyShares = new("SYNO.Core.Share", "list",
        "&shareType=all&additional=" + JsonList("hidden", "encryption", "recyclebin", "share_quota", "support_snapshot"), 1);

    /// <summary>Lokale Benutzer: Name, Beschreibung, deaktiviert. Nie E-Mail oder Kennwortfelder.</summary>
    public static readonly SynologyCall SynologyUsers = new("SYNO.Core.User", "list",
        "&offset=0&limit=" + SynologyMaxRows + "&additional=" + JsonList("description", "expired"), 1);

    public static readonly SynologyCall SynologyGroups = new("SYNO.Core.Group", "list", "&offset=0&limit=" + SynologyMaxRows + "&name_only=false&type=local", 1);
    public static readonly SynologyCall SynologyPackages = new("SYNO.Core.Package", "list", "", 1);
    public static readonly SynologyCall SynologyNetwork = new("SYNO.DSM.Network", "list", "", 1);

    /// <summary>Hyper-Backup-Aufträge, nur die Liste (die Einzelansicht „get“ kann Zugangsdaten des Ziels enthalten).</summary>
    public static readonly SynologyCall SynologyBackupTasks = new("SYNO.Backup.Task", "list", "", 1);

    public static readonly SynologyCall SynologySmb = new("SYNO.Core.FileServ.SMB", "get", "", 1);
    public static readonly SynologyCall SynologyNfs = new("SYNO.Core.FileServ.NFS", "get", "", 1);

    /// <summary>SSH und Telnet an oder aus.</summary>
    public static readonly SynologyCall SynologyTerminal = new("SYNO.Core.Terminal", "get", "", 1);

    public static readonly SynologyCall SynologyFirewall = new("SYNO.Core.Security.Firewall", "get", "", 1);

    /// <summary>Pflicht zur Zwei-Faktor-Anmeldung (für niemanden, Administratoren, alle).</summary>
    public static readonly SynologyCall SynologyOtpPolicy = new("SYNO.Core.OTP.EnforcePolicy", "get", "", 1);

    public static readonly SynologyCall SynologyAutoBlock = new("SYNO.Core.Security.AutoBlock", "get", "", 1);

    /// <summary>Ergebnis des letzten Laufs des Sicherheitsberaters (startet keinen neuen).</summary>
    public static readonly SynologyCall SynologySecurityScan = new("SYNO.Core.SecurityScan.Status", "system_get", "", 1);

    /// <summary>Höchstzahl je Liste bei Benutzern und Gruppen; mehr meldet der Leser als gekürzt.</summary>
    public const int SynologyMaxRows = 1000;

    /// <summary>
    /// Die einzigen Leseaufrufe an DSM. Bewusst nicht: set/delete/start und jede andere Methode, SYNO.Core.Share.KeyManager
    /// (Schlüssel der Ordnerverschlüsselung), SYNO.Core.Certificate (Export mit Schlüssel), SYNO.Backup.Task get und
    /// SYNO.Backup.Repository (Zugangsdaten der Ziele), SNMP-, Mail-, LDAP- und DDNS-Einstellungen (Kennwörter), SYNO.Core.TrustDevice,
    /// Online-Prüfungen (SYNO.Core.Upgrade.Server, SYNO.Core.Package.Server), angemeldete Sitzungen (SYNO.Core.CurrentConnection) und
    /// Sammelaufrufe (SYNO.Entry.Request), die ungeprüfte Unteraufrufe durchreichen würden.
    /// </summary>
    public static IReadOnlyList<SynologyCall> SynologyCalls { get; } =
    [
        SynologyDsmInfo, SynologySystem, SynologyStorage, SynologyShares, SynologyUsers, SynologyGroups, SynologyPackages, SynologyNetwork,
        SynologyBackupTasks, SynologySmb, SynologyNfs, SynologyTerminal, SynologyFirewall, SynologyOtpPolicy, SynologyAutoBlock, SynologySecurityScan,
    ];

    /// <summary>Abmelden der eigenen Sitzung (GET mit _sid).</summary>
    internal static readonly SynologyCall SynologyLogout = new(SynologyAuthApi, "logout", "", 6);

    private static readonly FrozenSet<string> SynologyTemplates =
        SynologyCalls.Append(SynologyLogout).Select(c => c.Template).ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Anmelden: POST an entry.cgi, nur api, version und method in der Adresse; Benutzer und Kennwort im Inhalt.</summary>
    internal static string SynologyLoginPath(int version) =>
        $"{SynologyEntry}?api={SynologyAuthApi}&version={version.ToString(System.Globalization.CultureInfo.InvariantCulture)}&method=login";

    /// <summary>Sitzungs-ID, wie ITDoku sie annimmt: nur Buchstaben, Ziffern, „-“ und „_“ (steht in der Adresse).</summary>
    internal static bool IsSynologySid(string? value) => value is not null && SynologySid().IsMatch(value);

    [GeneratedRegex(@"^[A-Za-z0-9_\-]{1,256}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SynologySid();

    [GeneratedRegex(@"^\?(?<head>api=[A-Za-z0-9._]{1,64}&version=)(?<v>[1-9][0-9]?)(?<tail>&method=[A-Za-z_]{1,32}(?:&[^&#]*)*?)&_sid=(?<sid>[A-Za-z0-9_\-]{1,256})\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex SynologyRead();

    [GeneratedRegex(@"^\?api=SYNO\.API\.Auth&version=(?<v>[1-9])&method=login\z", RegexOptions.CultureInvariant)]
    private static partial Regex SynologyLogin();

    /// <summary>
    /// Synology DSM: GET nur die Erkennung (ohne Sitzung) und die Aufrufe der Liste mit genau einer Sitzungs-ID am Ende; POST nur das
    /// Anmelden mit <see cref="SynologyLoginContent"/> und ohne Sitzung. Nie ein Authorization-Header (DSM kennt kein Basic). Gründe
    /// nennen nur den Pfad, nie die Parameter (dort steht die Sitzungs-ID).
    /// </summary>
    private static string? CheckSynology(HttpRequestMessage request)
    {
        const string name = "Synology DSM";
        var uri = request.RequestUri!;
        if (uri.Fragment.Length > 0) return $"{name}: Adresse mit Fragment";
        if (request.Headers.NonValidated.Contains("Authorization")) return $"{name}: kein Authorization-Header";
        if (uri.AbsolutePath != SynologyEntry) return $"{name}: {request.Method} {uri.AbsolutePath} ist nicht erlaubt";
        // Die Sitzungs-ID steht in der Adresse: nur verschlüsselt.
        if (uri.Scheme != Uri.UriSchemeHttps) return $"{name}: nur HTTPS";
        if (request.Method == HttpMethod.Post)
        {
            if (SynologyLogin().Match(uri.Query) is not { Success: true } login
                || int.Parse(login.Groups["v"].Value, System.Globalization.CultureInfo.InvariantCulture) is < SynologyAuthMin or > SynologyAuthMax)
                return $"{name}: POST nur zum Anmelden";
            return request.Content is SynologyLoginContent ? null : $"{name}: Anmeldung mit unzulässigem Inhalt";
        }
        if (request.Method != HttpMethod.Get) return $"{name}: {request.Method} ist nicht erlaubt";
        if (request.Content is not null) return $"{name}: GET ohne Inhalt";
        if (uri.PathAndQuery == SynologyInfo) return null;
        if (SynologyRead().Match(uri.Query) is not { Success: true } read)
            return $"{name}: GET {uri.AbsolutePath} steht so nicht auf der Freigabeliste";
        var template = read.Groups["head"].Value + "{v}" + read.Groups["tail"].Value;
        return SynologyTemplates.Contains(template) ? null : $"{name}: GET {uri.AbsolutePath} steht so nicht auf der Freigabeliste";
    }

    /// <summary>Fehlercode aus einer DSM-Antwort ({"success":false,"error":{"code":105}}); null, wenn die Antwort nicht so aussieht.</summary>
    internal static int? SynologyErrorCode(JsonElement root) =>
        root.ValueKind == JsonValueKind.Object && root.TryGetProperty("success", out var success) && success.ValueKind == JsonValueKind.False
        && root.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
        && error.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.Number && code.TryGetInt32(out var value) && value is > 0 and < 100_000
            ? value
            : null;
}

/// <summary>
/// Inhalt der Anmeldung an DSM (Formular mit account, passwd und format=sid). Der Wächter erkennt ihn an der Klasse: Nur dieser
/// Inhalt darf mit einem POST hinaus. Bewusst ohne enable_device_token (legt auf dem NAS dauerhaft ein vertrauenswürdiges Gerät an)
/// und ohne otp_code.
/// </summary>
internal sealed class SynologyLoginContent(CredentialProfile credential) : FormUrlEncodedContent(
[
    new("account", credential.UserName!),
    new("passwd", credential.RevealSecret()),
    new("format", "sid"),
]);

/// <summary>
/// Synology DSM ab 7 über die Web API, nur lesend. Ablauf: SYNO.API.Info ohne Kennwort (antwortet hier DSM, und mit welchen
/// Versionen?), dann Anmelden per POST genau einmal (DSM sperrt nach Fehlversuchen die Adresse, Auto Block), danach nur die
/// Sitzungs-ID in der Adresse; am Ende Abmelden. Nur Aufrufe der Freigabeliste (<see cref="StorageApiPolicy.SynologyCalls"/>).
/// DSM antwortet fast immer mit HTTP 200 und einem Fehlercode im JSON: 400 heißt „Benutzer oder Kennwort falsch“ und sperrt das
/// Profil; 105 heißt „keine Rechte“ und kostet nur den Abschnitt.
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
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("DSM braucht Benutzer und Kennwort", nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Ohne basicAuth: Das Kennwort geht nur im Inhalt der Anmeldung hinaus.
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Synology), target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Ob DSM die Anmeldung angenommen hat (Sitzungs-ID erhalten).</summary>

    /// <summary>Ob das Lesen nach dem Ende der Sitzung abgebrochen ist (dann geht keine Anfrage mehr hinaus).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// Vor dem Kennwort: SYNO.API.Info ohne Anmeldung. Nur wenn DSM antwortet (success und SYNO.API.Auth an entry.cgi mit einer
    /// Version von 3 bis 7), geht danach das Kennwort hinaus.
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
            throw new IOException("Synology DSM: Erkennung: HTTP 401 (antwortet nicht wie DSM); kein Kennwort gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || !ReadInfo(text))
            throw new IOException($"Synology DSM: Erkennung: HTTP {(int)response.StatusCode} (antwortet nicht wie DSM ab 7); kein Kennwort gesendet");
        _identified = true;
    }

    /// <summary>APIs an entry.cgi mit ihrer Versionsspanne; true, wenn SYNO.API.Auth darunter ist.</summary>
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
                // Nur APIs an entry.cgi: Ein anderer Pfad stünde nicht auf der Liste (der Wächter ließe ihn nicht durch).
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

    /// <summary>Version für einen Aufruf: die bevorzugte, begrenzt auf die Spanne des Systems; null, wenn das System die API nicht hat.</summary>
    private int? VersionFor(string api, int preferred) =>
        _apis.TryGetValue(api, out var range) ? Math.Clamp(preferred, range.Min, range.Max) : null;

    private int? AuthVersion() => VersionFor(StorageApiPolicy.SynologyAuthApi, 6) is { } v
                                  && v is >= StorageApiPolicy.SynologyAuthMin and <= StorageApiPolicy.SynologyAuthMax ? v : null;

    /// <summary>
    /// Anmelden: POST mit Benutzer und Kennwort, genau einmal. Code 400 (Benutzer oder Kennwort falsch) sperrt das Profil; 401
    /// (Konto deaktiviert), 402 (Zugriff verweigert) und 408 bis 410 (Kennwort abgelaufen) heißen „Zugriff verweigert“; 403, 404 und 406
    /// verlangen einen zweiten Faktor (405 ist kein 2FA-Code und gilt als „nicht angenommen“); 407 heißt, das NAS hat die Adresse dieses Rechners gesperrt (Auto Block).
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_sid is not null) return;
        if (!_identified || AuthVersion() is not { } version) throw new InvalidOperationException("Erst IdentifyAsync");
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.SynologyLoginPath(version)))
        {
            Content = new SynologyLoginContent(_credential),
        };
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException($"Synology DSM: Anmeldung: HTTP {(int)response.StatusCode} (antwortet nicht wie DSM)");
        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(text);
            root = doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new IOException("Synology DSM: Anmeldung: Antwort ist kein JSON (antwortet nicht wie DSM)");
        }
        switch (StorageApiPolicy.SynologyErrorCode(root))
        {
            case 400:
                throw AuthErrors.Fail(_credential, _host, "HTTP");
            case 401 or 402 or 408 or 409 or 410:
                throw AuthErrors.Denied(_host, "HTTP");
            case 403 or 404 or 406:
                throw new IOException("Synology DSM: Anmeldung verlangt einen zweiten Faktor (2FA); für ITDoku ein Konto ohne 2FA verwenden");
            case 407:
                throw new IOException("Synology DSM: Das NAS hat die Adresse dieses Rechners gesperrt (Code 407, Auto Block); kein weiterer Versuch");
            case { } other:
                throw new IOException($"Synology DSM: Anmeldung nicht angenommen (Code {other})");
        }
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("success", out var ok) || ok.ValueKind != JsonValueKind.True
            || !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object
            || !data.TryGetProperty("sid", out var sid) || sid.ValueKind != JsonValueKind.String || !StorageApiPolicy.IsSynologySid(sid.GetString()))
            throw new IOException("Synology DSM: Anmeldung ohne gültige Sitzungs-ID (antwortet nicht wie DSM); eine dabei angelegte Sitzung bleibt bis zu ihrem Ablauf offen");
        _sid = sid.GetString();
    }

    /// <summary>
    /// Ein Aufruf der Freigabeliste. Fehlende Rechte (Code 105) und Aufrufe, die diese DSM-Version nicht kennt (nicht in SYNO.API.Info,
    /// Code 102 bis 104), kosten nur den Abschnitt. Eine beendete Sitzung (106, 107, 119, 150) beendet das Lesen ohne neue Anmeldung.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(SynologyCall call, CancellationToken ct)
    {
        if (!StorageApiPolicy.SynologyCalls.Contains(call)) throw new ArgumentException("Aufruf steht nicht auf der Freigabeliste", nameof(call));
        if (_sid is null) throw new InvalidOperationException("Erst LoginAsync");
        if (_stopped) throw new IOException("Synology DSM: Lesen abgebrochen (Sitzung beendet)");
        if (VersionFor(call.Api, call.Version) is not { } version)
            return new(null, false, "in dieser DSM-Version nicht vorhanden (nicht in SYNO.API.Info)");
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, call.PathAndQuery(version, _sid)));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException("Synology DSM: HTTP 401 nach der Anmeldung; weitere Anfragen nicht gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException($"Synology DSM: {call.Api}: HTTP {(int)response.StatusCode} (antwortet nicht wie DSM)");
        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(text);
            root = doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new IOException($"Synology DSM: {call.Api}: Antwort ist kein JSON (antwortet nicht wie DSM)");
        }
        // In Meldungen nur die Nummer, nie Text des Geräts.
        switch (StorageApiPolicy.SynologyErrorCode(root))
        {
            case int code when code is 106 or 107 or 119 or 150:
                _stopped = true;
                throw new IOException($"Synology DSM: Sitzung beendet (Code {code}); weitere Anfragen nicht gesendet");
            case 105:
                return new(null, false, "keine Rechte (Code 105; Konto in der Gruppe administrators?)");
            case int code when code is 102 or 103 or 104:
                return new(null, false, $"in dieser DSM-Version nicht vorhanden (Code {code})");
            case { } code:
                return new(null, false, $"vom System nicht beantwortet (Code {code})");
        }
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.True)
        {
            // Manche Aufrufe ohne Ergebnis liefern kein „data“: als leeres Objekt.
            return new(root.TryGetProperty("data", out var data) && data.ValueKind is JsonValueKind.Object or JsonValueKind.Array ? data : EmptyObject, false, null);
        }
        throw new IOException($"Synology DSM: {call.Api}: Antwort ohne „success“ (antwortet nicht wie DSM)");
    }

    /// <summary>Abmelden (beendet die Sitzung); Fehler dabei sind kein Fehler des Laufs und sperren nichts.</summary>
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
            // Bewusst alles: Das Abmelden läuft im finally und darf den eigentlichen Fehler nicht verdecken.
        }
    }

    public void Dispose() => _http.Dispose();
}
