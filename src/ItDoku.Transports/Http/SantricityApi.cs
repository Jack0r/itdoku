using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class StorageApiPolicy
{
    // ---------- NetApp E-Series / EF-Series und Lenovo ThinkSystem DE (SANtricity OS 11.x, eingebettete Web Services) ----------
    // Pfade nach dem SANtricity-Python-SDK, der Ansible-Collection von NetApp und Community-Vorlagen; eingebettet hat das System
    // immer die ID 1. Keine Feldauswahl und kein Paging: Listen kommen ganz, der Leser übernimmt nur benannte Felder.

    /// <summary>Erkennung ohne Anmeldung: eingebettete Web Services melden „runningAsProxy“: false.</summary>
    public const string SantricityAbout = "/devmgr/utils/about";

    private const string SantricityBase = "/devmgr/v2/storage-systems/1";

    /// <summary>Erste Anfrage mit Kennwort: Liste mit genau dem eigenen System (ID 1).</summary>
    public const string SantricitySystems = "/devmgr/v2/storage-systems";

    public const string SantricityControllers = SantricityBase + "/controllers";
    public const string SantricityDrives = SantricityBase + "/drives";
    public const string SantricityPools = SantricityBase + "/storage-pools";
    public const string SantricityVolumes = SantricityBase + "/volumes";

    /// <summary>Thin-Volumes (auf EF300/EF600 ggf. nicht vorhanden: 404 kostet nur den Abschnitt).</summary>
    public const string SantricityThinVolumes = SantricityBase + "/thin-volumes";

    /// <summary>Hosts; die Antwort enthält die verschlüsselten CHAP-Geheimnisse der Initiatoren, der Leser übernimmt sie nie.</summary>
    public const string SantricityHosts = SantricityBase + "/hosts";

    public const string SantricityHostGroups = SantricityBase + "/host-groups";

    /// <summary>Namen der Host-Typen (Index zu Name).</summary>
    public const string SantricityHostTypes = SantricityBase + "/host-types";

    public const string SantricityMappings = SantricityBase + "/volume-mappings";

    /// <summary>Gehäuse, Netzteile, Lüfter, Batterien, Temperaturfühler mit Zustand (bei der Rolle monitor ggf. 403).</summary>
    public const string SantricityHardware = SantricityBase + "/hardware-inventory";

    /// <summary>Vom System gemeldete Ausfälle (leer: keine).</summary>
    public const string SantricityFailures = SantricityBase + "/failures";

    /// <summary>Verwaltungsanschlüsse mit Adressen, DNS und NTP.</summary>
    public const string SantricityManagement = SantricityBase + "/configuration/ethernet-interfaces";

    /// <summary>Versionen der Firmware-Module (die Bundle-Version ist die SANtricity-OS-Version).</summary>
    public const string SantricityFirmware = "/devmgr/v2/firmware/embedded-firmware/1/versions";

    public const string SantricityAsyncMirrors = SantricityBase + "/async-mirrors";

    /// <summary>Synchrone Spiegel (RVM); fehlt der Pfad in einer Version, kostet das nur den Abschnitt.</summary>
    public const string SantricitySyncMirrors = SantricityBase + "/remote-mirror-pairs";

    public const string SantricitySnapshotGroups = SantricityBase + "/snapshot-groups";

    /// <summary>
    /// Die einzigen Leseanfragen an SANtricity, wörtlich (nur GET, ohne Parameter). Bewusst nicht: /graph (ganzes Objektmodell samt
    /// SNMP-Community und CHAP-Daten), security-key/export (exportiert den Laufwerksschlüssel), /iscsi/target-settings und /ldap
    /// (Geheimnisse), support-data, files, device-asup, symbol/* (Controller-RPC), forward/* (Proxy), /events (Dauerabfrage),
    /// firmware/drives (löst eine Prüfung aus), remote-mirror-pairs/test-* (löst einen Test aus), /devmgr/utils/login (Kennwort in
    /// der Adresse), /storage-systems/1/about (Seriennummer ohne Anmeldung; nicht nötig) und die Ereignisse (mel-events: der Anfang
    /// käme aus einer Antwort des Geräts, ohne ihn ist der Ausschnitt unbestimmt).
    /// </summary>
    public static FrozenSet<string> SantricityRequests { get; } = new[]
    {
        SantricitySystems, SantricityControllers, SantricityDrives, SantricityPools, SantricityVolumes, SantricityThinVolumes, SantricityHosts,
        SantricityHostGroups, SantricityHostTypes, SantricityMappings, SantricityHardware, SantricityFailures, SantricityManagement,
        SantricityFirmware, SantricityAsyncMirrors, SantricitySyncMirrors, SantricitySnapshotGroups,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// SANtricity: nur GET ohne Inhalt; die Erkennung nur ohne Authorization (das Kennwort geht nie an die Erkennung), alles andere
    /// nur von der Liste.
    /// </summary>
    private static string? CheckSantricity(HttpRequestMessage request)
    {
        const string name = "SANtricity";
        var uri = request.RequestUri!;
        if (uri.Fragment.Length > 0) return $"{name}: Adresse mit Fragment";
        if (request.Method != HttpMethod.Get) return $"{name}: {request.Method} {uri.AbsolutePath} ist nicht erlaubt (nur GET)";
        if (request.Content is not null) return $"{name}: GET ohne Inhalt";
        if (uri.PathAndQuery == SantricityAbout)
            return request.Headers.NonValidated.Contains("Authorization") ? $"{name}: Erkennung nur ohne Kennwort" : null;
        return SantricityRequests.Contains(uri.PathAndQuery) ? null : $"{name}: GET {uri.AbsolutePath} steht so nicht auf der Freigabeliste";
    }

    /// <summary>
    /// „retcode“ einer SANtricity-Fehlerantwort ({"errorMessage":…,"retcode":"…","codeType":…}), nur kurze Kennungen aus Buchstaben,
    /// Ziffern, „_“, „.“ und „-“; null ohne solche Antwort. Die Texte (errorMessage, localizedMessage) übernimmt ITDoku nie.
    /// </summary>
    internal static string? SantricityErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("retcode", out var code)
                && code.ValueKind == JsonValueKind.String && code.GetString() is { } value && RetCode().IsMatch(value))
                return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }

    [GeneratedRegex(@"^[A-Za-z0-9_.\-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex RetCode();
}

/// <summary>
/// NetApp E-Series/EF-Series und Lenovo ThinkSystem DE über die eingebetteten SANtricity Web Services (HTTPS, Port 8443), nur
/// lesend. Ablauf: <see cref="StorageApiPolicy.SantricityAbout"/> über eine eigene Verbindung ohne Zugangsdaten (antwortet hier
/// SANtricity, und zwar eingebettet, nicht der Proxy?), danach Basic bei jedem GET der Freigabeliste
/// (<see cref="StorageApiPolicy.SantricityRequests"/>); keine Sitzung, nichts abzumelden. SANtricity sperrt nach mehreren
/// Fehlversuchen für 10 Minuten (je nach Einstellung die Adresse des Rechners): Ein 401 sperrt das Profil für den Lauf, ein 401
/// nach einer angenommenen Anfrage beendet das Lesen sofort. Fehlerantworten mit JSON verspricht SANtricity nur bei 422: 403 und
/// 404 nach der Annahme kosten deshalb nur den Abschnitt, auch ohne eigene Fehlerantwort.
/// </summary>
public sealed partial class SafeSantricityApi : IDisposable
{
    private readonly SafeHttp _probe;
    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private bool _identified;
    private bool _accepted;
    private bool _stopped;

    public SafeSantricityApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("SANtricity braucht Benutzer und Kennwort", nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Zwei Verbindungen mit denselben Einstellungen (also demselben Zertifikatsspeicher): die Erkennung ganz ohne Zugangsdaten,
        // das Lesen mit Basic. Ohne „Accept: application/json“ antwortet SANtricity mit 406.
        _probe = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Santricity), target: host);
        _probe.SetSessionHeader("Accept", "application/json");
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Santricity), basicAuth: credential, target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Ob SANtricity das Konto angenommen hat (Daten oder 403 auf eine angemeldete Anfrage).</summary>
    public bool Accepted => _accepted;

    /// <summary>Ob das Lesen nach einem 401 auf eine spätere Anfrage abgebrochen ist (dann geht keine Anfrage mehr hinaus).</summary>
    public bool Stopped => _stopped;

    /// <summary>Version der Web Services aus der Erkennung (nicht die OS-Version); null, wenn sie fehlt oder seltsam aussieht.</summary>
    public string? ServicesVersion { get; private set; }

    /// <summary>
    /// Vor dem Kennwort: GET /devmgr/utils/about ohne Zugangsdaten. Nur ein JSON-Objekt mit „runningAsProxy“: false (als
    /// Wahrheitswert) gilt: Dann antworten die eingebetteten Web Services eines Controllers. Der Proxy (true), ein anderer Dienst
    /// oder ein fehlendes Feld beenden den Auftrag, ohne dass ein Kennwort hinausgeht.
    /// </summary>
    public async Task IdentifyAsync(CancellationToken ct)
    {
        if (_identified) return;
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.SantricityAbout));
        HttpResponseMessage sent;
        try
        {
            sent = await _probe.SendAsync(request, ct).ConfigureAwait(false);
        }
        // Ohne Kennwort ist ein 401 kein Urteil über ein Konto: Die Erkennung antwortet bei SANtricity ohne Anmeldung.
        catch (AuthenticationFailedException)
        {
            throw new IOException("SANtricity: Erkennung: HTTP 401 (antwortet nicht wie SANtricity); kein Kennwort gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException($"SANtricity: Erkennung: HTTP {(int)response.StatusCode} (antwortet nicht wie SANtricity); kein Kennwort gesendet");
        switch (RunningAsProxy(text, out var version))
        {
            case false:
                ServicesVersion = version;
                _identified = true;
                return;
            case true:
                throw new IOException("SANtricity: Hier antwortet der Web Services Proxy, nicht ein Controller; ITDoku liest nur die eingebetteten "
                                      + "Web Services (Adresse eines Controllers eintragen); kein Kennwort gesendet");
            default:
                throw new IOException("SANtricity: Erkennung ohne „runningAsProxy“ (antwortet nicht wie SANtricity); kein Kennwort gesendet");
        }
    }

    /// <summary>
    /// GET einer Anfrage der Freigabeliste mit Basic. Antwort: JSON-Objekt oder -Liste. Vor der ersten angenommenen Anfrage beendet
    /// alles außer Daten oder 403 den Auftrag (401 sperrt das Profil); danach kosten 403, 404 und 422 nur den Abschnitt.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.SantricityRequests.Contains(request)) throw new ArgumentException("Anfrage steht nicht auf der Freigabeliste", nameof(request));
        if (!_identified) throw new InvalidOperationException("Erst IdentifyAsync");
        if (_stopped) throw new IOException("SANtricity: Lesen abgebrochen (das System hat das Konto nach einer angenommenen Anfrage abgelehnt)");
        // Wie bei ONTAP: Hat ein anderes System dasselbe Profil inzwischen abgelehnt, keine weitere Anfrage damit.
        if (_accepted && _credential.IsDisabled)
        {
            _stopped = true;
            throw new IOException("SANtricity: Profil inzwischen an einem anderen System abgelehnt und gesperrt; weitere Anfragen nicht gesendet");
        }
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Vor der Annahme heißt 401 „Kennwort falsch“ (oder SAML aktiv, dann geht Basic nie): weiterwerfen, das Profil ist gesperrt.
        // Danach ist es kein falsches Kennwort, aber jede weitere Anfrage zählte auf die Sperre des Systems: abbrechen.
        catch (AuthenticationFailedException) when (_accepted)
        {
            _stopped = true;
            throw new IOException("SANtricity: HTTP 401 nach angenommener Anfrage (Konto inzwischen gesperrt oder geändert?); weitere Anfragen nicht gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Nur die Kennung (retcode), nie der Text des Geräts.
            var code = StorageApiPolicy.SantricityErrorCode(text) is { } c ? $", Code {c}" : "";
            // 403 mit SANtricity-Fehlerantwort belegt, dass das Konto geprüft und angenommen wurde (nur die Rolle reicht nicht); ein
            // nackter 403 könnte von etwas anderem stammen (Sperre, Filter) und darf ein falsches Kennwort nicht durchwinken. Alles
            // andere auf die erste Anfrage passt nicht zu SANtricity (die Systemliste gibt es in jeder Version).
            if (!_accepted && (response.StatusCode != HttpStatusCode.Forbidden || code.Length == 0))
                throw new IOException($"SANtricity: {Short(request)}: HTTP {(int)response.StatusCode}{code} auf die erste Anfrage");
            var reply = response.StatusCode switch
            {
                HttpStatusCode.Forbidden => new StorageApiReply(null, false, $"keine Leserechte (HTTP 403{code}; Rolle des Kontos prüfen)"),
                HttpStatusCode.NotFound => new(null, false, $"in dieser SANtricity-Version nicht vorhanden (HTTP 404{code})"),
                HttpStatusCode.UnprocessableEntity => new(null, false, $"vom System nicht beantwortet (HTTP 422{code})"),
                _ => throw new IOException($"SANtricity: {Short(request)}: HTTP {(int)response.StatusCode}{code}"),
            };
            _accepted = true;
            return reply;
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
            {
                _accepted = true;
                // Kein Paging: Was kommt, ist die ganze Liste.
                return new(doc.RootElement.Clone(), false, null);
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException($"SANtricity: {Short(request)}: Antwort ist kein JSON (antwortet nicht wie SANtricity)");
    }

    /// <summary>Kurzname der Anfrage für Meldungen: Pfad ohne /devmgr/v2/ und ohne storage-systems/1/.</summary>
    internal static string Short(string request) =>
        request.Replace("/devmgr/v2/storage-systems/1/", "", StringComparison.Ordinal).Replace("/devmgr/v2/", "", StringComparison.Ordinal);

    /// <summary>„runningAsProxy“ der Erkennung als Wahrheitswert; null, wenn kein JSON-Objekt oder das Feld fehlt bzw. kein Wahrheitswert ist.</summary>
    private static bool? RunningAsProxy(string text, out string? version)
    {
        version = null;
        try
        {
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("runningAsProxy", out var proxy)) return null;
            if (root.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { } s && ServicesVersionText().IsMatch(s))
                version = s;
            return proxy.ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => null,
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    [GeneratedRegex(@"^[0-9][0-9.]{0,31}\z", RegexOptions.CultureInvariant)]
    private static partial Regex ServicesVersionText();

    public void Dispose()
    {
        _probe.Dispose();
        _http.Dispose();
    }
}
