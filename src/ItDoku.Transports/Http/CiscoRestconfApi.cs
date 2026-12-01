using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class WlanApiPolicy
{
    // ---------- Cisco Catalyst 9800 (RESTCONF) ----------

    // Pfade und Felder nach den YANG-Modellen von IOS-XE 17.15.1 (github.com/YangModels/yang, vendor/cisco/xe/17151).

    private const string CiscoData = "/restconf/data/";
    private const string CiscoAp = CiscoData + "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/";
    private const string CiscoWlan = CiscoData + "Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/";

    /// <summary>Version und Seriennummern (Betriebsdaten).</summary>
    public const string CiscoHardware = CiscoData + "Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware"
        + "?fields=device-inventory(hw-type;hw-description;part-number;serial-number);device-system-data(software-version)";

    /// <summary>Nur das Blatt hostname der Konfiguration, nie der ganze Baum „native“ (der enthält Kennwörter und Schlüssel).</summary>
    public const string CiscoHostname = CiscoData + "Cisco-IOS-XE-native:native/hostname";

    /// <summary>Verwaltungskonten: nur Name und Privilege; die Antwort könnte trotzdem password/secret enthalten (der Leser übernimmt sie nie).</summary>
    public const string CiscoUsers = CiscoData + "Cisco-IOS-XE-native:native/username?fields=name;privilege";

    /// <summary>Access Points, die mit dem Controller verbunden sind (capwap-data).</summary>
    public const string CiscoAps = CiscoAp + "capwap-data?fields=wtp-mac;ip-addr;name;device-detail(static-info(board-data(wtp-serial-num;wtp-enet-mac);"
        + "ap-models(model));wtp-version(sw-version));ap-state(ap-admin-state;ap-operation-state);ap-mode-data(wtp-mode);"
        + "tag-info(site-tag(site-tag-name))";

    /// <summary>Funkmodule der APs: Band, Kanal, Breite, Zustand.</summary>
    public const string CiscoRadios = CiscoAp + "radio-oper-data?fields=wtp-mac;radio-slot-id;radio-type;admin-state;oper-state;current-active-band;"
        + "phy-ht-cfg(cfg-data(curr-freq;chan-width))";

    /// <summary>
    /// WLANs (Konfiguration). Der Eintrag enthält psk, wep-key und MPSK-Schlüssel: Deshalb nur mit fields (Name, SSID, Status und
    /// die Schalter der Sicherheit), und der Leser übernimmt nur diese Felder, falls der Controller fields nicht beachtet.
    /// </summary>
    public const string CiscoWlans = CiscoWlan + "wlan-cfg-entries?fields=wlan-cfg-entry(profile-name;apf-vap-id-data(ssid;wlan-status;broadcast-ssid);"
        + "wep-enabled;wpa1-enabled;wpa2-enabled;wpa3-enabled;auth-key-mgmt-psk;auth-key-mgmt-dot1x;"
        + "auth-key-mgmt-sae;akm-owe;auth-key-mgmt-ft-psk;auth-key-mgmt-ft-dot1x;auth-key-mgmt-psk-sha256;auth-key-mgmt-dot1x-sha256;webauth-enabled)";

    /// <summary>Policy-Tags: welches WLAN mit welchem Policy-Profil (für das VLAN).</summary>
    public const string CiscoPolicyTags = CiscoWlan + "policy-list-entries?fields=policy-list-entry(tag-name;wlan-policies(wlan-policy(wlan-profile-name;policy-profile-name)))";

    /// <summary>Policy-Profile: Status und VLAN (interface-name).</summary>
    public const string CiscoPolicies = CiscoWlan + "wlan-policies?fields=wlan-policy(policy-profile-name;status;interface-name)";

    /// <summary>RADIUS-Server aus den Betriebsdaten (Statistik): Gruppe, Adresse, Ports, nie ein Schlüssel.</summary>
    public const string CiscoRadius = CiscoData + "Cisco-IOS-XE-aaa-oper:aaa-data/aaa-radius-stats?fields=group-name;radius-server-ip;auth-port;acct-port";

    /// <summary>
    /// Die einzigen Anfragen an einen Catalyst 9800, wörtlich samt Parametern (nur GET). Bewusst nicht: der Baum
    /// Cisco-IOS-XE-native:native (Konfiguration mit Kennwörtern, Schlüsseln und PSKs; NACM-Leserechte verbergen sie nicht),
    /// Clients (client-oper), AP-Join-Profile (Verwaltungskonto der APs) und jede Anfrage mit Listenschlüssel in der Adresse.
    /// </summary>
    public static FrozenSet<string> CiscoRequests { get; } = new[]
    {
        CiscoHardware, CiscoHostname, CiscoUsers, CiscoAps, CiscoRadios, CiscoWlans, CiscoPolicyTags, CiscoPolicies, CiscoRadius,
    }.ToFrozenSet(StringComparer.Ordinal);

    private static string? CheckCisco(HttpRequestMessage request)
    {
        var uri = request.RequestUri!;
        if (request.Method != HttpMethod.Get) return $"Cisco: {request.Method} {uri.AbsolutePath} ist nicht erlaubt (nur GET)";
        if (request.Content is not null) return "Cisco: GET ohne Inhalt";
        // Roh und wörtlich (keine zweite Lesart nach dem Dekodieren); der Grund nennt nur den Pfad, keine Werte aus der Adresse.
        return CiscoRequests.Contains(uri.PathAndQuery) && uri.Fragment.Length == 0
            ? null
            : $"Cisco: GET {uri.AbsolutePath} steht so nicht auf der Freigabeliste";
    }
}

/// <summary>
/// Der einzige Weg zu einem Cisco Catalyst 9800 (RESTCONF an Port 443): nur GET auf die Anfragen der Freigabeliste
/// (<see cref="WlanApiPolicy.CiscoRequests"/>), Benutzer und Kennwort per Basic bei jeder Anfrage (RESTCONF kennt keine Sitzung).
/// Ohne Erkennung vor dem Kennwort: Es geht nur an den eingetragenen Controller mit geprüftem TLS-Zertifikat (wie bei AOS 8 und
/// den Firewalls). Lehnt der Controller die erste Anfrage ab, gilt das Profil dort als abgelehnt; ein 401 nach einer
/// angenommenen Anfrage beendet das Lesen sofort, damit ein inzwischen gesperrtes Konto keine weiteren Fehlversuche sammelt.
/// </summary>
public sealed class SafeCiscoRestconfApi : IDisposable
{
    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private bool _accepted;
    private bool _stopped;

    public SafeCiscoRestconfApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("Cisco braucht Benutzer und Kennwort", nameof(credential));
        if (SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Eigene Konten des Controllers: Eine Ablehnung gilt nur für dieses Gerät, nicht für den Lauf.
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.CiscoRestconf), basicAuth: credential, target: host, deviceAccounts: true);
        _http.SetSessionHeader("Accept", "application/yang-data+json");
    }

    /// <summary>
    /// Wie bei den anderen Controllern; zusätzlich für Basic: Benutzer und Kennwort nur aus druckbaren ASCII-Zeichen (wie IOS-XE
    /// Umlaute im Basic-Kopf vergleicht, ist nicht belegt), Benutzer ohne „:“ (trennt Benutzer und Kennwort) und ohne Leerzeichen
    /// am Rand. Sonst wäre jede Anfrage ein sicherer Fehlversuch (zählt bei „login block-for“ mit).
    /// </summary>
    public static string? SecretProblem(CredentialProfile profile)
    {
        if (profile.Kind != CredentialKind.UserPassword) return SafeUniFiApi.SecretProblem(profile);
        if (UserProblem(profile.UserName) is { } problem) return problem;
        if (profile.Secret is not null && !PrintableAscii(profile.RevealSecret()))
            return "Kennwort für den Controller nur aus ASCII-Zeichen (Buchstaben ohne Umlaute, Ziffern, Satzzeichen).";
        return SafeUniFiApi.SecretProblem(profile);
    }

    /// <summary>Regeln für den Benutzer (ohne das Kennwort), z. B. für einen Hinweis vor dem Lauf.</summary>
    public static string? UserProblem(string? user)
    {
        if (user is null) return null;
        if (user.Contains(':', StringComparison.Ordinal)) return "Benutzer für den Controller darf keinen Doppelpunkt enthalten.";
        if (user.Trim() != user) return "Benutzer für den Controller darf nicht mit einem Leerzeichen beginnen oder enden.";
        if (!PrintableAscii(user)) return "Benutzer für den Controller nur aus ASCII-Zeichen (Buchstaben ohne Umlaute, Ziffern, Satzzeichen).";
        return null;
    }

    private static bool PrintableAscii(string text) => text.All(c => c is >= ' ' and <= '~');

    /// <summary>
    /// Ob der Controller das Konto angenommen hat: Daten als JSON-Objekt oder 403 „access-denied“ (NACM verbirgt den Teil).
    /// Ein 404 oder eine leere Antwort belegt das nicht (ein anderer Dienst könnte den Pfad vor der Anmeldung prüfen).
    /// </summary>
    public bool Accepted => _accepted;

    /// <summary>Ob das Lesen nach einem 401 auf eine spätere Anfrage abgebrochen ist (dann geht keine Anfrage mehr hinaus).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// GET einer Anfrage der Freigabeliste: das JSON-Objekt der Antwort; leer bei 204 (keine Daten); null bei 403 (das Konto darf
    /// das nicht lesen, z. B. NACM-Leseregeln ohne diesen Teil) bzw. 404 (Modell oder Daten fehlen in dieser Version), beides nur
    /// mit einer Fehlerantwort von RESTCONF. Antwortet etwas anderes (anderer Webserver, RESTCONF aus), bricht das ab.
    /// </summary>
    public async Task<JsonElement?> GetAsync(string request, CancellationToken ct)
    {
        if (!WlanApiPolicy.CiscoRequests.Contains(request)) throw new ArgumentException("Anfrage steht nicht auf der Freigabeliste", nameof(request));
        if (_stopped) throw new IOException("Cisco: Lesen abgebrochen (der Controller hat das Konto nach einer angenommenen Anfrage abgelehnt)");
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Vor der ersten angenommenen Anfrage heißt 401 „Kennwort falsch oder kein RESTCONF-Recht“: weiterwerfen (gilt nur hier).
        // Danach ist es kein falsches Kennwort; weitere Anfragen würden aber das Kennwort erneut senden: abbrechen.
        catch (AuthenticationFailedException ex) when (ex.TargetOnly && _accepted)
        {
            _stopped = true;
            throw new IOException("Cisco: HTTP 401 nach angenommener Anfrage (Konto inzwischen gesperrt oder geändert?); weitere Anfragen nicht gesendet");
        }
        using var response = sent;
        if (response.StatusCode == HttpStatusCode.NoContent) return EmptyObject();
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Nur eine Fehlerantwort von RESTCONF zeigt, dass der Controller das Konto geprüft hat; HTML eines anderen Dienstes nicht.
            if (ErrorTag(text) is not { } tag)
                throw new IOException($"Cisco: {Short(request)}: HTTP {(int)response.StatusCode} ohne RESTCONF-Fehlerantwort (ist RESTCONF eingeschaltet?)");
            if (response.StatusCode == HttpStatusCode.Forbidden && tag == "access-denied")
            {
                _accepted = true;
                return null;
            }
            // 404: Modell oder Daten fehlen in dieser Version; nur nach einer angenommenen Anfrage ein fehlender Abschnitt.
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.NotFound && _accepted) return null;
            throw new IOException($"Cisco: {Short(request)}: HTTP {(int)response.StatusCode}: {tag}");
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                _accepted = true;
                return doc.RootElement.Clone();
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException($"Cisco: {Short(request)}: Antwort ist kein JSON-Objekt (antwortet nicht wie RESTCONF von IOS-XE)");
    }

    private static JsonElement EmptyObject()
    {
        using var doc = JsonDocument.Parse("{}");
        return doc.RootElement.Clone();
    }

    /// <summary>Kurzname der Anfrage für Meldungen: letztes Stück des Pfads ohne Parameter.</summary>
    private static string Short(string request) => request.Split('?', 2)[0].Split('/')[^1];

    /// <summary>Die error-tags aus RFC 8040 (7.); nur diese festen Wörter gelangen in Meldungen.</summary>
    private static readonly FrozenSet<string> ErrorTags = FrozenSet.ToFrozenSet(
    [
        "in-use", "invalid-value", "too-big", "missing-attribute", "bad-attribute", "unknown-attribute", "bad-element",
        "unknown-element", "unknown-namespace", "access-denied", "lock-denied", "resource-denied", "rollback-failed",
        "data-exists", "data-missing", "operation-not-supported", "operation-failed", "partial-operation", "malformed-message",
    ], StringComparer.Ordinal);

    /// <summary>
    /// error-tag aus der RESTCONF-Fehlerantwort, nur ein Wort aus RFC 8040; keine freien Texte des Geräts (ein fremder Dienst
    /// könnte sonst das eben gesendete Kennwort zurückspiegeln). null ohne solche Fehlerantwort.
    /// </summary>
    private static string? ErrorTag(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("ietf-restconf:errors", out var errors) && errors.ValueKind == JsonValueKind.Object
                && errors.TryGetProperty("error", out var list) && list.ValueKind == JsonValueKind.Array
                && list.EnumerateArray().FirstOrDefault() is { ValueKind: JsonValueKind.Object } first
                && first.TryGetProperty("error-tag", out var tag) && tag.ValueKind == JsonValueKind.String
                && ErrorTags.Contains(tag.GetString()!))
                return tag.GetString();
        }
        catch (JsonException)
        {
        }
        return null;
    }

    public void Dispose() => _http.Dispose();
}
