using System.Collections.Frozen;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class StorageApiPolicy
{
    // ---------- Dell Unity / Unity XT (Unisphere Management REST API, Unity OE ab 5.0) ----------
    // Felder nach dem REST API Reference Guide 5.4 von Dell. „fields“ benennt jedes Feld (ohne „fields“ käme nur die ID, ein
    // unbekanntes Feld lehnt Unity mit einer Fehlerantwort ab); verschachtelte Felder wie „pool.name“ sind dokumentiert.
    // Leerzeichen in Filtern stehen schon kodiert (%20): verglichen wird die Adresse wörtlich.

    /// <summary>Höchstzahl je Liste (Unity: per_page höchstens 2000); mehr meldet Unity mit „links“ rel=next, ITDoku liest nicht nach.</summary>
    public const int UnityMaxRecords = 2000;

    private const string UnityPage = "&compact=true&per_page=2000";

    /// <summary>Ohne Anmeldung lesbar: zeigt vor dem Kennwort, dass hier ein Unity antwortet.</summary>
    public const string UnityBasicInfo = "/api/types/basicSystemInfo/instances?fields=model,name,softwareVersion,apiVersion&compact=true";

    /// <summary>Anmeldung: das einzige GET mit Kennwort (Basic); die Antwort setzt die Sitzungs-Cookies und das CSRF-Token.</summary>
    public const string UnityLogin = "/api/types/loginSessionInfo/instances?compact=true";

    /// <summary>Abmelden: das einzige POST, mit festem Inhalt (<see cref="UnityLogoutContent"/>), Cookies und CSRF-Token.</summary>
    public const string UnityLogout = "/api/types/loginSessionInfo/action/logout";

    public const string UnitySystem = "/api/types/system/instances?fields=id,name,model,serialNumber,platform,isAllFlash,health" + UnityPage;

    public const string UnitySoftware = "/api/types/installedSoftwareVersion/instances?fields=id,version,fullVersion,releaseDate" + UnityPage;

    public const string UnityStorageProcessors = "/api/types/storageProcessor/instances?fields=id,name,model,emcSerialNumber,memorySize,"
        + "needsReplacement,health" + UnityPage;

    public const string UnityDpes = "/api/types/dpe/instances?fields=id,name,model,emcSerialNumber,emcPartNumber,needsReplacement,health" + UnityPage;

    public const string UnityDaes = "/api/types/dae/instances?fields=id,name,model,emcSerialNumber,emcPartNumber,needsReplacement,health" + UnityPage;

    public const string UnityDisks = "/api/types/disk/instances?fields=id,name,model,size,tierType,rpm,version,emcSerialNumber,pool.name,"
        + "needsReplacement,health" + UnityPage;

    public const string UnityPowerSupplies = "/api/types/powerSupply/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityFans = "/api/types/fan/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityBatteries = "/api/types/battery/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityIoModules = "/api/types/ioModule/instances?fields=id,name,model,emcSerialNumber,needsReplacement,health" + UnityPage;

    public const string UnityPools = "/api/types/pool/instances?fields=id,name,raidType,sizeTotal,sizeUsed,sizeFree,sizeSubscribed,health" + UnityPage;

    public const string UnityLuns = "/api/types/lun/instances?fields=id,name,sizeTotal,sizeAllocated,pool.name,wwn,isThinEnabled,"
        + "isReplicationDestination,snapSchedule.name,health" + UnityPage;

    public const string UnityHosts = "/api/types/host/instances?fields=id,name,osType,health" + UnityPage;

    public const string UnityHostInitiators = "/api/types/hostInitiator/instances?fields=id,initiatorId,parentHost.id" + UnityPage;

    /// <summary>Zuordnungen von LUNs und LUN-Snapshots zu Hosts.</summary>
    public const string UnityHostLuns = "/api/types/hostLUN/instances?fields=id,hlu,host.name,lun.name,snap.name" + UnityPage;

    public const string UnityNasServers = "/api/types/nasServer/instances?fields=id,name,homeSP.name,pool.name,isReplicationDestination,health"
        + UnityPage;

    public const string UnityFileSystems = "/api/types/filesystem/instances?fields=id,name,sizeTotal,sizeUsed,nasServer.name,pool.name,health"
        + UnityPage;

    public const string UnityCifsShares = "/api/types/cifsShare/instances?fields=id,name,path,description,isABEEnabled,isEncryptionEnabled,"
        + "isContinuousAvailabilityEnabled,filesystem.name" + UnityPage;

    public const string UnityNfsShares = "/api/types/nfsShare/instances?fields=id,name,path,defaultAccess,minSecurity,filesystem.name" + UnityPage;

    public const string UnityFileInterfaces = "/api/types/fileInterface/instances?fields=id,name,ipAddress,netmask,v6PrefixLength,gateway,vlanId,"
        + "nasServer.name" + UnityPage;

    public const string UnityIscsiPortals = "/api/types/iscsiPortal/instances?fields=id,ipAddress,netmask,v6PrefixLength,gateway,vlanId,"
        + "ethernetPort.name" + UnityPage;

    public const string UnityMgmtInterfaces = "/api/types/mgmtInterface/instances?fields=id,ipAddress,netmask,v6PrefixLength,gateway,"
        + "ethernetPort.name" + UnityPage;

    public const string UnityEthernetPorts = "/api/types/ethernetPort/instances?fields=id,name,speed,mtu,isLinkUp,storageProcessor.name,health"
        + UnityPage;

    public const string UnityFcPorts = "/api/types/fcPort/instances?fields=id,name,wwn,currentSpeed,storageProcessor.name,health" + UnityPage;

    public const string UnityReplication = "/api/types/replicationSession/instances?fields=id,name,localRole,lastSyncTime,remoteSystem.name,health"
        + UnityPage;

    /// <summary>Konten: Name und Rolle (die Rollen-ID ist ihr Name, z. B. „operator“).</summary>
    public const string UnityUsers = "/api/types/user/instances?fields=id,name,role.id" + UnityPage;

    public const string UnityLicenses = "/api/types/license/instances?fields=id,name,isInstalled,isValid,isPermanent,expires" + UnityPage;

    /// <summary>
    /// Aktive Alarme der Stufen Error und schlimmer (severity 0–3; state 0 und 1 sind aktiv), die neuesten 50. Der Leser filtert
    /// zusätzlich, falls ein Gerät den Filter übergeht.
    /// </summary>
    public const string UnityAlerts = "/api/types/alert/instances?fields=id,timestamp,severity,message,isAcknowledged,state"
        + "&filter=severity%20le%203%20and%20state%20lt%202&orderby=timestamp%20DESC&compact=true&per_page=50";

    public const string UnityNtp = "/api/types/ntpServer/instances?fields=id,addresses" + UnityPage;

    public const string UnityDns = "/api/types/dnsServer/instances?fields=id,domain,addresses" + UnityPage;

    /// <summary>
    /// Die einzigen Leseanfragen an Unity, wörtlich samt Parametern. Bewusst nicht: Anfragen ohne „fields“, Downloads
    /// (Schlüsselspeicher, Konfiguration der NAS-Server, Zertifikate), Einstellungen mit Geheimnissen (SNMP-Ziele mit Community,
    /// CHAP, LDAP, Kerberos), Metriken und jede Fortsetzung über „page“.
    /// </summary>
    public static FrozenSet<string> UnityRequests { get; } = new[]
    {
        UnityBasicInfo, UnitySystem, UnitySoftware, UnityStorageProcessors, UnityDpes, UnityDaes, UnityDisks, UnityPowerSupplies, UnityFans,
        UnityBatteries, UnityIoModules, UnityPools, UnityLuns, UnityHosts, UnityHostInitiators, UnityHostLuns, UnityNasServers,
        UnityFileSystems, UnityCifsShares, UnityNfsShares, UnityFileInterfaces, UnityIscsiPortals, UnityMgmtInterfaces, UnityEthernetPorts,
        UnityFcPorts, UnityReplication, UnityUsers, UnityLicenses, UnityAlerts, UnityNtp, UnityDns,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Fehlercode aus einer Unity-Fehlerantwort ({"error":{"errorCode":131149829,…}}), nur als Zahl; null ohne solche Antwort.</summary>
    internal static long? UnityErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("errorCode", out var code) && code.ValueKind == JsonValueKind.Number
                && code.TryGetInt64(out var value) && value is >= 0 and <= uint.MaxValue)
                return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }
}

/// <summary>
/// Der feste Inhalt des Abmeldens an Unity. Der Wächter erkennt ihn an der Klasse (nicht am Text): Nur dieser Inhalt darf mit
/// einem POST hinaus, und nur an <see cref="StorageApiPolicy.UnityLogout"/>. „localCleanupOnly“ beendet nur diese Sitzung.
/// </summary>
internal sealed class UnityLogoutContent : ByteArrayContent
{
    internal const string Body = """{"localCleanupOnly":"true"}""";

    internal UnityLogoutContent() : base(Encoding.UTF8.GetBytes(Body)) =>
        Headers.ContentType = new MediaTypeHeaderValue("application/json");
}

/// <summary>
/// Dell Unity über die REST-API, nur lesend. Ablauf: <see cref="StorageApiPolicy.UnityBasicInfo"/> ohne Kennwort (antwortet hier
/// ein Unity?), dann Anmelden mit Basic genau einmal, danach nur die Sitzungs-Cookies; Abmelden am Ende per POST mit festem Inhalt
/// und CSRF-Token. Nur Anfragen der Freigabeliste (<see cref="StorageApiPolicy.UnityRequests"/>). Lehnt Unity die Anmeldung mit
/// 401 ab, ist das Profil für den Lauf gesperrt; ein 403 mit Unity-Fehlercode heißt „Zugriff verweigert“ (der Runner entscheidet
/// über die Sperre). Ein 401 mitten im Lesen beendet das Lesen ohne neue Anmeldung.
/// </summary>
public sealed partial class SafeUnityApi : IDisposable
{
    internal const string ClientHeader = "X-EMC-REST-CLIENT";

    /// <summary>Höchstzahl der Sitzungs-Cookies und ihre Gesamtlänge (Unity setzt laut Dell eines, „mod_sec_emc“).</summary>
    internal const int MaxCookies = 8;
    internal const int MaxCookieLength = 8192;

    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private readonly string _host;
    private readonly Dictionary<string, string> _cookies = new(StringComparer.Ordinal);
    private string? _csrf;
    private bool _identified;
    private bool _accepted;
    private bool _stopped;
    private bool _loggedOut;

    public SafeUnityApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("Unity braucht Benutzer und Kennwort", nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Bewusst ohne basicAuth: Das Kennwort setzt nur LoginAsync auf die eine Anmelde-Anfrage (der Wächter prüft das auch).
        // Mit basicAuth würde SafeHttp jedes 401 als Anmeldefehler werten und das Profil sperren, auch beim Lesen und Abmelden.
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Unity), target: host);
        _http.SetSessionHeader("Accept", "application/json");
        // Ohne diesen Header antwortet Unity mit einer Umleitung auf die Anmeldeseite (schon bei der Erkennung).
        _http.SetSessionHeader(ClientHeader, "true");
    }

    /// <summary>Ob Unity die Anmeldung angenommen hat (Sitzung mit Cookie).</summary>
    public bool Accepted => _accepted;

    /// <summary>Ob das Lesen nach einem 401 abgebrochen ist (dann geht keine Leseanfrage mehr hinaus).</summary>
    public bool Stopped => _stopped;

    /// <summary>Ob am Ende abgemeldet werden kann (Unity hat ein gültiges CSRF-Token geschickt); sonst läuft die Sitzung von selbst ab.</summary>
    public bool CanLogOut => _accepted && _csrf is not null;

    /// <summary>Modell, Name und Version aus der Erkennung (ohne Kennwort), für das Dokument.</summary>
    public (string? Model, string? Name, string? Version) Identity { get; private set; }

    /// <summary>
    /// Vor dem Kennwort: basicSystemInfo ohne Anmeldung. Nur wenn die Antwort wie Unity aussieht (Liste mit Modell und API-Version),
    /// geht danach das Kennwort hinaus.
    /// </summary>
    public async Task IdentifyAsync(CancellationToken ct)
    {
        if (_identified) return;
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.UnityBasicInfo));
        HttpResponseMessage sent;
        try
        {
            sent = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        // Ohne Kennwort ist ein 401 kein Urteil über ein Konto, nur: Hier antwortet kein Unity (basicSystemInfo ist offen).
        catch (AuthenticationFailedException)
        {
            throw new IOException("Unity: Erkennung: HTTP 401 (antwortet nicht wie Unity); kein Kennwort gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK || Entries(text) is not { } entries)
            throw new IOException($"Unity: Erkennung: HTTP {(int)response.StatusCode} (antwortet nicht wie Unity); kein Kennwort gesendet");
        foreach (var e in entries)
            if (Str(e, "model") is { } model && Str(e, "apiVersion") is not null)
            {
                Identity = (model, Str(e, "name"), Str(e, "softwareVersion"));
                _identified = true;
                return;
            }
        throw new IOException("Unity: Erkennung ohne Modell und API-Version (antwortet nicht wie Unity); kein Kennwort gesendet");
    }

    /// <summary>
    /// Anmelden: GET loginSessionInfo mit Basic. 401 sperrt das Profil (bei einem AD-Konto zählt jeder weitere Versuch auf die
    /// Sperre); 403 mit Unity-Fehlercode ist „Zugriff verweigert“; jede andere Antwort ohne Sitzung ist kein Unity.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_accepted) return;
        if (!_identified) throw new InvalidOperationException("Erst IdentifyAsync");
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.UnityLogin));
        request.Headers.Authorization = StorageApiCredentials.Basic(_credential);
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // 403 nur mit Unity-Fehlerantwort als Ablehnung des Kontos werten; ein anderer Dienst an der Adresse sperrt nichts.
        if (response.StatusCode == HttpStatusCode.Forbidden && StorageApiPolicy.UnityErrorCode(text) is not null)
            throw AuthErrors.Denied(_host, "HTTP");
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException($"Unity: Anmeldung: HTTP {(int)response.StatusCode} (antwortet nicht wie Unity)");
        if (Entries(text) is not { } entries || !entries.Any(e => Str(e, "id") is not null))
            throw new IOException("Unity: Anmeldung ohne Sitzung (antwortet nicht wie Unity)");
        if (!TakeCookies(response, login: true))
            throw new IOException("Unity: Anmeldung ohne gültiges Sitzungs-Cookie (Cookies fehlen, sind ungültig oder zu viele)");
        // Das CSRF-Token braucht nur das Abmelden und geht nur damit hinaus; fehlt es, wird nicht abgemeldet (Hinweis im Ergebnis).
        _csrf = response.Headers.TryGetValues(SafeHttp.UnityCsrfHeader, out var tokens) && tokens.FirstOrDefault()?.Trim() is { } t
                && SessionValue().IsMatch(t) ? t : null;
        _accepted = true;
    }

    /// <summary>
    /// GET einer Anfrage der Freigabeliste. Fehlende Rechte (403), unbekannte Felder (400, 422) und fehlende Typen (404) kosten nur
    /// den Abschnitt, wenn Unity mit einer eigenen Fehlerantwort antwortet; „links“ mit rel=next heißt „mehr Einträge, nicht
    /// nachgelesen“. Die Antwort ist die Liste der „content“-Objekte.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.UnityRequests.Contains(request) || request == StorageApiPolicy.UnityBasicInfo)
            throw new ArgumentException("Anfrage steht nicht auf der Freigabeliste", nameof(request));
        if (!_accepted) throw new InvalidOperationException("Erst LoginAsync");
        if (_stopped) throw new IOException("Unity: Lesen abgebrochen (Sitzung abgelaufen oder beendet)");
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Mit Sitzung heißt 401 „Sitzung abgelaufen oder beendet“, nicht „Kennwort falsch“ (das ging nur mit der Anmeldung hinaus).
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException("Unity: HTTP 401 nach der Anmeldung (Sitzung abgelaufen oder beendet); weitere Anfragen nicht gesendet");
        }
        using var response = sent;
        // Unity kann die Cookies einer Sitzung erneuern; ungültige neue Werte bleiben unbeachtet.
        TakeCookies(response, login: false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // In Meldungen nur der Code, nie der Text des Geräts.
            if (StorageApiPolicy.UnityErrorCode(text) is not { } code)
                throw new IOException($"Unity: {Short(request)}: HTTP {(int)response.StatusCode} ohne Unity-Fehlerantwort");
            return (int)response.StatusCode switch
            {
                403 => new StorageApiReply(null, false, $"keine Leserechte (HTTP 403, Code {code}; Rolle des Kontos prüfen)"),
                404 => new(null, false, $"in dieser Unity-Version nicht vorhanden (HTTP 404, Code {code})"),
                400 or 422 => new(null, false, $"Anfrage von dieser Unity-Version nicht angenommen (HTTP {(int)response.StatusCode}, Code {code}; Feld unbekannt?)"),
                _ => throw new IOException($"Unity: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code}"),
            };
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("entries", out var entries) && entries.ValueKind == JsonValueKind.Array)
            {
                var list = new List<JsonElement>();
                foreach (var e in entries.EnumerateArray())
                    if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.Object)
                        list.Add(c);
                var body = JsonSerializer.SerializeToElement(list);
                // Gekürzt: Verweis auf eine weitere Seite oder (falls „links“ fehlt) eine volle Seite.
                return new(body, HasNext(doc.RootElement) || list.Count >= StorageApiPolicy.UnityMaxRecords, null);
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException($"Unity: {Short(request)}: Antwort ist keine Unity-Liste (antwortet nicht wie Unity)");
    }

    /// <summary>Abmelden (gibt die Sitzung frei); Fehler dabei sind kein Fehler des Laufs und sperren nichts.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (!_accepted || _loggedOut || _csrf is null) return;
        _loggedOut = true;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.UnityLogout)) { Content = new UnityLogoutContent() };
            request.Headers.Add(SafeHttp.UnityCsrfHeader, _csrf);
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Bewusst alles: Das Abmelden läuft im finally und darf den eigentlichen Fehler nicht verdecken; der Versuch steht
            // im Audit-Log.
        }
    }

    /// <summary>Kurzname der Anfrage für Meldungen: Typ ohne /api/types/ und ohne Parameter.</summary>
    internal static string Short(string request) => request.Split('?', 2)[0]["/api/types/".Length..].Split('/')[0];

    /// <summary>
    /// Cookies aus Set-Cookie übernehmen: nur gültige Namen und Werte (RFC 6265), höchstens <see cref="MaxCookies"/> und
    /// <see cref="MaxCookieLength"/> Zeichen zusammen. Ungültige Cookies (z. B. eines Load-Balancers) bleiben unbeachtet; bei der
    /// Anmeldung muss mindestens ein gültiges kommen.
    /// </summary>
    private bool TakeCookies(HttpResponseMessage response, bool login)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return !login;
        var taken = new Dictionary<string, string>(_cookies, StringComparer.Ordinal);
        foreach (var line in values)
        {
            var pair = line.Split(';', 2)[0].Split('=', 2);
            if (pair.Length != 2) continue;
            var (name, value) = (pair[0].Trim(), pair[1].Trim());
            if (CookieName().IsMatch(name) && CookieValue().IsMatch(value)) taken[name] = value;
        }
        var header = string.Join("; ", taken.Select(c => c.Key + "=" + c.Value));
        if (taken.Count == 0 || taken.Count > MaxCookies || header.Length > MaxCookieLength) return false;
        if (taken.Count == _cookies.Count && taken.All(c => _cookies.TryGetValue(c.Key, out var v) && v == c.Value)) return true;
        _cookies.Clear();
        foreach (var c in taken) _cookies[c.Key] = c.Value;
        _http.SetStorageHeader("Cookie", header);
        return true;
    }

    /// <summary>Die „content“-Objekte einer Unity-Liste ({"entries":[{"content":{…}}]}); null, wenn es keine solche Liste ist.</summary>
    private static List<Dictionary<string, JsonElement>>? Entries(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("entries", out var entries)
                || entries.ValueKind != JsonValueKind.Array) return null;
            var list = new List<Dictionary<string, JsonElement>>();
            foreach (var e in entries.EnumerateArray())
                if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.Object)
                    list.Add(c.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone(), StringComparer.Ordinal));
            return list;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? Str(Dictionary<string, JsonElement> e, string key) =>
        e.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String && v.GetString() is { Length: > 0 } s ? s : null;

    private static bool HasNext(JsonElement root) =>
        root.TryGetProperty("links", out var links) && links.ValueKind == JsonValueKind.Array
        && links.EnumerateArray().Any(l => l.ValueKind == JsonValueKind.Object && l.TryGetProperty("rel", out var rel)
                                           && rel.ValueKind == JsonValueKind.String && rel.GetString() == "next");

    // RFC 6265: Name ein Token, Wert aus cookie-octets (ohne Leerzeichen, Anführungszeichen, Komma, Semikolon, Backslash, Steuerzeichen).
    [GeneratedRegex(@"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CookieName();

    // Auch in Anführungszeichen (RFC 6265 erlaubt sie um den Wert); sie gehen unverändert zurück.
    [GeneratedRegex(@"^(?:[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]{1,4096}|""[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]{0,4094}"")\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex CookieValue();

    // CSRF-Token: Base64 (auch die URL-sichere Form). \z statt $: $ ließe einen Zeilenumbruch am Ende durch.
    [GeneratedRegex(@"^[A-Za-z0-9+/=_\-]{1,4096}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SessionValue();

    public void Dispose() => _http.Dispose();
}
