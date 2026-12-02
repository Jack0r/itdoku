using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class StorageApiPolicy
{
    // ---------- Dell PowerStore (REST ab PowerStoreOS 2.0) ----------
    // Felder nach dem OpenAPI-Spec 4.1 von Dell, nur solche, die es ab 2.0 gibt (ein unbekanntes Feld in „select“ beantwortet
    // PowerStore mit 400); „logical_used“ (belegter Platz eines Volumes) erst ab 3.0, dafür eine eigene Anfrage.

    /// <summary>Höchstzahl je Liste (PowerStore kappt größere Werte); mehr meldet PowerStore mit 206, ITDoku liest nicht nach.</summary>
    public const int PowerStoreMaxRecords = 2000;

    private const string PsPage = "&limit=2000";

    /// <summary>Anmeldung: das einzige GET mit Kennwort (Basic); die Antwort setzt das Sitzungs-Cookie und das Token.</summary>
    public const string PowerStoreLogin = "/api/rest/login_session";

    /// <summary>Abmelden: das einzige POST, ohne Inhalt und ohne Kennwort (Cookie und Token der Sitzung).</summary>
    public const string PowerStoreLogout = "/api/rest/logout";

    public const string PowerStoreSoftware = "/api/rest/software_installed?select=id,release_version,build_version,is_cluster,appliance(name)" + PsPage;

    public const string PowerStoreCluster = "/api/rest/cluster?select=id,name,global_id,management_address,state,compatibility_level,appliance_count,"
        + "system_time,is_encryption_enabled" + PsPage;

    public const string PowerStoreAppliances = "/api/rest/appliance?select=id,name,model,service_tag,express_service_code,drive_failure_tolerance_level"
        + PsPage;

    /// <summary>Hardware (Knoten, Gehäuse, Laufwerke, Netzteile, Lüfter …); aus „extra_details“ übernimmt der Leser nur benannte Felder.</summary>
    public const string PowerStoreHardware = "/api/rest/hardware?select=id,name,type,lifecycle_state,serial_number,part_number,slot,parent_id,"
        + "extra_details,appliance(name)" + PsPage;

    /// <summary>Volumes ohne Belegung (PowerStoreOS 2.x).</summary>
    public const string PowerStoreVolumes = "/api/rest/volume?select=id,name,type,size,wwn,state,is_replication_destination,appliance(name),"
        + "protection_policy(name)&type=eq.Primary" + PsPage;

    /// <summary>Volumes mit Belegung (ab PowerStoreOS 3.0).</summary>
    public const string PowerStoreVolumesUsed = "/api/rest/volume?select=id,name,type,size,logical_used,wwn,state,is_replication_destination,"
        + "appliance(name),protection_policy(name)&type=eq.Primary" + PsPage;

    /// <summary>Hosts mit Initiatoren (nur deren Namen übernimmt der Leser; CHAP-Kennwörter liefert PowerStore beim Lesen nicht).</summary>
    public const string PowerStoreHosts = "/api/rest/host?select=id,name,os_type,host_initiators,host_group(name)" + PsPage;

    public const string PowerStoreMappings = "/api/rest/host_volume_mapping?select=id,logical_unit_number,host(name),host_group(name),volume(name)"
        + PsPage;

    public const string PowerStoreNasServers = "/api/rest/nas_server?select=id,name,operational_status" + PsPage;

    public const string PowerStoreFileSystems = "/api/rest/file_system?select=id,name,size_total,size_used,access_policy,nas_server(name),"
        + "protection_policy(name)&filesystem_type=eq.Primary" + PsPage;

    public const string PowerStoreSmbShares = "/api/rest/smb_share?select=id,name,path,description,is_ABE_enabled,is_encryption_enabled,"
        + "file_system(name)" + PsPage;

    public const string PowerStoreNfsExports = "/api/rest/nfs_export?select=id,name,path,default_access,min_security,read_write_hosts,"
        + "read_only_hosts,read_write_root_hosts,read_only_root_hosts,no_access_hosts,file_system(name)" + PsPage;

    public const string PowerStoreAddresses = "/api/rest/ip_pool_address?select=id,name,address,purposes,network(name,vlan_id,prefix_length,gateway),"
        + "appliance(name)" + PsPage;

    public const string PowerStoreEthPorts = "/api/rest/eth_port?select=id,name,current_speed,is_link_up,current_mtu,appliance(name)" + PsPage;

    public const string PowerStoreFcPorts = "/api/rest/fc_port?select=id,name,wwn,current_speed,is_link_up,appliance(name)" + PsPage;

    public const string PowerStoreReplication = "/api/rest/replication_session?select=id,state,role,resource_type,last_sync_timestamp,"
        + "remote_system(name)" + PsPage;

    public const string PowerStorePolicies = "/api/rest/policy?select=id,name,description,snapshot_rules(name,interval,time_of_day,"
        + "desired_retention),replication_rules(name)&type=eq.Protection" + PsPage;

    /// <summary>Konten: Name, Rolle, gesperrt, eingebaut, Standardkennwort (ohne Paging, laut Spec).</summary>
    public const string PowerStoreUsers = "/api/rest/local_user?select=id,name,role_id,is_locked,is_built_in,is_default_password";

    public const string PowerStoreRoles = "/api/rest/role?select=id,name";

    /// <summary>Aktive Alarme der Stufen Major und Critical (der Leser filtert zusätzlich, falls ein Gerät den Filter übergeht).</summary>
    public const string PowerStoreAlerts = "/api/rest/alert?select=id,severity,state,description_l10n,resource_type,resource_name,"
        + "generated_timestamp,is_acknowledged&state=eq.ACTIVE&severity=in.(Major,Critical)" + PsPage;

    public const string PowerStoreNtp = "/api/rest/ntp?select=id,addresses" + PsPage;

    public const string PowerStoreDns = "/api/rest/dns?select=id,addresses" + PsPage;

    /// <summary>
    /// Die einzigen Leseanfragen an PowerStore, wörtlich samt Parametern. Bewusst nicht: jede Anfrage ohne „select“ bzw. mit
    /// „select=*“ (dann käme z. B. die SNMP-Community aus snmp_server), Downloads (Kerberos-Keytab, passwd/group der NAS-Server,
    /// LDAP-Konfiguration, Schlüsselarchiv), Metriken (nur per POST), Audit-Ereignisse und jede Fortsetzung über offset/Range.
    /// </summary>
    public static FrozenSet<string> PowerStoreRequests { get; } = new[]
    {
        PowerStoreSoftware, PowerStoreCluster, PowerStoreAppliances, PowerStoreHardware, PowerStoreVolumes, PowerStoreVolumesUsed, PowerStoreHosts,
        PowerStoreMappings, PowerStoreNasServers, PowerStoreFileSystems, PowerStoreSmbShares, PowerStoreNfsExports, PowerStoreAddresses,
        PowerStoreEthPorts, PowerStoreFcPorts, PowerStoreReplication, PowerStorePolicies, PowerStoreUsers, PowerStoreRoles, PowerStoreAlerts,
        PowerStoreNtp, PowerStoreDns,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Fehlercode aus einer PowerStore-Fehlerantwort ({"messages":[{"code":"0xE…"}]}), nur Hex-Form; null ohne solche Antwort.</summary>
    internal static string? PowerStoreErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("messages", out var messages) && messages.ValueKind == JsonValueKind.Array)
                foreach (var m in messages.EnumerateArray())
                    if (m.ValueKind == JsonValueKind.Object && m.TryGetProperty("code", out var code) && code.ValueKind == JsonValueKind.String
                        && code.GetString() is { } value && PowerStoreCode().IsMatch(value))
                        return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }

    [GeneratedRegex(@"^0x[0-9A-Fa-f]{1,16}$", RegexOptions.CultureInvariant)]
    private static partial Regex PowerStoreCode();
}

/// <summary>
/// Dell PowerStore über die REST-API, nur lesend: Anmelden mit Basic genau einmal (GET login_session), danach nur das
/// Sitzungs-Cookie; Abmelden am Ende per POST. Nur Anfragen der Freigabeliste (<see cref="StorageApiPolicy.PowerStoreRequests"/>).
/// Ohne Erkennung vor dem Kennwort: Es geht nur an eingetragene Systeme, mit dem beim ersten Kontakt gespeicherten Zertifikat.
/// Lehnt PowerStore die Anmeldung mit 401 ab, ist das Profil für den Lauf gesperrt; ein 403 mit PowerStore-Fehlercode heißt
/// „Zugriff verweigert“ (der Runner entscheidet über die Sperre). Ein 401 mitten im Lesen (Sitzung abgelaufen oder beendet) beendet
/// das Lesen ohne neue Anmeldung.
/// </summary>
public sealed partial class SafePowerStoreApi : IDisposable
{
    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private readonly string _host;
    private bool _accepted;
    private bool _stopped;
    private bool _loggedOut;

    public SafePowerStoreApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("PowerStore braucht Benutzer und Kennwort", nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _host = host;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Bewusst ohne basicAuth: Das Kennwort setzt nur LoginAsync auf die eine Anmelde-Anfrage (der Wächter prüft das auch).
        // Mit basicAuth würde SafeHttp jedes 401 als Anmeldefehler werten und das Profil sperren, auch beim Lesen und Abmelden.
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.PowerStore), target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Ob PowerStore die Anmeldung angenommen hat (Sitzung mit Cookie und Token).</summary>
    public bool Accepted => _accepted;

    /// <summary>Ob das Lesen nach einem 401 abgebrochen ist (dann geht keine Leseanfrage mehr hinaus).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// Anmelden: GET login_session mit Basic. 401 sperrt das Profil (bei einem AD-Konto zählt jeder weitere Versuch auf die
    /// Sperre); 403 mit PowerStore-Fehlercode ist „Zugriff verweigert“; jede andere Antwort ohne Sitzung ist kein PowerStore.
    /// </summary>
    public async Task LoginAsync(CancellationToken ct)
    {
        if (_accepted) return;
        AuthErrors.EnsureUsable(_credential);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, StorageApiPolicy.PowerStoreLogin));
        request.Headers.Authorization = StorageApiCredentials.Basic(_credential);
        using var response = await _http.SendAsync(request, ct, loginCredential: _credential).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // 403 nur mit PowerStore-Fehlerantwort als Ablehnung des Kontos werten; ein anderer Dienst an der Adresse sperrt nichts.
        if (response.StatusCode == HttpStatusCode.Forbidden && StorageApiPolicy.PowerStoreErrorCode(text) is not null)
            throw AuthErrors.Denied(_host, "HTTP");
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException($"PowerStore: Anmeldung: HTTP {(int)response.StatusCode} (antwortet nicht wie PowerStore)");
        var token = response.Headers.TryGetValues(SafeHttp.PowerStoreTokenHeader, out var tokens) ? tokens.FirstOrDefault()?.Trim() : null;
        var cookie = SessionCookie(response);
        if (token is null || !SessionValue().IsMatch(token) || cookie is null || !IsLoginSession(text))
            throw new IOException("PowerStore: Anmeldung ohne Sitzung (antwortet nicht wie PowerStore)");
        _http.SetStorageHeader("Cookie", "auth_cookie=" + cookie);
        _http.SetStorageHeader(SafeHttp.PowerStoreTokenHeader, token);
        _accepted = true;
    }

    /// <summary>
    /// GET einer Anfrage der Freigabeliste. Fehlende Rechte (403), unbekannte Felder (400) und fehlende Endpunkte (404) kosten nur
    /// den Abschnitt, wenn PowerStore mit einer eigenen Fehlerantwort antwortet; 206 heißt „mehr Einträge, nicht nachgelesen“.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.PowerStoreRequests.Contains(request)) throw new ArgumentException("Anfrage steht nicht auf der Freigabeliste", nameof(request));
        if (!_accepted) throw new InvalidOperationException("Erst LoginAsync");
        if (_stopped) throw new IOException("PowerStore: Lesen abgebrochen (Sitzung abgelaufen oder beendet)");
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Mit Sitzung heißt 401 „Sitzung abgelaufen oder beendet“, nicht „Kennwort falsch“ (das ging nur mit der Anmeldung hinaus):
        // keine neue Anmeldung, nicht weiterlesen.
        catch (AuthenticationFailedException)
        {
            _stopped = true;
            throw new IOException("PowerStore: HTTP 401 nach der Anmeldung (Sitzung abgelaufen oder beendet); weitere Anfragen nicht gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // In Meldungen nur der Code, nie der Text des Geräts.
            if (StorageApiPolicy.PowerStoreErrorCode(text) is not { } code)
                throw new IOException($"PowerStore: {Short(request)}: HTTP {(int)response.StatusCode} ohne PowerStore-Fehlerantwort");
            return response.StatusCode switch
            {
                HttpStatusCode.Forbidden => new StorageApiReply(null, false, $"keine Leserechte (HTTP 403, Code {code}; Rolle des Kontos prüfen)"),
                HttpStatusCode.NotFound => new(null, false, $"in dieser PowerStore-Version nicht vorhanden (HTTP 404, Code {code})"),
                HttpStatusCode.BadRequest => new(null, false, $"Anfrage von dieser PowerStore-Version nicht angenommen (HTTP 400, Code {code}; Feld unbekannt?)"),
                _ => throw new IOException($"PowerStore: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code}"),
            };
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
                return new(doc.RootElement.Clone(), response.StatusCode == HttpStatusCode.PartialContent, null);
        }
        catch (JsonException)
        {
        }
        throw new IOException($"PowerStore: {Short(request)}: Antwort ist keine JSON-Liste (antwortet nicht wie PowerStore)");
    }

    /// <summary>Abmelden (gibt die Sitzung frei); Fehler dabei sind kein Fehler des Laufs und sperren nichts.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (!_accepted || _loggedOut) return;
        _loggedOut = true;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, StorageApiPolicy.PowerStoreLogout));
            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Bewusst alles: Das Abmelden läuft im finally und darf den eigentlichen Fehler nicht verdecken; der Versuch steht
            // im Audit-Log.
        }
    }

    /// <summary>Kurzname der Anfrage für Meldungen: Pfad ohne /api/rest/ und ohne Parameter.</summary>
    internal static string Short(string request) => request.Split('?', 2)[0]["/api/rest/".Length..];

    /// <summary>Nur das Cookie „auth_cookie“, nur mit unbedenklichen Zeichen.</summary>
    private static string? SessionCookie(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return null;
        foreach (var line in values)
        {
            var pair = line.Split(';', 2)[0].Split('=', 2);
            if (pair.Length == 2 && pair[0].Trim() == "auth_cookie" && SessionValue().IsMatch(pair[1].Trim())) return pair[1].Trim();
        }
        return null;
    }

    /// <summary>Antwort der Anmeldung: Liste mit einem Objekt mit Sitzungs-ID (zeigt, dass hier PowerStore antwortet).</summary>
    private static bool IsLoginSession(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            return doc.RootElement.ValueKind == JsonValueKind.Array
                   && doc.RootElement.EnumerateArray().Any(e => e.ValueKind == JsonValueKind.Object
                                                                && e.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // \z statt $: $ ließe einen Zeilenumbruch am Ende durch.
    [GeneratedRegex(@"^[A-Za-z0-9._~+/=\-]{1,4096}\z", RegexOptions.CultureInvariant)]
    private static partial Regex SessionValue();

    public void Dispose() => _http.Dispose();
}
