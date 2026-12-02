using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>Speicher-APIs, die ITDoku lesen darf.</summary>
public enum StorageApiKind { Ontap, PowerStore, Unity, HpeWsapi, Santricity, Synology }

/// <summary>
/// Freigabelisten der Speicher-APIs. Erlaubt ist nur, was hier wörtlich steht (Pfad samt Parametern, nur GET; bei Sitzungs-APIs
/// dazu die Anmeldung als einziges GET mit Kennwort und das Abmelden als einziges POST: bei PowerStore ohne Inhalt, bei Unity nur
/// mit <see cref="UnityLogoutContent"/>; bei HPE WSAPI das Anmelden per POST mit <see cref="HpeLoginContent"/> und das Abmelden per
/// DELETE auf die eigene Sitzung; bei SANtricity die Erkennung nur ohne Kennwort; bei Synology DSM das Anmelden per POST mit
/// <see cref="SynologyLoginContent"/> und die Aufrufe mit API, Methode und festen Parametern, die Version innerhalb der Spanne). Der Wächter in <see cref="SafeHttp"/> prüft jede Anfrage dagegen, auch wenn sie nicht über
/// <see cref="SafeOntapApi"/>, <see cref="SafePowerStoreApi"/>, <see cref="SafeUnityApi"/>, <see cref="SafeHpeApi"/> oder
/// <see cref="SafeSantricityApi"/> bzw. <see cref="SafeSynologyApi"/> gebaut wurde.
/// </summary>
public static partial class StorageApiPolicy
{
    // ---------- NetApp ONTAP (REST ab 9.8; auch Lenovo ThinkSystem DM/DG und Fujitsu ETERNUS AX/HX) ----------

    /// <summary>
    /// Höchstzahl je Liste. Mehr liefert ONTAP nur über „_links.next“ mit einer Fortsetzung, die das Gerät bildet; der folgen
    /// wir nicht (sie stünde nicht auf der Liste), die Liste gilt dann als gekürzt.
    /// </summary>
    public const int OntapMaxRecords = 5000;

    /// <summary>Wie lange ONTAP eine Liste höchstens sammelt (Standard 15 s, danach käme nur ein Teil mit „next“).</summary>
    public const int OntapReturnTimeout = 60;

    private const string Paging = "&max_records=5000&return_timeout=60";

    public const string OntapCluster = "/api/cluster?fields=name,uuid,version.full,location,contact,timezone.name,dns_domains,name_servers,ntp_servers,management_interfaces.ip.address";

    public const string OntapNodes = "/api/cluster/nodes?fields=name,uuid,serial_number,model,system_id,version.full,state,location,uptime,ha.enabled,ha.partners.name,"
        + "management_interfaces.ip.address,service_processor.ipv4_interface.address,service_processor.state,vendor_serial_number" + Paging;

    public const string OntapAggregates = "/api/storage/aggregates?fields=name,uuid,node.name,state,space.block_storage.size,space.block_storage.used,"
        + "space.block_storage.available,block_storage.primary.raid_type,block_storage.primary.disk_count,block_storage.primary.disk_class" + Paging;

    public const string OntapVolumes = "/api/storage/volumes?fields=name,uuid,svm.name,state,type,style,is_svm_root,space.size,space.used,space.available,"
        + "aggregates.name,snapshot_policy.name,nas.path,nas.security_style,guarantee.type,efficiency.compression,efficiency.dedupe" + Paging;

    public const string OntapLuns = "/api/storage/luns?fields=name,svm.name,os_type,serial_number,space.size,space.used,status.state,status.mapped,"
        + "lun_maps.igroup.name,lun_maps.logical_unit_number" + Paging;

    public const string OntapIgroups = "/api/protocols/san/igroups?fields=name,svm.name,os_type,protocol,initiators.name" + Paging;

    public const string OntapSvms = "/api/svm/svms?fields=name,uuid,state,subtype,cifs.enabled,cifs.name,cifs.ad_domain.fqdn,nfs.enabled,iscsi.enabled,"
        + "fcp.enabled,nvme.enabled" + Paging;

    public const string OntapCifsShares = "/api/protocols/cifs/shares?fields=name,svm.name,path,volume.name,comment,acls.user_or_group,acls.permission,"
        + "acls.type,encryption,access_based_enumeration" + Paging;

    public const string OntapExportPolicies = "/api/protocols/nfs/export-policies?fields=name,svm.name,rules.clients.match,rules.ro_rule,rules.rw_rule,"
        + "rules.superuser,rules.protocols,rules.anonymous_user" + Paging;

    public const string OntapInterfaces = "/api/network/ip/interfaces?fields=name,svm.name,scope,ip.address,ip.netmask,location.home_node.name,"
        + "location.home_port.name,location.node.name,location.port.name,state,enabled,services" + Paging;

    public const string OntapPorts = "/api/network/ethernet/ports?fields=name,node.name,type,speed,state,mtu,enabled,broadcast_domain.name,vlan.tag,"
        + "vlan.base_port.name,lag.member_ports.name" + Paging;

    public const string OntapSnapMirror = "/api/snapmirror/relationships?fields=source.path,destination.path,state,healthy,unhealthy_reason,lag_time,"
        + "policy.name,policy.type" + Paging;

    public const string OntapSnapshotPolicies = "/api/storage/snapshot-policies?fields=name,svm.name,enabled,comment,copies.count,copies.schedule.name,"
        + "copies.prefix" + Paging;

    public const string OntapDisks = "/api/storage/disks?fields=name,model,serial_number,vendor,type,class,container_type,state,usable_size,bay,shelf.uid,"
        + "home_node.name,aggregates.name,firmware_version" + Paging;

    public const string OntapShelves = "/api/storage/shelves?fields=name,uid,model,serial_number,state,module_type,disk_count" + Paging;

    public const string OntapLicenses = "/api/cluster/licensing/licenses?fields=name,scope,state,licenses.owner,licenses.active,licenses.expiry_time,"
        + "licenses.compliance.state" + Paging;

    /// <summary>Konten: Name, Rolle, gesperrt, Anmeldewege. Die API liefert keine Kennwörter; der Leser übernimmt trotzdem nur diese Felder.</summary>
    public const string OntapAccounts = "/api/security/accounts?fields=name,owner.name,role.name,locked,applications.application,"
        + "applications.authentication_methods,applications.second_authentication_method" + Paging;

    /// <summary>Die letzten 50 Ereignisse der Stufen Notfall, Alarm und Fehler.</summary>
    public const string OntapEvents = "/api/support/ems/events?fields=time,node.name,message.severity,message.name,log_message"
        + "&message.severity=emergency%7Calert%7Cerror&order_by=time%20desc&max_records=50&return_timeout=60";

    /// <summary>
    /// Die einzigen Anfragen an ONTAP, wörtlich samt Parametern (nur GET). Bewusst nicht: /api/private/cli (reicht CLI-Befehle
    /// durch), Schlüsselverwaltung (/api/security/key-managers), SNMP-Benutzer, AutoSupport (Proxy-Adresse mit Kennwort),
    /// Abfragen ohne „fields“ bzw. mit „fields=*“ und jede Fortsetzung über „_links.next“.
    /// </summary>
    public static FrozenSet<string> OntapRequests { get; } = new[]
    {
        OntapCluster, OntapNodes, OntapAggregates, OntapVolumes, OntapLuns, OntapIgroups, OntapSvms, OntapCifsShares, OntapExportPolicies,
        OntapInterfaces, OntapPorts, OntapSnapMirror, OntapSnapshotPolicies, OntapDisks, OntapShelves, OntapLicenses, OntapAccounts, OntapEvents,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// Methode passt grundsätzlich zur API (Feinprüfung in <see cref="Check"/>): ONTAP und SANtricity nur GET (Basic je Anfrage); APIs mit
    /// Sitzung zusätzlich POST, aber nur für das wörtlich festgelegte Abmelden (HPE WSAPI und Synology DSM: Anmelden); HPE WSAPI dazu
    /// DELETE, nur für die eigene Sitzung.
    /// </summary>
    internal static bool MethodAllowed(StorageApiKind kind, HttpMethod method) =>
        method == HttpMethod.Get
        || (kind is (StorageApiKind.PowerStore or StorageApiKind.Unity or StorageApiKind.HpeWsapi or StorageApiKind.Synology) && method == HttpMethod.Post)
        || (kind == StorageApiKind.HpeWsapi && method == HttpMethod.Delete);

    /// <summary>Grund für die Ablehnung einer Anfrage oder null, wenn sie auf der Freigabeliste steht.</summary>
    internal static string? Check(StorageApiKind kind, HttpRequestMessage request) => kind switch
    {
        StorageApiKind.Ontap => CheckLiteral("ONTAP", OntapRequests, request),
        StorageApiKind.PowerStore => CheckSession("PowerStore", PowerStoreRequests, PowerStoreLogin, PowerStoreLogout, c => c is null, request),
        // Unity: Abmelden nur mit dem festen Inhalt, erkannt an der Klasse (ein gleichlautender Text anderer Herkunft genügt nicht).
        StorageApiKind.Unity => CheckSession("Unity", UnityRequests, UnityLogin, UnityLogout, c => c is UnityLogoutContent, request),
        StorageApiKind.HpeWsapi => CheckHpe(request),
        StorageApiKind.Santricity => CheckSantricity(request),
        StorageApiKind.Synology => CheckSynology(request),
        _ => "unbekannte Speicher-API",
    };

    /// <summary>
    /// APIs mit Sitzung: GET nur von der Liste oder auf die Anmeldung; das Kennwort (Authorization) geht nur mit der Anmeldung
    /// hinaus, danach trägt das Sitzungs-Cookie. POST nur auf das Abmelden, ohne Kennwort und nur mit dem Inhalt, den
    /// <paramref name="logoutContent"/> zulässt (PowerStore: keiner, Unity: <see cref="UnityLogoutContent"/>).
    /// </summary>
    private static string? CheckSession(string name, FrozenSet<string> requests, string login, string logout, Func<HttpContent?, bool> logoutContent,
        HttpRequestMessage request)
    {
        var uri = request.RequestUri!;
        if (uri.Fragment.Length > 0) return $"{name}: Adresse mit Fragment";
        var withPassword = request.Headers.NonValidated.Contains("Authorization");
        if (request.Method == HttpMethod.Post)
        {
            if (uri.PathAndQuery != logout) return $"{name}: POST {uri.AbsolutePath} ist nicht erlaubt (nur Abmelden)";
            if (!logoutContent(request.Content)) return $"{name}: Abmelden mit unzulässigem Inhalt";
            return withPassword ? $"{name}: Abmelden ohne Kennwort" : null;
        }
        if (request.Method != HttpMethod.Get) return $"{name}: {request.Method} {uri.AbsolutePath} ist nicht erlaubt";
        if (request.Content is not null) return $"{name}: GET ohne Inhalt";
        if (uri.PathAndQuery == login) return null;
        if (withPassword) return $"{name}: Kennwort nur mit der Anmeldung";
        return requests.Contains(uri.PathAndQuery) ? null : $"{name}: GET {uri.AbsolutePath} steht so nicht auf der Freigabeliste";
    }

    private static string? CheckLiteral(string name, FrozenSet<string> requests, HttpRequestMessage request)
    {
        var uri = request.RequestUri!;
        if (request.Method != HttpMethod.Get) return $"{name}: {request.Method} {uri.AbsolutePath} ist nicht erlaubt (nur GET)";
        if (request.Content is not null) return $"{name}: GET ohne Inhalt";
        // Roh und wörtlich (keine zweite Lesart nach dem Dekodieren); der Grund nennt nur den Pfad, keine Werte aus der Adresse.
        return requests.Contains(uri.PathAndQuery) && uri.Fragment.Length == 0
            ? null
            : $"{name}: GET {uri.AbsolutePath} steht so nicht auf der Freigabeliste";
    }

    /// <summary>
    /// Fehlercode aus einer ONTAP-Fehlerantwort ({"error":{"code":"…"}}), nur Ziffern; null ohne solche Antwort. Die Referenz
    /// nennt den Code als Zahl, echte Antworten (NetApp-KB) tragen ihn als Text: beides gilt.
    /// </summary>
    internal static string? OntapErrorCode(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.Object
                && error.TryGetProperty("code", out var code)
                && (code.ValueKind == JsonValueKind.String ? code.GetString() : code.ValueKind == JsonValueKind.Number ? code.GetRawText() : null) is { } value
                && ErrorCode().IsMatch(value))
                return value;
        }
        catch (JsonException)
        {
        }
        return null;
    }

    [GeneratedRegex(@"^\d{1,10}$", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorCode();
}

/// <summary>Antwort auf eine Anfrage an eine Speicher-API.</summary>
/// <param name="Body">JSON-Objekt der Antwort; null, wenn der Abschnitt nicht lesbar war (dann steht der Grund in <paramref name="Problem"/>).</param>
/// <param name="Truncated">Die Antwort verweist auf weitere Einträge („_links.next“), denen ITDoku nicht folgt.</param>
/// <param name="Problem">Fester Text, warum der Abschnitt fehlt (nie Text des Geräts).</param>
public sealed record StorageApiReply(JsonElement? Body, bool Truncated, string? Problem);

/// <summary>
/// Der einzige Weg zu NetApp ONTAP (REST an Port 443): nur GET auf die Anfragen der Freigabeliste
/// (<see cref="StorageApiPolicy.OntapRequests"/>), Benutzer und Kennwort per Basic bei jeder Anfrage (keine Sitzung). Ohne
/// Erkennung vor dem Kennwort: Es geht nur an eingetragene Systeme, mit dem beim ersten Kontakt gespeicherten Zertifikat (danach
/// bricht ein anderes Zertifikat vor dem Senden ab; beim ersten Kontakt ist es ungeprüft). Eine Ablehnung sperrt das Profil für
/// den Lauf wie bei der SSH-CLI: Speicher-Konten sind oft AD-Konten, und Basic sendet das Kennwort mit jeder Anfrage. Ein 401 nach
/// einer angenommenen Anfrage beendet das Lesen sofort, damit ein inzwischen gesperrtes Konto keine weiteren Fehlversuche sammelt.
/// </summary>
public sealed class SafeOntapApi : IDisposable
{
    /// <summary>Mindestens so lange wartet ITDoku auf eine Antwort: ONTAP sammelt Listen bis zu <see cref="StorageApiPolicy.OntapReturnTimeout"/> Sekunden.</summary>
    internal static readonly TimeSpan MinTimeout = TimeSpan.FromSeconds(StorageApiPolicy.OntapReturnTimeout + 30);

    private readonly SafeHttp _http;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private bool _accepted;
    private bool _stopped;

    public SafeOntapApi(TransportSettings settings, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException("ONTAP braucht Benutzer und Kennwort", nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        if (settings.Timeout < MinTimeout) settings = settings.WithTimeout(MinTimeout);
        // Keine Gerätekonten im Sinne der BMCs: Konten gehen oft über den Tunnel ans AD. Eine Ablehnung sperrt das Profil für den
        // Lauf, und der Runner versucht an diesem System kein weiteres (StopAfterRejection).
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Ontap), basicAuth: credential, target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Ob ONTAP das Konto angenommen hat (Daten oder eine ONTAP-Fehlerantwort auf eine angemeldete Anfrage).</summary>
    public bool Accepted => _accepted;

    /// <summary>Ob das Lesen nach einem 401 auf eine spätere Anfrage abgebrochen ist (dann geht keine Anfrage mehr hinaus).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// GET einer Anfrage der Freigabeliste. Fehlende Rechte (403, Code 6), unbekannte Felder (400) und fehlende Endpunkte (404)
    /// kosten nur den Abschnitt, wenn ONTAP mit einer eigenen Fehlerantwort antwortet. Antwortet etwas anderes (anderer
    /// Webserver), bricht das ab.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.OntapRequests.Contains(request)) throw new ArgumentException("Anfrage steht nicht auf der Freigabeliste", nameof(request));
        if (_stopped) throw new IOException("ONTAP: Lesen abgebrochen (das System hat das Konto nach einer angenommenen Anfrage abgelehnt)");
        // Hat ein anderes System dasselbe Profil inzwischen abgelehnt (paralleler Lauf), ist das hier keine Ablehnung: Teilergebnis
        // statt „Anmeldung abgelehnt“, und keine weitere Anfrage mit dem gesperrten Profil.
        if (_accepted && _credential.IsDisabled)
        {
            _stopped = true;
            throw new IOException("ONTAP: Profil inzwischen an einem anderen System abgelehnt und gesperrt; weitere Anfragen nicht gesendet");
        }
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Vor der ersten angenommenen Anfrage heißt 401 „Kennwort falsch oder kein Zugang über http“: weiterwerfen (Profil gesperrt).
        // Danach ist es kein falsches Kennwort; weitere Anfragen würden aber das Kennwort erneut senden: abbrechen (das Profil
        // bleibt gesperrt, das Konto ist vermutlich inzwischen gesperrt oder geändert).
        catch (AuthenticationFailedException) when (_accepted)
        {
            _stopped = true;
            throw new IOException("ONTAP: HTTP 401 nach angenommener Anfrage (Konto inzwischen gesperrt oder geändert?); weitere Anfragen nicht gesendet");
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Nur eine Fehlerantwort von ONTAP zeigt, dass das System das Konto geprüft hat; HTML eines anderen Dienstes nicht.
            // In Meldungen nur der Zahlencode, nie der Text des Geräts (er kann Teile der Anfrage zurückspiegeln).
            if (StorageApiPolicy.OntapErrorCode(text) is not { } code)
                throw new IOException($"ONTAP: {Short(request)}: HTTP {(int)response.StatusCode} ohne ONTAP-Fehlerantwort (antwortet nicht wie ONTAP)");
            var denied = response.StatusCode == HttpStatusCode.Forbidden || (response.StatusCode == HttpStatusCode.BadRequest && code == "6");
            // Vor der Annahme belegt nur „keine Rechte“, dass ONTAP das Konto geprüft und angenommen hat; ein 404 oder 400 auf die
            // erste Anfrage (die Clusterdaten gibt es in jeder Version) passt nicht zu ONTAP, ein 5xx sagt über das Konto nichts.
            if (!_accepted && !denied)
                throw new IOException($"ONTAP: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code} auf die erste Anfrage");
            var reply = response.StatusCode switch
            {
                HttpStatusCode.Forbidden => new StorageApiReply(null, false, $"keine Leserechte (HTTP 403, Code {code}; Rolle des Kontos prüfen)"),
                HttpStatusCode.NotFound => new(null, false, $"in dieser ONTAP-Version nicht vorhanden (HTTP 404, Code {code})"),
                HttpStatusCode.BadRequest when code == "6" => new(null, false, "keine Leserechte (Code 6; Rolle des Kontos prüfen)"),
                HttpStatusCode.BadRequest => new(null, false, $"Anfrage von dieser ONTAP-Version nicht angenommen (HTTP 400, Code {code}; Feld unbekannt?)"),
                _ => throw new IOException($"ONTAP: {Short(request)}: HTTP {(int)response.StatusCode}, Code {code}"),
            };
            _accepted = true;
            return reply;
        }
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind == JsonValueKind.Object)
            {
                _accepted = true;
                var body = doc.RootElement.Clone();
                return new(body, HasNext(body), null);
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException($"ONTAP: {Short(request)}: Antwort ist kein JSON-Objekt (antwortet nicht wie ONTAP)");
    }

    private static bool HasNext(JsonElement body) =>
        body.TryGetProperty("_links", out var links) && links.ValueKind == JsonValueKind.Object
        && links.TryGetProperty("next", out var next) && next.ValueKind == JsonValueKind.Object;

    /// <summary>Kurzname der Anfrage für Meldungen: Pfad ohne /api/ und ohne Parameter.</summary>
    internal static string Short(string request) => request.Split('?', 2)[0]["/api/".Length..];

    public void Dispose() => _http.Dispose();
}

/// <summary>
/// Regeln für Benutzer und Kennwort an Speicher-APIs (Basic): nur druckbare ASCII-Zeichen (wie die Systeme Umlaute im Basic-Kopf
/// vergleichen, ist nicht belegt), Benutzer ohne „:“ (trennt Benutzer und Kennwort) und ohne Leerzeichen am Rand. Sonst wäre jede
/// Anmeldung ein sicherer Fehlversuch, der bei einem AD-Konto auf die Sperre zählt. Ohne Kennwort (Befehlszeile vor der Abfrage)
/// nur der Benutzer.
/// </summary>
public static class StorageApiCredentials
{
    public static string? Problem(CredentialProfile profile)
    {
        if (profile.Kind != CredentialKind.UserPassword) return "Speicher-APIs brauchen Benutzer und Kennwort.";
        var user = profile.UserName;
        if (string.IsNullOrWhiteSpace(user)) return "Benutzer für das Speichersystem fehlt.";
        if (user.Contains(':', StringComparison.Ordinal)) return "Benutzer für das Speichersystem darf keinen Doppelpunkt enthalten.";
        if (user.Trim() != user) return "Benutzer für das Speichersystem darf nicht mit einem Leerzeichen beginnen oder enden.";
        if (!PrintableAscii(user)) return "Benutzer für das Speichersystem nur aus ASCII-Zeichen (Buchstaben ohne Umlaute, Ziffern, Satzzeichen).";
        if (profile.Secret is null) return null;
        var secret = profile.RevealSecret();
        return secret.Length == 0 ? "Kennwort fehlt."
            : secret.Length > SafeFirewallApi.MaxSecretLength ? $"Kennwort länger als {SafeFirewallApi.MaxSecretLength} Zeichen."
            : !PrintableAscii(secret) ? "Kennwort für das Speichersystem nur aus ASCII-Zeichen (Buchstaben ohne Umlaute, Ziffern, Satzzeichen)."
            : null;
    }

    /// <summary>Basic-Kopf „Benutzer:Kennwort“ (nach <see cref="Problem"/> nur ASCII).</summary>
    internal static System.Net.Http.Headers.AuthenticationHeaderValue Basic(CredentialProfile profile) =>
        new("Basic", Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes($"{profile.UserName}:{profile.RevealSecret()}")));

    private static bool PrintableAscii(string text) => text.All(c => c is >= ' ' and <= '~');
}
