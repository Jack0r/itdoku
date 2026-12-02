using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ItDoku.Core;
using ItDoku.Core.Scope;

namespace ItDoku.Transports.Http;

/// <summary>
/// HTTP-Zugriff für Collectors, eine Instanz je Ziel und Zugangsprofil. Erzwingt:
/// - nur GET/HEAD (Ausnahmen über <see cref="HttpWritePolicy"/>), keine Methoden-Override-Header,
/// - Zielbereich-Prüfung beim Verbindungsaufbau (ConnectCallback, gegen die tatsächlich verbundene IP),
/// - nur HTTP/1.1 (der QUIC-Weg von HTTP/3 ginge am ConnectCallback vorbei),
/// - keinen Proxy (ein Firmen-Proxy wie Zscaler würde Verkehr aus dem Netz leiten),
/// - keine Weiterleitungen, kein Nachladen von Zertifikaten oder Sperrlisten aus dem Internet,
/// - Zugangsdaten nur über HTTPS; 401 sperrt das Profil (außer beim Abmelden und bei Geräte-Konten, siehe <see cref="SendAsync"/>),
/// - Audit-Eintrag je Anfrage (ohne Query-Werte, die Tokens enthalten können).
/// Das HttpClient-Objekt wird bewusst nicht herausgegeben.
/// </summary>
public sealed class SafeHttp : IDisposable
{
    private static readonly HashSet<string> AllowedSessionHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "X-Auth-Token", "Accept", "Accept-Language", "OData-Version", "vmware-api-session-id",
        "x-api-version", // Veeam: Pflichtangabe der API-Revision
        "X-EMC-REST-CLIENT", // Dell Unity: kennzeichnet einen API-Client (sonst Umleitung auf die Anmeldeseite)
    };

    internal const int MaxResponseBytes = 32 * 1024 * 1024;

    private readonly HttpClient _client;
    private readonly HttpWritePolicy _policy;
    private readonly CredentialProfile? _credential;
    private readonly string _target;
    private readonly bool _deviceAccounts;
    private readonly TlsCertificateStore _certificates;

    /// <param name="basicAuth">Benutzer und Kennwort (Basic) oder ein Proxmox-API-Token (<see cref="CredentialKind.ApiToken"/>).</param>
    /// <param name="deviceAccounts">
    /// Das Ziel hat eigene Konten (BMC): Ein 401 sperrt das Profil dann nicht für den Lauf, sondern gilt nur
    /// für dieses Ziel (<see cref="AuthErrors.RejectedHere"/>). Nur für Collectors, die keine Domänenkonten annehmen.
    /// </param>
    public SafeHttp(TransportSettings settings, HttpWritePolicy? writePolicy = null, CredentialProfile? basicAuth = null, string target = "",
        bool deviceAccounts = false)
    {
        AuthErrors.EnsureUsable(basicAuth);
        // API-Schlüssel gehen nur über SafeFirewallApi, SafeUniFiApi bzw. SafeOmadaApi (Freigabeliste je Hersteller), nie als Basic-Anmeldung.
        if (basicAuth?.Kind == CredentialKind.ApiKey)
            throw new ArgumentException("API-Schlüssel nur über SafeFirewallApi, SafeUniFiApi bzw. SafeOmadaApi", nameof(basicAuth));
        if (basicAuth is not null && !settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _policy = writePolicy ?? HttpWritePolicy.ReadOnly;
        _deviceAccounts = deviceAccounts;
        _credential = basicAuth;
        _target = target;
        _certificates = settings.TlsCertificates;
        var guard = new ReadOnlyGuardHandler(_policy, settings.Audit, settings.TlsCertificates.Enforced) { InnerHandler = CreateSocketsHandler(settings) };
        _client = new HttpClient(guard, disposeHandler: true)
        {
            Timeout = settings.Timeout,
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            // Schutz vor übergroßen Antworten eines fremden Dienstes (Speicher); echte API-Antworten sind weit kleiner.
            MaxResponseContentBufferSize = MaxResponseBytes,
        };
        _client.DefaultRequestHeaders.UserAgent.ParseAdd("ItDoku/0.1");
        if (basicAuth is { Kind: CredentialKind.ApiToken })
        {
            // Proxmox: „Authorization: PVEAPIToken=benutzer@realm!name=UUID“. Die Form ist kein gültiges
            // Authentifizierungsschema (kein Leerzeichen nach dem Schema), daher ohne Validierung gesetzt;
            // deshalb hier noch einmal geprüft, damit nichts anderes als Token-ID und UUID im Header landet.
            if (ProxmoxTokens.IdProblem(basicAuth.UserName) is { } problem) throw new ArgumentException(problem, nameof(basicAuth));
            var secret = basicAuth.RevealSecret();
            if (!ProxmoxTokens.IsValidSecret(secret)) throw new ArgumentException(ProxmoxTokens.SecretProblem, nameof(basicAuth));
            _client.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", $"PVEAPIToken={basicAuth.UserName}={secret}");
        }
        else if (basicAuth is not null)
        {
            var raw = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{basicAuth.UserName}:{basicAuth.RevealSecret()}"));
            _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", raw);
        }
    }

    internal static SocketsHttpHandler CreateSocketsHandler(TransportSettings settings) => new()
    {
        UseProxy = false,
        Proxy = null,
        AllowAutoRedirect = false,
        UseCookies = false,
        Credentials = null, // keine automatische Windows-Anmeldung (NTLM/Kerberos) an Geräte
        ConnectTimeout = settings.Timeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectCallback = async (context, ct) =>
        {
            var socket = await ScopedResolver.ConnectTcpAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, settings.Scope, ct).ConfigureAwait(false);
            // Nachweis im Audit: tatsächlich verbundene Adresse, nicht nur der Name.
            settings.Audit.Record(context.DnsEndPoint.Host, "TCP", $"Verbindung {socket.RemoteEndPoint}", "ok");
            return new TargetStream(socket, context.DnsEndPoint.Host, context.DnsEndPoint.Port);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            // Kein Abruf von Zwischenzertifikaten (AIA), Sperrlisten oder OCSP: das wären Verbindungen
            // an Adressen, die das Zertifikat des Geräts vorgibt, also am Zielbereich vorbei.
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
            },
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            // BMCs, Switches und Storage haben fast immer selbstsignierte Zertifikate: Geprüft wird nach dem ersten
            // Kontakt (Fingerabdruck je Kunde), ein abweichendes Zertifikat bricht den Handshake ab.
            RemoteCertificateValidationCallback = TlsCertificateStore.Callback(settings),
        },
    };

    /// <summary>Sitzungs-Token nach dem Login setzen (z. B. X-Auth-Token bei Redfish). Nur bekannte Header.</summary>
    public void SetSessionHeader(string name, string value)
    {
        if (!AllowedSessionHeaders.Contains(name))
            throw new ReadOnlyViolationException($"Header '{name}' ist nicht freigegeben");
        _client.DefaultRequestHeaders.Remove(name);
        _client.DefaultRequestHeaders.TryAddWithoutValidation(name, value);
    }

    public void SetBearer(string token) =>
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    /// <summary>PAN-OS-Schlüssel als Header (nie in der Adresse); Add prüft den Wert (keine Zeilenumbrüche).</summary>
    internal void SetPanKey(string key)
    {
        _client.DefaultRequestHeaders.Remove(PanKeyHeader);
        _client.DefaultRequestHeaders.Add(PanKeyHeader, key);
    }

    internal const string PanKeyHeader = "X-PAN-KEY";

    /// <summary>UniFi-Integration-API: Schlüssel im Header (Name nach verbreiteten Clients, nicht aus einer Herstellerquelle bestätigt).</summary>
    internal const string UniFiKeyHeader = "X-API-KEY";

    private static readonly HashSet<string> WlanHeaders = new(StringComparer.OrdinalIgnoreCase) { UniFiKeyHeader, "Cookie", "X-CSRF-Token" };

    /// <summary>
    /// Header der WLAN-Controller (Schlüssel, Sitzungs-Cookie, CSRF-Token), nur über <see cref="SafeUniFiApi"/>. Add prüft den
    /// Wert (keine Zeilenumbrüche); alle drei gelten im Wächter als Zugangsdaten (nur HTTPS, nie bei der Gerätesuche).
    /// </summary>
    internal void SetWlanHeader(string name, string value)
    {
        if (!WlanHeaders.Contains(name)) throw new ReadOnlyViolationException($"Header '{name}' ist nicht freigegeben");
        _client.DefaultRequestHeaders.Remove(name);
        _client.DefaultRequestHeaders.Add(name, value);
    }

    /// <summary>Sitzungs-Token von Dell PowerStore (für Abmelden und andere Anfragen außer GET).</summary>
    internal const string PowerStoreTokenHeader = "DELL-EMC-TOKEN";

    internal const string UnityCsrfHeader = "EMC-CSRF-TOKEN";

    /// <summary>Sitzungsschlüssel von HPE WSAPI (wirkt wie ein Kennwort, solange die Sitzung lebt).</summary>
    internal const string HpeSessionHeader = "X-HP3PAR-WSAPI-SessionKey";

    /// <summary>Sitzungs-Header je Speicher-API (das CSRF-Token von Unity geht nur mit dem Abmelden hinaus, nicht als Standard).</summary>
    private static readonly Dictionary<StorageApiKind, HashSet<string>> StorageHeaders = new()
    {
        [StorageApiKind.PowerStore] = new(StringComparer.OrdinalIgnoreCase) { "Cookie", PowerStoreTokenHeader },
        [StorageApiKind.Unity] = new(StringComparer.OrdinalIgnoreCase) { "Cookie" },
        [StorageApiKind.HpeWsapi] = new(StringComparer.OrdinalIgnoreCase) { HpeSessionHeader },
    };

    /// <summary>
    /// Sitzungs-Header einer Speicher-API (Cookie, Token), nur an einer Verbindung mit Speicher-Freigabeliste. Add prüft den Wert
    /// (keine Zeilenumbrüche); beide gelten im Wächter als Zugangsdaten (nur HTTPS, nie bei der Gerätesuche).
    /// </summary>
    internal void SetStorageHeader(string name, string value)
    {
        // Nur PowerStore, Unity und HPE WSAPI haben eine Sitzung; ONTAP schickt Basic bei jeder Anfrage und braucht keine Sitzungs-Header.
        if (_policy.Storage is not { } kind || !StorageHeaders.TryGetValue(kind, out var allowed))
            throw new ReadOnlyViolationException("Sitzungs-Header nur an einer Speicher-API mit Sitzung");
        if (!allowed.Contains(name)) throw new ReadOnlyViolationException($"Header '{name}' ist nicht freigegeben");
        _client.DefaultRequestHeaders.Remove(name);
        _client.DefaultRequestHeaders.Add(name, value);
    }

    /// <summary>Header eines WLAN-Controllers wieder entfernen (z. B. ein CSRF-Token einer abgelaufenen Sitzung).</summary>
    internal void RemoveWlanHeader(string name)
    {
        if (!WlanHeaders.Contains(name)) throw new ReadOnlyViolationException($"Header '{name}' ist nicht freigegeben");
        _client.DefaultRequestHeaders.Remove(name);
    }

    /// <summary>
    /// Omada Open API: „Authorization: Bearer &lt;API-Schlüssel&gt;“ bzw. „AccessToken=&lt;Token&gt;“, nur über <see cref="SafeOmadaApi"/>
    /// und nur an einer Verbindung mit Omada-Freigabeliste. Die Form „AccessToken=…“ ist kein gültiges Schema für .NET, daher
    /// ohne dessen Prüfung, aber nur mit druckbaren ASCII-Zeichen (keine Zeilenumbrüche, kein zweiter Header).
    /// </summary>
    internal void SetWlanAuthorization(string value)
    {
        if (_policy.Wlan != WlanApiKind.Omada) throw new ReadOnlyViolationException("Authorization-Header nur an der Omada-API");
        if (!WlanApiPolicy.IsOmadaAuthorization(value)) throw new ReadOnlyViolationException("Authorization-Header mit unzulässigen Zeichen");
        _client.DefaultRequestHeaders.Remove("Authorization");
        _client.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", value);
    }

    /// <summary>
    /// Sendet eine Anfrage. 401 sperrt das Profil und führt zu <see cref="AuthenticationFailedException"/>; bei Geräte-Konten
    /// (<c>deviceAccounts</c>) sperrt es nicht, sondern gilt nur für dieses Ziel (<see cref="AuthErrors.RejectedHere"/>).
    /// Beim Login-POST: 403 heißt „Konto ohne Rechte“ (der Runner entscheidet über die Sperre), 400 sperrt nur
    /// mit OAuth-Fehlercode für falsche Zugangsdaten; ein 400 eines fremden Dienstes ist kein Anmeldefehler.
    /// </summary>
    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct, CredentialProfile? loginCredential = null,
        bool credentialVerified = false)
    {
        var credential = loginCredential ?? _credential;
        AuthErrors.EnsureUsable(credential);
        var isLogin = request.RequestUri is not null && _policy.IsLoginPost(request.Method, request.RequestUri);
        var isLogout = request.RequestUri is not null && _policy.IsLogoutPost(request.Method, request.RequestUri);
        var target = request.RequestUri?.Host ?? _target;
        HttpResponseMessage response;
        try
        {
            response = await _client.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException ex) when (request.RequestUri is { } uri && _certificates.Changed(ex, uri) is { } changed)
        {
            throw changed;
        }
        catch (HttpRequestException ex) when (FirstScopeViolation(ex) is { } scope)
        {
            // HttpClient packt den Verstoß aus dem Verbindungsaufbau ein; der Runner soll ihn als solchen erkennen.
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(scope).Throw();
            throw;
        }
        // Abmelden mit abgelaufenem Token: kein Anmeldefehler, das Profil bleibt nutzbar.
        var rejected = !isLogout && response.StatusCode == HttpStatusCode.Unauthorized
                       || isLogin && response.StatusCode == HttpStatusCode.BadRequest && await IsOAuthCredentialError(response, ct).ConfigureAwait(false);
        if (rejected)
        {
            response.Dispose();
            if (_deviceAccounts && !isLogin) throw AuthErrors.RejectedHere(target, "HTTP");
            // Ein in diesem Lauf schon bestätigtes Kennwort kann nicht falsch sein: Das Konto hat hier keine Rechte.
            // Ob trotzdem gesperrt wird, entscheidet der Runner (wie bei „Zugriff verweigert“ unter Windows).
            throw isLogin && credentialVerified ? AuthErrors.Denied(target, "HTTP") : AuthErrors.Fail(credential, target, "HTTP");
        }
        if (isLogin && response.StatusCode == HttpStatusCode.Forbidden)
        {
            response.Dispose();
            throw AuthErrors.Denied(target, "HTTP");
        }
        return response;
    }

    internal static ScopeViolationException? FirstScopeViolation(Exception ex)
    {
        for (Exception? e = ex; e is not null; e = e.InnerException)
            if (e is ScopeViolationException scope) return scope;
        return null;
    }

    /// <summary>RFC 6749: falsche Zugangsdaten melden „invalid_grant“ bzw. „invalid_client“ im JSON-Rumpf.</summary>
    private static async Task<bool> IsOAuthCredentialError(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
            return doc.RootElement.ValueKind == JsonValueKind.Object
                   && doc.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String
                   && error.GetString() is "invalid_grant" or "invalid_client" or "unauthorized_client";
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>Höchstens so viel Antworttext liest die Erkennung (<see cref="ProbeAsync"/>).</summary>
    internal const int MaxProbeBodyBytes = 64 * 1024;

    /// <summary>
    /// Erkennung ohne Anmeldung: GET und nur Statuscode, Server-Kennung und bei Erfolg den Antworttext (gekürzt auf
    /// <see cref="MaxProbeBodyBytes"/>) zurück, auch bei 401 ohne Profilsperre.
    /// Nur an einer Instanz ohne Zugangsdaten, damit hierüber nie ein Kennwort oder Token geht.
    /// </summary>
    public async Task<(int Status, string? Server, string? Body)> ProbeAsync(Uri uri, CancellationToken ct)
    {
        // Auch keine Sitzungs-Header (SetBearer, SetSessionHeader), nicht nur kein Profil.
        if (_credential is not null || ReadOnlyGuardHandler.CredentialHeaders.Any(h => _client.DefaultRequestHeaders.NonValidated.Contains(h)))
            throw new InvalidOperationException("Erkennung nur ohne Zugangsdaten");
        // Das Zeitlimit des Clients endet mit den Headern (ResponseHeadersRead): Für das Lesen des Rumpfs gilt es hier eigens,
        // sonst hielte ein Gerät, das den Rumpf nie schickt, die Suche an.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(_client.Timeout);
        try
        {
            return await ProbeCoreAsync(uri, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (limit.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            throw new TimeoutException($"Keine vollständige Antwort von {uri.Host} in {_client.Timeout.TotalSeconds:0} s");
        }
    }

    private async Task<(int Status, string? Server, string? Body)> ProbeCoreAsync(Uri uri, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        HttpResponseMessage response;
        try
        {
            response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException ex) when (_certificates.Changed(ex, uri) is { } changed)
        {
            throw changed;
        }
        catch (HttpRequestException ex) when (FirstScopeViolation(ex) is { } scope)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(scope).Throw();
            throw;
        }
        using (response)
        {
            var server = response.Headers.TryGetValues("Server", out var v) ? string.Join(" ", v) : null;
            string? body = null;
            if (response.IsSuccessStatusCode)
            {
                await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                var buffer = new byte[MaxProbeBodyBytes];
                var read = 0;
                int n;
                while (read < buffer.Length && (n = await stream.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false)) > 0) read += n;
                body = System.Text.Encoding.UTF8.GetString(buffer, 0, read);
            }
            return ((int)response.StatusCode, server, body);
        }
    }

    /// <summary>HTTP-Status einer gescheiterten Anfrage (z. B. 403), damit Collectors ohne Netzwerktypen eigene Texte geben können.</summary>
    public static int? StatusOf(Exception ex) => ex is HttpRequestException { StatusCode: { } code } ? (int)code : null;

    public Task<HttpResponseMessage> GetAsync(Uri uri, CancellationToken ct) =>
        SendAsync(new HttpRequestMessage(HttpMethod.Get, uri), ct);

    /// <summary>GET und JSON lesen.</summary>
    public async Task<JsonDocument> GetJsonAsync(Uri uri, CancellationToken ct) =>
        await GetJsonOrNullAsync(uri, ct, notFoundAsNull: false).ConfigureAwait(false) ?? throw new InvalidOperationException("unerreichbar");

    /// <summary>GET und JSON lesen; null, wenn es die Ressource nicht gibt (404). So brauchen Collectors keine Netzwerktypen.</summary>
    public Task<JsonDocument?> GetJsonOrNullAsync(Uri uri, CancellationToken ct) => GetJsonOrNullAsync(uri, ct, notFoundAsNull: true);

    private async Task<JsonDocument?> GetJsonOrNullAsync(Uri uri, CancellationToken ct, bool notFoundAsNull)
    {
        using var response = await GetAsync(uri, ct).ConfigureAwait(false);
        if (notFoundAsNull && response.StatusCode == HttpStatusCode.NotFound) return null;
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
    }

    /// <summary>
    /// OAuth2-Anmeldung mit Kennwort (RFC 6749, „password grant“, z. B. Veeam). Das Kennwort verlässt die
    /// Transport-Schicht nur im Rumpf dieser Anfrage, und die geht nur über HTTPS an einen freigegebenen Anmelde-Endpunkt.
    /// Ablehnung sperrt das Profil (<see cref="AuthenticationFailedException"/>); andere Fehler als <see cref="IOException"/>.
    /// </summary>
    /// <param name="credentialVerified">Profil hat sich in diesem Lauf schon angemeldet: Ablehnung sperrt dann nicht selbst.</param>
    public async Task<JsonDocument> PasswordGrantAsync(Uri tokenUri, CredentialProfile credential, CancellationToken ct, bool credentialVerified = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, tokenUri)
        {
            Content = new FormUrlEncodedContent(
            [
                new("grant_type", "password"),
                new("username", credential.UserName ?? ""),
                new("password", credential.RevealSecret()),
            ]),
        };
        using var response = await SendAsync(request, ct, credential, credentialVerified).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw new IOException($"Anmeldung an {tokenUri.AbsolutePath}: HTTP {(int)response.StatusCode}");
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
    }

    /// <summary>POST ohne Inhalt, z. B. Abmelden (nur an freigegebene Endpunkte). Liefert den Statuscode.</summary>
    public async Task<int> PostAsync(Uri uri, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, uri);
        using var response = await SendAsync(request, ct).ConfigureAwait(false);
        return (int)response.StatusCode;
    }

    public void Dispose() => _client.Dispose();
}

/// <param name="certificatesChecked">
/// false nur mit den Einstellungen der Gerätesuche (Zertifikat ungeprüft): Dann geht nichts hinaus, was Zugangsdaten tragen
/// kann (Anmelde-Header, Cookies, ein Rumpf). Technisch erzwungen, nicht nur dadurch, dass die Suche keine Profile kennt.
/// </param>
internal sealed class ReadOnlyGuardHandler(HttpWritePolicy policy, IAuditSink audit, bool certificatesChecked = true) : DelegatingHandler
{
    private static readonly string[] OverrideHeaders = ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"];
    internal static readonly string[] CredentialHeaders =
        ["Authorization", "X-Auth-Token", "vmware-api-session-id", SafeHttp.PanKeyHeader, SafeHttp.UniFiKeyHeader, "Cookie", "X-CSRF-Token",
         SafeHttp.PowerStoreTokenHeader, SafeHttp.UnityCsrfHeader, SafeHttp.HpeSessionHeader];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("Anfrage ohne Ziel");
        // Bei HPE WSAPI steht beim Abmelden der Sitzungsschlüssel im Pfad: im Audit nur ersetzt.
        var operation = $"{request.Method} {StorageApiPolicy.AuditPath(policy.Storage, uri)}";

        string? reason = null;
        if (!policy.IsAllowed(request.Method, uri, out var policyReason))
            reason = policyReason;
        else if (OverrideHeaders.Any(h => request.Headers.Contains(h)))
            reason = "Methoden-Override-Header sind nicht erlaubt";
        // Grob nach Teilstring. Ausnahme Speicher-APIs: Dort geht nur eine wörtliche Liste durch (geprüft weiter unten, ohne
        // einen Parameter _method), und ONTAP-Felder wie „authentication_methods“ enthalten das Wort.
        else if (policy.Storage is null && uri.Query.Contains("_method", StringComparison.OrdinalIgnoreCase))
            reason = "Methoden-Override über '_method' ist nicht erlaubt";
        // NonValidated: Ein Header, den .NET nicht als Schema erkennt (Proxmox-Token), wäre über Authorization unsichtbar.
        // Sitzungs-Header (Redfish, vSphere) tragen nach dem Login dieselbe Berechtigung wie das Kennwort.
        else if (CredentialHeaders.Any(h => request.Headers.NonValidated.Contains(h)) && uri.Scheme != Uri.UriSchemeHttps)
            reason = "Zugangsdaten werden nur über HTTPS gesendet";
        // Einen Rumpf gibt es nur bei Anmelde-POSTs (Benutzername und Kennwort): nie unverschlüsselt.
        else if (request.Content is not null && uri.Scheme != Uri.UriSchemeHttps)
            reason = "Anfragen mit Inhalt (Zugangsdaten) werden nur über HTTPS gesendet";
        else if (!certificatesChecked && (request.Content is not null || CredentialHeaders.Any(h => request.Headers.NonValidated.Contains(h))))
            reason = "Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)";
        // Firewall-APIs: Pfad, Parameter und Inhalt gegen die Freigabeliste (die Methode allein sagt dort nichts).
        else if (policy.Firewall is { } firewall)
            reason = await FirewallApiPolicy.CheckAsync(firewall, request, ct).ConfigureAwait(false);
        // WLAN-Controller ebenso: Pfad, Parameter und beim Anmelden der Inhalt gegen die Freigabeliste.
        else if (policy.Wlan is { } wlan)
            reason = await WlanApiPolicy.CheckAsync(wlan, request, ct).ConfigureAwait(false);
        // Speicher-APIs: Pfad und Parameter wörtlich gegen die Freigabeliste.
        else if (policy.Storage is { } storage)
            reason = StorageApiPolicy.Check(storage, request);
        if (reason is not null)
        {
            audit.Record(uri.Host, "HTTP", operation, "blockiert", reason);
            throw new ReadOnlyViolationException(reason);
        }

        // Nur HTTP/1.1: HTTP/3 (QUIC) würde den geprüften Verbindungsaufbau umgehen.
        request.Version = HttpVersion.Version11;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        try
        {
            var response = await base.SendAsync(request, ct).ConfigureAwait(false);
            audit.Record(uri.Host, "HTTP", operation, ((int)response.StatusCode).ToString());
            if (request.Method == HttpMethod.Post && response.IsSuccessStatusCode)
                policy.TrackCreated(uri, response);
            if (request.Method == HttpMethod.Delete)
                policy.ForgetResource(uri);
            return response;
        }
        catch (Exception ex)
        {
            audit.Record(uri.Host, "HTTP", operation, "Fehler", ex.Innermost().GetType().Name);
            throw;
        }
    }
}
