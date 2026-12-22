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
/// HTTP access for collectors, one instance per target and credential profile. Enforces:
/// - only GET/HEAD (exceptions via <see cref="HttpWritePolicy"/>), no method override headers,
/// - target range check when connecting (ConnectCallback, against the IP actually connected),
/// - only HTTP/1.1 (the QUIC path of HTTP/3 would bypass the ConnectCallback),
/// - no proxy (a corporate proxy such as Zscaler would route traffic out of the network),
/// - no redirects, no fetching of certificates or revocation lists from the internet,
/// - credentials only over HTTPS; 401 disables the profile (except on logout and with device accounts, see <see
/// cref="SendAsync"/>),
/// - an audit entry per request (without query values, which can contain tokens).
/// The HttpClient object is deliberately not handed out.
/// </summary>
public sealed class SafeHttp : IDisposable
{
    private static readonly HashSet<string> AllowedSessionHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "X-Auth-Token", "Accept", "Accept-Language", "OData-Version", "vmware-api-session-id",
        "x-api-version", // Veeam: mandatory API revision
        "X-EMC-REST-CLIENT", // Dell Unity: marks an API client (otherwise redirect to the logon page)
    };

    internal const int MaxResponseBytes = 32 * 1024 * 1024;

    private readonly HttpClient _client;
    private readonly HttpWritePolicy _policy;
    private readonly CredentialProfile? _credential;
    private readonly string _target;
    private readonly bool _deviceAccounts;
    private readonly TlsCertificateStore _certificates;

    /// <param name="basicAuth">User and password (Basic) or a Proxmox API token (<see cref="CredentialKind.ApiToken"/>).</param>
    /// <param name="deviceAccounts">
    /// The target has its own accounts (BMC): a 401 then does not disable the profile for this run but applies only to this
    /// target (<see cref="AuthErrors.RejectedHere"/>). Only for collectors that accept no domain accounts.
    /// </param>
    public SafeHttp(TransportSettings settings, HttpWritePolicy? writePolicy = null, CredentialProfile? basicAuth = null, string target = "",
        bool deviceAccounts = false)
    {
        AuthErrors.EnsureUsable(basicAuth);
        // API keys go only via SafeFirewallApi, SafeUniFiApi or SafeOmadaApi (allow list per vendor), never as a Basic logon.
        if (basicAuth?.Kind == CredentialKind.ApiKey)
            throw new ArgumentException(Tr("API keys only via SafeFirewallApi, SafeUniFiApi or SafeOmadaApi"), nameof(basicAuth));
        if (basicAuth is not null && !settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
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
            // Protection against oversized responses of a foreign service (memory); real API responses are far smaller.
            MaxResponseContentBufferSize = MaxResponseBytes,
        };
        _client.DefaultRequestHeaders.UserAgent.ParseAdd("ItDoku/0.1");
        if (basicAuth is { Kind: CredentialKind.ApiToken })
        {
            // Proxmox: "Authorization: PVEAPIToken=user@realm!name=UUID". The form is not a valid authentication scheme (no
            // space after the scheme), therefore set without validation; so it is checked here once more so that nothing but
            // token ID and UUID ends up in the header.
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
        Credentials = null, // no automatic Windows logon (NTLM/Kerberos) to devices
        ConnectTimeout = settings.Timeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectCallback = async (context, ct) =>
        {
            var socket = await ScopedResolver.ConnectTcpAsync(context.DnsEndPoint.Host, context.DnsEndPoint.Port, settings.Scope, ct).ConfigureAwait(false);
            // Evidence in the audit: the address actually connected, not just the name.
            settings.Audit.Record(context.DnsEndPoint.Host, "TCP", Tr($"Connection {socket.RemoteEndPoint}"), "ok");
            return new TargetStream(socket, context.DnsEndPoint.Host, context.DnsEndPoint.Port);
        },
        SslOptions = new SslClientAuthenticationOptions
        {
            // No fetching of intermediate certificates (AIA), revocation lists or OCSP: these would be connections to
            // addresses dictated by the device's certificate, i.e. bypassing the target range.
            CertificateChainPolicy = new X509ChainPolicy
            {
                DisableCertificateDownloads = true,
                RevocationMode = X509RevocationMode.NoCheck,
            },
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            // BMCs, switches and storage almost always have self-signed certificates: they are checked after first contact
            // (fingerprint per customer); a differing certificate aborts the handshake.
            RemoteCertificateValidationCallback = TlsCertificateStore.Callback(settings),
        },
    };

    /// <summary>Set the session token after login (e.g. X-Auth-Token with Redfish). Only known headers.</summary>
    public void SetSessionHeader(string name, string value)
    {
        if (!AllowedSessionHeaders.Contains(name))
            throw new ReadOnlyViolationException(Tr($"Header '{name}' is not permitted"));
        _client.DefaultRequestHeaders.Remove(name);
        _client.DefaultRequestHeaders.TryAddWithoutValidation(name, value);
    }

    public void SetBearer(string token) =>
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    /// <summary>PAN-OS key as header (never in the address); Add checks the value (no line breaks).</summary>
    internal void SetPanKey(string key)
    {
        _client.DefaultRequestHeaders.Remove(PanKeyHeader);
        _client.DefaultRequestHeaders.Add(PanKeyHeader, key);
    }

    internal const string PanKeyHeader = "X-PAN-KEY";

    /// <summary>UniFi integration API: key in the header (name according to widespread clients, not confirmed from a vendor
    /// source).</summary>
    internal const string UniFiKeyHeader = "X-API-KEY";

    private static readonly HashSet<string> WlanHeaders = new(StringComparer.OrdinalIgnoreCase) { UniFiKeyHeader, "Cookie", "X-CSRF-Token" };

    /// <summary>
    /// Headers of the WLAN controllers (key, session cookie, CSRF token), only via <see cref="SafeUniFiApi"/>. Add checks the
    /// value (no line breaks); the guard treats all three as credentials (only HTTPS, never during discovery).
    /// </summary>
    internal void SetWlanHeader(string name, string value)
    {
        if (!WlanHeaders.Contains(name)) throw new ReadOnlyViolationException(Tr($"Header '{name}' is not permitted"));
        _client.DefaultRequestHeaders.Remove(name);
        _client.DefaultRequestHeaders.Add(name, value);
    }

    /// <summary>Session token of Dell PowerStore (for logout and other requests except GET).</summary>
    internal const string PowerStoreTokenHeader = "DELL-EMC-TOKEN";

    internal const string UnityCsrfHeader = "EMC-CSRF-TOKEN";

    /// <summary>Session key of HPE WSAPI (works like a password as long as the session lives).</summary>
    internal const string HpeSessionHeader = "X-HP3PAR-WSAPI-SessionKey";

    /// <summary>Session headers per storage API (the CSRF token of Unity goes out only with the logout, not by
    /// default).</summary>
    private static readonly Dictionary<StorageApiKind, HashSet<string>> StorageHeaders = new()
    {
        [StorageApiKind.PowerStore] = new(StringComparer.OrdinalIgnoreCase) { "Cookie", PowerStoreTokenHeader },
        [StorageApiKind.Unity] = new(StringComparer.OrdinalIgnoreCase) { "Cookie" },
        [StorageApiKind.HpeWsapi] = new(StringComparer.OrdinalIgnoreCase) { HpeSessionHeader },
    };

    /// <summary>
    /// Session headers of a storage API (cookie, token), only on a connection with a storage allow list. Add checks the value
    /// (no line breaks); the guard treats both as credentials (only HTTPS, never during discovery).
    /// </summary>
    internal void SetStorageHeader(string name, string value)
    {
        // Only PowerStore, Unity and HPE WSAPI have a session; ONTAP sends Basic on every request and needs no session headers.
        if (_policy.Storage is not { } kind || !StorageHeaders.TryGetValue(kind, out var allowed))
            throw new ReadOnlyViolationException(Tr("Session headers only on a storage API with a session"));
        if (!allowed.Contains(name)) throw new ReadOnlyViolationException(Tr($"Header '{name}' is not permitted"));
        _client.DefaultRequestHeaders.Remove(name);
        _client.DefaultRequestHeaders.Add(name, value);
    }

    /// <summary>Remove headers of a WLAN controller again (e.g. a CSRF token of an expired session).</summary>
    internal void RemoveWlanHeader(string name)
    {
        if (!WlanHeaders.Contains(name)) throw new ReadOnlyViolationException(Tr($"Header '{name}' is not permitted"));
        _client.DefaultRequestHeaders.Remove(name);
    }

    /// <summary>
    /// Omada Open API: "Authorization: Bearer &lt;API key&gt;" or "AccessToken=&lt;token&gt;", only via <see
    /// cref="SafeOmadaApi"/> and only on a connection with an Omada allow list. The form "AccessToken=…" is not a valid scheme
    /// for .NET, therefore without its validation, but only with printable ASCII characters (no line breaks, no second header).
    /// </summary>
    internal void SetWlanAuthorization(string value)
    {
        if (_policy.Wlan != WlanApiKind.Omada) throw new ReadOnlyViolationException(Tr("Authorization header only on the Omada API"));
        if (!WlanApiPolicy.IsOmadaAuthorization(value)) throw new ReadOnlyViolationException(Tr("Authorization header with characters that are not permitted"));
        _client.DefaultRequestHeaders.Remove("Authorization");
        _client.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", value);
    }

    /// <summary>
    /// Sends a request. 401 disables the profile and leads to <see cref="AuthenticationFailedException"/>; with device accounts
    /// (<c>deviceAccounts</c>) it does not disable but applies only to this target (<see cref="AuthErrors.RejectedHere"/>).
    /// On the login POST: 403 means "account without permissions" (the runner decides about disabling), 400 disables only with
    /// an OAuth error code for wrong credentials; a 400 from a foreign service is not a logon error.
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
            // HttpClient wraps the violation from connection setup; the runner should recognize it as such.
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(scope).Throw();
            throw;
        }
        // Logout with an expired token: not a logon error, the profile remains usable.
        var rejected = !isLogout && response.StatusCode == HttpStatusCode.Unauthorized
                       || isLogin && response.StatusCode == HttpStatusCode.BadRequest && await IsOAuthCredentialError(response, ct).ConfigureAwait(false);
        if (rejected)
        {
            response.Dispose();
            if (_deviceAccounts && !isLogin) throw AuthErrors.RejectedHere(target, "HTTP");
            // A password already confirmed in this run cannot be wrong: the account has no permissions here.
            // Whether to disable anyway is decided by the runner (as with "access denied" on Windows).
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

    /// <summary>RFC 6749: wrong credentials report "invalid_grant" or "invalid_client" in the JSON body.</summary>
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

    /// <summary>Detection (<see cref="ProbeAsync"/>) reads at most this much response text.</summary>
    internal const int MaxProbeBodyBytes = 64 * 1024;

    /// <summary>
    /// Detection without logon: GET, returning only status code, server identification and, on success, the response text (cut
    /// to <see cref="MaxProbeBodyBytes"/>), also on 401 without disabling a profile.
    /// Only on an instance without credentials, so that no password or token ever goes through here.
    /// </summary>
    public async Task<(int Status, string? Server, string? Body)> ProbeAsync(Uri uri, CancellationToken ct)
    {
        // No session headers either (SetBearer, SetSessionHeader), not just no profile.
        if (_credential is not null || ReadOnlyGuardHandler.CredentialHeaders.Any(h => _client.DefaultRequestHeaders.NonValidated.Contains(h)))
            throw new InvalidOperationException(Tr("Identification only without credentials"));
        // The client's time limit ends with the headers (ResponseHeadersRead): for reading the body it is applied separately
        // here, otherwise a device that never sends the body would stall discovery.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(_client.Timeout);
        try
        {
            return await ProbeCoreAsync(uri, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (limit.IsCancellationRequested && !ct.IsCancellationRequested)
        {
            throw new TimeoutException(Tr($"No complete response from {uri.Host} within {_client.Timeout.TotalSeconds:0} s"));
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

    /// <summary>HTTP status of a failed request (e.g. 403), so that collectors can give their own texts without network
    /// types.</summary>
    public static int? StatusOf(Exception ex) => ex is HttpRequestException { StatusCode: { } code } ? (int)code : null;

    public Task<HttpResponseMessage> GetAsync(Uri uri, CancellationToken ct) =>
        SendAsync(new HttpRequestMessage(HttpMethod.Get, uri), ct);

    /// <summary>GET and read JSON.</summary>
    public async Task<JsonDocument> GetJsonAsync(Uri uri, CancellationToken ct) =>
        await GetJsonOrNullAsync(uri, ct, notFoundAsNull: false).ConfigureAwait(false) ?? throw new InvalidOperationException(Tr("unreachable"));

    /// <summary>GET and read JSON; null if the resource does not exist (404). This way collectors need no network
    /// types.</summary>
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
    /// OAuth2 logon with password (RFC 6749, "password grant", e.g. Veeam). The password leaves the transport layer only in the
    /// body of this request, and that goes only over HTTPS to an allowed logon endpoint.
    /// Rejection disables the profile (<see cref="AuthenticationFailedException"/>); other errors as <see cref="IOException"/>.
    /// </summary>
    /// <param name="credentialVerified">The profile has already logged on in this run: a rejection then does not disable by
    /// itself.</param>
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
            throw new IOException(Tr($"Logon at {tokenUri.AbsolutePath}: HTTP {(int)response.StatusCode}"));
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
    }

    /// <summary>POST without content, e.g. logout (only to allowed endpoints). Returns the status code.</summary>
    public async Task<int> PostAsync(Uri uri, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, uri);
        using var response = await SendAsync(request, ct).ConfigureAwait(false);
        return (int)response.StatusCode;
    }

    public void Dispose() => _client.Dispose();
}

/// <param name="certificatesChecked">
/// false only with the settings of discovery (certificate unchecked): then nothing goes out that can carry credentials (logon
/// headers, cookies, a body). Technically enforced, not only by the fact that discovery knows no profiles.
/// </param>
internal sealed class ReadOnlyGuardHandler(HttpWritePolicy policy, IAuditSink audit, bool certificatesChecked = true) : DelegatingHandler
{
    private static readonly string[] OverrideHeaders = ["X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"];
    internal static readonly string[] CredentialHeaders =
        ["Authorization", "X-Auth-Token", "vmware-api-session-id", SafeHttp.PanKeyHeader, SafeHttp.UniFiKeyHeader, "Cookie", "X-CSRF-Token",
         SafeHttp.PowerStoreTokenHeader, SafeHttp.UnityCsrfHeader, SafeHttp.HpeSessionHeader];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException(Tr("Request without a target"));
        // With HPE WSAPI the session key is in the path on logout: replaced in the audit.
        var operation = $"{request.Method} {StorageApiPolicy.AuditPath(policy.Storage, uri)}";

        string? reason = null;
        if (!policy.IsAllowed(request.Method, uri, out var policyReason))
            reason = policyReason;
        else if (OverrideHeaders.Any(h => request.Headers.Contains(h)))
            reason = Tr("Method override headers are not allowed");
        // Rough substring match. Exception storage APIs: only a literal list passes there (checked further below, without a
        // parameter _method), and ONTAP fields such as "authentication_methods" contain the word.
        else if (policy.Storage is null && uri.Query.Contains("_method", StringComparison.OrdinalIgnoreCase))
            reason = Tr("Method override via '_method' is not allowed");
        // NonValidated: a header that .NET does not recognize as a scheme (Proxmox token) would be invisible via Authorization.
        // Session headers (Redfish, vSphere) carry the same permission as the password after login.
        else if (CredentialHeaders.Any(h => request.Headers.NonValidated.Contains(h)) && uri.Scheme != Uri.UriSchemeHttps)
            reason = Tr("Credentials are only sent over HTTPS");
        // A body exists only on logon POSTs (user name and password): never unencrypted.
        else if (request.Content is not null && uri.Scheme != Uri.UriSchemeHttps)
            reason = Tr("Requests with content (credentials) are only sent over HTTPS");
        else if (!certificatesChecked && (request.Content is not null || CredentialHeaders.Any(h => request.Headers.NonValidated.Contains(h))))
            reason = Tr("Credentials only with a verified TLS certificate (not with the discovery settings)");
        // Firewall APIs: path, parameters and content against the allow list (the method alone says nothing there).
        else if (policy.Firewall is { } firewall)
            reason = await FirewallApiPolicy.CheckAsync(firewall, request, ct).ConfigureAwait(false);
        // WLAN controllers likewise: path, parameters and, on logon, the content against the allow list.
        else if (policy.Wlan is { } wlan)
            reason = await WlanApiPolicy.CheckAsync(wlan, request, ct).ConfigureAwait(false);
        // Storage APIs: path and parameters literally against the allow list.
        else if (policy.Storage is { } storage)
            reason = StorageApiPolicy.Check(storage, request);
        if (reason is not null)
        {
            audit.Record(uri.Host, "HTTP", operation, Tr("blocked"), reason);
            throw new ReadOnlyViolationException(reason);
        }

        // Only HTTP/1.1: HTTP/3 (QUIC) would bypass the checked connection setup.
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
            audit.Record(uri.Host, "HTTP", operation, Tr("Error"), ex.Innermost().GetType().Name);
            throw;
        }
    }
}
