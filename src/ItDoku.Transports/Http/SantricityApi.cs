using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class StorageApiPolicy
{
    // ---------- NetApp E-Series / EF-Series and Lenovo ThinkSystem DE (SANtricity OS 11.x, embedded Web Services) ----------
    // Paths according to the SANtricity Python SDK, NetApp's Ansible collection and community templates; embedded, the system
    // always has ID 1. No field selection and no paging: lists come complete, the reader takes only named fields.

    /// <summary>Detection without logon: embedded Web Services report "runningAsProxy": false.</summary>
    public const string SantricityAbout = "/devmgr/utils/about";

    private const string SantricityBase = "/devmgr/v2/storage-systems/1";

    /// <summary>First request with password: list with exactly the own system (ID 1).</summary>
    public const string SantricitySystems = "/devmgr/v2/storage-systems";

    public const string SantricityControllers = SantricityBase + "/controllers";
    public const string SantricityDrives = SantricityBase + "/drives";
    public const string SantricityPools = SantricityBase + "/storage-pools";
    public const string SantricityVolumes = SantricityBase + "/volumes";

    /// <summary>Thin volumes (possibly not present on EF300/EF600: 404 costs only the section).</summary>
    public const string SantricityThinVolumes = SantricityBase + "/thin-volumes";

    /// <summary>Hosts; the response contains the encrypted CHAP secrets of the initiators, the reader never takes
    /// them.</summary>
    public const string SantricityHosts = SantricityBase + "/hosts";

    public const string SantricityHostGroups = SantricityBase + "/host-groups";

    /// <summary>Names of the host types (index to name).</summary>
    public const string SantricityHostTypes = SantricityBase + "/host-types";

    public const string SantricityMappings = SantricityBase + "/volume-mappings";

    /// <summary>Enclosures, power supplies, fans, batteries, temperature sensors with status (possibly 403 with the monitor
    /// role).</summary>
    public const string SantricityHardware = SantricityBase + "/hardware-inventory";

    /// <summary>Failures reported by the system (empty: none).</summary>
    public const string SantricityFailures = SantricityBase + "/failures";

    /// <summary>Management ports with addresses, DNS and NTP.</summary>
    public const string SantricityManagement = SantricityBase + "/configuration/ethernet-interfaces";

    /// <summary>Versions of the firmware modules (the bundle version is the SANtricity OS version).</summary>
    public const string SantricityFirmware = "/devmgr/v2/firmware/embedded-firmware/1/versions";

    public const string SantricityAsyncMirrors = SantricityBase + "/async-mirrors";

    /// <summary>Synchronous mirrors (RVM); if the path is missing in a version, only the section is lost.</summary>
    public const string SantricitySyncMirrors = SantricityBase + "/remote-mirror-pairs";

    public const string SantricitySnapshotGroups = SantricityBase + "/snapshot-groups";

    /// <summary>
    /// The only read requests to SANtricity, literal (only GET, without parameters). Deliberately not: /graph (whole object
    /// model including SNMP community and CHAP data), security-key/export (exports the drive key), /iscsi/target-settings and
    /// /ldap (secrets), support-data, files, device-asup, symbol/* (controller RPC), forward/* (proxy), /events (long polling),
    /// firmware/drives (triggers a check), remote-mirror-pairs/test-* (triggers a test), /devmgr/utils/login (password in the
    /// address), /storage-systems/1/about (serial number without logon; not needed) and the events (mel-events: the start would
    /// come from a response of the device, without it the excerpt is undetermined).
    /// </summary>
    public static FrozenSet<string> SantricityRequests { get; } = new[]
    {
        SantricitySystems, SantricityControllers, SantricityDrives, SantricityPools, SantricityVolumes, SantricityThinVolumes, SantricityHosts,
        SantricityHostGroups, SantricityHostTypes, SantricityMappings, SantricityHardware, SantricityFailures, SantricityManagement,
        SantricityFirmware, SantricityAsyncMirrors, SantricitySyncMirrors, SantricitySnapshotGroups,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>
    /// SANtricity: only GET without content; detection only without Authorization (the password never goes to detection),
    /// everything else only from the list.
    /// </summary>
    private static string? CheckSantricity(HttpRequestMessage request)
    {
        const string name = "SANtricity";
        var uri = request.RequestUri!;
        if (uri.Fragment.Length > 0) return Tr($"{name}: address with fragment");
        if (request.Method != HttpMethod.Get) return Tr($"{name}: {request.Method} {uri.AbsolutePath} is not allowed (GET only)");
        if (request.Content is not null) return Tr($"{name}: GET without content");
        if (uri.PathAndQuery == SantricityAbout)
            return request.Headers.NonValidated.Contains("Authorization") ? Tr($"{name}: identification only without a password") : null;
        return SantricityRequests.Contains(uri.PathAndQuery) ? null : Tr($"{name}: GET {uri.AbsolutePath} is not on the allow list in "
                                                                         + $"this form");
    }

    /// <summary>
    /// "retcode" of a SANtricity error response ({"errorMessage":…,"retcode":"…","codeType":…}), only short identifiers of
    /// letters, digits, "_", "." and "-"; null without such a response. ITDoku never takes the texts (errorMessage,
    /// localizedMessage).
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
/// NetApp E-Series/EF-Series and Lenovo ThinkSystem DE via the embedded SANtricity Web Services (HTTPS, port 8443), read-only.
/// Sequence: <see cref="StorageApiPolicy.SantricityAbout"/> over a separate connection without credentials (does SANtricity
/// answer here, and embedded, not the proxy?), then Basic on every GET from the allow list (<see
/// cref="StorageApiPolicy.SantricityRequests"/>); no session, nothing to log out. SANtricity locks out after several failed
/// attempts for 10 minutes (depending on the setting, the address of the computer): a 401 disables the profile for this run, a
/// 401 after an accepted request ends reading immediately. SANtricity promises error responses with JSON only for 422: 403 and
/// 404 after acceptance therefore cost only the section, even without an own error response.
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
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("SANtricity requires user and password"), nameof(credential));
        if (StorageApiCredentials.Problem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // Two connections with the same settings (thus the same certificate store): detection entirely without credentials,
        // reading with Basic. Without "Accept: application/json" SANtricity answers with 406.
        _probe = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Santricity), target: host);
        _probe.SetSessionHeader("Accept", "application/json");
        _http = new SafeHttp(settings, HttpWritePolicy.ForStorage(StorageApiKind.Santricity), basicAuth: credential, target: host);
        _http.SetSessionHeader("Accept", "application/json");
    }

    /// <summary>Whether SANtricity accepted the account (data or 403 on an authenticated request).</summary>
    public bool Accepted => _accepted;

    /// <summary>Whether reading was aborted after a 401 on a later request (then no further request goes out).</summary>
    public bool Stopped => _stopped;

    /// <summary>Version of the Web Services from detection (not the OS version); null if it is missing or looks odd.</summary>
    public string? ServicesVersion { get; private set; }

    /// <summary>
    /// Before the password: GET /devmgr/utils/about without credentials. Only a JSON object with "runningAsProxy": false (as a
    /// boolean) counts: then the embedded Web Services of a controller answer. The proxy (true), another service or a missing
    /// field end the job without any password going out.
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
        // Without a password a 401 is no verdict on an account: with SANtricity detection answers without logon.
        catch (AuthenticationFailedException)
        {
            throw new IOException(Tr("SANtricity: identification: HTTP 401 (does not respond like SANtricity); no password sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new IOException(Tr($"SANtricity: identification: HTTP {(int)response.StatusCode} (does not respond like "
                                     + $"SANtricity); no password sent"));
        switch (RunningAsProxy(text, out var version))
        {
            case false:
                ServicesVersion = version;
                _identified = true;
                return;
            case true:
                throw new IOException(Tr("SANtricity: the Web Services Proxy responds here, not a controller; ITDoku only reads the "
                                         + "embedded Web Services (enter the address of a controller); no password sent"));
            default:
                throw new IOException(Tr("SANtricity: identification without \"runningAsProxy\" (does not respond like SANtricity); "
                                         + "no password sent"));
        }
    }

    /// <summary>
    /// GET of a request from the allow list with Basic. Response: JSON object or array. Before the first accepted request,
    /// everything except data or 403 ends the job (401 disables the profile); after that 403, 404 and 422 cost only the
    /// section.
    /// </summary>
    public async Task<StorageApiReply> GetAsync(string request, CancellationToken ct)
    {
        if (!StorageApiPolicy.SantricityRequests.Contains(request)) throw new ArgumentException(Tr("Request is not on the allow list"), nameof(request));
        if (!_identified) throw new InvalidOperationException(Tr("Call IdentifyAsync first"));
        if (_stopped) throw new IOException(Tr("SANtricity: reading canceled (the system rejected the account after an accepted "
                                               + "request)"));
        // As with ONTAP: if another system has meanwhile rejected the same profile, no further request with it.
        if (_accepted && _credential.IsDisabled)
        {
            _stopped = true;
            throw new IOException(Tr("SANtricity: profile meanwhile rejected on another system and disabled for this run; no further "
                                     + "requests sent"));
        }
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Before acceptance, 401 means "password wrong" (or SAML active, then Basic never works): rethrow, the profile is
        // disabled.
        // After that it is not a wrong password, but every further request would count toward the system's lockout: abort.
        catch (AuthenticationFailedException) when (_accepted)
        {
            _stopped = true;
            throw new IOException(Tr("SANtricity: HTTP 401 after an accepted request (account locked or changed in the meantime?); "
                                     + "no further requests sent"));
        }
        using var response = sent;
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Only the identifier (retcode), never the device's text.
            var code = StorageApiPolicy.SantricityErrorCode(text) is { } c ? $", Code {c}" : "";
            // A 403 with a SANtricity error response proves that the account was checked and accepted (only the role is not
            // sufficient); a bare 403 could come from something else (lockout, filter) and must not wave a wrong password
            // through. Anything else on the first request does not fit SANtricity (the system list exists in every version).
            if (!_accepted && (response.StatusCode != HttpStatusCode.Forbidden || code.Length == 0))
                throw new IOException(Tr($"SANtricity: {Short(request)}: HTTP {(int)response.StatusCode}{code} on the first request"));
            var reply = response.StatusCode switch
            {
                HttpStatusCode.Forbidden => new StorageApiReply(null, false, Tr($"no read permissions (HTTP 403{code}; check the account's "
                                                                         + $"role)")),
                HttpStatusCode.NotFound => new(null, false, Tr($"not available in this SANtricity version (HTTP 404{code})")),
                HttpStatusCode.UnprocessableEntity => new(null, false, Tr($"not answered by the system (HTTP 422{code})")),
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
                // No paging: what comes is the whole list.
                return new(doc.RootElement.Clone(), false, null);
            }
        }
        catch (JsonException)
        {
        }
        throw new IOException(Tr($"SANtricity: {Short(request)}: response is not JSON (does not respond like SANtricity)"));
    }

    /// <summary>Short name of the request for messages: path without /devmgr/v2/ and without storage-systems/1/.</summary>
    internal static string Short(string request) =>
        request.Replace("/devmgr/v2/storage-systems/1/", "", StringComparison.Ordinal).Replace("/devmgr/v2/", "", StringComparison.Ordinal);

    /// <summary>"runningAsProxy" from detection as a boolean; null if there is no JSON object or the field is missing or not a
    /// boolean.</summary>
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
