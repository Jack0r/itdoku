using System.Collections.Frozen;
using System.Net;
using System.Text.Json;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

public static partial class WlanApiPolicy
{
    // ---------- Cisco Catalyst 9800 (RESTCONF) ----------

    // Paths and fields according to the YANG models of IOS-XE 17.15.1 (github.com/YangModels/yang, vendor/cisco/xe/17151).

    private const string CiscoData = "/restconf/data/";
    private const string CiscoAp = CiscoData + "Cisco-IOS-XE-wireless-access-point-oper:access-point-oper-data/";
    private const string CiscoWlan = CiscoData + "Cisco-IOS-XE-wireless-wlan-cfg:wlan-cfg-data/";

    /// <summary>Version and serial numbers (operational data).</summary>
    public const string CiscoHardware = CiscoData + "Cisco-IOS-XE-device-hardware-oper:device-hardware-data/device-hardware"
        + "?fields=device-inventory(hw-type;hw-description;part-number;serial-number);device-system-data(software-version)";

    /// <summary>Only the hostname leaf of the configuration, never the whole "native" tree (it contains passwords and
    /// keys).</summary>
    public const string CiscoHostname = CiscoData + "Cisco-IOS-XE-native:native/hostname";

    /// <summary>Management accounts: name and privilege only; the response could still contain password/secret (the reader
    /// never takes them over).</summary>
    public const string CiscoUsers = CiscoData + "Cisco-IOS-XE-native:native/username?fields=name;privilege";

    /// <summary>Access points connected to the controller (capwap-data).</summary>
    public const string CiscoAps = CiscoAp + "capwap-data?fields=wtp-mac;ip-addr;name;device-detail(static-info(board-data(wtp-serial-num;wtp-enet-mac);"
        + "ap-models(model));wtp-version(sw-version));ap-state(ap-admin-state;ap-operation-state);ap-mode-data(wtp-mode);"
        + "tag-info(site-tag(site-tag-name))";

    /// <summary>Radio modules of the APs: band, channel, width, state.</summary>
    public const string CiscoRadios = CiscoAp + "radio-oper-data?fields=wtp-mac;radio-slot-id;radio-type;admin-state;oper-state;current-active-band;"
        + "phy-ht-cfg(cfg-data(curr-freq;chan-width))";

    /// <summary>
    /// WLANs (configuration). The entry contains psk, wep-key and MPSK keys: therefore only with fields (name, SSID, status and
    /// the security switches), and the reader takes over only these fields in case the controller ignores fields.
    /// </summary>
    public const string CiscoWlans = CiscoWlan + "wlan-cfg-entries?fields=wlan-cfg-entry(profile-name;apf-vap-id-data(ssid;wlan-status;broadcast-ssid);"
        + "wep-enabled;wpa1-enabled;wpa2-enabled;wpa3-enabled;auth-key-mgmt-psk;auth-key-mgmt-dot1x;"
        + "auth-key-mgmt-sae;akm-owe;auth-key-mgmt-ft-psk;auth-key-mgmt-ft-dot1x;auth-key-mgmt-psk-sha256;auth-key-mgmt-dot1x-sha256;webauth-enabled)";

    /// <summary>Policy tags: which WLAN with which policy profile (for the VLAN).</summary>
    public const string CiscoPolicyTags = CiscoWlan + "policy-list-entries?fields=policy-list-entry(tag-name;wlan-policies(wlan-policy(wlan-profile-name;policy-profile-name)))";

    /// <summary>Policy profiles: status and VLAN (interface-name).</summary>
    public const string CiscoPolicies = CiscoWlan + "wlan-policies?fields=wlan-policy(policy-profile-name;status;interface-name)";

    /// <summary>RADIUS servers from the operational data (statistics): group, address, ports, never a key.</summary>
    public const string CiscoRadius = CiscoData + "Cisco-IOS-XE-aaa-oper:aaa-data/aaa-radius-stats?fields=group-name;radius-server-ip;auth-port;acct-port";

    /// <summary>
    /// The only requests to a Catalyst 9800, verbatim including parameters (GET only). Deliberately not: the tree
    /// Cisco-IOS-XE-native:native (configuration with passwords, keys and PSKs; NACM read permissions do not hide them),
    /// clients (client-oper), AP join profiles (management account of the APs) and any request with a list key in the address.
    /// </summary>
    public static FrozenSet<string> CiscoRequests { get; } = new[]
    {
        CiscoHardware, CiscoHostname, CiscoUsers, CiscoAps, CiscoRadios, CiscoWlans, CiscoPolicyTags, CiscoPolicies, CiscoRadius,
    }.ToFrozenSet(StringComparer.Ordinal);

    private static string? CheckCisco(HttpRequestMessage request)
    {
        var uri = request.RequestUri!;
        if (request.Method != HttpMethod.Get) return Tr($"Cisco: {request.Method} {uri.AbsolutePath} is not allowed (GET only)");
        if (request.Content is not null) return Tr("Cisco: GET must not have a body");
        // Raw and verbatim (no second reading after decoding); the reason names only the path, no values from the address.
        return CiscoRequests.Contains(uri.PathAndQuery) && uri.Fragment.Length == 0
            ? null
            : Tr($"Cisco: GET {uri.AbsolutePath} is not on the allow list in this form");
    }
}

/// <summary>
/// The only way to a Cisco Catalyst 9800 (RESTCONF on port 443): only GET on the requests of the allow list (<see
/// cref="WlanApiPolicy.CiscoRequests"/>), user and password via Basic with every request (RESTCONF has no session).
/// Without detection before the password: it goes only to the entered controller with a verified TLS certificate (as with AOS 8
/// and the firewalls). If the controller rejects the first request, the profile counts as rejected there; a 401 after an
/// accepted request ends reading immediately, so that an account locked out in the meantime does not collect further failed
/// attempts.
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
        if (credential.Kind != CredentialKind.UserPassword) throw new ArgumentException(Tr("Cisco needs a user and password"), nameof(credential));
        if (SecretProblem(credential) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (!settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
        _credential = credential;
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
        // The controller's own accounts: a rejection applies only to this device, not to the run.
        _http = new SafeHttp(settings, HttpWritePolicy.ForWlan(WlanApiKind.CiscoRestconf), basicAuth: credential, target: host, deviceAccounts: true);
        _http.SetSessionHeader("Accept", "application/yang-data+json");
    }

    /// <summary>
    /// As with the other controllers; additionally for Basic: user and password only of printable ASCII characters (how IOS-XE
    /// compares umlauts in the Basic header is not documented), user without ":" (separates user and password) and without
    /// leading or trailing spaces. Otherwise every request would be a certain failed attempt (counts towards "login
    /// block-for").
    /// </summary>
    public static string? SecretProblem(CredentialProfile profile)
    {
        if (profile.Kind != CredentialKind.UserPassword) return SafeUniFiApi.SecretProblem(profile);
        if (UserProblem(profile.UserName) is { } problem) return problem;
        if (profile.Secret is not null && !PrintableAscii(profile.RevealSecret()))
            return Tr("Password for the controller: ASCII characters only (letters without umlauts, digits, punctuation).");
        return SafeUniFiApi.SecretProblem(profile);
    }

    /// <summary>Rules for the user (without the password), e.g. for a hint before the run.</summary>
    public static string? UserProblem(string? user)
    {
        if (user is null) return null;
        if (user.Contains(':', StringComparison.Ordinal)) return Tr("The user for the controller must not contain a colon.");
        if (user.Trim() != user) return Tr("The user for the controller must not start or end with a space.");
        if (!PrintableAscii(user)) return Tr("User for the controller: ASCII characters only (letters without umlauts, digits, "
                                             + "punctuation).");
        return null;
    }

    private static bool PrintableAscii(string text) => text.All(c => c is >= ' ' and <= '~');

    /// <summary>
    /// Whether the controller has accepted the account: data as a JSON object or 403 "access-denied" (NACM hides the part). A
    /// 404 or an empty response does not prove it (another service could check the path before logon).
    /// </summary>
    public bool Accepted => _accepted;

    /// <summary>Whether reading was aborted after a 401 on a later request (then no further request is sent).</summary>
    public bool Stopped => _stopped;

    /// <summary>
    /// GET of a request of the allow list: the JSON object of the response; empty for 204 (no data); null for 403 (the account
    /// may not read this, e.g. NACM read rules without this part) or 404 (model or data missing in this version), both only
    /// with a RESTCONF error response. If something else answers (another web server, RESTCONF off), this aborts.
    /// </summary>
    public async Task<JsonElement?> GetAsync(string request, CancellationToken ct)
    {
        if (!WlanApiPolicy.CiscoRequests.Contains(request)) throw new ArgumentException(Tr("Request is not on the allow list"), nameof(request));
        if (_stopped) throw new IOException(Tr("Cisco: reading canceled (the controller rejected the account after an accepted "
                                               + "request)"));
        AuthErrors.EnsureUsable(_credential);
        HttpResponseMessage sent;
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, new Uri(_base, request));
            sent = await _http.SendAsync(message, ct).ConfigureAwait(false);
        }
        // Before the first accepted request, 401 means "wrong password or no RESTCONF permission": rethrow (applies only
        // here). After that it is not a wrong password; but further requests would send the password again: abort.
        catch (AuthenticationFailedException ex) when (ex.TargetOnly && _accepted)
        {
            _stopped = true;
            throw new IOException(Tr("Cisco: HTTP 401 after an accepted request (account locked or changed in the meantime?); no "
                                     + "further requests sent"));
        }
        using var response = sent;
        if (response.StatusCode == HttpStatusCode.NoContent) return EmptyObject();
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Only a RESTCONF error response shows that the controller has checked the account; HTML of another service does
            // not.
            if (ErrorTag(text) is not { } tag)
                throw new IOException(Tr($"Cisco: {Short(request)}: HTTP {(int)response.StatusCode} without a RESTCONF error response "
                                         + $"(is RESTCONF enabled?)"));
            if (response.StatusCode == HttpStatusCode.Forbidden && tag == "access-denied")
            {
                _accepted = true;
                return null;
            }
            // 404: model or data missing in this version; a missing section only after an accepted request.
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
        throw new IOException(Tr($"Cisco: {Short(request)}: response is not a JSON object (does not respond like IOS-XE RESTCONF)"));
    }

    private static JsonElement EmptyObject()
    {
        using var doc = JsonDocument.Parse("{}");
        return doc.RootElement.Clone();
    }

    /// <summary>Short name of the request for messages: last segment of the path without parameters.</summary>
    private static string Short(string request) => request.Split('?', 2)[0].Split('/')[^1];

    /// <summary>The error-tags from RFC 8040 (7.); only these fixed words get into messages.</summary>
    private static readonly FrozenSet<string> ErrorTags = FrozenSet.ToFrozenSet(
    [
        "in-use", "invalid-value", "too-big", "missing-attribute", "bad-attribute", "unknown-attribute", "bad-element",
        "unknown-element", "unknown-namespace", "access-denied", "lock-denied", "resource-denied", "rollback-failed",
        "data-exists", "data-missing", "operation-not-supported", "operation-failed", "partial-operation", "malformed-message",
    ], StringComparer.Ordinal);

    /// <summary>
    /// error-tag from the RESTCONF error response, only a word from RFC 8040; no free texts of the device (otherwise a foreign
    /// service could mirror back the password just sent). null without such an error response.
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
