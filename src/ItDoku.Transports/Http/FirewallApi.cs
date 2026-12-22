using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>Firewall APIs that ITDoku may read.</summary>
public enum FirewallApiKind { FortiGate, PanOs, Sophos }

/// <summary>
/// Allow lists of the firewall APIs. With firewalls the HTTP method does not show whether something is read: PAN-OS also writes
/// via GET (action=set, type=commit), Sophos reads and writes with POST to the same path (Get versus Set in the XML). Therefore
/// only what is listed here verbatim is allowed: path, parameters and for POST the content. The guard in <see cref="SafeHttp"/>
/// checks every request against it, even if it was not built via <see cref="SafeFirewallApi"/>.
/// </summary>
public static partial class FirewallApiPolicy
{
    // ---------- FortiGate (FortiOS REST, GET only) ----------

    public const string FortiBase = "/api/v2/";

    /// <summary>
    /// Read paths under /api/v2/. Deliberately not: monitor/system/config/backup (whole configuration with secrets) and any
    /// path that triggers an action (those exist only via POST, and POST is blocked).
    /// </summary>
    public static IReadOnlySet<string> FortiPaths { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "monitor/system/status", "monitor/license/status",
        "monitor/firewall/policy", "monitor/vpn/ipsec",
        "cmdb/system/global", "cmdb/system/ha", "cmdb/system/interface", "cmdb/system/zone", "cmdb/system/dns", "cmdb/system/ntp",
        "cmdb/system/admin", "cmdb/system.snmp/community", "cmdb/log.syslogd/setting", "cmdb/log.syslogd2/setting", "cmdb/log.syslogd3/setting",
        "cmdb/log.syslogd4/setting", "cmdb/log.fortianalyzer/setting",
        "cmdb/firewall/policy", "cmdb/firewall/address", "cmdb/firewall/addrgrp", "cmdb/firewall.service/custom",
        "cmdb/firewall.service/group", "cmdb/firewall/vip", "cmdb/firewall/ippool",
        "cmdb/vpn.ipsec/phase1-interface", "cmdb/vpn.ipsec/phase2-interface", "cmdb/vpn.ssl/settings", "cmdb/router/static",
    };

    // ---------- Palo Alto PAN-OS (XML API, only POST with form) ----------

    public const string PanPath = "/api/";
    public const string PanDevice = "/config/devices/entry[@name='localhost.localdomain']";
    /// <summary>Only the first virtual system: ITDoku does not read multiple vsys (and rules from Panorama).</summary>
    public const string PanVsys = PanDevice + "/vsys/entry[@name='vsys1']";

    /// <summary>Configuration branches that may be read with action=show (running configuration).</summary>
    public static IReadOnlySet<string> PanXpaths { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        PanDevice + "/deviceconfig/system", PanDevice + "/network/interface", PanDevice + "/network/virtual-router",
        PanDevice + "/network/ike/gateway", PanDevice + "/network/tunnel/ipsec",
        PanVsys + "/zone", PanVsys + "/rulebase/security/rules", PanVsys + "/rulebase/nat/rules", PanVsys + "/address",
        PanVsys + "/address-group", PanVsys + "/service", PanVsys + "/service-group", PanVsys + "/global-protect",
        "/config/shared/address", "/config/shared/address-group", "/config/shared/service", "/config/shared/service-group",
        "/config/shared/log-settings/syslog", "/config/mgt-config/users",
    };

    public const string PanSystemInfo = "<show><system><info></info></system></show>";
    public const string PanHaState = "<show><high-availability><state></state></high-availability></show>";
    public const string PanRuleHits =
        "<show><rule-hit-count><vsys><vsys-name><entry name='vsys1'><rule-base><entry name='security'><rules><all></all></rules>"
        + "</entry></rule-base></entry></vsys-name></vsys></rule-hit-count></show>";

    /// <summary>
    /// Operational commands (type=op), verbatim: a prefix such as "show" would not be enough, "request …" can go to the
    /// internet or trigger something.
    /// </summary>
    public static IReadOnlySet<string> PanCommands { get; } = new HashSet<string>(StringComparer.Ordinal) { PanSystemInfo, PanHaState, PanRuleHits };

    // ---------- Sophos Firewall (XML API, POST with reqxml) ----------

    public const string SophosPath = "/webconsole/APIController";

    /// <summary>
    /// Entities that may be read with &lt;Get&gt; (without filter, whole list). Administrators exist only as "User" (all users,
    /// with password hash); the reader takes over only logon name, profile, state and address restriction of the
    /// administrators. Deliberately not: HAConfigure (passphrase), BackupRestore and everything that is only there for
    /// changing.
    /// </summary>
    public static IReadOnlySet<string> SophosEntities { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "AdminSettings", "FirewallRule", "NATRule", "IPHost", "IPHostGroup", "FQDNHost", "Services", "ServiceGroup", "Zone",
        "Interface", "VLAN", "Alias", "LAG", "UnicastRoute", "VPNIPSecConnection", "SSLVPNPolicy", "DNS", "Time", "SyslogServers",
        "SNMPCommunity", "User",
    };

    /// <summary>Method fits the API in principle (detailed check in <see cref="CheckAsync"/>).</summary>
    internal static bool MethodAllowed(FirewallApiKind kind, HttpMethod method) => kind == FirewallApiKind.FortiGate
        ? method == HttpMethod.Get
        : method == HttpMethod.Post;

    /// <summary>Reason for rejecting a request, or null if it is on the allow list.</summary>
    internal static async Task<string?> CheckAsync(FirewallApiKind kind, HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri!;
        return kind switch
        {
            FirewallApiKind.FortiGate => CheckForti(request.Method, uri, request.Content),
            FirewallApiKind.PanOs => uri.AbsolutePath != PanPath || uri.Query.Length > 0
                ? Tr($"PAN-OS: only {PanPath} without parameters in the address")
                : request.Content is not FormUrlEncodedContent form
                    ? Tr("PAN-OS: request only as a form")
                    : CheckPanForm(await form.ReadAsStringAsync(ct).ConfigureAwait(false)),
            FirewallApiKind.Sophos => uri.AbsolutePath != SophosPath || uri.Query.Length > 0
                ? Tr($"Sophos: only {SophosPath} without parameters in the address")
                : await CheckSophosAsync(request.Content, ct).ConfigureAwait(false),
            _ => Tr("unknown firewall API"),
        };
    }

    private static string? CheckForti(HttpMethod method, Uri uri, HttpContent? content)
    {
        if (method != HttpMethod.Get || content is not null) return Tr("FortiGate: only GET without body");
        var path = uri.AbsolutePath;
        if (!path.StartsWith(FortiBase, StringComparison.Ordinal) || !FortiPaths.Contains(path[FortiBase.Length..]))
            return Tr($"FortiGate: path {path} is not on the allow list");
        // Only vdom: "plain-text-password" would return keys in plain text, "access_token" would carry the token in the
        // address.
        foreach (var (key, value) in ParseForm(uri.Query.TrimStart('?')) ?? [new("?", "")])
            if (key != "vdom" || !VdomName().IsMatch(value))
                return Tr($"FortiGate: parameter \"{key}\" is not allowed");
        return null;
    }

    internal static string? CheckPanForm(string body)
    {
        var fields = ParseForm(body);
        if (fields is null || fields.Select(f => f.Key).Distinct(StringComparer.Ordinal).Count() != fields.Count)
            return Tr("PAN-OS: form unreadable or with duplicate fields");
        var map = fields.ToDictionary(f => f.Key, f => f.Value, StringComparer.Ordinal);
        if (map.Count == 3 && map.GetValueOrDefault("type") == "config" && map.GetValueOrDefault("action") == "show"
            && map.TryGetValue("xpath", out var xpath) && PanXpaths.Contains(xpath))
            return null;
        if (map.Count == 2 && map.GetValueOrDefault("type") == "op" && map.TryGetValue("cmd", out var cmd) && PanCommands.Contains(cmd))
            return null;
        return Tr($"PAN-OS: request \"{string.Join("&", map.Keys)}\" (type={map.GetValueOrDefault("type")}, action={map.GetValueOrDefault("action")}) "
                  + $"is not on the allow list");
    }

    private static async Task<string?> CheckSophosAsync(HttpContent? content, CancellationToken ct)
    {
        if (content is not MultipartFormDataContent multipart) return Tr("Sophos: request only as a form with reqxml");
        var parts = multipart.ToList();
        if (parts.Count != 1 || parts[0].Headers.ContentDisposition?.Name?.Trim('"') != "reqxml")
            return Tr("Sophos: exactly one reqxml field");
        return CheckSophosXml(await parts[0].ReadAsStringAsync(ct).ConfigureAwait(false));
    }

    /// <summary>
    /// Exactly this is allowed: &lt;Request&gt; with &lt;Login&gt; (Username, Password) and one &lt;Get&gt; with an empty
    /// entity from the allow list. Everything else (Set, Remove, LiveUserLogin, filters, comments, DTD) is rejected.
    /// </summary>
    internal static string? CheckSophosXml(string xml)
    {
        // No XML declaration: a different encoding would let device and guard read the same text differently.
        if (!xml.TrimStart().StartsWith("<Request", StringComparison.Ordinal)) return Tr("Sophos: only <Request> with Login and Get");
        XElement root;
        try
        {
            root = XElement.Load(XmlReader.Create(new StringReader(xml), SafeXml.Settings), LoadOptions.None);
        }
        catch (XmlException)
        {
            return Tr("Sophos: reqxml is not valid XML");
        }
        if (root.Name.LocalName != "Request" || root.Name.Namespace != XNamespace.None
            || root.Attributes().Any(a => a.Name.LocalName != "APIVersion" || !ApiVersion().IsMatch(a.Value))
            || root.Nodes().Any(n => n is not XElement && !(n is XText t && string.IsNullOrWhiteSpace(t.Value))))
            return Tr("Sophos: only <Request> with Login and Get");
        var children = root.Elements().ToList();
        if (children.Count != 2 || children[0].Name != "Login" || children[1].Name != "Get") return Tr("Sophos: only Login and exactly one Get");
        var login = children[0];
        if (login.HasAttributes || login.Elements().Select(e => e.Name.LocalName).ToList() is not ["Username", "Password"]
            || login.Elements().Any(e => e.HasAttributes || e.HasElements)
            || login.Nodes().Any(n => n is not XElement && !(n is XText t && string.IsNullOrWhiteSpace(t.Value))))
            return Tr("Sophos: Login only with Username and Password");
        var get = children[1];
        var entities = get.Elements().ToList();
        if (get.HasAttributes || entities.Count != 1 || get.Nodes().Count(n => n is XElement) != 1
            || get.Nodes().Any(n => n is not XElement && !(n is XText t && string.IsNullOrWhiteSpace(t.Value))))
            return Tr("Sophos: Get with exactly one entity");
        var entity = entities[0];
        if (!SophosEntities.Contains(entity.Name.LocalName) || entity.Name.Namespace != XNamespace.None || entity.HasAttributes || entity.Nodes().Any())
            return Tr($"Sophos: entity \"{entity.Name.LocalName}\" is not on the allow list (or has filters)");
        return null;
    }

    /// <summary>Form or query fields; null if unreadable.</summary>
    private static List<KeyValuePair<string, string>>? ParseForm(string text)
    {
        var list = new List<KeyValuePair<string, string>>();
        if (text.Length == 0) return list;
        foreach (var pair in text.Split('&'))
        {
            var i = pair.IndexOf('=', StringComparison.Ordinal);
            if (i <= 0) return null;
            try
            {
                list.Add(new(Decode(pair[..i]), Decode(pair[(i + 1)..])));
            }
            catch (UriFormatException)
            {
                return null;
            }
        }
        return list;
    }

    private static string Decode(string s) => Uri.UnescapeDataString(s.Replace('+', ' '));

    [GeneratedRegex(@"^[A-Za-z0-9_.\-]{1,31}$", RegexOptions.CultureInvariant)]
    private static partial Regex VdomName();

    [GeneratedRegex(@"^\d{1,4}(?:\.\d{1,4}){0,3}$", RegexOptions.CultureInvariant)]
    private static partial Regex ApiVersion();
}

/// <summary>XML only without DTD and without external references (no entity expansion, no loading).</summary>
internal static class SafeXml
{
    internal static XmlReaderSettings Settings => new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersInDocument = SafeHttp.MaxResponseBytes,
        IgnoreProcessingInstructions = false,
    };

    internal static XElement Parse(string xml) => XElement.Load(XmlReader.Create(new StringReader(xml), Settings), LoadOptions.None);
}

/// <summary>
/// The only way to a firewall API: builds the requests, sets the key or the logon and reads the responses. The guard of <see
/// cref="SafeHttp"/> still checks the allow list (<see cref="FirewallApiPolicy"/>) on every request. A rejected logon applies
/// only to this device (device accounts as with BMCs).
/// </summary>
public sealed class SafeFirewallApi : IDisposable
{
    /// <summary>Maximum length of a key or password: it ends up unchanged in a header or in the XML.</summary>
    internal const int MaxSecretLength = 1024;

    private readonly SafeHttp _http;
    private readonly FirewallApiKind _kind;
    private readonly CredentialProfile _credential;
    private readonly Uri _base;
    private readonly string _host;
    private bool _panAccepted;

    public SafeFirewallApi(TransportSettings settings, FirewallApiKind kind, CredentialProfile credential, string host, int port)
    {
        AuthErrors.EnsureUsable(credential);
        var expected = kind == FirewallApiKind.Sophos ? CredentialKind.UserPassword : CredentialKind.ApiKey;
        if (credential.Kind != expected) throw new ArgumentException(Tr($"{kind} needs a profile of type {expected}"), nameof(credential));
        if (SecretProblem(credential.RevealSecret()) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (kind == FirewallApiKind.Sophos && (string.IsNullOrWhiteSpace(credential.UserName) || credential.UserName.Any(char.IsControl)))
            throw new ArgumentException(Tr("User is missing or contains control characters"), nameof(credential));
        _kind = kind;
        _credential = credential;
        _host = host;
        _http = new SafeHttp(settings, HttpWritePolicy.ForFirewall(kind), basicAuth: null, target: host, deviceAccounts: true);
        if (kind == FirewallApiKind.FortiGate) _http.SetBearer(credential.RevealSecret());
        if (kind == FirewallApiKind.PanOs) _http.SetPanKey(credential.RevealSecret());
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
    }

    /// <summary>Check of a key or password (wizard, command line, here): error text or null.</summary>
    public static string? SecretProblem(string secret) =>
        secret.Length == 0 ? Tr("Key or password missing.")
        : secret.Length > MaxSecretLength ? Tr($"Key or password longer than {MaxSecretLength} characters.")
        : secret.Any(c => c < 0x20 || c > 0x7E) ? Tr("Key or password may contain only printable ASCII characters.")
        : null;

    /// <summary>FortiGate: GET on an allowed path (e.g. "cmdb/firewall/policy"); null if it does not exist (404).</summary>
    public async Task<JsonDocument?> FortiGetAsync(string path, string? vdom, CancellationToken ct)
    {
        Require(FirewallApiKind.FortiGate);
        var uri = new Uri(_base, FirewallApiPolicy.FortiBase + path + (vdom is null ? "" : "?vdom=" + Uri.EscapeDataString(vdom)));
        using var response = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, uri), ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        if (response.StatusCode == HttpStatusCode.Forbidden)
            throw new IOException(Tr($"{path}: no read permissions (HTTP 403; check the API user's profile or trusted hosts)"));
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        try
        {
            return await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            // E.g. an HTML page of another service on this port.
            throw new IOException(Tr($"{path}: response is not JSON (does not respond like a FortiGate)"));
        }
    }

    /// <summary>PAN-OS: running configuration of an allowed branch (type=config, action=show); content of
    /// &lt;result&gt;.</summary>
    public Task<XElement> PanConfigAsync(string xpath, CancellationToken ct) =>
        PanAsync([new("type", "config"), new("action", "show"), new("xpath", xpath)], config: true, ct);

    /// <summary>PAN-OS: allowed show command (type=op); content of &lt;result&gt;.</summary>
    public Task<XElement> PanOpAsync(string cmd, CancellationToken ct) => PanAsync([new("type", "op"), new("cmd", cmd)], config: false, ct);

    private async Task<XElement> PanAsync(KeyValuePair<string, string>[] fields, bool config, CancellationToken ct)
    {
        Require(FirewallApiKind.PanOs);
        // POST instead of GET: the vendor recommends it, and none of it ends up in logs of intermediate stations.
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, FirewallApiPolicy.PanPath)) { Content = new FormUrlEncodedContent(fields) };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // Only <response> is a response of the API; XHTML of a login page would also be valid XML.
        var root = TryParse(text) is { Name.LocalName: "response" } parsed ? parsed : null;
        var status = root?.Attribute("status")?.Value;
        // Only the message text, never the rest of the content: an error response can contain configuration including secrets,
        // and the message ends up in the document as a note.
        var message = root is null ? null : Shorten(string.Concat(root.Descendants("msg").Select(m => m.Value)) is { Length: > 0 } m ? m : null);
        var code = root?.Attribute("code")?.Value;
        // Invalid key: HTTP 403 with code="403" ("Invalid credentials"). After an accepted request the same key is not
        // suddenly wrong: then the role lacks a permission, and only this section fails.
        if (response.StatusCode == HttpStatusCode.Forbidden || code == "403")
            throw _panAccepted
                ? new IOException(Tr("PAN-OS: no read permissions (HTTP 403; check the role of the API administrator)"))
                : AuthErrors.RejectedHere(_host, Tr("HTTPS (PAN-OS API)"));
        // Code 7 ("Object not present") or "No such node" (without code depending on the version): the configuration branch is
        // not set up (e.g. no GlobalProtect), not an error. For show commands it remains an error.
        if (config && response.IsSuccessStatusCode && (code == "7" || (status == "error" && message == "No such node")))
            return new XElement("result");
        // E.g. an HTML or XHTML page of another service on this port.
        if (root is null && response.IsSuccessStatusCode)
            throw new IOException(Tr("PAN-OS: no response from the PAN-OS API (does not respond like a PAN-OS firewall)"));
        if (code is "15" or "16")
            throw new IOException(Tr($"PAN-OS: no read permissions (code {code}; check the role of the API administrator){(message is null ? "" : ": " + message)}"));
        if (!response.IsSuccessStatusCode || root is null || status != "success")
            throw new IOException($"PAN-OS: {(status is null ? $"HTTP {(int)response.StatusCode}" : status)}{(message is null ? "" : ": " + message)}");
        _panAccepted = true;
        return root.Element("result") ?? new XElement("result");
    }

    private static readonly HashSet<string> SophosLoginOk = new(StringComparer.OrdinalIgnoreCase) { "Authentication Successful", "Authetication Successful" };

    /// <summary>Whether Sophos has already confirmed the logon once (then a later error is not a wrong password).</summary>
    public bool SophosLoginAccepted { get; private set; }

    /// <summary>
    /// Sophos: all entries of an allowed entity (&lt;Get&gt; without filter), one element per entry with the name of the
    /// entity; empty if there are none.
    /// </summary>
    public async Task<IReadOnlyList<XElement>> SophosGetAsync(string entity, CancellationToken ct)
    {
        Require(FirewallApiKind.Sophos);
        AuthErrors.EnsureUsable(_credential);
        // With Sophos the credentials are in every request; as a form field in the body instead of in the address (there they
        // would end up in logs). XElement escapes special characters; no text is concatenated.
        var reqxml = new XElement("Request",
            new XElement("Login", new XElement("Username", _credential.UserName!.Trim()), new XElement("Password", _credential.RevealSecret())),
            new XElement("Get", new XElement(entity))).ToString(SaveOptions.DisableFormatting);
        var content = new MultipartFormDataContent { { new StringContent(reqxml, Encoding.UTF8), "reqxml" } };
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, FirewallApiPolicy.SophosPath)) { Content = content };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // Only <Response> is a response of the API; XHTML of a login page would also be valid XML.
        var root = TryParse(text) is { Name.LocalName: "Response" } parsed ? parsed : null;
        if (!response.IsSuccessStatusCode || root is null)
            throw new IOException(Tr($"Sophos: HTTP {(int)response.StatusCode}, no response from the Sophos API (does not respond "
                                     + $"like a Sophos Firewall)"));
        // Only the known success texts (the Sophos documentation also writes "Authetication Successful") count as accepted;
        // any other logon status is a rejection. A too generous match would send a wrong password to every further section and
        // could lock out the account.
        var login = root.Element("Login")?.Element("status")?.Value.Trim();
        if (login is not null && !SophosLoginOk.Contains(login))
            throw AuthErrors.RejectedHere(_host, Tr("HTTPS (Sophos API)"));
        // Before the status under <Response>: missing permissions after a confirmed logon cost only the section.
        if (login is not null) SophosLoginAccepted = true;
        // General errors (API off, address not allowed) appear as <Status code="…"> directly under <Response>.
        if (root.Element("Status") is { } s && s.Attribute("code")?.Value is { } code && !code.StartsWith('2'))
            throw new IOException(code switch
            {
                "532" => Tr("Sophos: API not enabled (status 532; enable it at the customer under Administration > API)"),
                "534" => Tr("Sophos: this computer's address is not on the firewall's API allow list (status 534)"),
                _ => $"Sophos: Status {code}{(StatusText(s) is { } m ? ": " + m : "")}",
            });
        if (login is null)
            throw new IOException(Tr("Sophos: response without logon confirmation (does not respond like a Sophos Firewall)"));

        var records = new List<XElement>();
        foreach (var item in root.Elements(entity))
        {
            // An entry that consists only of <Status> is a message: "Number of records Zero." (without code) means empty, a
            // code outside 2xx is an error (e.g. missing permissions of the profile).
            if (item.Elements().ToList() is [{ Name.LocalName: "Status" } status])
            {
                var statusCode = status.Attribute("code")?.Value;
                if (statusCode is null ? StatusText(status)?.Contains("Zero", StringComparison.OrdinalIgnoreCase) == true : statusCode.StartsWith('2'))
                    continue;
                throw new IOException($"Sophos: {entity}: Status {statusCode ?? Tr("no code")}{(StatusText(status) is { } m ? ": " + m : "")}");
            }
            records.Add(item);
        }
        if (records.Count == 0 && !root.Elements(entity).Any())
            throw new IOException(Tr($"Sophos: response contains no information on {entity}"));
        return records;
    }

    /// <summary>
    /// Only the message text of a &lt;Status&gt; (own text nodes), never further elements: error responses can contain
    /// configuration including secrets, and the message ends up in the document as a note.
    /// </summary>
    private static string? StatusText(XElement status) => Shorten(string.Concat(status.Nodes().OfType<XText>().Select(t => t.Value)));

    private void Require(FirewallApiKind kind)
    {
        if (_kind != kind) throw new InvalidOperationException(Tr($"Connection is for {_kind}, not for {kind}"));
    }

    private static XElement? TryParse(string text)
    {
        try
        {
            return string.IsNullOrWhiteSpace(text) ? null : SafeXml.Parse(text);
        }
        catch (Exception ex) when (ex is XmlException or InvalidOperationException)
        {
            return null;
        }
    }

    private static string? Shorten(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var t = Regex.Replace(text.Trim(), @"\s+", " ");
        return TextLimit.Shorten(t, 160);
    }

    public void Dispose() => _http.Dispose();
}
