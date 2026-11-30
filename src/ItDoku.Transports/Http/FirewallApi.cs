using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>Firewall-APIs, die ITDoku lesen darf.</summary>
public enum FirewallApiKind { FortiGate, PanOs, Sophos }

/// <summary>
/// Freigabelisten der Firewall-APIs. Bei Firewalls zeigt die HTTP-Methode nicht, ob gelesen wird: PAN-OS schreibt auch per
/// GET (action=set, type=commit), Sophos liest und schreibt mit POST an denselben Pfad (Get gegen Set im XML). Erlaubt ist
/// deshalb nur, was hier wörtlich steht: Pfad, Parameter und bei POST der Inhalt. Der Wächter in <see cref="SafeHttp"/>
/// prüft jede Anfrage dagegen, auch wenn sie nicht über <see cref="SafeFirewallApi"/> gebaut wurde.
/// </summary>
public static partial class FirewallApiPolicy
{
    // ---------- FortiGate (FortiOS REST, nur GET) ----------

    public const string FortiBase = "/api/v2/";

    /// <summary>
    /// Lesende Pfade unter /api/v2/. Bewusst nicht: monitor/system/config/backup (ganze Konfiguration mit Geheimnissen) und
    /// jeder Pfad, der eine Aktion auslöst (die gibt es nur per POST, und POST ist gesperrt).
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

    // ---------- Palo Alto PAN-OS (XML-API, nur POST mit Formular) ----------

    public const string PanPath = "/api/";
    public const string PanDevice = "/config/devices/entry[@name='localhost.localdomain']";
    /// <summary>Nur das erste virtuelle System: Mehrere vsys (und Regeln aus Panorama) liest ITDoku nicht.</summary>
    public const string PanVsys = PanDevice + "/vsys/entry[@name='vsys1']";

    /// <summary>Konfigurationszweige, die mit action=show gelesen werden dürfen (laufende Konfiguration).</summary>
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
    /// Betriebsbefehle (type=op), wörtlich: Ein Präfix wie „show“ reichte nicht, „request …“ kann ins Internet gehen oder
    /// etwas auslösen.
    /// </summary>
    public static IReadOnlySet<string> PanCommands { get; } = new HashSet<string>(StringComparer.Ordinal) { PanSystemInfo, PanHaState, PanRuleHits };

    // ---------- Sophos Firewall (XML-API, POST mit reqxml) ----------

    public const string SophosPath = "/webconsole/APIController";

    /// <summary>
    /// Entities, die mit &lt;Get&gt; gelesen werden dürfen (ohne Filter, ganze Liste). Administratoren gibt es nur als „User“
    /// (alle Benutzer, mit Kennwort-Hash); der Leser übernimmt davon nur Anmeldename, Profil, Zustand und Adressbeschränkung der
    /// Administratoren. Bewusst nicht:
    /// HAConfigure (Passphrase), BackupRestore und alles, was nur zum Ändern da ist.
    /// </summary>
    public static IReadOnlySet<string> SophosEntities { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "AdminSettings", "FirewallRule", "NATRule", "IPHost", "IPHostGroup", "FQDNHost", "Services", "ServiceGroup", "Zone",
        "Interface", "VLAN", "Alias", "LAG", "UnicastRoute", "VPNIPSecConnection", "SSLVPNPolicy", "DNS", "Time", "SyslogServers",
        "SNMPCommunity", "User",
    };

    /// <summary>Methode passt grundsätzlich zur API (Feinprüfung in <see cref="CheckAsync"/>).</summary>
    internal static bool MethodAllowed(FirewallApiKind kind, HttpMethod method) => kind == FirewallApiKind.FortiGate
        ? method == HttpMethod.Get
        : method == HttpMethod.Post;

    /// <summary>Grund für die Ablehnung einer Anfrage oder null, wenn sie auf der Freigabeliste steht.</summary>
    internal static async Task<string?> CheckAsync(FirewallApiKind kind, HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri!;
        return kind switch
        {
            FirewallApiKind.FortiGate => CheckForti(request.Method, uri, request.Content),
            FirewallApiKind.PanOs => uri.AbsolutePath != PanPath || uri.Query.Length > 0
                ? $"PAN-OS: nur {PanPath} ohne Parameter in der Adresse"
                : request.Content is not FormUrlEncodedContent form
                    ? "PAN-OS: Anfrage nur als Formular"
                    : CheckPanForm(await form.ReadAsStringAsync(ct).ConfigureAwait(false)),
            FirewallApiKind.Sophos => uri.AbsolutePath != SophosPath || uri.Query.Length > 0
                ? $"Sophos: nur {SophosPath} ohne Parameter in der Adresse"
                : await CheckSophosAsync(request.Content, ct).ConfigureAwait(false),
            _ => "unbekannte Firewall-API",
        };
    }

    private static string? CheckForti(HttpMethod method, Uri uri, HttpContent? content)
    {
        if (method != HttpMethod.Get || content is not null) return "FortiGate: nur GET ohne Inhalt";
        var path = uri.AbsolutePath;
        if (!path.StartsWith(FortiBase, StringComparison.Ordinal) || !FortiPaths.Contains(path[FortiBase.Length..]))
            return $"FortiGate: Pfad {path} steht nicht auf der Freigabeliste";
        // Nur vdom: „plain-text-password“ lieferte Schlüssel im Klartext, „access_token“ trüge das Token in der Adresse.
        foreach (var (key, value) in ParseForm(uri.Query.TrimStart('?')) ?? [new("?", "")])
            if (key != "vdom" || !VdomName().IsMatch(value))
                return $"FortiGate: Parameter „{key}“ ist nicht erlaubt";
        return null;
    }

    internal static string? CheckPanForm(string body)
    {
        var fields = ParseForm(body);
        if (fields is null || fields.Select(f => f.Key).Distinct(StringComparer.Ordinal).Count() != fields.Count)
            return "PAN-OS: Formular unlesbar oder mit doppelten Feldern";
        var map = fields.ToDictionary(f => f.Key, f => f.Value, StringComparer.Ordinal);
        if (map.Count == 3 && map.GetValueOrDefault("type") == "config" && map.GetValueOrDefault("action") == "show"
            && map.TryGetValue("xpath", out var xpath) && PanXpaths.Contains(xpath))
            return null;
        if (map.Count == 2 && map.GetValueOrDefault("type") == "op" && map.TryGetValue("cmd", out var cmd) && PanCommands.Contains(cmd))
            return null;
        return $"PAN-OS: Anfrage „{string.Join("&", map.Keys)}“ (type={map.GetValueOrDefault("type")}, action={map.GetValueOrDefault("action")}) steht nicht auf der Freigabeliste";
    }

    private static async Task<string?> CheckSophosAsync(HttpContent? content, CancellationToken ct)
    {
        if (content is not MultipartFormDataContent multipart) return "Sophos: Anfrage nur als Formular mit reqxml";
        var parts = multipart.ToList();
        if (parts.Count != 1 || parts[0].Headers.ContentDisposition?.Name?.Trim('"') != "reqxml")
            return "Sophos: genau ein Feld reqxml";
        return CheckSophosXml(await parts[0].ReadAsStringAsync(ct).ConfigureAwait(false));
    }

    /// <summary>
    /// Erlaubt ist genau: &lt;Request&gt; mit &lt;Login&gt; (Username, Password) und einem &lt;Get&gt; mit einer leeren Entity
    /// von der Freigabeliste. Alles andere (Set, Remove, LiveUserLogin, Filter, Kommentare, DTD) wird abgelehnt.
    /// </summary>
    internal static string? CheckSophosXml(string xml)
    {
        // Keine XML-Deklaration: Ein abweichendes encoding ließe Gerät und Wächter denselben Text verschieden lesen.
        if (!xml.TrimStart().StartsWith("<Request", StringComparison.Ordinal)) return "Sophos: nur <Request> mit Login und Get";
        XElement root;
        try
        {
            root = XElement.Load(XmlReader.Create(new StringReader(xml), SafeXml.Settings), LoadOptions.None);
        }
        catch (XmlException)
        {
            return "Sophos: reqxml ist kein gültiges XML";
        }
        if (root.Name.LocalName != "Request" || root.Name.Namespace != XNamespace.None
            || root.Attributes().Any(a => a.Name.LocalName != "APIVersion" || !ApiVersion().IsMatch(a.Value))
            || root.Nodes().Any(n => n is not XElement && !(n is XText t && string.IsNullOrWhiteSpace(t.Value))))
            return "Sophos: nur <Request> mit Login und Get";
        var children = root.Elements().ToList();
        if (children.Count != 2 || children[0].Name != "Login" || children[1].Name != "Get") return "Sophos: nur Login und genau ein Get";
        var login = children[0];
        if (login.HasAttributes || login.Elements().Select(e => e.Name.LocalName).ToList() is not ["Username", "Password"]
            || login.Elements().Any(e => e.HasAttributes || e.HasElements)
            || login.Nodes().Any(n => n is not XElement && !(n is XText t && string.IsNullOrWhiteSpace(t.Value))))
            return "Sophos: Login nur mit Username und Password";
        var get = children[1];
        var entities = get.Elements().ToList();
        if (get.HasAttributes || entities.Count != 1 || get.Nodes().Count(n => n is XElement) != 1
            || get.Nodes().Any(n => n is not XElement && !(n is XText t && string.IsNullOrWhiteSpace(t.Value))))
            return "Sophos: Get mit genau einer Entity";
        var entity = entities[0];
        if (!SophosEntities.Contains(entity.Name.LocalName) || entity.Name.Namespace != XNamespace.None || entity.HasAttributes || entity.Nodes().Any())
            return $"Sophos: Entity „{entity.Name.LocalName}“ steht nicht auf der Freigabeliste (oder hat Filter)";
        return null;
    }

    /// <summary>Formular- bzw. Query-Felder; null, wenn unlesbar.</summary>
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

/// <summary>XML nur ohne DTD und ohne externe Verweise (keine Entity-Erweiterung, kein Nachladen).</summary>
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
/// Der einzige Weg zu einer Firewall-API: baut die Anfragen, setzt den Schlüssel bzw. die Anmeldung und liest die Antworten.
/// Die Freigabeliste (<see cref="FirewallApiPolicy"/>) prüft der Wächter von <see cref="SafeHttp"/> trotzdem bei jeder Anfrage.
/// Eine Ablehnung der Anmeldung gilt nur für dieses Gerät (Gerätekonten wie bei BMCs).
/// </summary>
public sealed class SafeFirewallApi : IDisposable
{
    /// <summary>Höchstlänge eines Schlüssels oder Kennworts: Er landet unverändert in einem Header bzw. im XML.</summary>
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
        if (credential.Kind != expected) throw new ArgumentException($"{kind} braucht ein Profil der Art {expected}", nameof(credential));
        if (SecretProblem(credential.RevealSecret()) is { } problem) throw new ArgumentException(problem, nameof(credential));
        if (kind == FirewallApiKind.Sophos && (string.IsNullOrWhiteSpace(credential.UserName) || credential.UserName.Any(char.IsControl)))
            throw new ArgumentException("Benutzer fehlt oder enthält Steuerzeichen", nameof(credential));
        _kind = kind;
        _credential = credential;
        _host = host;
        _http = new SafeHttp(settings, HttpWritePolicy.ForFirewall(kind), basicAuth: null, target: host, deviceAccounts: true);
        if (kind == FirewallApiKind.FortiGate) _http.SetBearer(credential.RevealSecret());
        if (kind == FirewallApiKind.PanOs) _http.SetPanKey(credential.RevealSecret());
        _base = new UriBuilder(Uri.UriSchemeHttps, host, port).Uri;
    }

    /// <summary>Prüfung eines Schlüssels bzw. Kennworts (Assistent, Befehlszeile, hier): Fehlertext oder null.</summary>
    public static string? SecretProblem(string secret) =>
        secret.Length == 0 ? "Schlüssel bzw. Kennwort fehlt."
        : secret.Length > MaxSecretLength ? $"Schlüssel bzw. Kennwort länger als {MaxSecretLength} Zeichen."
        : secret.Any(c => c < 0x20 || c > 0x7E) ? "Schlüssel bzw. Kennwort darf nur druckbare ASCII-Zeichen enthalten."
        : null;

    /// <summary>FortiGate: GET auf einen freigegebenen Pfad (z. B. „cmdb/firewall/policy“); null, wenn es ihn nicht gibt (404).</summary>
    public async Task<JsonDocument?> FortiGetAsync(string path, string? vdom, CancellationToken ct)
    {
        Require(FirewallApiKind.FortiGate);
        var uri = new Uri(_base, FirewallApiPolicy.FortiBase + path + (vdom is null ? "" : "?vdom=" + Uri.EscapeDataString(vdom)));
        using var response = await _http.SendAsync(new HttpRequestMessage(HttpMethod.Get, uri), ct).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound) return null;
        if (response.StatusCode == HttpStatusCode.Forbidden)
            throw new IOException($"{path}: keine Leserechte (HTTP 403; Profil des API-Benutzers oder Trusted Hosts prüfen)");
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        try
        {
            return await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);
        }
        catch (JsonException)
        {
            // Z. B. eine HTML-Seite eines anderen Dienstes auf diesem Port.
            throw new IOException($"{path}: Antwort ist kein JSON (antwortet nicht wie eine FortiGate)");
        }
    }

    /// <summary>PAN-OS: laufende Konfiguration eines freigegebenen Zweigs (type=config, action=show); Inhalt von &lt;result&gt;.</summary>
    public Task<XElement> PanConfigAsync(string xpath, CancellationToken ct) =>
        PanAsync([new("type", "config"), new("action", "show"), new("xpath", xpath)], config: true, ct);

    /// <summary>PAN-OS: freigegebener Anzeigebefehl (type=op); Inhalt von &lt;result&gt;.</summary>
    public Task<XElement> PanOpAsync(string cmd, CancellationToken ct) => PanAsync([new("type", "op"), new("cmd", cmd)], config: false, ct);

    private async Task<XElement> PanAsync(KeyValuePair<string, string>[] fields, bool config, CancellationToken ct)
    {
        Require(FirewallApiKind.PanOs);
        // POST statt GET: Der Hersteller empfiehlt das, und nichts davon landet in Protokollen von Zwischenstationen.
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, FirewallApiPolicy.PanPath)) { Content = new FormUrlEncodedContent(fields) };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // Nur <response> ist eine Antwort der API; XHTML einer Anmeldeseite wäre auch gültiges XML.
        var root = TryParse(text) is { Name.LocalName: "response" } parsed ? parsed : null;
        var status = root?.Attribute("status")?.Value;
        // Nur der Meldungstext, nie der übrige Inhalt: Eine Fehlerantwort kann Konfiguration samt Geheimnissen enthalten, und die
        // Meldung landet als Hinweis im Dokument.
        var message = root is null ? null : Shorten(string.Concat(root.Descendants("msg").Select(m => m.Value)) is { Length: > 0 } m ? m : null);
        var code = root?.Attribute("code")?.Value;
        // Ungültiger Schlüssel: HTTP 403 mit code="403" („Invalid credentials“). Nach einer angenommenen Anfrage ist derselbe
        // Schlüssel nicht plötzlich falsch: dann fehlt der Rolle ein Recht, und nur dieser Abschnitt fällt aus.
        if (response.StatusCode == HttpStatusCode.Forbidden || code == "403")
            throw _panAccepted
                ? new IOException("PAN-OS: keine Leserechte (HTTP 403; Rolle des API-Administrators prüfen)")
                : AuthErrors.RejectedHere(_host, "HTTPS (PAN-OS-API)");
        // Code 7 („Object not present“) bzw. „No such node“ (je nach Version ohne Code): Der Konfigurationszweig ist nicht
        // eingerichtet (z. B. kein GlobalProtect), kein Fehler. Bei Anzeigebefehlen bleibt es ein Fehler.
        if (config && response.IsSuccessStatusCode && (code == "7" || (status == "error" && message == "No such node")))
            return new XElement("result");
        // Z. B. eine HTML- oder XHTML-Seite eines anderen Dienstes auf diesem Port.
        if (root is null && response.IsSuccessStatusCode)
            throw new IOException("PAN-OS: keine Antwort der PAN-OS-API (antwortet nicht wie eine PAN-OS-Firewall)");
        if (code is "15" or "16")
            throw new IOException($"PAN-OS: keine Leserechte (Code {code}; Rolle des API-Administrators prüfen){(message is null ? "" : ": " + message)}");
        if (!response.IsSuccessStatusCode || root is null || status != "success")
            throw new IOException($"PAN-OS: {(status is null ? $"HTTP {(int)response.StatusCode}" : status)}{(message is null ? "" : ": " + message)}");
        _panAccepted = true;
        return root.Element("result") ?? new XElement("result");
    }

    private static readonly HashSet<string> SophosLoginOk = new(StringComparer.OrdinalIgnoreCase) { "Authentication Successful", "Authetication Successful" };

    /// <summary>Ob Sophos die Anmeldung schon einmal bestätigt hat (dann ist ein späterer Fehler kein falsches Kennwort).</summary>
    public bool SophosLoginAccepted { get; private set; }

    /// <summary>
    /// Sophos: alle Einträge einer freigegebenen Entity (&lt;Get&gt; ohne Filter), je Eintrag ein Element mit dem Namen der
    /// Entity; leer, wenn es keine gibt.
    /// </summary>
    public async Task<IReadOnlyList<XElement>> SophosGetAsync(string entity, CancellationToken ct)
    {
        Require(FirewallApiKind.Sophos);
        AuthErrors.EnsureUsable(_credential);
        // Zugangsdaten stehen bei Sophos in jeder Anfrage; als Formularfeld im Rumpf statt in der Adresse (dort landeten sie in
        // Protokollen). XElement maskiert Sonderzeichen; kein Text wird zusammengesetzt.
        var reqxml = new XElement("Request",
            new XElement("Login", new XElement("Username", _credential.UserName!.Trim()), new XElement("Password", _credential.RevealSecret())),
            new XElement("Get", new XElement(entity))).ToString(SaveOptions.DisableFormatting);
        var content = new MultipartFormDataContent { { new StringContent(reqxml, Encoding.UTF8), "reqxml" } };
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(_base, FirewallApiPolicy.SophosPath)) { Content = content };
        using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        // Nur <Response> ist eine Antwort der API; XHTML einer Anmeldeseite wäre auch gültiges XML.
        var root = TryParse(text) is { Name.LocalName: "Response" } parsed ? parsed : null;
        if (!response.IsSuccessStatusCode || root is null)
            throw new IOException($"Sophos: HTTP {(int)response.StatusCode}, keine Antwort der Sophos-API (antwortet nicht wie eine Sophos Firewall)");
        // Nur die bekannten Erfolgstexte (die Sophos-Dokumentation schreibt auch „Authetication Successful“) gelten als
        // angenommen; jeder andere Anmeldestatus ist eine Ablehnung. Ein zu großzügiger Abgleich schickte ein falsches
        // Kennwort an jeden weiteren Abschnitt und könnte das Konto sperren.
        var login = root.Element("Login")?.Element("status")?.Value.Trim();
        if (login is not null && !SophosLoginOk.Contains(login))
            throw AuthErrors.RejectedHere(_host, "HTTPS (Sophos-API)");
        // Vor dem Status unter <Response>: Fehlende Rechte nach bestätigter Anmeldung kosten nur den Abschnitt.
        if (login is not null) SophosLoginAccepted = true;
        // Allgemeine Fehler (API aus, Adresse nicht freigegeben) stehen als <Status code="…"> direkt unter <Response>.
        if (root.Element("Status") is { } s && s.Attribute("code")?.Value is { } code && !code.StartsWith('2'))
            throw new IOException(code switch
            {
                "532" => "Sophos: API nicht eingeschaltet (Status 532; Verwaltung > API beim Kunden einschalten)",
                "534" => "Sophos: Die Adresse dieses Rechners steht nicht in der API-Freigabeliste der Firewall (Status 534)",
                _ => $"Sophos: Status {code}{(StatusText(s) is { } m ? ": " + m : "")}",
            });
        if (login is null)
            throw new IOException("Sophos: Antwort ohne Anmeldebestätigung (antwortet nicht wie eine Sophos Firewall)");

        var records = new List<XElement>();
        foreach (var item in root.Elements(entity))
        {
            // Ein Eintrag, der nur aus <Status> besteht, ist eine Meldung: „Number of records Zero.“ (ohne Code) heißt leer,
            // ein Code außerhalb 2xx ist ein Fehler (z. B. fehlende Rechte des Profils).
            if (item.Elements().ToList() is [{ Name.LocalName: "Status" } status])
            {
                var statusCode = status.Attribute("code")?.Value;
                if (statusCode is null ? StatusText(status)?.Contains("Zero", StringComparison.OrdinalIgnoreCase) == true : statusCode.StartsWith('2'))
                    continue;
                throw new IOException($"Sophos: {entity}: Status {statusCode ?? "ohne Code"}{(StatusText(status) is { } m ? ": " + m : "")}");
            }
            records.Add(item);
        }
        if (records.Count == 0 && !root.Elements(entity).Any())
            throw new IOException($"Sophos: Antwort enthält keine Angaben zu {entity}");
        return records;
    }

    /// <summary>
    /// Nur der Meldungstext eines &lt;Status&gt; (eigene Textknoten), nie weitere Elemente: Fehlerantworten können Konfiguration
    /// samt Geheimnissen enthalten, und die Meldung landet als Hinweis im Dokument.
    /// </summary>
    private static string? StatusText(XElement status) => Shorten(string.Concat(status.Nodes().OfType<XText>().Select(t => t.Value)));

    private void Require(FirewallApiKind kind)
    {
        if (_kind != kind) throw new InvalidOperationException($"Verbindung ist für {_kind}, nicht für {kind}");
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
        return t.Length > 160 ? t[..160] + "…" : t;
    }

    public void Dispose() => _http.Dispose();
}
