using System.Net;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using ItDoku.Core;
using ItDoku.Transports.Http;

namespace ItDoku.Transports.Vim;

/// <summary>Verweis auf ein vSphere-Objekt (Managed Object Reference), z. B. HostSystem/host-12.</summary>
public sealed record VimRef(string Type, string Value);

/// <summary>Ein gelesenes Objekt: Eigenschaften nach Pfad; fehlende Pfade (z. B. ohne Recht) nur als Name.</summary>
public sealed record VimObject(VimRef Ref, IReadOnlyDictionary<string, XElement> Properties, IReadOnlyList<string> Missing);

/// <summary>
/// vSphere-Webdienst (SOAP, /sdk) für vCenter und ESXi, eine Instanz je Ziel und Zugangsprofil.
/// Jede SOAP-Anfrage ist ein POST an denselben Pfad; deshalb baut diese Klasse alle Anfragen selbst aus einer festen
/// Liste nur lesender Methoden, und eine zweite Prüfung im Handler liest vor dem Senden den Methodennamen aus dem Rumpf.
/// Keine Ansichten (CreateContainerView) und keine Filter (CreateFilter), weil das Objekte auf dem Server anlegt:
/// Gelesen wird mit einer Traversierung ab dem Root-Ordner. Eigenschaften, in denen Kennwörter stehen können
/// (extraConfig mit guestinfo.*, vApp-Eigenschaften), werden nie angefragt.
/// Verbindungsaufbau wie <see cref="SafeHttp"/>: Zielbereich-Prüfung, kein Proxy, keine Weiterleitungen, TLS ohne
/// Nachladen; selbstsignierte Zertifikate werden akzeptiert und mit Fingerabdruck protokolliert.
/// </summary>
public sealed class SafeVim : IDisposable
{
    internal static readonly XNamespace Vim = "urn:vim25";
    private static readonly XNamespace Soap = "http://schemas.xmlsoap.org/soap/envelope/";
    private static readonly XNamespace Xsi = "http://www.w3.org/2001/XMLSchema-instance";

    /// <summary>Die einzigen Methoden, die je gesendet werden.</summary>
    internal static readonly HashSet<string> AllowedMethods = new(StringComparer.Ordinal)
    {
        "RetrieveServiceContent", "Login", "Logout",
        "RetrievePropertiesEx", "ContinueRetrievePropertiesEx", "CancelRetrievePropertiesEx",
    };

    /// <summary>
    /// Nie anfragen: extraConfig (guestinfo.* trägt oft Kennwörter von Bereitstellungswerkzeugen), vApp-Eigenschaften
    /// (OVF-Kennwörter), die erweiterten Einstellungen von vCenter (OptionManager.setting: SMTP, SNMP-Community) und
    /// Hosts (config.option, advancedOption) und die ganzen Objekte darüber, die das enthalten.
    /// </summary>
    internal static readonly string[] BlockedPaths =
        ["config.extraConfig", "config.vAppConfig", "vAppConfig", "setting", "config.option", "configManager.advancedOption"];

    /// <summary>Objekte je Seite; danach folgt ContinueRetrievePropertiesEx. Nur die Aufnahme der Testdaten setzt sie kleiner.</summary>
    internal static int PageSize { get; set; } = 100;
    /// <summary>Schutz vor Endlosschleifen und übergroßen Umgebungen (RVTools-Größenordnung: einige Tausend VMs).</summary>
    public const int MaxObjects = 20000;
    public const int MaxPages = 400;
    /// <summary>Obergrenze der Antworten einer Abfrage zusammen (ein fremder Dienst könnte die Seitengröße ignorieren).</summary>
    public const long MaxBytesPerQuery = 512L * 1024 * 1024;

    private const string SdkPath = "/sdk";

    private readonly HttpClient _client;
    private readonly CredentialProfile? _credential;
    private readonly bool _deviceAccounts;
    private readonly Uri _sdk;
    private readonly string _target;
    private string? _cookie;
    private string _soapAction = "urn:vim25/6.5";
    private VimRef? _propertyCollector;
    private VimRef? _sessionManager;
    private bool _loggedIn;
    private long _lastResponseBytes;
    private readonly TlsCertificateStore _certificates;

    /// <param name="deviceAccounts">
    /// Ziel mit eigenen Konten (ESXi direkt): Eine abgelehnte Anmeldung sperrt das Profil nicht für den Lauf, sondern
    /// gilt nur für dieses Ziel (<see cref="AuthErrors.RejectedHere"/>), wie bei BMCs.
    /// </param>
    public SafeVim(TransportSettings settings, string host, CredentialProfile? credential = null, bool deviceAccounts = false, int port = 443)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential is not null && !settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException("Zugangsdaten nur mit geprüftem TLS-Zertifikat (nicht mit den Einstellungen der Gerätesuche)");
        _credential = credential;
        _deviceAccounts = deviceAccounts;
        _target = host;
        _certificates = settings.TlsCertificates;
        _sdk = new UriBuilder(Uri.UriSchemeHttps, host, port, SdkPath).Uri;
        var guard = new VimGuardHandler(settings.Audit, settings.TlsCertificates.Enforced) { InnerHandler = SafeHttp.CreateSocketsHandler(settings) };
        _client = new HttpClient(guard, disposeHandler: true)
        {
            Timeout = settings.Timeout,
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            MaxResponseContentBufferSize = SafeHttp.MaxResponseBytes,
        };
        _client.DefaultRequestHeaders.UserAgent.ParseAdd("ItDoku/0.1");
    }

    public XElement? About { get; private set; }
    public VimRef? RootFolder { get; private set; }
    public VimRef? LicenseManager { get; private set; }

    /// <summary>Eine Grenze (Objekte oder Seiten) wurde erreicht: Das Ergebnis ist unvollständig.</summary>
    public bool Truncated { get; private set; }

    /// <summary>Dienstbeschreibung ohne Anmeldung (Produkt, Version, vCenter oder ESXi). Auch für die Erkennung.</summary>
    public async Task<XElement> ConnectAsync(CancellationToken ct)
    {
        var content = await CallAsync("RetrieveServiceContent", [Ref("_this", new VimRef("ServiceInstance", "ServiceInstance"))], ct).ConfigureAwait(false);
        About = content.Element(Vim + "about") ?? throw new IOException($"{_target}: Antwort ohne Dienstbeschreibung (kein vSphere?)");
        RootFolder = ReadRef(content.Element(Vim + "rootFolder"));
        _propertyCollector = ReadRef(content.Element(Vim + "propertyCollector"));
        _sessionManager = ReadRef(content.Element(Vim + "sessionManager"));
        LicenseManager = ReadRef(content.Element(Vim + "licenseManager"));
        if (About.Element(Vim + "apiVersion")?.Value is { Length: > 0 and < 20 } api && api.All(c => char.IsDigit(c) || c == '.'))
            _soapAction = "urn:vim25/" + api;
        return About;
    }

    /// <summary>
    /// Anmeldung mit Benutzer und Kennwort. Das Kennwort steht nur im Rumpf dieser einen Anfrage (über HTTPS an das
    /// Ziel). Abgelehnt: <see cref="AuthenticationFailedException"/> (bei Geräte-Konten nur für dieses Ziel).
    /// </summary>
    /// <param name="credentialVerified">Profil hat sich in diesem Lauf schon angemeldet: Ablehnung sperrt dann nicht selbst.</param>
    public async Task LoginAsync(bool credentialVerified, CancellationToken ct)
    {
        var credential = _credential ?? throw new InvalidOperationException("Anmeldung ohne Profil");
        if (_sessionManager is null) throw new InvalidOperationException("Erst ConnectAsync");
        AuthErrors.EnsureUsable(credential);
        var password = credential.RevealSecret();
        // Ein in XML verbotenes Zeichen im Kennwort ließe das Senden scheitern, und die Meldung nennte das Zeichen
        // (sie landet im Bericht): vorher neutral ablehnen.
        if (password.Any(c => !XmlConvert.IsXmlChar(c) && !char.IsSurrogate(c)))
            throw new IOException($"{_target}: Das Kennwort des Profils enthält ein Zeichen, das nicht gesendet werden kann");
        try
        {
            await CallAsync("Login",
            [
                Ref("_this", _sessionManager),
                new XElement(Vim + "userName", credential.UserName ?? ""),
                new XElement(Vim + "password", password),
            ], ct).ConfigureAwait(false);
        }
        catch (VimFaultException f) when (f.Fault is "InvalidLogin" or "InvalidLoginFault")
        {
            if (_deviceAccounts) throw AuthErrors.RejectedHere(_target, "vSphere");
            throw credentialVerified ? AuthErrors.Denied(_target, "vSphere") : AuthErrors.Fail(credential, _target, "vSphere");
        }
        catch (VimFaultException f) when (f.Fault is "NoPermission" or "NoPermissionFault")
        {
            // ESXi: Das Konto hat an diesem Host keine Rolle; an anderen Hosts kann es eine haben.
            if (_deviceAccounts) throw AuthErrors.RejectedHere(_target, "vSphere");
            throw AuthErrors.Denied(_target, "vSphere");
        }
        // Ab hier gibt es eine Sitzung auf dem Server: Abmelden auch, wenn das Cookie fehlt (dann ohne Wirkung).
        _loggedIn = true;
        if (_cookie is null) throw new IOException($"{_target}: Anmeldung ohne Sitzungs-Cookie");
    }

    /// <summary>Abmelden, damit keine Sitzung zurückbleibt (vCenter begrenzt Sitzungen). Fehler hier sind egal.</summary>
    public async Task LogoutAsync(CancellationToken ct)
    {
        if (!_loggedIn || _sessionManager is null) return;
        _loggedIn = false;
        try
        {
            await CallAsync("Logout", [Ref("_this", _sessionManager)], ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not (OutOfMemoryException or StackOverflowException))
        {
            // Die Sitzung läuft auf dem Server ohnehin ab; ein Fehler hier darf den eigentlichen Fehler nicht verdecken.
        }
        _cookie = null;
    }

    /// <summary>
    /// Liest die angegebenen Eigenschaften aller Objekte der genannten Typen, die vom Root-Ordner aus erreichbar sind
    /// (Rechenzentren, Ordner, Cluster, Hosts, VMs, Datastores, Netzwerke). Seitenweise, mit Obergrenzen.
    /// </summary>
    public async Task<IReadOnlyList<VimObject>> RetrieveInventoryAsync(IReadOnlyDictionary<string, string[]> pathsByType, CancellationToken ct)
    {
        var root = RootFolder ?? throw new InvalidOperationException("Erst ConnectAsync");
        var objectSet = new XElement(Vim + "objectSet",
            Ref("obj", root),
            new XElement(Vim + "skip", "false"),
            InventoryTraversal());
        return await RetrieveAsync(pathsByType, objectSet, ct).ConfigureAwait(false);
    }

    /// <summary>Eigenschaften eines einzelnen Objekts (z. B. LicenseManager); null, wenn es nicht geliefert wird.</summary>
    public async Task<VimObject?> RetrieveObjectAsync(VimRef obj, string[] paths, CancellationToken ct)
    {
        var objectSet = new XElement(Vim + "objectSet", Ref("obj", obj), new XElement(Vim + "skip", "false"));
        var result = await RetrieveAsync(new Dictionary<string, string[]> { [obj.Type] = paths }, objectSet, ct).ConfigureAwait(false);
        return result.FirstOrDefault();
    }

    private async Task<IReadOnlyList<VimObject>> RetrieveAsync(IReadOnlyDictionary<string, string[]> pathsByType, XElement objectSet, CancellationToken ct)
    {
        var collector = _propertyCollector ?? throw new InvalidOperationException("Erst ConnectAsync");
        foreach (var path in pathsByType.Values.SelectMany(p => p))
            if (IsBlocked(path)) throw new ReadOnlyViolationException($"Eigenschaft '{path}' wird nicht gelesen (kann Kennwörter enthalten)");

        var spec = new XElement(Vim + "specSet",
            pathsByType.Select(kv => new XElement(Vim + "propSet",
                new XElement(Vim + "type", kv.Key),
                new XElement(Vim + "all", "false"),
                kv.Value.Select(p => new XElement(Vim + "pathSet", p)))),
            objectSet);
        var result = new List<VimObject>();
        var page = await CallAsync("RetrievePropertiesEx",
            [Ref("_this", collector), spec, new XElement(Vim + "options", new XElement(Vim + "maxObjects", PageSize))], ct).ConfigureAwait(false);
        var bytes = _lastResponseBytes;
        for (var pages = 1; ; pages++)
        {
            foreach (var o in page.Elements(Vim + "objects"))
            {
                if (result.Count >= MaxObjects) break;
                result.Add(ReadObject(o));
            }
            var token = page.Element(Vim + "token")?.Value;
            if (string.IsNullOrEmpty(token)) return result;
            if (result.Count >= MaxObjects || pages >= MaxPages || bytes >= MaxBytesPerQuery)
            {
                Truncated = true;
                try
                {
                    await CallAsync("CancelRetrievePropertiesEx", [Ref("_this", collector), new XElement(Vim + "token", token)], ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or HttpRequestException or XmlException
                                               || ex is OperationCanceledException && !ct.IsCancellationRequested)
                {
                    // Das Gelesene bleibt; die offene Abfrage endet spätestens mit dem Abmelden.
                }
                return result;
            }
            page = await CallAsync("ContinueRetrievePropertiesEx", [Ref("_this", collector), new XElement(Vim + "token", token)], ct).ConfigureAwait(false);
            bytes += _lastResponseBytes;
        }
    }

    /// <summary>
    /// Gesperrt sind der Pfad selbst, alles darunter (auch mit Schlüssel wie <c>config.extraConfig["guestinfo.x"]</c>)
    /// und jeder übergeordnete Pfad (<c>config</c> enthielte ihn mit). Groß/klein egal, damit keine Schreibweise durchrutscht.
    /// </summary>
    internal static bool IsBlocked(string path) =>
        BlockedPaths.Any(b => path.Equals(b, StringComparison.OrdinalIgnoreCase)
                              || path.StartsWith(b + ".", StringComparison.OrdinalIgnoreCase)
                              || path.StartsWith(b + "[", StringComparison.OrdinalIgnoreCase)
                              || b.StartsWith(path + ".", StringComparison.OrdinalIgnoreCase));

    /// <summary>Standard-Traversierung (wie RVTools/govc): Ordner, Rechenzentren, Cluster und Hosts, vApps.</summary>
    private static IEnumerable<XElement> InventoryTraversal()
    {
        XElement Traversal(string name, string type, string path, params string[] next) =>
            new(Vim + "selectSet", new XAttribute(Xsi + "type", "TraversalSpec"),
                new XElement(Vim + "name", name),
                new XElement(Vim + "type", type),
                new XElement(Vim + "path", path),
                new XElement(Vim + "skip", "false"),
                next.Select(n => new XElement(Vim + "selectSet", new XElement(Vim + "name", n))));

        string[] all = ["folder", "dcVm", "dcHost", "dcDatastore", "dcNetwork", "crHost", "vappVm"];
        yield return Traversal("folder", "Folder", "childEntity", all);
        yield return Traversal("dcVm", "Datacenter", "vmFolder", "folder");
        yield return Traversal("dcHost", "Datacenter", "hostFolder", "folder");
        yield return Traversal("dcDatastore", "Datacenter", "datastoreFolder", "folder");
        yield return Traversal("dcNetwork", "Datacenter", "networkFolder", "folder");
        yield return Traversal("crHost", "ComputeResource", "host");
        yield return Traversal("vappVm", "VirtualApp", "vm");
    }

    private static VimObject ReadObject(XElement o)
    {
        var obj = ReadRef(o.Element(Vim + "obj")) ?? new VimRef("?", "?");
        var props = new Dictionary<string, XElement>(StringComparer.Ordinal);
        foreach (var p in o.Elements(Vim + "propSet"))
            if (p.Element(Vim + "name")?.Value is { } name && p.Element(Vim + "val") is { } val)
                props[name] = val;
        var missing = o.Elements(Vim + "missingSet").Select(m => m.Element(Vim + "path")?.Value).OfType<string>().ToArray();
        return new VimObject(obj, props, missing);
    }

    internal static VimRef? ReadRef(XElement? e) =>
        e?.Attribute("type")?.Value is { } type ? new VimRef(type, e.Value) : null;

    private static XElement Ref(string name, VimRef r) => new(Vim + name, new XAttribute("type", r.Type), r.Value);

    private async Task<XElement> CallAsync(string method, IEnumerable<XElement> args, CancellationToken ct)
    {
        if (!AllowedMethods.Contains(method)) throw new ReadOnlyViolationException($"SOAP-Methode '{method}' ist nicht freigegeben");
        var envelope = new XDocument(new XElement(Soap + "Envelope",
            new XAttribute(XNamespace.Xmlns + "soapenv", Soap), new XAttribute(XNamespace.Xmlns + "vim25", Vim), new XAttribute(XNamespace.Xmlns + "xsi", Xsi),
            new XElement(Soap + "Body", new XElement(Vim + method, args))));
        using var request = new HttpRequestMessage(HttpMethod.Post, _sdk)
        {
            Content = new StringContent(envelope.ToString(SaveOptions.DisableFormatting), Encoding.UTF8, "text/xml"),
        };
        request.Headers.TryAddWithoutValidation("SOAPAction", _soapAction);
        if (_cookie is not null) request.Headers.TryAddWithoutValidation("Cookie", _cookie);

        HttpResponseMessage sent;
        try
        {
            sent = await _client.SendAsync(request, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException ex) when (_certificates.Changed(ex, _sdk) is { } changed)
        {
            throw changed;
        }
        catch (HttpRequestException ex) when (SafeHttp.FirstScopeViolation(ex) is { } scope)
        {
            // Wie bei SafeHttp: Der Runner soll den Verstoß gegen den Zielbereich als solchen erkennen.
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(scope).Throw();
            throw;
        }
        using var response = sent;
        // Die Antwort ist schon gepuffert (SendAsync liest sie ganz): ContentLength ist auch ohne Kopfzeile die echte Länge.
        _lastResponseBytes = response.Content.Headers.ContentLength ?? 0;
        // Das Sitzungs-Cookie aus jeder Antwort übernehmen, die eins setzt (vcsim setzt es beim Login, ein echtes
        // vCenter womöglich schon bei RetrieveServiceContent). Es geht nur an dieselbe /sdk-Adresse zurück.
        if (response.IsSuccessStatusCode && SessionCookie(response) is { } cookie) _cookie = cookie;
        var body = await ReadBodyAsync(response, ct).ConfigureAwait(false);
        if (body?.Element(Soap + "Fault") is { } fault) throw VimFaultException.From(_target, method, fault);
        if (!response.IsSuccessStatusCode || body is null)
            throw new IOException($"{_target}: {method} lieferte HTTP {(int)response.StatusCode}");
        var reply = body.Element(Vim + method + "Response") ?? throw new IOException($"{_target}: unerwartete Antwort auf {method}");
        return reply.Element(Vim + "returnval") ?? reply;
    }

    private static string? SessionCookie(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return null;
        // Nur der Sitzungswert selbst (vmware_soap_session="…"), ohne Pfad- und Ablaufangaben.
        return values.Select(v => v.Split(';')[0].Trim()).FirstOrDefault(v => v.StartsWith("vmware_soap_session=", StringComparison.Ordinal));
    }

    private static async Task<XElement?> ReadBodyAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var settings = new XmlReaderSettings
        {
            // Keine DTD und keine externen Verweise (XXE, Entity-Bomben); die Größe begrenzt schon der HttpClient.
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            IgnoreComments = true,
            Async = true,
        };
        try
        {
            using var reader = XmlReader.Create(stream, settings);
            var doc = await XDocument.LoadAsync(reader, LoadOptions.None, ct).ConfigureAwait(false);
            return doc.Root?.Element(Soap + "Body");
        }
        catch (XmlException) when (!response.IsSuccessStatusCode)
        {
            return null;
        }
    }

    public void Dispose() => _client.Dispose();
}

/// <summary>SOAP-Fehler des vSphere-Dienstes; <see cref="Fault"/> ist der Fehlertyp (z. B. InvalidLogin, NoPermission).</summary>
public sealed class VimFaultException(string message, string fault) : IOException(message)
{
    public string Fault { get; } = fault;

    internal static VimFaultException From(string target, string method, XElement fault)
    {
        var detail = fault.Element("detail")?.Elements().FirstOrDefault();
        var type = detail?.Attribute(XName.Get("type", "http://www.w3.org/2001/XMLSchema-instance"))?.Value?.Split(':')[^1]
                   ?? detail?.Name.LocalName ?? "";
        var text = fault.Element("faultstring")?.Value ?? "";
        if (text.Length > 300) text = text[..300] + "…";
        return new VimFaultException($"{target}: {method} abgelehnt ({(type.Length > 0 ? type + ": " : "")}{text})", type);
    }
}

/// <summary>
/// Zweite, unabhängige Sperre vor dem Netz: nur POST an /sdk über HTTPS, nur freigegebene Methoden (aus dem Rumpf
/// gelesen), keine gesperrten Eigenschaften, kein „alle Eigenschaften“. Audit-Eintrag je Aufruf mit Methodenname.
/// </summary>
/// <param name="certificatesChecked">false nur für die Gerätesuche: dann allein RetrieveServiceContent (ohne Anmeldung, ohne Cookie).</param>
internal sealed class VimGuardHandler(IAuditSink audit, bool certificatesChecked = true) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("Anfrage ohne Ziel");
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var (method, reason) = Check(request.Method, uri, body);
        if (reason is null && !certificatesChecked && (method != "RetrieveServiceContent" || request.Headers.Contains("Cookie")))
            reason = "vSphere: ohne geprüftes TLS-Zertifikat (Gerätesuche) nur RetrieveServiceContent";
        var operation = $"SOAP {method ?? "?"}";
        if (reason is not null)
        {
            audit.Record(uri.Host, "SOAP", operation, "blockiert", reason);
            throw new ReadOnlyViolationException(reason);
        }
        request.Version = HttpVersion.Version11;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        try
        {
            var response = await base.SendAsync(request, ct).ConfigureAwait(false);
            audit.Record(uri.Host, "SOAP", operation, ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture));
            return response;
        }
        catch (Exception ex)
        {
            audit.Record(uri.Host, "SOAP", operation, "Fehler", ex.Innermost().GetType().Name);
            throw;
        }
    }

    internal static (string? Method, string? Reason) Check(HttpMethod method, Uri uri, string body)
    {
        if (method != HttpMethod.Post) return (null, "vSphere: nur POST an den Webdienst");
        if (uri.Scheme != Uri.UriSchemeHttps) return (null, "vSphere: nur über HTTPS (die Anmeldung enthält das Kennwort)");
        if (!string.Equals(uri.AbsolutePath, "/sdk", StringComparison.Ordinal) || uri.Query.Length > 0) return (null, "vSphere: nur der Pfad /sdk");
        XElement? call;
        try
        {
            using var reader = XmlReader.Create(new StringReader(body), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            var doc = XDocument.Load(reader);
            // Streng: Umschlag mit genau einem Body und sonst nichts (kein Header, kein zweiter Body), darin genau ein Aufruf.
            XNamespace soap = "http://schemas.xmlsoap.org/soap/envelope/";
            var parts = doc.Root?.Name == soap + "Envelope" ? doc.Root.Elements().ToList() : [];
            var calls = parts.Count == 1 && parts[0].Name == soap + "Body" ? parts[0].Elements().ToList() : [];
            call = calls.Count == 1 ? calls[0] : null;
        }
        catch (XmlException)
        {
            call = null;
        }
        if (call is null) return (null, "vSphere: Anfrage nicht lesbar oder mit mehreren Aufrufen");
        var name = call.Name.LocalName;
        if (call.Name.Namespace != SafeVim.Vim || !SafeVim.AllowedMethods.Contains(name)) return (name, $"vSphere: Methode '{name}' ist nicht freigegeben");
        // Nach dem lokalen Namen, gleich in welchem Namensraum: Ein Server, der Namensräume locker liest, sähe sie sonst.
        if (call.Descendants().Any(a => a.Name.LocalName == "all" && a.Value.Trim() != "false")) return (name, "vSphere: „alle Eigenschaften“ ist nicht erlaubt");
        if (call.Descendants().FirstOrDefault(p => p.Name.LocalName == "pathSet" && SafeVim.IsBlocked(p.Value.Trim())) is { } blocked)
            return (name, $"vSphere: Eigenschaft '{blocked.Value}' wird nicht gelesen");
        return (name, null);
    }
}
