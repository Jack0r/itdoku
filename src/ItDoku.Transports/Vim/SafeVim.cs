using System.Net;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using ItDoku.Core;
using ItDoku.Transports.Http;

namespace ItDoku.Transports.Vim;

/// <summary>Reference to a vSphere object (Managed Object Reference), e.g. HostSystem/host-12.</summary>
public sealed record VimRef(string Type, string Value);

/// <summary>A read object: properties by path; missing paths (e.g. without permission) only as name.</summary>
public sealed record VimObject(VimRef Ref, IReadOnlyDictionary<string, XElement> Properties, IReadOnlyList<string> Missing);

/// <summary>
/// vSphere web service (SOAP, /sdk) for vCenter and ESXi, one instance per target and credential profile.
/// Every SOAP request is a POST to the same path; therefore this class builds all requests itself from a fixed list of
/// read-only methods, and a second check in the handler reads the method name from the body before sending.
/// No views (CreateContainerView) and no filters (CreateFilter), because that creates objects on the server: reading is done
/// with a traversal starting at the root folder. Properties that can contain passwords (extraConfig with guestinfo.*, vApp
/// properties) are never requested.
/// Connection setup as in <see cref="SafeHttp"/>: target range check, no proxy, no redirects, TLS without downloading;
/// self-signed certificates are accepted and logged with fingerprint.
/// </summary>
public sealed class SafeVim : IDisposable
{
    internal static readonly XNamespace Vim = "urn:vim25";
    private static readonly XNamespace Soap = "http://schemas.xmlsoap.org/soap/envelope/";
    private static readonly XNamespace Xsi = "http://www.w3.org/2001/XMLSchema-instance";

    /// <summary>The only methods that are ever sent.</summary>
    internal static readonly HashSet<string> AllowedMethods = new(StringComparer.Ordinal)
    {
        "RetrieveServiceContent", "Login", "Logout",
        "RetrievePropertiesEx", "ContinueRetrievePropertiesEx", "CancelRetrievePropertiesEx",
    };

    /// <summary>
    /// Never request: extraConfig (guestinfo.* often carries passwords of provisioning tools), vApp properties (OVF passwords),
    /// the advanced settings of vCenter (OptionManager.setting: SMTP, SNMP community) and hosts (config.option, advancedOption)
    /// and the whole objects above them that contain these.
    /// </summary>
    internal static readonly string[] BlockedPaths =
        ["config.extraConfig", "config.vAppConfig", "vAppConfig", "setting", "config.option", "configManager.advancedOption"];

    /// <summary>Objects per page; then ContinueRetrievePropertiesEx follows. Only the recording of the test data sets it
    /// smaller.</summary>
    internal static int PageSize { get; set; } = 100;
    /// <summary>Protection against endless loops and oversized environments (RVTools order of magnitude: a few thousand
    /// VMs).</summary>
    public const int MaxObjects = 20000;
    public const int MaxPages = 400;
    /// <summary>Limit for all responses of one query together (a foreign service could ignore the page size).</summary>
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
    /// Target with its own accounts (ESXi directly): a rejected logon does not disable the profile for the run but applies only
    /// to this target (<see cref="AuthErrors.RejectedHere"/>), as with BMCs.
    /// </param>
    public SafeVim(TransportSettings settings, string host, CredentialProfile? credential = null, bool deviceAccounts = false, int port = 443)
    {
        AuthErrors.EnsureUsable(credential);
        if (credential is not null && !settings.TlsCertificates.Enforced)
            throw new ReadOnlyViolationException(Tr("Credentials only with a verified TLS certificate (not with the discovery "
                                                    + "settings)"));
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

    /// <summary>A limit (objects or pages) was reached: the result is incomplete.</summary>
    public bool Truncated { get; private set; }

    /// <summary>Service description without logon (product, version, vCenter or ESXi). Also for detection.</summary>
    public async Task<XElement> ConnectAsync(CancellationToken ct)
    {
        var content = await CallAsync("RetrieveServiceContent", [Ref("_this", new VimRef("ServiceInstance", "ServiceInstance"))], ct).ConfigureAwait(false);
        About = content.Element(Vim + "about") ?? throw new IOException(Tr($"{_target}: response without a service description (not "
                                                                         + $"vSphere?)"));
        RootFolder = ReadRef(content.Element(Vim + "rootFolder"));
        _propertyCollector = ReadRef(content.Element(Vim + "propertyCollector"));
        _sessionManager = ReadRef(content.Element(Vim + "sessionManager"));
        LicenseManager = ReadRef(content.Element(Vim + "licenseManager"));
        if (About.Element(Vim + "apiVersion")?.Value is { Length: > 0 and < 20 } api && api.All(c => char.IsDigit(c) || c == '.'))
            _soapAction = "urn:vim25/" + api;
        return About;
    }

    /// <summary>
    /// Logon with user and password. The password appears only in the body of this one request (via HTTPS to the target).
    /// Rejected: <see cref="AuthenticationFailedException"/> (with device accounts only for this target).
    /// </summary>
    /// <param name="credentialVerified">Profile has already logged on in this run: a rejection then does not disable by
    /// itself.</param>
    public async Task LoginAsync(bool credentialVerified, CancellationToken ct)
    {
        var credential = _credential ?? throw new InvalidOperationException(Tr("Logon without a profile"));
        if (_sessionManager is null) throw new InvalidOperationException(Tr("Call ConnectAsync first"));
        AuthErrors.EnsureUsable(credential);
        var password = credential.RevealSecret();
        // A character forbidden in XML in the password would make sending fail, and the message would name the character (it
        // ends up in the report): reject neutrally beforehand.
        if (password.Any(c => !XmlConvert.IsXmlChar(c) && !char.IsSurrogate(c)))
            throw new IOException(Tr($"{_target}: the profile's password contains a character that cannot be sent"));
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
            // ESXi: the account has no role on this host; it can have one on other hosts.
            if (_deviceAccounts) throw AuthErrors.RejectedHere(_target, "vSphere");
            throw AuthErrors.Denied(_target, "vSphere");
        }
        // From here on there is a session on the server: log off even if the cookie is missing (then without effect).
        _loggedIn = true;
        if (_cookie is null) throw new IOException(Tr($"{_target}: logon without a session cookie"));
    }

    /// <summary>Log off so that no session is left behind (vCenter limits sessions). Errors here do not matter.</summary>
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
            // The session expires on the server anyway; an error here must not hide the actual error.
        }
        _cookie = null;
    }

    /// <summary>
    /// Reads the given properties of all objects of the named types reachable from the root folder (data centers, folders,
    /// clusters, hosts, VMs, datastores, networks). Page by page, with limits.
    /// </summary>
    public async Task<IReadOnlyList<VimObject>> RetrieveInventoryAsync(IReadOnlyDictionary<string, string[]> pathsByType, CancellationToken ct)
    {
        var root = RootFolder ?? throw new InvalidOperationException(Tr("Call ConnectAsync first"));
        var objectSet = new XElement(Vim + "objectSet",
            Ref("obj", root),
            new XElement(Vim + "skip", "false"),
            InventoryTraversal());
        return await RetrieveAsync(pathsByType, objectSet, ct).ConfigureAwait(false);
    }

    /// <summary>Properties of a single object (e.g. LicenseManager); null if it is not delivered.</summary>
    public async Task<VimObject?> RetrieveObjectAsync(VimRef obj, string[] paths, CancellationToken ct)
    {
        var objectSet = new XElement(Vim + "objectSet", Ref("obj", obj), new XElement(Vim + "skip", "false"));
        var result = await RetrieveAsync(new Dictionary<string, string[]> { [obj.Type] = paths }, objectSet, ct).ConfigureAwait(false);
        return result.FirstOrDefault();
    }

    private async Task<IReadOnlyList<VimObject>> RetrieveAsync(IReadOnlyDictionary<string, string[]> pathsByType, XElement objectSet, CancellationToken ct)
    {
        var collector = _propertyCollector ?? throw new InvalidOperationException(Tr("Call ConnectAsync first"));
        foreach (var path in pathsByType.Values.SelectMany(p => p))
            if (IsBlocked(path)) throw new ReadOnlyViolationException(Tr($"Property '{path}' is not read (may contain passwords)"));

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
                    // What was read is kept; the open query ends at the latest with the logoff.
                }
                return result;
            }
            page = await CallAsync("ContinueRetrievePropertiesEx", [Ref("_this", collector), new XElement(Vim + "token", token)], ct).ConfigureAwait(false);
            bytes += _lastResponseBytes;
        }
    }

    /// <summary>
    /// Blocked are the path itself, everything below it (also with a key such as <c>config.extraConfig["guestinfo.x"]</c>) and
    /// every parent path (<c>config</c> would contain it). Case-insensitive so that no spelling slips through.
    /// </summary>
    internal static bool IsBlocked(string path) =>
        BlockedPaths.Any(b => path.Equals(b, StringComparison.OrdinalIgnoreCase)
                              || path.StartsWith(b + ".", StringComparison.OrdinalIgnoreCase)
                              || path.StartsWith(b + "[", StringComparison.OrdinalIgnoreCase)
                              || b.StartsWith(path + ".", StringComparison.OrdinalIgnoreCase));

    /// <summary>Standard traversal (as in RVTools/govc): folders, data centers, clusters and hosts, vApps.</summary>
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
        if (!AllowedMethods.Contains(method)) throw new ReadOnlyViolationException(Tr($"SOAP method '{method}' is not permitted"));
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
            // As in SafeHttp: the runner should recognize the target range violation as such.
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(scope).Throw();
            throw;
        }
        using var response = sent;
        // The response is already buffered (SendAsync reads it completely): ContentLength is the real length even without the
        // header.
        _lastResponseBytes = response.Content.Headers.ContentLength ?? 0;
        // Take the session cookie from every response that sets one (vcsim sets it at login, a real vCenter possibly already
        // at RetrieveServiceContent). It only goes back to the same /sdk address.
        if (response.IsSuccessStatusCode && SessionCookie(response) is { } cookie) _cookie = cookie;
        var body = await ReadBodyAsync(response, ct).ConfigureAwait(false);
        if (body?.Element(Soap + "Fault") is { } fault) throw VimFaultException.From(_target, method, fault);
        if (!response.IsSuccessStatusCode || body is null)
            throw new IOException(Tr($"{_target}: {method} returned HTTP {(int)response.StatusCode}"));
        var reply = body.Element(Vim + method + "Response") ?? throw new IOException(Tr($"{_target}: unexpected response to {method}"));
        return reply.Element(Vim + "returnval") ?? reply;
    }

    private static string? SessionCookie(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return null;
        // Only the session value itself (vmware_soap_session="…"), without path and expiry details.
        return values.Select(v => v.Split(';')[0].Trim()).FirstOrDefault(v => v.StartsWith("vmware_soap_session=", StringComparison.Ordinal));
    }

    private static async Task<XElement?> ReadBodyAsync(HttpResponseMessage response, CancellationToken ct)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var settings = new XmlReaderSettings
        {
            // No DTD and no external references (XXE, entity bombs); the size is already limited by the HttpClient.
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

/// <summary>SOAP fault of the vSphere service; <see cref="Fault"/> is the fault type (e.g. InvalidLogin,
/// NoPermission).</summary>
public sealed class VimFaultException(string message, string fault) : IOException(message)
{
    public string Fault { get; } = fault;

    internal static VimFaultException From(string target, string method, XElement fault)
    {
        var detail = fault.Element("detail")?.Elements().FirstOrDefault();
        var type = detail?.Attribute(XName.Get("type", "http://www.w3.org/2001/XMLSchema-instance"))?.Value?.Split(':')[^1]
                   ?? detail?.Name.LocalName ?? "";
        var text = fault.Element("faultstring")?.Value ?? "";
        text = TextLimit.Shorten(text, 300);
        return new VimFaultException(Tr($"{target}: {method} rejected ({(type.Length > 0 ? type + ": " : "")}{text})"), type);
    }
}

/// <summary>
/// Second, independent block in front of the network: only POST to /sdk over HTTPS, only allowed methods (read from the body),
/// no blocked properties, no "all properties". Audit entry per call with method name.
/// </summary>
/// <param name="certificatesChecked">false only for device discovery: then only RetrieveServiceContent (without logon, without
/// cookie).</param>
internal sealed class VimGuardHandler(IAuditSink audit, bool certificatesChecked = true) : DelegatingHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException(Tr("Request without a target"));
        var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var (method, reason) = Check(request.Method, uri, body);
        if (reason is null && !certificatesChecked && (method != "RetrieveServiceContent" || request.Headers.Contains("Cookie")))
            reason = Tr("vSphere: without a verified TLS certificate (device discovery) only RetrieveServiceContent");
        var operation = $"SOAP {method ?? "?"}";
        if (reason is not null)
        {
            audit.Record(uri.Host, "SOAP", operation, Tr("blocked"), reason);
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
            audit.Record(uri.Host, "SOAP", operation, Tr("Error"), ex.Innermost().GetType().Name);
            throw;
        }
    }

    internal static (string? Method, string? Reason) Check(HttpMethod method, Uri uri, string body)
    {
        if (method != HttpMethod.Post) return (null, Tr("vSphere: only POST to the web service"));
        if (uri.Scheme != Uri.UriSchemeHttps) return (null, Tr("vSphere: only over HTTPS (the logon contains the password)"));
        if (!string.Equals(uri.AbsolutePath, "/sdk", StringComparison.Ordinal) || uri.Query.Length > 0) return (null, Tr("vSphere: only the path /sdk"));
        XElement? call;
        try
        {
            using var reader = XmlReader.Create(new StringReader(body), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            var doc = XDocument.Load(reader);
            // Strict: envelope with exactly one Body and nothing else (no Header, no second Body), containing exactly one call.
            XNamespace soap = "http://schemas.xmlsoap.org/soap/envelope/";
            var parts = doc.Root?.Name == soap + "Envelope" ? doc.Root.Elements().ToList() : [];
            var calls = parts.Count == 1 && parts[0].Name == soap + "Body" ? parts[0].Elements().ToList() : [];
            call = calls.Count == 1 ? calls[0] : null;
        }
        catch (XmlException)
        {
            call = null;
        }
        if (call is null) return (null, Tr("vSphere: request not readable or containing several calls"));
        var name = call.Name.LocalName;
        if (call.Name.Namespace != SafeVim.Vim || !SafeVim.AllowedMethods.Contains(name)) return (name, Tr($"vSphere: method '{name}' is not permitted"));
        // By local name, in whatever namespace: a server that reads namespaces loosely would otherwise see them.
        if (call.Descendants().Any(a => a.Name.LocalName == "all" && a.Value.Trim() != "false")) return (name, Tr("vSphere: \"all properties\" is not allowed"));
        if (call.Descendants().FirstOrDefault(p => p.Name.LocalName == "pathSet" && SafeVim.IsBlocked(p.Value.Trim())) is { } blocked)
            return (name, Tr($"vSphere: property '{blocked.Value}' is not read"));
        return (name, null);
    }
}
