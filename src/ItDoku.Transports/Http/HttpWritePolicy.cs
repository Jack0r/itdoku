using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace ItDoku.Transports.Http;

/// <summary>
/// Exceptions to pure reading for HTTP. Default: only GET/HEAD.
/// The only things that can be allowed are logon endpoints (POST), logout by POST (e.g. Veeam: invalidate the token) and ending
/// the own session previously created by POST (DELETE exactly on its Location, which must be a direct child of the logon path).
/// This frees session slots on BMCs (iDRAC/iLO) without any other DELETE being possible.
/// </summary>
public sealed class HttpWritePolicy
{
    private enum PostKind { Login, Session, Logout }

    private readonly List<(Regex Path, PostKind Kind)> _posts = [];
    private readonly ConcurrentDictionary<string, byte> _ownResources = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Only GET/HEAD.</summary>
    public static HttpWritePolicy ReadOnly => new();

    /// <summary>
    /// Firewall API: only requests from the allow list of the respective API (<see cref="FirewallApiPolicy"/>), checked
    /// including parameters and content. No HEAD, no logon or logout exceptions.
    /// </summary>
    internal static HttpWritePolicy ForFirewall(FirewallApiKind kind) => new() { Firewall = kind };

    /// <summary>Set if this policy applies to a firewall API.</summary>
    internal FirewallApiKind? Firewall { get; private init; }

    /// <summary>
    /// WLAN controller API: only requests from the allow list (<see cref="WlanApiPolicy"/>), including parameters and, on
    /// logon, the content. Logon and logout are listed there, not in the exceptions of this class: this way a rejection applies
    /// only to the device (the controller's own accounts), never to the run.
    /// </summary>
    internal static HttpWritePolicy ForWlan(WlanApiKind kind) => new() { Wlan = kind };

    /// <summary>Set if this policy applies to a WLAN controller API.</summary>
    internal WlanApiKind? Wlan { get; private init; }

    /// <summary>
    /// Storage API: only requests from the allow list (<see cref="StorageApiPolicy"/>), literally including parameters. No HEAD.
    /// ONTAP: only GET, Basic on every request. PowerStore: password only on the logon (GET login_session), plus logout as the
    /// only POST, without content. Unity like PowerStore, logout with fixed content. HPE WSAPI: logon as the only POST (content
    /// only from <see cref="HpeLoginContent"/>), logout as the only DELETE, only on the own session.
    /// </summary>
    internal static HttpWritePolicy ForStorage(StorageApiKind kind) => new() { Storage = kind };

    /// <summary>Set if this policy applies to a storage API.</summary>
    internal StorageApiKind? Storage { get; private init; }

    /// <summary>POST to a session endpoint; the returned Location may later be closed by DELETE.</summary>
    public HttpWritePolicy AllowSessionLogin(string pathPattern)
    {
        _posts.Add((Compile(pathPattern), PostKind.Session));
        return this;
    }

    /// <summary>POST to a token/login endpoint without a subsequent DELETE.</summary>
    public HttpWritePolicy AllowLoginPost(string pathPattern)
    {
        _posts.Add((Compile(pathPattern), PostKind.Login));
        return this;
    }

    /// <summary>
    /// POST that ends the own logon (e.g. revoke the token). A rejection there (expired token) is not a logon error and does
    /// not disable the profile.
    /// </summary>
    public HttpWritePolicy AllowLogoutPost(string pathPattern)
    {
        _posts.Add((Compile(pathPattern), PostKind.Logout));
        return this;
    }

    internal bool IsLoginPost(HttpMethod method, Uri uri) => IsPost(method, uri, PostKind.Login, PostKind.Session);

    internal bool IsLogoutPost(HttpMethod method, Uri uri) => IsPost(method, uri, PostKind.Logout);

    private bool IsPost(HttpMethod method, Uri uri, params PostKind[] kinds) =>
        method == HttpMethod.Post && _posts.Any(p => kinds.Contains(p.Kind) && p.Path.IsMatch(uri.AbsolutePath));

    internal bool IsAllowed(HttpMethod method, Uri uri, out string reason)
    {
        if (Firewall is { } kind)
        {
            var ok = FirewallApiPolicy.MethodAllowed(kind, method);
            reason = ok ? Tr("Firewall API (allow list)") : Tr($"{method} is not allowed on the {kind} firewall API");
            return ok;
        }
        if (Wlan is { } wlan)
        {
            var ok = WlanApiPolicy.MethodAllowed(wlan, method);
            reason = ok ? Tr("WLAN controller API (allow list)") : Tr($"{method} is not allowed on the {wlan} WLAN controller API");
            return ok;
        }
        if (Storage is { } storage)
        {
            var ok = StorageApiPolicy.MethodAllowed(storage, method);
            reason = ok ? Tr("Storage API (allow list)") : Tr($"{method} is not allowed on the {storage} storage API");
            return ok;
        }
        if (method == HttpMethod.Get || method == HttpMethod.Head)
        {
            reason = Tr("read");
            return true;
        }
        if (IsLoginPost(method, uri))
        {
            reason = Tr("permitted logon endpoint");
            return true;
        }
        if (IsLogoutPost(method, uri))
        {
            reason = Tr("permitted logoff endpoint");
            return true;
        }
        if (method == HttpMethod.Delete && _ownResources.ContainsKey(Key(uri)))
        {
            reason = Tr("logoff of own session");
            return true;
        }
        reason = Tr($"{method} {uri.AbsolutePath} is not allowed (read only)");
        return false;
    }

    internal void TrackCreated(Uri requestUri, HttpResponseMessage response)
    {
        if (!_posts.Any(p => p.Kind == PostKind.Session && p.Path.IsMatch(requestUri.AbsolutePath))) return;
        if (response.Headers.Location is not { } location) return;
        var absolute = location.IsAbsoluteUri ? location : new Uri(requestUri, location);
        if (!string.Equals(absolute.Authority, requestUri.Authority, StringComparison.OrdinalIgnoreCase)) return;
        // Only a session directly below the logon path (…/Sessions/<id>) may be deleted later, not for instance a user account
        // that a faulty device reports as Location.
        var parent = requestUri.AbsolutePath.TrimEnd('/') + "/";
        var path = absolute.AbsolutePath.TrimEnd('/');
        if (!path.StartsWith(parent, StringComparison.OrdinalIgnoreCase)) return;
        var rest = path[parent.Length..];
        if (rest.Length == 0 || rest.Contains('/')) return;
        _ownResources[Key(absolute)] = 0;
    }

    internal void ForgetResource(Uri uri) => _ownResources.TryRemove(Key(uri), out _);

    private static string Key(Uri uri) => uri.GetLeftPart(UriPartial.Path).TrimEnd('/');

    private static Regex Compile(string pattern) =>
        new("^(?:" + pattern.TrimStart('^').TrimEnd('$') + ")/?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
}
