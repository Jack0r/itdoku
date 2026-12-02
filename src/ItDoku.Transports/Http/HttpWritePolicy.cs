using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace ItDoku.Transports.Http;

/// <summary>
/// Ausnahmen vom reinen Lesen für HTTP. Standard: nur GET/HEAD.
/// Erlaubt werden können ausschließlich Anmelde-Endpunkte (POST), das Abmelden per POST
/// (z. B. Veeam: Token ungültig machen) und das Abmelden der eigenen, zuvor per POST
/// angelegten Sitzung (DELETE genau auf deren Location, die ein direktes Kind des Anmelde-Pfads
/// sein muss). So werden Session-Slots auf BMCs (iDRAC/iLO) freigegeben, ohne dass irgendein
/// anderes DELETE möglich ist.
/// </summary>
public sealed class HttpWritePolicy
{
    private enum PostKind { Login, Session, Logout }

    private readonly List<(Regex Path, PostKind Kind)> _posts = [];
    private readonly ConcurrentDictionary<string, byte> _ownResources = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Nur GET/HEAD.</summary>
    public static HttpWritePolicy ReadOnly => new();

    /// <summary>
    /// Firewall-API: nur Anfragen von der Freigabeliste der jeweiligen API (<see cref="FirewallApiPolicy"/>), geprüft samt
    /// Parametern und Inhalt. Kein HEAD, keine Anmelde- oder Abmelde-Ausnahmen.
    /// </summary>
    internal static HttpWritePolicy ForFirewall(FirewallApiKind kind) => new() { Firewall = kind };

    /// <summary>Gesetzt, wenn diese Richtlinie für eine Firewall-API gilt.</summary>
    internal FirewallApiKind? Firewall { get; private init; }

    /// <summary>
    /// WLAN-Controller-API: nur Anfragen von der Freigabeliste (<see cref="WlanApiPolicy"/>), samt Parametern und beim Anmelden
    /// dem Inhalt. Anmelden und Abmelden stehen dort, nicht in den Ausnahmen dieser Klasse: Eine Ablehnung gilt so nur für das
    /// Gerät (eigene Konten des Controllers), nie für den Lauf.
    /// </summary>
    internal static HttpWritePolicy ForWlan(WlanApiKind kind) => new() { Wlan = kind };

    /// <summary>Gesetzt, wenn diese Richtlinie für eine WLAN-Controller-API gilt.</summary>
    internal WlanApiKind? Wlan { get; private init; }

    /// <summary>
    /// Speicher-API: nur Anfragen von der Freigabeliste (<see cref="StorageApiPolicy"/>), wörtlich samt Parametern. Kein HEAD.
    /// ONTAP: nur GET, Basic bei jeder Anfrage. PowerStore: Kennwort nur auf der Anmeldung (GET login_session), dazu das
    /// Abmelden als einziges POST ohne Inhalt. Unity wie PowerStore, das Abmelden mit festem Inhalt. HPE WSAPI: Anmelden als
    /// einziges POST (Inhalt nur aus <see cref="HpeLoginContent"/>), Abmelden als einziges DELETE, nur auf die eigene Sitzung.
    /// </summary>
    internal static HttpWritePolicy ForStorage(StorageApiKind kind) => new() { Storage = kind };

    /// <summary>Gesetzt, wenn diese Richtlinie für eine Speicher-API gilt.</summary>
    internal StorageApiKind? Storage { get; private init; }

    /// <summary>POST auf einen Sitzungs-Endpunkt; die zurückgegebene Location darf später per DELETE geschlossen werden.</summary>
    public HttpWritePolicy AllowSessionLogin(string pathPattern)
    {
        _posts.Add((Compile(pathPattern), PostKind.Session));
        return this;
    }

    /// <summary>POST auf einen Token-/Login-Endpunkt ohne anschließendes DELETE.</summary>
    public HttpWritePolicy AllowLoginPost(string pathPattern)
    {
        _posts.Add((Compile(pathPattern), PostKind.Login));
        return this;
    }

    /// <summary>
    /// POST, das die eigene Anmeldung beendet (z. B. Token widerrufen). Eine Ablehnung dort (abgelaufenes Token)
    /// ist kein Anmeldefehler und sperrt das Profil nicht.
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
            reason = ok ? "Firewall-API (Freigabeliste)" : $"{method} ist an der Firewall-API {kind} nicht erlaubt";
            return ok;
        }
        if (Wlan is { } wlan)
        {
            var ok = WlanApiPolicy.MethodAllowed(wlan, method);
            reason = ok ? "WLAN-Controller-API (Freigabeliste)" : $"{method} ist an der WLAN-Controller-API {wlan} nicht erlaubt";
            return ok;
        }
        if (Storage is { } storage)
        {
            var ok = StorageApiPolicy.MethodAllowed(storage, method);
            reason = ok ? "Speicher-API (Freigabeliste)" : $"{method} ist an der Speicher-API {storage} nicht erlaubt";
            return ok;
        }
        if (method == HttpMethod.Get || method == HttpMethod.Head)
        {
            reason = "lesend";
            return true;
        }
        if (IsLoginPost(method, uri))
        {
            reason = "freigegebener Anmelde-Endpunkt";
            return true;
        }
        if (IsLogoutPost(method, uri))
        {
            reason = "freigegebener Abmelde-Endpunkt";
            return true;
        }
        if (method == HttpMethod.Delete && _ownResources.ContainsKey(Key(uri)))
        {
            reason = "Abmelden der eigenen Sitzung";
            return true;
        }
        reason = $"{method} {uri.AbsolutePath} ist nicht erlaubt (nur lesen)";
        return false;
    }

    internal void TrackCreated(Uri requestUri, HttpResponseMessage response)
    {
        if (!_posts.Any(p => p.Kind == PostKind.Session && p.Path.IsMatch(requestUri.AbsolutePath))) return;
        if (response.Headers.Location is not { } location) return;
        var absolute = location.IsAbsoluteUri ? location : new Uri(requestUri, location);
        if (!string.Equals(absolute.Authority, requestUri.Authority, StringComparison.OrdinalIgnoreCase)) return;
        // Nur eine Sitzung direkt unter dem Anmelde-Pfad (…/Sessions/<id>) darf später gelöscht werden,
        // nicht etwa ein Benutzerkonto, das ein fehlerhaftes Gerät als Location meldet.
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
