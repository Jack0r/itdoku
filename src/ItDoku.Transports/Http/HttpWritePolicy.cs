using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace ItDoku.Transports.Http;

/// <summary>
/// Ausnahmen vom reinen Lesen für HTTP. Standard: nur GET/HEAD.
/// Erlaubt werden können ausschließlich Anmelde-Endpunkte (POST) und das Abmelden der
/// eigenen, zuvor per POST angelegten Sitzung (DELETE genau auf deren Location, die ein
/// direktes Kind des Anmelde-Pfads sein muss). So werden Session-Slots auf BMCs
/// (iDRAC/iLO) freigegeben, ohne dass irgendein anderes DELETE möglich ist.
/// </summary>
public sealed class HttpWritePolicy
{
    private readonly List<(Regex Path, bool TrackLocation)> _posts = [];
    private readonly ConcurrentDictionary<string, byte> _ownResources = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Nur GET/HEAD.</summary>
    public static HttpWritePolicy ReadOnly => new();

    /// <summary>POST auf einen Sitzungs-Endpunkt; die zurückgegebene Location darf später per DELETE geschlossen werden.</summary>
    public HttpWritePolicy AllowSessionLogin(string pathPattern)
    {
        _posts.Add((Compile(pathPattern), true));
        return this;
    }

    /// <summary>POST auf einen Token-/Login-Endpunkt ohne anschließendes DELETE.</summary>
    public HttpWritePolicy AllowLoginPost(string pathPattern)
    {
        _posts.Add((Compile(pathPattern), false));
        return this;
    }

    internal bool IsLoginPost(HttpMethod method, Uri uri) =>
        method == HttpMethod.Post && _posts.Any(p => p.Path.IsMatch(uri.AbsolutePath));

    internal bool IsAllowed(HttpMethod method, Uri uri, out string reason)
    {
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
        if (!_posts.Any(p => p.TrackLocation && p.Path.IsMatch(requestUri.AbsolutePath))) return;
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
