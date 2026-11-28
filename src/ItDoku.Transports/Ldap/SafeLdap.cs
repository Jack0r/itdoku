using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;
using ItDoku.Core;

namespace ItDoku.Transports.Ldap;

public enum LdapScope { Base, OneLevel, Subtree }

/// <summary>Ein Suchergebnis: DN und Attributwerte als Rohbytes (Texte sind UTF-8).</summary>
public sealed class LdapEntry
{
    private readonly Dictionary<string, IReadOnlyList<byte[]>> _attributes;

    public LdapEntry(string distinguishedName, IEnumerable<KeyValuePair<string, IReadOnlyList<byte[]>>> attributes)
    {
        DistinguishedName = distinguishedName;
        _attributes = new Dictionary<string, IReadOnlyList<byte[]>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, values) in attributes) _attributes[name] = values;
    }

    /// <summary>Für Tests und Beispieldaten: Werte als Text.</summary>
    public static LdapEntry FromText(string distinguishedName, IReadOnlyDictionary<string, string[]> attributes) =>
        new(distinguishedName, attributes.Select(a =>
            new KeyValuePair<string, IReadOnlyList<byte[]>>(a.Key, a.Value.Select(Encoding.UTF8.GetBytes).ToArray())));

    public string DistinguishedName { get; }
    public IReadOnlyCollection<string> AttributeNames => _attributes.Keys;

    public IReadOnlyList<byte[]> Values(string name) => _attributes.TryGetValue(name, out var v) ? v : [];
    public IReadOnlyList<string> Strings(string name) => Values(name).Select(b => Encoding.UTF8.GetString(b)).ToArray();
    public string? String(string name) => Values(name) is [var first, ..] ? Encoding.UTF8.GetString(first) : null;
    public byte[]? Bytes(string name) => Values(name) is [var first, ..] ? first : null;

    public long? Long(string name) =>
        long.TryParse(String(name), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var v) ? v : null;
}

/// <summary>
/// Lesender LDAP-Zugriff, wie ihn die Collectors sehen. Einzige echte Umsetzung ist <see cref="SafeLdap"/>;
/// die Schnittstelle gibt es, damit die Auswertung mit Beispieldaten getestet werden kann.
/// Sie enthält bewusst nur Suchen: Schreiben, Löschen, Umbenennen und erweiterte Operationen gibt es nicht.
/// </summary>
public interface ILdapReader
{
    string Server { get; }
    IReadOnlyList<LdapEntry> Search(string baseDn, string filter, LdapScope scope, IReadOnlyList<string> attributes);
}

/// <summary>Das Ziel spricht LDAP, ist aber kein Active-Directory-Domänencontroller (z. B. OpenLDAP, FreeIPA, NAS).</summary>
public sealed class NotActiveDirectoryException(string message) : Exception(message);

/// <summary>
/// LDAP nur lesend gegen genau einen Domänencontroller: Port 389, Kerberos/Negotiate mit Signierung und
/// Verschlüsselung (keine Klartext-Anmeldung), keine Verweise auf andere Server, seitenweise Ergebnisse.
/// Geheimnis-Attribute sind gesperrt (<see cref="LdapPolicy"/>), auch im Suchfilter.
/// </summary>
public sealed class SafeLdap : ILdapReader, IDisposable
{
    /// <summary>Seitengröße für große Ergebnisse; AD liefert ohne Seiten höchstens 1000 Einträge (MaxPageSize).</summary>
    private const int PageSize = 500;
    private const int LdapPort = 389;

    // LDAP-Ergebniscodes (RFC 4511 bzw. wldap32): ungültige Anmeldedaten, fehlende Rechte, lokaler Fehler.
    internal const int InvalidCredentials = 49;
    internal const int InsufficientAccessRights = 50;
    internal const int LocalError = 82;

    /// <summary>LDAP_CAP_ACTIVE_DIRECTORY_OID in supportedCapabilities: Der Server ist ein AD-DC.</summary>
    internal const string ActiveDirectoryCapability = "1.2.840.113556.1.4.800";

    private readonly LdapConnection _connection;
    private readonly TransportSettings _ctx;
    private readonly CancellationToken _ct;
    private readonly CredentialProfile? _credential;
    public string Server { get; }

    private SafeLdap(LdapConnection connection, TransportSettings ctx, string server, CredentialProfile? credential, CancellationToken ct)
    {
        _connection = connection;
        _ctx = ctx;
        Server = server;
        _credential = credential;
        _ct = ct;
    }

    /// <summary>
    /// Verbindet sich mit einem Domänencontroller. Der Name wird nur als A/AAAA-Eintrag aufgelöst, nie über den
    /// DC-Locator (ein Domänenname würde sonst irgendeinen DC wählen); jede Adresse muss im Zielbereich liegen.
    /// Wie bei WinRM/DCOM löst Windows den Namen selbst auf: Restrisiko DNS-Änderung genau dazwischen (Datenblatt).
    /// Vor der Anmeldung wird anonym geprüft, ob es überhaupt ein AD-DC ist: Ein anderer LDAP-Server bekommt
    /// so keine Anmeldedaten, und ein dort abgelehnter Bind sperrt kein Profil.
    /// </summary>
    public static async Task<SafeLdap> ConnectAsync(TransportSettings ctx, string server, CredentialProfile? credential, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(credential);
        await ScopedResolver.EnsureAllAddressesAllowedAsync(server, ctx.Scope, ct).ConfigureAwait(false);

        if (!await Task.Run(() => IsActiveDirectory(ctx, server), ct).ConfigureAwait(false))
            throw new NotActiveDirectoryException($"{server}: LDAP-Server ist kein Active-Directory-Domänencontroller");

        NetworkCredential? network = null;
        if (credential is { Kind: CredentialKind.UserPassword, Secret: not null })
        {
            var (domain, user) = SplitUser(credential.UserName ?? "");
            network = new NetworkCredential(user, credential.Secret, domain);
        }
        var identifier = Identifier(server);
        var connection = network is null ? new LdapConnection(identifier) : new LdapConnection(identifier, network);
        try
        {
            Configure(connection, ctx.Timeout);
            await Task.Run(() => connection.Bind(), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (AuthErrors.IsAuthFailure(ex) || IsBindLocalError(ex, network))
        {
            connection.Dispose();
            ctx.Audit.Record(server, "LDAP", "Verbindung", "Anmeldung abgelehnt");
            throw AuthErrors.Fail(credential, server, "LDAP", ex);
        }
        catch (Exception ex)
        {
            connection.Dispose();
            ctx.Audit.Record(server, "LDAP", "Verbindung", "Fehler", ex.GetType().Name);
            throw;
        }
        ctx.Audit.Record(server, "LDAP", "Verbindung", "ok");
        return new SafeLdap(connection, ctx, server, credential, ct);
    }

    /// <summary>
    /// SSPI-Fehler beim Bind (z. B. falsches Kennwort mit NTLM-Rückfall) kommen teils nur als „lokaler Fehler“ (82) an.
    /// Mit eingegebenem Kennwort wird das wie ein Anmeldefehler behandelt: Eine Profilsperre ist billiger als
    /// eine Kontosperre beim Kunden.
    /// </summary>
    internal static bool IsBindLocalError(Exception ex, NetworkCredential? credential) =>
        credential is not null && ex is LdapException { ErrorCode: LocalError };

    /// <summary>fullyQualifiedDnsHostName: nur A-Record (LDAP_OPT_AREC_EXCLUSIVE), kein SRV-Locator.</summary>
    internal static LdapDirectoryIdentifier Identifier(string server) =>
        new(server, LdapPort, fullyQualifiedDnsHostName: true, connectionless: false);

    /// <summary>Liest anonym supportedCapabilities aus RootDSE (bei AD ohne Anmeldung erlaubt).</summary>
    private static bool IsActiveDirectory(TransportSettings ctx, string server)
    {
        const string filter = "(objectClass=*)";
        string[] attributes = ["supportedCapabilities"];
        LdapPolicy.ValidateSearch("", filter, attributes);
        using var probe = new LdapConnection(Identifier(server));
        Configure(probe, ctx.Timeout);
        // Ohne Anmeldung gibt es nichts zu signieren; gelesen wird nur die öffentliche RootDSE.
        probe.AuthType = AuthType.Anonymous;
        probe.SessionOptions.Signing = false;
        probe.SessionOptions.Sealing = false;
        try
        {
            probe.Bind();
            var response = (SearchResponse)probe.SendRequest(new SearchRequest("", filter, SearchScope.Base, attributes), ctx.Timeout);
            var capabilities = response.Entries.Cast<SearchResultEntry>()
                .SelectMany(e => e.Attributes.Contains("supportedCapabilities") ? e.Attributes["supportedCapabilities"].GetValues(typeof(string)).Cast<string>() : [])
                .ToArray();
            var isAd = capabilities.Contains(ActiveDirectoryCapability, StringComparer.Ordinal);
            ctx.Audit.Record(server, "LDAP", "RootDSE anonym [supportedCapabilities]", isAd ? "Active Directory" : "kein Active Directory");
            return isAd;
        }
        catch (Exception ex)
        {
            ctx.Audit.Record(server, "LDAP", "RootDSE anonym [supportedCapabilities]", "Fehler", ex.GetType().Name);
            throw;
        }
    }

    /// <summary>Sitzungsoptionen an einer Stelle, damit Tests sie ohne Server prüfen können.</summary>
    internal static void Configure(LdapConnection connection, TimeSpan timeout)
    {
        // Nur Negotiate (Kerberos, sonst NTLM): nie Basic, das Kennwörter über Port 389 im Klartext sendet.
        connection.AuthType = AuthType.Negotiate;
        connection.AutoBind = false;
        connection.Timeout = timeout;
        var o = connection.SessionOptions;
        o.ProtocolVersion = 3;
        // Verweise führen zu anderen Servern, womöglich außerhalb des Zielbereichs: nie folgen.
        o.ReferralChasing = ReferralChasingOptions.None;
        o.AutoReconnect = false;
        o.Signing = true;
        o.Sealing = true;
    }

    public IReadOnlyList<LdapEntry> Search(string baseDn, string filter, LdapScope scope, IReadOnlyList<string> attributes)
    {
        var what = $"{(baseDn.Length == 0 ? "RootDSE" : baseDn)} {scope} {filter} [{string.Join(",", attributes)}]";
        try
        {
            LdapPolicy.ValidateSearch(baseDn, filter, attributes);
        }
        catch (ReadOnlyViolationException ex)
        {
            _ctx.Audit.Record(Server, "LDAP", what, "blockiert", ex.Message);
            throw;
        }

        var request = new SearchRequest(baseDn, filter, ToNative(scope), attributes.ToArray())
        {
            Aliases = DereferenceAlias.Never,
            TimeLimit = _ctx.Timeout,
        };
        var paging = new PageResultRequestControl(PageSize);
        if (scope != LdapScope.Base) request.Controls.Add(paging);

        var result = new List<LdapEntry>();
        var dropped = 0;
        try
        {
            while (true)
            {
                // Abbruch greift zwischen zwei Seiten; eine laufende Seite endet spätestens nach dem Zeitlimit.
                _ct.ThrowIfCancellationRequested();
                var response = (SearchResponse)_connection.SendRequest(request, _ctx.Timeout);
                foreach (SearchResultEntry entry in response.Entries)
                    result.Add(ToEntry(entry, attributes, ref dropped));
                var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                if (scope == LdapScope.Base || cookie is not { Length: > 0 }) break;
                // Ein Server, der dasselbe Cookie wiederholt, würde sonst endlos dieselbe Seite liefern.
                if (paging.Cookie is { Length: > 0 } previous && previous.AsSpan().SequenceEqual(cookie))
                    throw new IOException($"{Server}: LDAP-Server liefert beim seitenweisen Lesen immer dieselbe Seite");
                paging.Cookie = cookie;
            }
        }
        catch (OperationCanceledException)
        {
            _ctx.Audit.Record(Server, "LDAP", what, "abgebrochen");
            throw;
        }
        catch (Exception ex)
        {
            _ctx.Audit.Record(Server, "LDAP", what, "Fehler", ex.GetType().Name);
            ThrowIfLogonFailure(ex);
            throw;
        }
        _ctx.Audit.Record(Server, "LDAP", what, dropped == 0 ? $"{result.Count} Objekte" : $"{result.Count} Objekte, {dropped} nicht angeforderte oder gesperrte Attribute verworfen");
        return result;
    }

    private static LdapEntry ToEntry(SearchResultEntry entry, IReadOnlyList<string> requested, ref int dropped)
    {
        var raw = entry.Attributes.Values.Cast<DirectoryAttribute>()
            .Select(a => (a.Name, (IReadOnlyList<byte[]>)a.GetValues(typeof(byte[])).Cast<byte[]>().ToArray()));
        return new LdapEntry(entry.DistinguishedName, KeepRequested(raw, requested, ref dropped));
    }

    /// <summary>
    /// Zweite Verteidigungslinie: Nur Attribute, die angefordert waren (Name vor „;“), und nie gesperrte.
    /// Liefert ein fremder oder manipulierter Server mehr, gelangt es nicht in Rohdaten.
    /// </summary>
    internal static IReadOnlyList<KeyValuePair<string, IReadOnlyList<byte[]>>> KeepRequested(
        IEnumerable<(string Name, IReadOnlyList<byte[]> Values)> returned, IReadOnlyList<string> requested, ref int dropped)
    {
        var wanted = new HashSet<string>(requested, StringComparer.OrdinalIgnoreCase);
        var keep = new List<KeyValuePair<string, IReadOnlyList<byte[]>>>();
        foreach (var (name, values) in returned)
        {
            if (LdapPolicy.IsSecret(name) || !wanted.Contains(name.Split(';', 2)[0]))
            {
                dropped++;
                continue;
            }
            keep.Add(new(name, values));
        }
        return keep;
    }

    /// <summary>Wie bei CIM: Ein echter Anmeldefehler mitten im Lesen beendet den Auftrag; fehlende Rechte bleiben ein Hinweis.</summary>
    private void ThrowIfLogonFailure(Exception ex)
    {
        if (ex is not AuthenticationFailedException && AuthErrors.IsAuthFailure(ex) && !AuthErrors.IsAccessDeniedOnly(ex))
            throw AuthErrors.Fail(_credential, Server, "LDAP", ex);
    }

    private static SearchScope ToNative(LdapScope scope) => scope switch
    {
        LdapScope.Base => SearchScope.Base,
        LdapScope.OneLevel => SearchScope.OneLevel,
        _ => SearchScope.Subtree,
    };

    private static (string Domain, string User) SplitUser(string user)
    {
        var i = user.IndexOf('\\');
        return i > 0 ? (user[..i], user[(i + 1)..]) : ("", user);
    }

    public void Dispose() => _connection.Dispose();
}
