using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;
using ItDoku.Core;

namespace ItDoku.Transports.Ldap;

public enum LdapScope { Base, OneLevel, Subtree }

/// <summary>A search result: DN and attribute values as raw bytes (texts are UTF-8).</summary>
public sealed class LdapEntry
{
    private readonly Dictionary<string, IReadOnlyList<byte[]>> _attributes;

    public LdapEntry(string distinguishedName, IEnumerable<KeyValuePair<string, IReadOnlyList<byte[]>>> attributes)
    {
        DistinguishedName = distinguishedName;
        _attributes = new Dictionary<string, IReadOnlyList<byte[]>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, values) in attributes) _attributes[name] = values;
    }

    /// <summary>For tests and sample data: values as text.</summary>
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
/// Read-only LDAP access as the collectors see it. The only real implementation is <see cref="SafeLdap"/>; the interface exists
/// so that evaluation can be tested with sample data.
/// It deliberately contains only searches: there is no writing, deleting, renaming or extended operations.
/// </summary>
public interface ILdapReader
{
    string Server { get; }
    IReadOnlyList<LdapEntry> Search(string baseDn, string filter, LdapScope scope, IReadOnlyList<string> attributes);
}

/// <summary>The target speaks LDAP but is not an Active Directory domain controller (e.g. OpenLDAP, FreeIPA, NAS).</summary>
public sealed class NotActiveDirectoryException(string message) : Exception(message);

/// <summary>
/// LDAP read-only against exactly one domain controller: port 389, Kerberos/Negotiate with signing and encryption (no plaintext
/// logon), no referrals to other servers, paged results.
/// Secret attributes are blocked (<see cref="LdapPolicy"/>), also in the search filter.
/// </summary>
public sealed class SafeLdap : ILdapReader, IDisposable
{
    /// <summary>Page size for large results; without paging AD returns at most 1000 entries (MaxPageSize).</summary>
    private const int PageSize = 500;
    private const int LdapPort = 389;

    // LDAP result codes (RFC 4511 or wldap32): invalid credentials, missing permissions, local error.
    internal const int InvalidCredentials = 49;
    internal const int InsufficientAccessRights = 50;
    internal const int LocalError = 82;

    /// <summary>LDAP_CAP_ACTIVE_DIRECTORY_OID in supportedCapabilities: the server is an AD DC.</summary>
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
    /// Connects to a domain controller. The name is resolved only as an A/AAAA record, never via the DC locator (a domain name
    /// would otherwise pick any DC); every address must be in the target range.
    /// As with WinRM/DCOM, Windows resolves the name itself: residual risk of a DNS change exactly in between (data sheet).
    /// Before logon it is checked anonymously whether it is an AD DC at all: this way another LDAP server gets no credentials,
    /// and a bind rejected there disables no profile.
    /// </summary>
    public static async Task<SafeLdap> ConnectAsync(TransportSettings ctx, string server, CredentialProfile? credential, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(credential);
        await ScopedResolver.EnsureAllAddressesAllowedAsync(server, ctx.Scope, ct).ConfigureAwait(false);

        if (!await Task.Run(() => IsActiveDirectory(ctx, server), ct).ConfigureAwait(false))
            throw new NotActiveDirectoryException(Tr($"{server}: LDAP server is not an Active Directory domain controller"));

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
            ctx.Audit.Record(server, "LDAP", Tr("Connection"), Tr("Logon rejected"));
            throw AuthErrors.Fail(credential, server, "LDAP", ex);
        }
        catch (Exception ex)
        {
            connection.Dispose();
            ctx.Audit.Record(server, "LDAP", Tr("Connection"), Tr("Error"), ex.GetType().Name);
            throw;
        }
        ctx.Audit.Record(server, "LDAP", Tr("Connection"), "ok");
        return new SafeLdap(connection, ctx, server, credential, ct);
    }

    /// <summary>
    /// SSPI errors on bind (e.g. wrong password with NTLM fallback) sometimes arrive only as "local error" (82).
    /// With an entered password this is treated like a logon error: disabling a profile is cheaper than an account lockout at
    /// the customer.
    /// </summary>
    internal static bool IsBindLocalError(Exception ex, NetworkCredential? credential) =>
        credential is not null && ex is LdapException { ErrorCode: LocalError };

    /// <summary>fullyQualifiedDnsHostName: only A record (LDAP_OPT_AREC_EXCLUSIVE), no SRV locator.</summary>
    internal static LdapDirectoryIdentifier Identifier(string server) =>
        new(server, LdapPort, fullyQualifiedDnsHostName: true, connectionless: false);

    /// <summary>Reads supportedCapabilities from RootDSE anonymously (allowed without logon with AD).</summary>
    private static bool IsActiveDirectory(TransportSettings ctx, string server)
    {
        const string filter = "(objectClass=*)";
        string[] attributes = ["supportedCapabilities"];
        LdapPolicy.ValidateSearch("", filter, attributes);
        using var probe = new LdapConnection(Identifier(server));
        Configure(probe, ctx.Timeout);
        // Without a logon there is nothing to sign; only the public RootDSE is read.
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
            ctx.Audit.Record(server, "LDAP", Tr("RootDSE anonymous [supportedCapabilities]"), isAd ? "Active Directory" : Tr("not Active Directory"));
            return isAd;
        }
        catch (Exception ex)
        {
            ctx.Audit.Record(server, "LDAP", Tr("RootDSE anonymous [supportedCapabilities]"), Tr("Error"), ex.GetType().Name);
            throw;
        }
    }

    /// <summary>Session options in one place, so that tests can check them without a server.</summary>
    internal static void Configure(LdapConnection connection, TimeSpan timeout)
    {
        // Only Negotiate (Kerberos, otherwise NTLM): never Basic, which sends passwords in plaintext over port 389.
        connection.AuthType = AuthType.Negotiate;
        connection.AutoBind = false;
        connection.Timeout = timeout;
        var o = connection.SessionOptions;
        o.ProtocolVersion = 3;
        // Referrals lead to other servers, possibly outside the target range: never follow them.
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
            _ctx.Audit.Record(Server, "LDAP", what, Tr("blocked"), ex.Message);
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
                // Cancellation takes effect between two pages; a running page ends at the latest after the time limit.
                _ct.ThrowIfCancellationRequested();
                var response = (SearchResponse)_connection.SendRequest(request, _ctx.Timeout);
                foreach (SearchResultEntry entry in response.Entries)
                    result.Add(ToEntry(entry, attributes, ref dropped));
                var cookie = response.Controls.OfType<PageResultResponseControl>().FirstOrDefault()?.Cookie;
                if (scope == LdapScope.Base || cookie is not { Length: > 0 }) break;
                // A server that repeats the same cookie would otherwise deliver the same page endlessly.
                if (paging.Cookie is { Length: > 0 } previous && previous.AsSpan().SequenceEqual(cookie))
                    throw new IOException(Tr($"{Server}: LDAP server keeps returning the same page during paged reading"));
                paging.Cookie = cookie;
            }
        }
        catch (OperationCanceledException)
        {
            _ctx.Audit.Record(Server, "LDAP", what, Tr("aborted"));
            throw;
        }
        catch (Exception ex)
        {
            _ctx.Audit.Record(Server, "LDAP", what, Tr("Error"), ex.GetType().Name);
            ThrowIfLogonFailure(ex);
            throw;
        }
        _ctx.Audit.Record(Server, "LDAP", what, dropped == 0 ? Tr($"{result.Count} objects") : Tr($"{result.Count} objects, {dropped} unrequested or blocked "
                                                                         + $"attributes discarded"));
        return result;
    }

    private static LdapEntry ToEntry(SearchResultEntry entry, IReadOnlyList<string> requested, ref int dropped)
    {
        var raw = entry.Attributes.Values.Cast<DirectoryAttribute>()
            .Select(a => (a.Name, (IReadOnlyList<byte[]>)a.GetValues(typeof(byte[])).Cast<byte[]>().ToArray()));
        return new LdapEntry(entry.DistinguishedName, KeepRequested(raw, requested, ref dropped));
    }

    /// <summary>
    /// Second line of defense: only attributes that were requested (name before ";"), and never blocked ones.
    /// If a foreign or manipulated server delivers more, it does not get into the raw data.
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

    /// <summary>As with CIM: a real logon error in the middle of reading ends the job; missing permissions remain a
    /// note.</summary>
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
