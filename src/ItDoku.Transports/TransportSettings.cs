using System.Net;
using System.Net.Sockets;
using ItDoku.Core;
using ItDoku.Core.Scope;

namespace ItDoku.Transports;

/// <summary>Common frame of all transports of a run.</summary>
public sealed class TransportSettings(ScopePolicy scope, IAuditSink audit)
{
    public ScopePolicy Scope { get; } = scope;
    public IAuditSink Audit { get; } = audit;
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// SNMP capture with vendor tree explicitly chosen for this run (see <see cref="Snmp.SafeSnmp.WalkVendorTreeAsync"/>).
    /// Without this switch the transport layer refuses every walk outside the allowed trees.
    /// </summary>
    public bool AllowSnmpVendorWalk { get; init; }

    /// <summary>SSH host keys (TOFU); without a path only in memory for this run.</summary>
    public Ssh.SshHostKeyStore SshHostKeys { get; init; } = new(null);

    /// <summary>TLS certificates (TOFU); without a path only in memory for this run.</summary>
    public Http.TlsCertificateStore TlsCertificates { get; init; } = new(null);

    /// <summary>Same settings with a different time limit (one place so that new properties are not lost).</summary>
    public TransportSettings WithTimeout(TimeSpan timeout) => Copy(timeout, TlsCertificates);

    private TransportSettings Copy(TimeSpan timeout, Http.TlsCertificateStore certificates) =>
        new(Scope, Audit)
        {
            Timeout = timeout, AllowSnmpVendorWalk = AllowSnmpVendorWalk, SshHostKeys = SshHostKeys, TlsCertificates = certificates,
        };

    /// <summary>
    /// For device discovery: neither check nor store TLS certificates (it sends no credentials; a connection rejected there
    /// would leave the device unrecognized instead of reporting the mismatch during the read). The guards in SafeHttp and
    /// SafeVim therefore let nothing out that can carry credentials; an architecture test keeps the use limited to discovery.
    /// </summary>
    public TransportSettings ForDiscovery(TimeSpan timeout) => Copy(timeout, Http.TlsCertificateStore.Unchecked);
}

/// <summary>
/// Name resolution with target range check. All transports connect only to the address checked here, never again via the name;
/// so even a DNS answer changed in the meantime (DNS rebinding) cannot lead outside the target range.
/// </summary>
public static class ScopedResolver
{
    /// <summary>
    /// The own computer: queried without network and needs no range check.
    /// One place for CIM, PS remoting and collectors.
    /// </summary>
    public static bool IsLocalName(string computer) =>
        computer == "."
        || string.Equals(computer, "localhost", StringComparison.OrdinalIgnoreCase) // Host names: case does not matter
        || string.Equals(computer, Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    public static async Task<IPAddress> ResolveAllowedAsync(string host, ScopePolicy scope, CancellationToken ct)
    {
        IPAddress[] candidates = IPAddress.TryParse(host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        if (candidates.Length == 0)
            throw new IOException(Tr($"{host}: no address found"));

        var reasons = new List<string>();
        foreach (var ip in candidates)
        {
            var decision = scope.Check(ip);
            if (decision.Allowed) return IpRange.Normalize(ip);
            reasons.Add(decision.Reason);
        }
        throw new ScopeViolationException(Tr($"Connection to {host} refused: {string.Join("; ", reasons)}"));
    }

    /// <summary>
    /// For transports that connect by name via the Windows stack (WinRM, DCOM): there Windows chooses the address itself (often
    /// IPv6 first). Therefore <b>every</b> resolved address must be within the target range, otherwise no connection is made.
    /// </summary>
    public static async Task EnsureAllAddressesAllowedAsync(string host, ScopePolicy scope, CancellationToken ct)
    {
        // The Windows stack reads the text itself: wldap32, for instance, understands "a b" as a server list and "a:636" as a
        // port. Then only the whole text would be checked as one name, but the connection would go to a different server.
        if (!IsPlainHostName(host))
            throw new ScopeViolationException(Tr($"Connection to \"{host}\" refused: not a valid computer name and not an IP address"));
        IPAddress[] candidates = IPAddress.TryParse(host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        if (candidates.Length == 0)
            throw new IOException(Tr($"{host}: no address found"));
        var denied = candidates.Select(ip => scope.Check(ip)).Where(d => !d.Allowed).Select(d => d.Reason).ToArray();
        if (denied.Length > 0)
            throw new ScopeViolationException(Tr($"Connection to {host} refused because not all addresses are permitted: "
                                                 + $"{string.Join("; ", denied)}"));
    }

    /// <summary>
    /// IP address or DNS name according to RFC 1123 (letters, digits, hyphen, dots; labels up to 63 characters).
    /// Underscores are additionally allowed: older Windows names contain them, and they separate nothing.
    /// One place for connections and the reverse resolution of discovery (PTR answers come from foreign DNS).
    /// </summary>
    public static bool IsPlainHostName(string? host)
    {
        if (string.IsNullOrEmpty(host) || host.Length > 253) return false;
        // IPAddress.TryParse also accepts "[::1]" or "[::1]:636"; brackets and whitespace are not let through in the first
        // place.
        if (host.AsSpan().IndexOfAny(" \t[]/\\") >= 0) return false;
        if (IPAddress.TryParse(host, out _)) return true;
        var labels = host.TrimEnd('.').Split('.');
        return labels.All(l => l.Length is > 0 and <= 63 && l[0] != '-' && l[^1] != '-'
                               && l.All(c => c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-' or '_'));
    }

    public static async Task<Socket> ConnectTcpAsync(string host, int port, ScopePolicy scope, CancellationToken ct)
    {
        var ip = await ResolveAllowedAsync(host, scope, ct).ConfigureAwait(false);
        var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(new IPEndPoint(ip, port), ct).ConfigureAwait(false);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
