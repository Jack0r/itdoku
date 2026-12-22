using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using ItDoku.Core;
using ItDoku.Core.Scope;

namespace ItDoku.Transports.Probe;

/// <summary>
/// Gentle reachability check for discovery: ping, TCP connect without data, reading banners (e.g. SSH). Every address is
/// checked against the target range first. Port checks are not audited individually (that would be thousands of entries);
/// discovery logs one summary per host.
/// </summary>
public static class SafeProbe
{
    /// <summary>Answer to a ping: round-trip time in ms, TTL (IPv4 only).</summary>
    public sealed record PingResult(long RoundtripMs, int? Ttl);

    /// <summary>Ping; null without an answer. Response time 0 means under 1 ms; TTL is missing with IPv6.</summary>
    public static async Task<PingResult?> PingAsync(TransportSettings settings, IPAddress ip, TimeSpan timeout, CancellationToken ct)
    {
        EnsureInScope(settings, ip);
        using var ping = new Ping();
        try
        {
            var reply = await ping.SendPingAsync(ip, timeout, cancellationToken: ct).ConfigureAwait(false);
            return reply.Status == IPStatus.Success ? new PingResult(reply.RoundtripTime, reply.Options?.Ttl) : null;
        }
        catch (PingException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads the TLS certificate of a service and then aborts the handshake: apart from ClientHello and the abort alert nothing
    /// goes over the connection (no application data), the certificate is neither validated nor stored (only shown in the
    /// device discovery). Chains are built without download and without revocation check, against an own empty trust base (the
    /// result is not needed): that way Windows also does not fetch a list of root certificates.
    /// </summary>
    public static async Task<TlsCertificateInfo?> ReadCertificateAsync(TransportSettings settings, IPAddress ip, int port, TimeSpan timeout, CancellationToken ct)
    {
        EnsureInScope(settings, ip);
        using var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        TlsCertificateInfo? seen = null;
        try
        {
            await socket.ConnectAsync(new IPEndPoint(ip, port), cts.Token).ConfigureAwait(false);
            await using var ssl = new SslStream(new NetworkStream(socket, ownsSocket: false), leaveInnerStreamOpen: false);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = ip.ToString(),
                CertificateChainPolicy = new X509ChainPolicy
                {
                    DisableCertificateDownloads = true,
                    RevocationMode = X509RevocationMode.NoCheck,
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                },
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    try
                    {
                        if (cert is not null) seen = TlsCertificateInfo.From(cert);
                    }
                    catch (Exception)
                    {
                        // Unreadable certificate of a device: just nothing to show, discovery continues.
                    }
                    return false; // Abort after reading: no finished TLS session
                },
            }, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Aborted handshake (intended), no TLS, no answer or an error of the TLS stack: just nothing to show.
        }
        return seen;
    }

    public static async Task<bool> TcpOpenAsync(TransportSettings settings, IPAddress ip, int port, TimeSpan timeout, CancellationToken ct)
    {
        EnsureInScope(settings, ip);
        using var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(ip, port), cts.Token).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return false;
        }
    }

    /// <summary>Reads the first line a service sends on its own (SSH: "SSH-2.0-OpenSSH_9.6 …").</summary>
    public static async Task<string?> ReadBannerAsync(TransportSettings settings, IPAddress ip, int port, TimeSpan timeout, CancellationToken ct)
    {
        EnsureInScope(settings, ip);
        using var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(ip, port), cts.Token).ConfigureAwait(false);
            var buffer = new byte[256];
            var n = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token).ConfigureAwait(false);
            var text = Encoding.ASCII.GetString(buffer, 0, n);
            var line = text.Split('\n')[0].Trim();
            return line.Length == 0 ? null : line;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return null;
        }
    }

    private static void EnsureInScope(TransportSettings settings, IPAddress ip)
    {
        var decision = settings.Scope.Check(ip);
        if (!decision.Allowed) throw new ScopeViolationException(decision.Reason);
    }
}

/// <summary>
/// DNS queries reveal internal names and addresses to the DNS server. If the jump host points to public DNS servers (e.g.
/// 8.8.8.8), reverse lookups would carry internal IPs to the internet. In that case nothing is resolved.
/// </summary>
public static class SafeDns
{
    /// <summary>DNS servers of the computer that are not in the internal network (see <see cref="DnsIsPrivate"/>); for
    /// messages.</summary>
    public static IReadOnlyList<IPAddress> PublicDnsServers()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().DnsAddresses)
                .Where(a => !IsInternalDnsServer(a))
                .Distinct()
                .ToArray();
        }
        catch (NetworkInformationException)
        {
            return [];
        }
    }

    /// <summary>
    /// Does ITDoku ask the Windows resolver? Only if every DNS server of the computer is in the internal network (RFC 1918,
    /// ULA): a local forwarder (127.x, ::1, such as a VPN or filter client), link-local or CGNAT (100.64/10, e.g. Tailscale)
    /// usually forwards to the internet. If Windows does not list the network cards, nothing is asked either.
    /// </summary>
    public static bool DnsIsPrivate()
    {
        // Asked per query, but reading all network cards is expensive (discovery: several queries per address); cached briefly.
        if (_privateCache is { } cached && Environment.TickCount64 - cached.At < CacheMs) return cached.Private;
        bool result;
        try
        {
            result = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().DnsAddresses)
                .All(IsInternalDnsServer);
        }
        catch (NetworkInformationException)
        {
            result = false;
        }
        _privateCache = new PrivateCheck(Environment.TickCount64, result);
        return result;
    }

    private const long CacheMs = 30_000;
    private sealed record PrivateCheck(long At, bool Private);
    private static volatile PrivateCheck? _privateCache;

    /// <summary>Internal address in the narrow sense: 10/8, 172.16/12, 192.168/16, fc00::/7.</summary>
    public static bool IsInternalDnsServer(IPAddress ip)
    {
        var b = IpRange.Normalize(ip).GetAddressBytes();
        return b.Length == 4
            ? b[0] == 10 || b[0] == 172 && (b[1] & 0xF0) == 16 || b[0] == 192 && b[1] == 168
            : (b[0] & 0xFE) == 0xFC;
    }

    /// <summary>
    /// Private DNS servers of the active network cards, as a suggestion for the customer's DNS servers (only reads the
    /// setting). Empty if Windows does not list the network cards: it is only a suggestion.
    /// </summary>
    public static IReadOnlyList<IPAddress> PrivateDnsServers()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().DnsAddresses)
                .Where(IsInternalDnsServer)
                .Select(IpRange.Normalize)
                .Distinct()
                .ToArray();
        }
        catch (NetworkInformationException)
        {
            return [];
        }
    }

    /// <summary>
    /// Reverse lookup through Windows with the kind of result (for the cross-check and the finding "without PTR"). With public
    /// DNS nothing is asked (<see cref="DnsOutcome.Refused"/>).
    /// </summary>
    public static async Task<DnsAnswer> ReverseAsync(IPAddress ip, CancellationToken ct)
    {
        if (!DnsIsPrivate()) return DnsAnswer.Of(DnsOutcome.Refused);
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), ct).ConfigureAwait(false);
            // Discard invalid PTR names (spaces, colon …): they would later serve as connection names.
            return string.IsNullOrWhiteSpace(entry.HostName) || IPAddress.TryParse(entry.HostName, out _) || !ScopedResolver.IsPlainHostName(entry.HostName)
                ? DnsAnswer.Of(DnsOutcome.NoData)
                : new DnsAnswer(DnsOutcome.Answer, [entry.HostName.ToLowerInvariant()], []);
        }
        catch (SocketException ex)
        {
            return DnsAnswer.Of(Outcome(ex));
        }
    }

    /// <summary>
    /// Forward lookup through Windows: WinRM, DCOM and LDAP later connect to these addresses. With public DNS nothing is asked:
    /// otherwise internal names would go to the internet.
    /// </summary>
    public static async Task<DnsAnswer> ForwardAsync(string name, CancellationToken ct)
    {
        if (!SafeDnsClient.IsQueryName(name)) return DnsAnswer.Of(DnsOutcome.Invalid);
        if (!DnsIsPrivate()) return DnsAnswer.Of(DnsOutcome.Refused);
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(name, ct).ConfigureAwait(false);
            return addresses.Length == 0 ? DnsAnswer.Of(DnsOutcome.NoData)
                : new DnsAnswer(DnsOutcome.Answer, [], addresses.Select(IpRange.Normalize).Distinct().ToList());
        }
        catch (SocketException ex)
        {
            return DnsAnswer.Of(Outcome(ex));
        }
    }

    /// <summary>"Host not found" and "no data" are authoritative answers; everything else means "not answered".</summary>
    private static DnsOutcome Outcome(SocketException ex) => ex.SocketErrorCode switch
    {
        SocketError.HostNotFound => DnsOutcome.NameError,
        SocketError.NoData => DnsOutcome.NoData,
        _ => DnsOutcome.ServerFailure,
    };
}

/// <summary>Displayed details of a TLS certificate (shortened, without control characters: text from the device).</summary>
public sealed record TlsCertificateInfo(string? Subject, string? Issuer, DateTime NotAfter)
{
    internal static TlsCertificateInfo From(X509Certificate cert)
    {
        // The certificate belongs to the SslStream: release only an own copy.
        if (cert is X509Certificate2 own) return From(own);
        using var copy = new X509Certificate2(cert);
        return From(copy);
    }

    private static TlsCertificateInfo From(X509Certificate2 c) =>
        new(Name(c, X509NameType.SimpleName, false), Name(c, X509NameType.SimpleName, true), c.NotAfter);

    private static string? Name(X509Certificate2 c, X509NameType type, bool issuer) =>
        ItDoku.Core.Model.TargetFacts.Clean(c.GetNameInfo(type, issuer), 100);
}
