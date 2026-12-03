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
/// Schonende Erreichbarkeitsprüfung für die Discovery: Ping, TCP-Verbindungsaufbau ohne Daten,
/// Banner lesen (z. B. SSH). Jede Adresse wird vorher gegen den Zielbereich geprüft.
/// Port-Checks werden nicht einzeln auditiert (das wären Tausende Einträge); die Discovery
/// protokolliert eine Zusammenfassung je Host.
/// </summary>
public static class SafeProbe
{
    /// <summary>Antwort auf einen Ping: Laufzeit in ms, TTL (nur IPv4).</summary>
    public sealed record PingResult(long RoundtripMs, int? Ttl);

    /// <summary>Ping; null ohne Antwort. Antwortzeit 0 heißt unter 1 ms; TTL fehlt bei IPv6.</summary>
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
    /// Liest das TLS-Zertifikat eines Dienstes und bricht den Handshake danach ab: Außer ClientHello und dem Abbruch-Alarm
    /// geht nichts über die Verbindung (keine Anwendungsdaten), das Zertifikat wird weder geprüft noch gespeichert (nur
    /// Anzeige in der Gerätesuche). Ketten werden ohne Download und ohne Sperrprüfung gebaut, gegen eine leere eigene
    /// Vertrauensbasis (das Ergebnis wird nicht gebraucht): So fragt Windows auch keine Liste der Stammzertifikate ab.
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
                        // Unlesbares Zertifikat eines Geräts: nur keine Anzeige, die Suche läuft weiter.
                    }
                    return false; // Abbruch nach dem Lesen: keine fertige TLS-Sitzung
                },
            }, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // Abgebrochener Handshake (gewollt), kein TLS, keine Antwort oder ein Fehler des TLS-Stapels: nur keine Anzeige.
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

    /// <summary>Liest die erste Zeile, die ein Dienst von sich aus sendet (SSH: "SSH-2.0-OpenSSH_9.6 …").</summary>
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
/// DNS-Abfragen verraten interne Namen und Adressen an den DNS-Server. Zeigt der Jump-Host
/// auf öffentliche DNS-Server (z. B. 8.8.8.8), würden Rückwärtsauflösungen interne IPs ins
/// Internet tragen. Dann wird nicht aufgelöst.
/// </summary>
public static class SafeDns
{
    /// <summary>DNS-Server des Rechners, die nicht im internen Netz liegen (siehe <see cref="DnsIsPrivate"/>); für Meldungen.</summary>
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
    /// Fragt ITDoku den Windows-Resolver? Nur, wenn jeder DNS-Server des Rechners im internen Netz liegt (RFC 1918, ULA): Ein
    /// lokaler Weiterleiter (127.x, ::1, etwa ein VPN- oder Filter-Client), Link-Local oder CGNAT (100.64/10, z. B. Tailscale)
    /// leitet meist ins Internet weiter. Nennt Windows die Netzwerkkarten nicht, wird ebenfalls nichts gefragt.
    /// </summary>
    public static bool DnsIsPrivate()
    {
        // Je Abfrage gefragt, aber das Lesen aller Netzwerkkarten ist teuer (Suche: mehrere Abfragen je Adresse); kurz gemerkt.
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

    /// <summary>Interne Adresse im engen Sinn: 10/8, 172.16/12, 192.168/16, fc00::/7.</summary>
    public static bool IsInternalDnsServer(IPAddress ip)
    {
        var b = IpRange.Normalize(ip).GetAddressBytes();
        return b.Length == 4
            ? b[0] == 10 || b[0] == 172 && (b[1] & 0xF0) == 16 || b[0] == 192 && b[1] == 168
            : (b[0] & 0xFE) == 0xFC;
    }

    /// <summary>
    /// Private DNS-Server der aktiven Netzwerkkarten, als Vorschlag für die DNS-Server des Kunden (liest nur die Einstellung).
    /// Leer, wenn Windows die Netzwerkkarten nicht nennt: Es ist nur ein Vorschlag.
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
    /// Rückwärtsauflösung über Windows mit Art des Ergebnisses (für die Gegenprüfung und den Befund „ohne PTR“). Bei öffentlichem
    /// DNS wird nicht gefragt (<see cref="DnsOutcome.Refused"/>).
    /// </summary>
    public static async Task<DnsAnswer> ReverseAsync(IPAddress ip, CancellationToken ct)
    {
        if (!DnsIsPrivate()) return DnsAnswer.Of(DnsOutcome.Refused);
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), ct).ConfigureAwait(false);
            // Ungültige PTR-Namen (Leerzeichen, Doppelpunkt …) verwerfen: Sie würden später als Verbindungsname dienen.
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
    /// Vorwärtsauflösung über Windows: Unter diesen Adressen verbinden WinRM, DCOM und LDAP später. Bei öffentlichem DNS wird
    /// nicht gefragt: Interne Namen gingen sonst ins Internet.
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

    /// <summary>„Host nicht gefunden“ und „keine Daten“ sind verbindliche Antworten; alles andere heißt „nicht beantwortet“.</summary>
    private static DnsOutcome Outcome(SocketException ex) => ex.SocketErrorCode switch
    {
        SocketError.HostNotFound => DnsOutcome.NameError,
        SocketError.NoData => DnsOutcome.NoData,
        _ => DnsOutcome.ServerFailure,
    };
}

/// <summary>Angezeigte Angaben eines TLS-Zertifikats (gekürzt, ohne Steuerzeichen: Text vom Gerät).</summary>
public sealed record TlsCertificateInfo(string? Subject, string? Issuer, DateTime NotAfter)
{
    internal static TlsCertificateInfo From(X509Certificate cert)
    {
        // Das Zertifikat gehört dem SslStream: nur eine eigene Kopie freigeben.
        if (cert is X509Certificate2 own) return From(own);
        using var copy = new X509Certificate2(cert);
        return From(copy);
    }

    private static TlsCertificateInfo From(X509Certificate2 c) =>
        new(Name(c, X509NameType.SimpleName, false), Name(c, X509NameType.SimpleName, true), c.NotAfter);

    private static string? Name(X509Certificate2 c, X509NameType type, bool issuer) =>
        ItDoku.Core.Model.TargetFacts.Clean(c.GetNameInfo(type, issuer), 100);
}
