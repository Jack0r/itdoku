using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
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
    public static async Task<bool> PingAsync(TransportSettings settings, IPAddress ip, TimeSpan timeout, CancellationToken ct)
    {
        EnsureInScope(settings, ip);
        using var ping = new Ping();
        try
        {
            var reply = await ping.SendPingAsync(ip, timeout, cancellationToken: ct).ConfigureAwait(false);
            return reply.Status == IPStatus.Success;
        }
        catch (PingException)
        {
            return false;
        }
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
    public static IReadOnlyList<IPAddress> PublicDnsServers() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up)
            .SelectMany(n => n.GetIPProperties().DnsAddresses)
            .Where(a => !ScopePolicy.IsPrivate(a))
            .Distinct()
            .ToArray();

    public static bool DnsIsPrivate() => PublicDnsServers().Count == 0;

    public static async Task<string?> ReverseLookupAsync(IPAddress ip, CancellationToken ct)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), ct).ConfigureAwait(false);
            // Ungültige PTR-Namen (Leerzeichen, Doppelpunkt …) verwerfen: Sie würden später als Verbindungsname dienen.
            return string.IsNullOrWhiteSpace(entry.HostName) || entry.HostName == ip.ToString() || !ScopedResolver.IsPlainHostName(entry.HostName)
                ? null
                : entry.HostName.ToLowerInvariant();
        }
        catch (SocketException)
        {
            return null;
        }
    }
}
