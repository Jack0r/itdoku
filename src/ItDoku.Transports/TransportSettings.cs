using System.Net;
using System.Net.Sockets;
using ItDoku.Core;
using ItDoku.Core.Scope;

namespace ItDoku.Transports;

/// <summary>Gemeinsamer Rahmen aller Transporte eines Laufs.</summary>
public sealed class TransportSettings(ScopePolicy scope, IAuditSink audit)
{
    public ScopePolicy Scope { get; } = scope;
    public IAuditSink Audit { get; } = audit;
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// SNMP-Mitschnitt mit Herstellerbaum für diesen Lauf ausdrücklich gewählt (siehe <see cref="Snmp.SafeSnmp.WalkVendorTreeAsync"/>).
    /// Ohne diesen Schalter verweigert die Transport-Schicht jeden Walk außerhalb der freigegebenen Bäume.
    /// </summary>
    public bool AllowSnmpVendorWalk { get; init; }

    /// <summary>SSH-Host-Schlüssel (TOFU); ohne Pfad nur für diesen Lauf im Speicher.</summary>
    public Ssh.SshHostKeyStore SshHostKeys { get; init; } = new(null);

    /// <summary>TLS-Zertifikate (TOFU); ohne Pfad nur für diesen Lauf im Speicher.</summary>
    public Http.TlsCertificateStore TlsCertificates { get; init; } = new(null);

    /// <summary>Gleiche Einstellungen mit anderem Zeitlimit (eine Stelle, damit neue Eigenschaften nicht verloren gehen).</summary>
    public TransportSettings WithTimeout(TimeSpan timeout) => Copy(timeout, TlsCertificates);

    private TransportSettings Copy(TimeSpan timeout, Http.TlsCertificateStore certificates) =>
        new(Scope, Audit)
        {
            Timeout = timeout, AllowSnmpVendorWalk = AllowSnmpVendorWalk, SshHostKeys = SshHostKeys, TlsCertificates = certificates,
        };

    /// <summary>
    /// Für die Gerätesuche: TLS-Zertifikate weder prüfen noch speichern (sie sendet keine Zugangsdaten; eine dort abgelehnte
    /// Verbindung ließe das Gerät unerkannt, statt die Abweichung beim Auslesen zu melden). Die Wächter in SafeHttp und
    /// SafeVim lassen damit nichts hinaus, was Zugangsdaten tragen kann; ein Architekturtest hält die Nutzung bei der Suche.
    /// </summary>
    public TransportSettings ForDiscovery(TimeSpan timeout) => Copy(timeout, Http.TlsCertificateStore.Unchecked);
}

/// <summary>
/// Namensauflösung mit Zielbereich-Prüfung. Alle Transporte verbinden sich nur mit der hier
/// geprüften Adresse, nie erneut über den Namen; so kann auch eine zwischenzeitlich geänderte
/// DNS-Antwort (DNS-Rebinding) nicht aus dem Zielbereich führen.
/// </summary>
public static class ScopedResolver
{
    /// <summary>
    /// Der eigene Rechner: wird ohne Netzwerk abgefragt und braucht keine Bereichsprüfung.
    /// Eine Stelle für CIM, PS-Remoting und Collectors.
    /// </summary>
    public static bool IsLocalName(string computer) =>
        computer == "."
        || string.Equals(computer, "localhost", StringComparison.OrdinalIgnoreCase) // Hostnamen: Groß-/Kleinschreibung egal
        || string.Equals(computer, Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    public static async Task<IPAddress> ResolveAllowedAsync(string host, ScopePolicy scope, CancellationToken ct)
    {
        IPAddress[] candidates = IPAddress.TryParse(host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        if (candidates.Length == 0)
            throw new IOException($"{host}: keine Adresse gefunden");

        var reasons = new List<string>();
        foreach (var ip in candidates)
        {
            var decision = scope.Check(ip);
            if (decision.Allowed) return IpRange.Normalize(ip);
            reasons.Add(decision.Reason);
        }
        throw new ScopeViolationException($"Verbindung zu {host} verweigert: {string.Join("; ", reasons)}");
    }

    /// <summary>
    /// Für Transporte, die per Name über den Windows-Stapel verbinden (WinRM, DCOM): Dort wählt
    /// Windows die Adresse selbst (oft IPv6 zuerst). Deshalb muss <b>jede</b> aufgelöste Adresse
    /// im Zielbereich liegen, sonst wird nicht verbunden.
    /// </summary>
    public static async Task EnsureAllAddressesAllowedAsync(string host, ScopePolicy scope, CancellationToken ct)
    {
        // Der Windows-Stapel liest den Text selbst: wldap32 etwa versteht "a b" als Serverliste und "a:636" als Port.
        // Geprüft würde dann nur der ganze Text als ein Name, verbunden aber zu einem anderen Server.
        if (!IsPlainHostName(host))
            throw new ScopeViolationException($"Verbindung zu \"{host}\" verweigert: kein gültiger Rechnername und keine IP-Adresse");
        IPAddress[] candidates = IPAddress.TryParse(host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        if (candidates.Length == 0)
            throw new IOException($"{host}: keine Adresse gefunden");
        var denied = candidates.Select(ip => scope.Check(ip)).Where(d => !d.Allowed).Select(d => d.Reason).ToArray();
        if (denied.Length > 0)
            throw new ScopeViolationException($"Verbindung zu {host} verweigert, weil nicht alle Adressen freigegeben sind: {string.Join("; ", denied)}");
    }

    /// <summary>
    /// IP-Adresse oder DNS-Name nach RFC 1123 (Buchstaben, Ziffern, Bindestrich, Punkte; Labels bis 63 Zeichen).
    /// Unterstriche sind zusätzlich erlaubt: Ältere Windows-Namen enthalten sie, und sie trennen nichts.
    /// Eine Stelle für Verbindungen und die Rückwärtsauflösung der Suche (PTR-Antworten kommen aus fremdem DNS).
    /// </summary>
    public static bool IsPlainHostName(string? host)
    {
        if (string.IsNullOrEmpty(host) || host.Length > 253) return false;
        // IPAddress.TryParse nimmt auch "[::1]" oder "[::1]:636" an; Klammern und Leerraum lässt erst gar nicht zu.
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
