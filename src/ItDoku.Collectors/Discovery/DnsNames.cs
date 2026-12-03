using System.Collections.Concurrent;
using System.Net;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Probe;

namespace ItDoku.Collectors.Discovery;

/// <summary>
/// DNS-Name je Adresse mit Gegenprüfung, für die Suche und für Systeme ohne Suche (von Hand, aus dem Kundenprofil).
/// Gefragt werden die DNS-Server des Kunden (im Zielbereich), sonst der Windows-Resolver, aber nur bei privaten DNS-Servern.
/// Der gefundene Name ist zunächst nur Anzeige (<see cref="TargetFacts.DnsName"/>); Verbindungsname
/// (<see cref="Target.HostName"/>) wird er nur, wenn Windows ihn auf dieselbe Adresse auflöst: WinRM, DCOM und LDAP verbinden
/// über den Windows-Resolver, ein Name nur aus dem Kunden-DNS würde dort scheitern oder woanders hinführen.
/// </summary>
public sealed class DnsNames
{
    private readonly TransportSettings _transport;
    private readonly IReadOnlyList<IPAddress> _servers;
    private readonly TimeSpan _timeout;
    private readonly int _port;
    private readonly bool _windows;
    /// <summary>Zeitüberschreitungen je Server: Ab der zweiten wird er in diesem Lauf übersprungen (sonst wartet jedes Ziel).</summary>
    private readonly ConcurrentDictionary<IPAddress, int> _timeouts = new();
    internal const int SkipAfterTimeouts = 2;
    /// <summary>Je DNS-Abfrage (Suche und Lauf); kurz, weil ein nicht erreichbarer Server sonst jedes Ziel aufhält.</summary>
    public static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(3);
    /// <summary>Höchstens so viele PTR-Namen einer Adresse werden gegengeprüft.</summary>
    private const int MaxPtrNames = 3;

    /// <param name="servers">Geprüfte DNS-Server des Kunden (siehe <see cref="Usable"/>); leer: Windows-Resolver.</param>
    /// <param name="port">Nur für Tests (Antwortgeber auf localhost); sonst 53.</param>
    public DnsNames(TransportSettings transport, IReadOnlyList<IPAddress> servers, TimeSpan timeout, int port = 53)
    {
        _transport = transport;
        _servers = servers;
        _timeout = timeout;
        _port = port;
        // Einmal je Lauf: Liegen die DNS-Server des Rechners im Internet, fragt ITDoku Windows gar nicht (interne Namen und
        // Adressen gingen sonst hinaus).
        _windows = SafeDns.DnsIsPrivate();
    }

    /// <summary>Wird überhaupt gefragt (Kunden-DNS angegeben oder privater DNS am Rechner)?</summary>
    public bool Active => _servers.Count > 0 || _windows;

    /// <summary>
    /// Angegebene DNS-Server, die gefragt werden dürfen: IP-Adressen im Zielbereich. Namen gehen nicht (sie bräuchten selbst
    /// DNS); andere werden mit Grund gemeldet.
    /// </summary>
    public static (List<IPAddress> Servers, List<string> Problems) Usable(ScopePolicy scope, IEnumerable<string> entries)
    {
        var servers = new List<IPAddress>();
        var problems = new List<string>();
        foreach (var raw in entries.Select(e => e.Trim()).Where(e => e.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // Nur die volle Schreibweise: „10.1“ läse Windows als 10.0.0.1, gemeint ist das kaum.
            if (!IPAddress.TryParse(raw, out var ip) || !ScopedResolver.IsPlainHostName(raw) || !raw.Contains(':') && raw.Count(c => c == '.') != 3)
                problems.Add($"DNS-Server {raw}: bitte als IP-Adresse angeben.");
            else if (scope.Check(ip) is { Allowed: false } d)
                problems.Add($"DNS-Server {raw} wird nicht gefragt: {d.Reason} (Bereich ergänzen).");
            else if (!servers.Contains(IpRange.Normalize(ip)))
                servers.Add(IpRange.Normalize(ip));
        }
        return (servers, problems);
    }

    /// <summary>Ergebnis für eine Adresse; <see cref="Apply"/> trägt es ein.</summary>
    public sealed record Result(string Server, string Check, string? Name, bool Connectable);

    /// <summary>
    /// Trägt Name, Quelle und Ergebnis der Gegenprüfung ein. Nur für Ziele, die eine IP-Adresse sind und noch nicht geprüft
    /// wurden; ein von Hand eingetragener Name bleibt, wie er ist.
    /// </summary>
    public async Task ResolveAsync(Target target, CancellationToken ct)
    {
        if (!Active || target.Fingerprints.ContainsKey(TargetFacts.DnsCheck) || !IPAddress.TryParse(target.Address, out var ip)) return;
        if (await LookupAsync(ip, ct).ConfigureAwait(false) is { } result) Apply(target, result);
    }

    /// <summary>
    /// Fragt nur, schreibt nichts: Die Suche fragt gleichzeitig mit anderen Merkmalen, und die Merkmale eines Ziels sind kein
    /// threadsicheres Wörterbuch. null: nicht gefragt.
    /// </summary>
    /// <param name="connect">
    /// false: Name nur zur Anzeige, nie Verbindungsname (Ziele, die bewusst als IP eingetragen sind, verbinden weiter über die IP).
    /// </param>
    public async Task<Result?> LookupAsync(IPAddress parsed, CancellationToken ct, bool connect = true)
    {
        try
        {
            return await LookupCoreAsync(parsed, ct, connect).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or ScopeViolationException))
        {
            // Der DNS-Name dient der Anzeige: Ein unerwarteter Fehler darf Suche und Lauf nicht abbrechen.
            return null;
        }
    }

    private async Task<Result?> LookupCoreAsync(IPAddress parsed, CancellationToken ct, bool connect)
    {
        if (!Active || IPAddress.IsLoopback(parsed)) return null;
        var ip = IpRange.Normalize(parsed);
        var (ptr, source) = await ReverseAsync(ip, ct).ConfigureAwait(false);
        if (source is null) return null;
        if (!ptr.Authoritative) return new Result(source, TargetFacts.DnsNoAnswer, null, false);
        // Über Windows ist „kein Name“ nicht eindeutig: Windows löst den PTR-Namen gleich wieder vorwärts auf und meldet auch einen
        // veralteten PTR als „nicht gefunden“. Nur ein eigener Server-Befund zählt als „ohne PTR“.
        if (ptr.Names.Count == 0)
            return new Result(source, source == TargetFacts.DnsWindows ? TargetFacts.DnsNoAnswer : TargetFacts.DnsMissing, null, false);
        // Mehrere PTR-Namen: der erste, der vorwärts auf die Adresse zeigt; sonst gilt der erste als abweichend.
        var name = ptr.Names[0];
        var forward = DnsAnswer.Of(DnsOutcome.Timeout);
        foreach (var candidate in ptr.Names.Take(MaxPtrNames))
        {
            var answer = await ForwardAsync(candidate, ip, source, ct).ConfigureAwait(false);
            if (candidate == ptr.Names[0] || answer.Addresses.Contains(ip)) (name, forward) = (candidate, answer);
            if (answer.Addresses.Contains(ip)) break;
        }
        var check = forward.Addresses.Contains(ip) ? TargetFacts.DnsOk
            : forward.Authoritative ? TargetFacts.DnsDiffers
            : TargetFacts.DnsUnverified;
        // Verbindungsname nur, wenn Windows den Namen auf genau diese eine Adresse auflöst (dort verbinden die Transporte; mit
        // weiteren Adressen könnten Zugangsdaten an ein anderes Gerät gehen). Nur vollständige Namen außerhalb von .local:
        // Einteilige und .local-Namen beantwortet Windows auch über LLMNR, NetBIOS oder mDNS, also jedes Gerät im Netz.
        var connectable = false;
        if (connect && _windows && IsConnectableName(name))
        {
            var windows = source == TargetFacts.DnsWindows ? forward : await Windows(name, ct).ConfigureAwait(false);
            connectable = windows.Addresses.Count == 1 && windows.Addresses[0].Equals(ip);
        }
        return new Result(source, check, name, connectable);
    }

    internal static bool IsConnectableName(string name)
    {
        var n = name.TrimEnd('.');
        return n.Contains('.') && !n.EndsWith(".local", StringComparison.OrdinalIgnoreCase);
    }

    public static void Apply(Target target, Result result)
    {
        target.Fingerprints[TargetFacts.DnsServer] = result.Server;
        target.Fingerprints[TargetFacts.DnsCheck] = result.Check;
        if (result.Name is { } name)
        {
            target.Fingerprints[TargetFacts.DnsName] = name;
            if (result.Connectable) target.HostName ??= name;
        }
    }

    /// <summary>PTR beim ersten Kunden-DNS, der verbindlich antwortet; sonst über Windows. source null: nicht gefragt.</summary>
    private async Task<(DnsAnswer Answer, string? Source)> ReverseAsync(IPAddress ip, CancellationToken ct)
    {
        if (_servers.Count == 0)
        {
            var answer = await SafeDns.ReverseAsync(ip, ct).ConfigureAwait(false);
            _transport.Audit.Record(ip.ToString(), "DNS (Windows)", "PTR", answer.Outcome.ToString(), answer.Names.FirstOrDefault());
            return answer.Outcome == DnsOutcome.Refused ? (answer, null) : (answer, TargetFacts.DnsWindows);
        }
        var last = DnsAnswer.Of(DnsOutcome.Timeout);
        var lastServer = _servers[0];
        foreach (var server in _servers)
        {
            if (_timeouts.TryGetValue(server, out var n) && n >= SkipAfterTimeouts) continue;
            last = await SafeDnsClient.QueryAsync(_transport, server, SafeDnsClient.ReverseName(ip), DnsRecordType.Ptr, _timeout, ct, _port).ConfigureAwait(false);
            lastServer = server;
            if (last.Outcome == DnsOutcome.Timeout) _timeouts.AddOrUpdate(server, 1, (_, c) => c + 1);
            if (last.Authoritative) break;
        }
        return (last, lastServer.ToString());
    }

    /// <summary>Gegenprüfung beim selben Server, der den PTR geliefert hat (A bzw. AAAA je nach Adresse).</summary>
    private async Task<DnsAnswer> ForwardAsync(string name, IPAddress ip, string source, CancellationToken ct)
    {
        if (source == TargetFacts.DnsWindows) return await Windows(name, ct).ConfigureAwait(false);
        var type = ip.GetAddressBytes().Length == 16 ? DnsRecordType.Aaaa : DnsRecordType.A;
        var answer = await SafeDnsClient.QueryAsync(_transport, IPAddress.Parse(source), name, type, _timeout, ct, _port).ConfigureAwait(false);
        return answer with { Addresses = [.. answer.Addresses.Select(IpRange.Normalize)] };
    }

    private async Task<DnsAnswer> Windows(string name, CancellationToken ct)
    {
        var answer = await SafeDns.ForwardAsync(name, ct).ConfigureAwait(false);
        _transport.Audit.Record(name, "DNS (Windows)", "A/AAAA", answer.Outcome.ToString(),
            answer.Addresses.Count > 0 ? string.Join(", ", answer.Addresses) : null);
        return answer;
    }
}
