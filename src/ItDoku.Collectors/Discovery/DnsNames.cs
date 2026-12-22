using System.Collections.Concurrent;
using System.Net;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Probe;

namespace ItDoku.Collectors.Discovery;

/// <summary>
/// DNS name per address with cross-check, for discovery and for systems without discovery (manual, from the customer profile).
/// The customer's DNS servers (in the target range) are asked, otherwise the Windows resolver, but only with private DNS
/// servers.
/// The name found is at first only for display (<see cref="TargetFacts.DnsName"/>); it becomes the connection name (<see
/// cref="Target.HostName"/>) only if Windows resolves it to the same address: WinRM, DCOM and LDAP connect via the Windows
/// resolver, a name only from the customer DNS would fail there or lead elsewhere.
/// </summary>
public sealed class DnsNames
{
    private readonly TransportSettings _transport;
    private readonly IReadOnlyList<IPAddress> _servers;
    private readonly TimeSpan _timeout;
    private readonly int _port;
    private readonly bool _windows;
    /// <summary>Timeouts per server: from the second one on it is skipped in this run (otherwise every target waits).</summary>
    private readonly ConcurrentDictionary<IPAddress, int> _timeouts = new();
    internal const int SkipAfterTimeouts = 2;
    /// <summary>Per DNS query (discovery and run); short, because an unreachable server would otherwise hold up every
    /// target.</summary>
    public static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(3);
    /// <summary>At most this many PTR names of an address are cross-checked.</summary>
    private const int MaxPtrNames = 3;

    /// <param name="servers">Checked DNS servers of the customer (see <see cref="Usable"/>); empty: Windows resolver.</param>
    /// <param name="port">Only for tests (responder on localhost); otherwise 53.</param>
    public DnsNames(TransportSettings transport, IReadOnlyList<IPAddress> servers, TimeSpan timeout, int port = 53)
    {
        _transport = transport;
        _servers = servers;
        _timeout = timeout;
        _port = port;
        // Once per run: if the machine's DNS servers are on the internet, ITDoku does not ask Windows at all (internal names
        // and
        // addresses would otherwise leave the network).
        _windows = SafeDns.DnsIsPrivate();
    }

    /// <summary>Is anything asked at all (customer DNS given or private DNS on the machine)?</summary>
    public bool Active => _servers.Count > 0 || _windows;

    /// <summary>
    /// Given DNS servers that may be asked: IP addresses in the target range. Names do not work (they would need DNS
    /// themselves); others are reported with the reason.
    /// </summary>
    public static (List<IPAddress> Servers, List<string> Problems) Usable(ScopePolicy scope, IEnumerable<string> entries)
    {
        var servers = new List<IPAddress>();
        var problems = new List<string>();
        foreach (var raw in entries.Select(e => e.Trim()).Where(e => e.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // Only the full notation: Windows would read "10.1" as 10.0.0.1, which is hardly what is meant.
            if (!IPAddress.TryParse(raw, out var ip) || !ScopedResolver.IsPlainHostName(raw) || !raw.Contains(':') && raw.Count(c => c == '.') != 3)
                problems.Add(Tr($"DNS server {raw}: specify it as an IP address."));
            else if (scope.Check(ip) is { Allowed: false } d)
                problems.Add(Tr($"DNS server {raw} is not queried: {d.Reason} (add the range)."));
            else if (!servers.Contains(IpRange.Normalize(ip)))
                servers.Add(IpRange.Normalize(ip));
        }
        return (servers, problems);
    }

    /// <summary>Result for one address; <see cref="Apply"/> enters it.</summary>
    public sealed record Result(string Server, string Check, string? Name, bool Connectable);

    /// <summary>
    /// Enters name, source and result of the cross-check. Only for targets that are an IP address and have not been checked
    /// yet; a manually entered name stays as it is.
    /// </summary>
    public async Task ResolveAsync(Target target, CancellationToken ct)
    {
        if (!Active || target.Fingerprints.ContainsKey(TargetFacts.DnsCheck) || !IPAddress.TryParse(target.Address, out var ip)) return;
        if (await LookupAsync(ip, ct).ConfigureAwait(false) is { } result) Apply(target, result);
    }

    /// <summary>
    /// Only asks, writes nothing: discovery asks at the same time as other facts, and a target's facts are not a thread-safe
    /// dictionary. null: not asked.
    /// </summary>
    /// <param name="connect">
    /// false: name for display only, never a connection name (targets deliberately entered as an IP keep connecting via the IP).
    /// </param>
    public async Task<Result?> LookupAsync(IPAddress parsed, CancellationToken ct, bool connect = true)
    {
        try
        {
            return await LookupCoreAsync(parsed, ct, connect).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or ScopeViolationException))
        {
            // The DNS name serves display: an unexpected error must not abort discovery and run.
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
        // Via Windows, "no name" is not unambiguous: Windows immediately resolves the PTR name forward again and also reports a
        // stale PTR as "not found". Only a finding from our own server query counts as "without PTR".
        if (ptr.Names.Count == 0)
            return new Result(source, source == TargetFacts.DnsWindows ? TargetFacts.DnsNoAnswer : TargetFacts.DnsMissing, null, false);
        // Several PTR names: the first that points forward to the address; otherwise the first counts as differing.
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
        // Connection name only if Windows resolves the name to exactly this one address (the transports connect there; with
        // further addresses credentials could go to another device). Only full names outside .local:
        // single-label and .local names Windows also answers via LLMNR, NetBIOS or mDNS, i.e. any device on the network.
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

    /// <summary>PTR at the first customer DNS that answers authoritatively; otherwise via Windows. source null: not
    /// asked.</summary>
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

    /// <summary>Cross-check at the same server that supplied the PTR (A or AAAA depending on the address).</summary>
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
