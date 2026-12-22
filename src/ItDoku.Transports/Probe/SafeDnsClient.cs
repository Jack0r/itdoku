using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using ItDoku.Core;
using ItDoku.Core.Scope;

namespace ItDoku.Transports.Probe;

public enum DnsRecordType : ushort { A = 1, Ptr = 12, Aaaa = 28 }

/// <summary>
/// Result of a query. Only <see cref="NameError"/> (NXDOMAIN) and <see cref="NoData"/> say that there is no record; everything
/// else means "not answered" (as in run comparison: not read is not "missing").
/// </summary>
public enum DnsOutcome { Answer, NoData, NameError, ServerFailure, Refused, Timeout, Invalid }

public sealed record DnsAnswer(DnsOutcome Outcome, IReadOnlyList<string> Names, IReadOnlyList<IPAddress> Addresses)
{
    public static DnsAnswer Of(DnsOutcome outcome) => new(outcome, [], []);

    /// <summary>The server answered authoritatively (with or without a record).</summary>
    public bool Authoritative => Outcome is DnsOutcome.Answer or DnsOutcome.NoData or DnsOutcome.NameError;
}

/// <summary>
/// Lean DNS client for a customer server specified by the technician: only A, AAAA and PTR, read-only. The server must be in
/// the target range; every query is in the audit log. UDP (without EDNS, at most 512 bytes), on a truncated response once over
/// TCP. Responses are foreign data and are read with strict limits.
/// </summary>
public static class SafeDnsClient
{
    private const int Port = 53;
    internal const int MaxUdpBytes = 512;
    internal const int MaxTcpBytes = 16 * 1024;
    internal const int MaxRecords = 64;
    /// <summary>Pointers (name compression) per name; more is a loop or an attack.</summary>
    private const int MaxJumps = 16;

    /// <param name="port">Only for tests (responder on localhost); otherwise 53.</param>
    public static async Task<DnsAnswer> QueryAsync(TransportSettings settings, IPAddress server, string name, DnsRecordType type, TimeSpan timeout,
        CancellationToken ct, int port = Port)
    {
        // Like every connection: only to servers in the target range. Public DNS servers are thus excluded as long as the
        // range does not allow public networks.
        var decision = settings.Scope.Check(server);
        if (!decision.Allowed) throw new ScopeViolationException(Tr($"DNS query to {server} refused: {decision.Reason}"));
        if (!IsQueryName(name)) throw new ArgumentException(Tr($"Not a valid DNS name: {name}"), nameof(name));
        server = IpRange.Normalize(server);

        var id = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue);
        var request = Request(id, name, type);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        DnsAnswer answer;
        try
        {
            var (udp, truncated) = await UdpAsync(server, port, request, cts.Token).ConfigureAwait(false);
            answer = truncated ? Parse(await TcpAsync(server, port, request, cts.Token).ConfigureAwait(false), id, name, type) : Parse(udp, id, name, type);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            answer = DnsAnswer.Of(DnsOutcome.Timeout);
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.MessageSize)
        {
            answer = DnsAnswer.Of(DnsOutcome.Invalid); // Datagram over 512 bytes: the server does not adhere to DNS over UDP
        }
        catch (SocketException)
        {
            answer = DnsAnswer.Of(DnsOutcome.Timeout); // Port closed or server unreachable: not answered
        }
        settings.Audit.Record(server.ToString(), "DNS", $"{type.ToString().ToUpperInvariant()} {name}", answer.Outcome.ToString(),
            string.Join(", ", answer.Names.Concat(answer.Addresses.Select(a => a.ToString()))) is { Length: > 0 } d ? d : null);
        return answer;
    }

    /// <summary>Name for the reverse query: in-addr.arpa (IPv4) or ip6.arpa in nibbles (IPv6).</summary>
    public static string ReverseName(IPAddress ip)
    {
        ip = IpRange.Normalize(ip);
        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return $"{bytes[3]}.{bytes[2]}.{bytes[1]}.{bytes[0]}.in-addr.arpa";
        var sb = new StringBuilder(72);
        for (var i = bytes.Length - 1; i >= 0; i--)
            sb.Append("0123456789abcdef"[bytes[i] & 0x0F]).Append('.').Append("0123456789abcdef"[bytes[i] >> 4]).Append('.');
        return sb.Append("ip6.arpa").ToString();
    }

    /// <summary>Only simple DNS names are sent (no whitespace, no control characters, labels up to 63 characters).</summary>
    internal static bool IsQueryName(string name) =>
        name.Length is > 0 and <= 253 && !IPAddress.TryParse(name, out _) && ScopedResolver.IsPlainHostName(name);

    private static async Task<(byte[] Data, bool Truncated)> UdpAsync(IPAddress server, int port, byte[] request, CancellationToken ct)
    {
        using var socket = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        // Connected: the system accepts only responses from exactly this address and this port.
        await socket.ConnectAsync(new IPEndPoint(server, port), ct).ConfigureAwait(false);
        await socket.SendAsync(request, SocketFlags.None, ct).ConfigureAwait(false);
        var buffer = new byte[MaxUdpBytes];
        var n = await socket.ReceiveAsync(buffer, SocketFlags.None, ct).ConfigureAwait(false);
        var data = buffer.AsSpan(0, n).ToArray();
        return (data, data.Length >= 4 && (BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(2)) & 0x0200) != 0);
    }

    private static async Task<byte[]> TcpAsync(IPAddress server, int port, byte[] request, CancellationToken ct)
    {
        using var socket = new Socket(server.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await socket.ConnectAsync(new IPEndPoint(server, port), ct).ConfigureAwait(false);
        var framed = new byte[request.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)request.Length);
        request.CopyTo(framed, 2);
        await socket.SendAsync(framed, SocketFlags.None, ct).ConfigureAwait(false);
        var head = new byte[2];
        await ReadExactlyAsync(socket, head, ct).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt16BigEndian(head);
        if (length > MaxTcpBytes) return [];
        var data = new byte[length];
        await ReadExactlyAsync(socket, data, ct).ConfigureAwait(false);
        return data;
    }

    private static async Task ReadExactlyAsync(Socket socket, byte[] buffer, CancellationToken ct)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await socket.ReceiveAsync(buffer.AsMemory(read), SocketFlags.None, ct).ConfigureAwait(false);
            if (n == 0) throw new SocketException((int)SocketError.ConnectionReset);
            read += n;
        }
    }

    /// <summary>Request with one question, recursion desired (the customer's DNS also resolves names of other zones), class
    /// IN.</summary>
    internal static byte[] Request(ushort id, string name, DnsRecordType type)
    {
        var labels = name.TrimEnd('.').Split('.');
        var packet = new byte[12 + labels.Sum(l => l.Length + 1) + 1 + 4];
        BinaryPrimitives.WriteUInt16BigEndian(packet, id);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), 0x0100); // RD
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), 1); // QDCOUNT
        var pos = 12;
        foreach (var label in labels)
        {
            packet[pos++] = (byte)label.Length;
            pos += Encoding.ASCII.GetBytes(label, packet.AsSpan(pos));
        }
        packet[pos++] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(pos), (ushort)type);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(pos + 2), 1);
        return packet;
    }

    /// <summary>Reads the response; <see cref="DnsOutcome.Invalid"/> if it does not match the request or is malformed.</summary>
    internal static DnsAnswer Parse(ReadOnlySpan<byte> data, ushort id, string name, DnsRecordType type)
    {
        if (data.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(data) != id) return DnsAnswer.Of(DnsOutcome.Invalid);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        // Response (QR), standard query (opcode 0), exactly one question as asked.
        if ((flags & 0x8000) == 0 || (flags & 0x7800) != 0 || BinaryPrimitives.ReadUInt16BigEndian(data[4..]) != 1)
            return DnsAnswer.Of(DnsOutcome.Invalid);
        var pos = 12;
        if (ReadName(data, ref pos) is not { } question || !string.Equals(question, name.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)
            || pos + 4 > data.Length || BinaryPrimitives.ReadUInt16BigEndian(data[pos..]) != (ushort)type || BinaryPrimitives.ReadUInt16BigEndian(data[(pos + 2)..]) != 1)
            return DnsAnswer.Of(DnsOutcome.Invalid);
        pos += 4;
        switch (flags & 0x000F)
        {
            case 0: break;
            // Authoritative only from a server that hosts the zone (AA) or queries recursively for us (RA); otherwise
            // "nothing" can also be a referral to other servers (non-recursive server), and that would produce a false
            // finding.
            case 3: return DnsAnswer.Of(Conclusive(flags) ? DnsOutcome.NameError : DnsOutcome.ServerFailure);
            case 5: return DnsAnswer.Of(DnsOutcome.Refused);
            default: return DnsAnswer.Of(DnsOutcome.ServerFailure);
        }
        var count = BinaryPrimitives.ReadUInt16BigEndian(data[6..]);
        if (count > MaxRecords) return DnsAnswer.Of(DnsOutcome.Invalid);
        var names = new List<string>();
        var addresses = new List<IPAddress>();
        for (var i = 0; i < count; i++)
        {
            if (ReadName(data, ref pos) is null || pos + 10 > data.Length) return DnsAnswer.Of(DnsOutcome.Invalid);
            var rType = BinaryPrimitives.ReadUInt16BigEndian(data[pos..]);
            var rClass = BinaryPrimitives.ReadUInt16BigEndian(data[(pos + 2)..]);
            var length = BinaryPrimitives.ReadUInt16BigEndian(data[(pos + 8)..]);
            pos += 10;
            if (pos + length > data.Length) return DnsAnswer.Of(DnsOutcome.Invalid);
            // Skip CNAME and other records of the response; only the requested type counts.
            if (rClass == 1 && rType == (ushort)type)
            {
                switch (type)
                {
                    case DnsRecordType.A when length == 4:
                    case DnsRecordType.Aaaa when length == 16:
                        addresses.Add(new IPAddress(data.Slice(pos, length)));
                        break;
                    case DnsRecordType.Ptr:
                        var rdata = pos;
                        // Discard invalid names (space, colon …): they could later serve as a connection name.
                        // The name must end within the data field (a pointer may point elsewhere, the field itself must not
                        // overflow).
                        if (ReadName(data, ref rdata) is { } ptr && rdata <= pos + length && ScopedResolver.IsPlainHostName(ptr) && !IPAddress.TryParse(ptr, out _))
                            names.Add(ptr.ToLowerInvariant());
                        break;
                }
            }
            pos += length;
        }
        return names.Count + addresses.Count == 0
            ? DnsAnswer.Of(Conclusive(flags) ? DnsOutcome.NoData : DnsOutcome.ServerFailure)
            : new DnsAnswer(DnsOutcome.Answer, names.Distinct(StringComparer.Ordinal).ToList(), addresses.Distinct().ToList());
    }

    private static bool Conclusive(ushort flags) => (flags & 0x0480) != 0;

    /// <summary>
    /// Reads a name (labels or pointers); null on errors, loops, labels or names that are too long and non-printable
    /// characters. pos then stands after the name at the starting position (not after the target of a pointer).
    /// </summary>
    internal static string? ReadName(ReadOnlySpan<byte> data, ref int pos)
    {
        var sb = new StringBuilder();
        var p = pos;
        var jumps = 0;
        var end = -1;
        while (true)
        {
            if (p >= data.Length) return null;
            var len = data[p];
            if ((len & 0xC0) == 0xC0)
            {
                if (p + 1 >= data.Length || ++jumps > MaxJumps) return null;
                if (end < 0) end = p + 2;
                var target = ((len & 0x3F) << 8) | data[p + 1];
                // Only to already read data before the current position (forward or onto itself is nonsense); loops between
                // backward pointers are limited by MaxJumps and the maximum length of the name.
                if (target >= p) return null;
                p = target;
                continue;
            }
            if ((len & 0xC0) != 0) return null; // Extended label types do not exist in responses
            if (len == 0)
            {
                pos = end < 0 ? p + 1 : end;
                return sb.ToString();
            }
            if (len > 63 || p + 1 + len > data.Length) return null;
            if (sb.Length > 0) sb.Append('.');
            foreach (var b in data.Slice(p + 1, len))
            {
                if (b is < 0x21 or > 0x7E) return null;
                sb.Append((char)b);
            }
            if (sb.Length > 253) return null;
            p += 1 + len;
        }
    }
}
