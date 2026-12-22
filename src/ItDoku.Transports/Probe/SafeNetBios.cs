using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using ItDoku.Core.Scope;

namespace ItDoku.Transports.Probe;

/// <summary>Answer to the NetBIOS status query: computer name, workgroup or domain, MAC (Samba reports none).</summary>
public sealed record NetBiosInfo(string? Name, string? Group, string? Mac);

/// <summary>
/// NetBIOS status query (RFC 1002, "nbtstat -A"): one UDP request to port 137 of the device, read-only. The answer is foreign
/// text and is read with strict limits. IPv4 only (NetBIOS knows no IPv6).
/// </summary>
public static class SafeNetBios
{
    private const int Port = 137;
    /// <summary>Larger answers are not read (a real one with 20 names has about 450 bytes).</summary>
    internal const int MaxResponseBytes = 1024;

    /// <param name="port">For tests only (responder on localhost); otherwise 137.</param>
    public static async Task<NetBiosInfo?> QueryAsync(TransportSettings settings, IPAddress ip, TimeSpan timeout, CancellationToken ct, int port = Port)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return null;
        var decision = settings.Scope.Check(ip);
        if (!decision.Allowed) throw new ScopeViolationException(decision.Reason);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var id = (ushort)Random.Shared.Next(1, ushort.MaxValue);
        try
        {
            // Connected: the system accepts answers only from exactly this address and this port.
            await socket.ConnectAsync(new IPEndPoint(ip, port), cts.Token).ConfigureAwait(false);
            await socket.SendAsync(Request(id), SocketFlags.None, cts.Token).ConfigureAwait(false);
            var buffer = new byte[MaxResponseBytes];
            var n = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token).ConfigureAwait(false);
            return Parse(buffer.AsSpan(0, n), id);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return null; // Port closed (ICMP unreachable), no answer, answer too large: just nothing to show
        }
    }

    /// <summary>Status query for the name "*": header (one question), encoded name, type NBSTAT (0x21), class IN.</summary>
    internal static byte[] Request(ushort id)
    {
        var packet = new byte[50];
        BinaryPrimitives.WriteUInt16BigEndian(packet, id);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), 1); // QDCOUNT
        packet[12] = 32;
        var name = new byte[16];
        name[0] = (byte)'*';
        for (var i = 0; i < 16; i++)
        {
            packet[13 + 2 * i] = (byte)('A' + (name[i] >> 4));
            packet[14 + 2 * i] = (byte)('A' + (name[i] & 0x0F));
        }
        // packet[45] = 0: end of the name
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(46), 0x21);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(48), 1);
        return packet;
    }

    /// <summary>Reads the answer; null if it does not match the request or is incomplete.</summary>
    internal static NetBiosInfo? Parse(ReadOnlySpan<byte> data, ushort id)
    {
        if (data.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(data) != id) return null;
        var flags = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        if ((flags & 0x8000) == 0 || (flags & 0x000F) != 0 || BinaryPrimitives.ReadUInt16BigEndian(data[6..]) == 0) return null;
        var pos = 12;
        // Name of the answer: pointer (2 bytes) or sequence of labels up to the zero.
        if (pos < data.Length && (data[pos] & 0xC0) == 0xC0) pos += 2;
        else
        {
            while (pos < data.Length && data[pos] != 0)
            {
                if ((data[pos] & 0xC0) != 0) return null;
                pos += 1 + data[pos];
            }
            pos++;
        }
        // Type, class, TTL, data length
        if (pos + 10 > data.Length || BinaryPrimitives.ReadUInt16BigEndian(data[pos..]) != 0x21) return null;
        var rdLength = BinaryPrimitives.ReadUInt16BigEndian(data[(pos + 8)..]);
        pos += 10;
        if (rdLength < 1 || pos + rdLength > data.Length) return null;
        var rdata = data.Slice(pos, rdLength);
        int count = rdata[0];
        if (1 + count * 18 > rdata.Length) return null;
        string? name = null, group = null;
        for (var i = 0; i < count; i++)
        {
            var entry = rdata.Slice(1 + i * 18, 18);
            var suffix = entry[15];
            var isGroup = (entry[16] & 0x80) != 0;
            if (suffix != 0x00) continue; // 0x00: workstation or workgroup/domain
            var text = Text(entry[..15]);
            if (text is null) continue;
            if (isGroup) group ??= text;
            else name ??= text;
        }
        // Then follows the MAC of the card (Unit ID), if the answer contains it.
        var macStart = 1 + count * 18;
        var mac = rdata.Length >= macStart + 6 ? MacVendors.Format(rdata.Slice(macStart, 6)) : null;
        if (!MacVendors.IsUnicast(mac)) mac = null;
        return name is null && group is null && mac is null ? null : new NetBiosInfo(name, group, mac);
    }

    /// <summary>NetBIOS names are 15 ASCII characters padded with spaces; take only printable characters.</summary>
    private static string? Text(ReadOnlySpan<byte> raw)
    {
        var sb = new StringBuilder(15);
        foreach (var b in raw)
            if (b is >= 0x21 and <= 0x7E) sb.Append((char)b);
            else if (b == 0x20) sb.Append(' ');
        return TargetFacts.Clean(sb.ToString(), 15);
    }
}
