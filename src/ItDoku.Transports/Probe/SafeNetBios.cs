using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using ItDoku.Core.Scope;

namespace ItDoku.Transports.Probe;

/// <summary>Antwort auf die NetBIOS-Statusabfrage: Rechnername, Arbeitsgruppe oder Domäne, MAC (Samba meldet keine).</summary>
public sealed record NetBiosInfo(string? Name, string? Group, string? Mac);

/// <summary>
/// NetBIOS-Statusabfrage (RFC 1002, „nbtstat -A“): eine UDP-Anfrage an Port 137 des Geräts, nur lesend. Die Antwort ist
/// fremder Text und wird streng begrenzt gelesen. Nur IPv4 (NetBIOS kennt kein IPv6).
/// </summary>
public static class SafeNetBios
{
    private const int Port = 137;
    /// <summary>Größere Antworten werden nicht gelesen (eine echte hat bei 20 Namen rund 450 Byte).</summary>
    internal const int MaxResponseBytes = 1024;

    /// <param name="port">Nur für Tests (Antwortgeber auf localhost); sonst 137.</param>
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
            // Verbunden: Das System nimmt nur Antworten von genau dieser Adresse und diesem Port an.
            await socket.ConnectAsync(new IPEndPoint(ip, port), cts.Token).ConfigureAwait(false);
            await socket.SendAsync(Request(id), SocketFlags.None, cts.Token).ConfigureAwait(false);
            var buffer = new byte[MaxResponseBytes];
            var n = await socket.ReceiveAsync(buffer, SocketFlags.None, cts.Token).ConfigureAwait(false);
            return Parse(buffer.AsSpan(0, n), id);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return null; // Port zu (ICMP unerreichbar), keine Antwort, Antwort zu groß: nur keine Anzeige
        }
    }

    /// <summary>Statusabfrage für den Namen „*“: Kopf (eine Frage), kodierter Name, Typ NBSTAT (0x21), Klasse IN.</summary>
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
        // packet[45] = 0: Ende des Namens
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(46), 0x21);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(48), 1);
        return packet;
    }

    /// <summary>Liest die Antwort; null, wenn sie nicht zur Anfrage passt oder unvollständig ist.</summary>
    internal static NetBiosInfo? Parse(ReadOnlySpan<byte> data, ushort id)
    {
        if (data.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(data) != id) return null;
        var flags = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        if ((flags & 0x8000) == 0 || (flags & 0x000F) != 0 || BinaryPrimitives.ReadUInt16BigEndian(data[6..]) == 0) return null;
        var pos = 12;
        // Name der Antwort: Verweis (2 Byte) oder Folge von Labels bis zur Null.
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
        // Typ, Klasse, TTL, Länge der Daten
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
            if (suffix != 0x00) continue; // 0x00: Arbeitsstation bzw. Arbeitsgruppe/Domäne
            var text = Text(entry[..15]);
            if (text is null) continue;
            if (isGroup) group ??= text;
            else name ??= text;
        }
        // Danach folgt die MAC der Karte (Unit ID), sofern die Antwort sie enthält.
        var macStart = 1 + count * 18;
        var mac = rdata.Length >= macStart + 6 ? MacVendors.Format(rdata.Slice(macStart, 6)) : null;
        if (!MacVendors.IsUnicast(mac)) mac = null;
        return name is null && group is null && mac is null ? null : new NetBiosInfo(name, group, mac);
    }

    /// <summary>NetBIOS-Namen sind 15 Zeichen ASCII mit Leerzeichen aufgefüllt; nur druckbare Zeichen übernehmen.</summary>
    private static string? Text(ReadOnlySpan<byte> raw)
    {
        var sb = new StringBuilder(15);
        foreach (var b in raw)
            if (b is >= 0x21 and <= 0x7E) sb.Append((char)b);
            else if (b == 0x20) sb.Append(' ');
        return TargetFacts.Clean(sb.ToString(), 15);
    }
}
