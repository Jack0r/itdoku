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
/// Ergebnis einer Abfrage. Nur <see cref="NameError"/> (NXDOMAIN) und <see cref="NoData"/> sagen, dass es keinen Eintrag gibt;
/// alles andere heißt „nicht beantwortet“ (wie im Laufvergleich: nicht gelesen ist nicht „fehlt“).
/// </summary>
public enum DnsOutcome { Answer, NoData, NameError, ServerFailure, Refused, Timeout, Invalid }

public sealed record DnsAnswer(DnsOutcome Outcome, IReadOnlyList<string> Names, IReadOnlyList<IPAddress> Addresses)
{
    public static DnsAnswer Of(DnsOutcome outcome) => new(outcome, [], []);

    /// <summary>Der Server hat verbindlich geantwortet (mit oder ohne Eintrag).</summary>
    public bool Authoritative => Outcome is DnsOutcome.Answer or DnsOutcome.NoData or DnsOutcome.NameError;
}

/// <summary>
/// Schlanker DNS-Client für einen vom Techniker angegebenen Server des Kunden: nur A, AAAA und PTR, nur lesend. Der Server
/// muss im Zielbereich liegen; jede Abfrage steht im Audit-Log. UDP (ohne EDNS, höchstens 512 Byte), bei abgeschnittener
/// Antwort einmal über TCP. Antworten sind fremde Daten und werden streng begrenzt gelesen.
/// </summary>
public static class SafeDnsClient
{
    private const int Port = 53;
    internal const int MaxUdpBytes = 512;
    internal const int MaxTcpBytes = 16 * 1024;
    internal const int MaxRecords = 64;
    /// <summary>Verweise (Namenskompression) je Name; mehr ist eine Schleife oder ein Angriff.</summary>
    private const int MaxJumps = 16;

    /// <param name="port">Nur für Tests (Antwortgeber auf localhost); sonst 53.</param>
    public static async Task<DnsAnswer> QueryAsync(TransportSettings settings, IPAddress server, string name, DnsRecordType type, TimeSpan timeout,
        CancellationToken ct, int port = Port)
    {
        // Wie jede Verbindung: nur zu Servern im Zielbereich. Öffentliche DNS-Server sind damit ausgeschlossen, solange der
        // Bereich keine öffentlichen Netze freigibt.
        var decision = settings.Scope.Check(server);
        if (!decision.Allowed) throw new ScopeViolationException($"DNS-Abfrage an {server} verweigert: {decision.Reason}");
        if (!IsQueryName(name)) throw new ArgumentException($"Kein gültiger DNS-Name: {name}", nameof(name));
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
            answer = DnsAnswer.Of(DnsOutcome.Invalid); // Datagramm über 512 Byte: Der Server hält sich nicht an DNS über UDP
        }
        catch (SocketException)
        {
            answer = DnsAnswer.Of(DnsOutcome.Timeout); // Port zu oder Server nicht erreichbar: nicht beantwortet
        }
        settings.Audit.Record(server.ToString(), "DNS", $"{type.ToString().ToUpperInvariant()} {name}", answer.Outcome.ToString(),
            string.Join(", ", answer.Names.Concat(answer.Addresses.Select(a => a.ToString()))) is { Length: > 0 } d ? d : null);
        return answer;
    }

    /// <summary>Name für die Rückwärtsabfrage: in-addr.arpa (IPv4) bzw. ip6.arpa in Nibbles (IPv6).</summary>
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

    /// <summary>Gesendet werden nur einfache DNS-Namen (kein Leerraum, keine Steuerzeichen, Labels bis 63 Zeichen).</summary>
    internal static bool IsQueryName(string name) =>
        name.Length is > 0 and <= 253 && !IPAddress.TryParse(name, out _) && ScopedResolver.IsPlainHostName(name);

    private static async Task<(byte[] Data, bool Truncated)> UdpAsync(IPAddress server, int port, byte[] request, CancellationToken ct)
    {
        using var socket = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        // Verbunden: Das System nimmt nur Antworten von genau dieser Adresse und diesem Port an.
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

    /// <summary>Anfrage mit einer Frage, Rekursion erwünscht (der Kunden-DNS löst auch Namen anderer Zonen auf), Klasse IN.</summary>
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

    /// <summary>Liest die Antwort; <see cref="DnsOutcome.Invalid"/>, wenn sie nicht zur Anfrage passt oder fehlerhaft ist.</summary>
    internal static DnsAnswer Parse(ReadOnlySpan<byte> data, ushort id, string name, DnsRecordType type)
    {
        if (data.Length < 12 || BinaryPrimitives.ReadUInt16BigEndian(data) != id) return DnsAnswer.Of(DnsOutcome.Invalid);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
        // Antwort (QR), Standardabfrage (Opcode 0), genau eine Frage wie gestellt.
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
            // Verbindlich nur von einem Server, der die Zone führt (AA) oder für uns rekursiv fragt (RA); sonst kann „nichts“ auch
            // ein Verweis auf andere Server sein (nicht rekursiver Server), und daraus entstünde ein falscher Befund.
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
            // CNAME und andere Einträge der Antwort überspringen; gezählt wird nur der gefragte Typ.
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
                        // Ungültige Namen (Leerzeichen, Doppelpunkt …) verwerfen: Sie könnten später als Verbindungsname dienen.
                        // Der Name muss im Datenfeld enden (ein Verweis darf woandershin zeigen, das Feld selbst nicht überlaufen).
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
    /// Liest einen Namen (Labels oder Verweise); null bei Fehlern, Schleifen, zu langen Labels oder Namen und nicht druckbaren
    /// Zeichen. pos steht danach hinter dem Namen an der Ausgangsstelle (nicht hinter dem Ziel eines Verweises).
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
                // Nur auf schon Gelesenes vor der aktuellen Stelle (nach vorn oder auf sich selbst ist Unsinn); Schleifen zwischen
                // rückwärts zeigenden Verweisen begrenzen MaxJumps und die Höchstlänge des Namens.
                if (target >= p) return null;
                p = target;
                continue;
            }
            if ((len & 0xC0) != 0) return null; // Erweiterte Label-Typen gibt es in Antworten nicht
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
