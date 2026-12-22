using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ItDoku.Transports.Probe;

namespace ItDoku.Tests.Support;

/// <summary>Baut DNS-Pakete für Parser- und Server-Tests (nur erfundene Namen und Dokumentationsadressen).</summary>
internal static class DnsWire
{
    /// <summary>QR, RD, RA: rekursiver Server, NXDOMAIN und leere Antworten sind damit verbindlich.</summary>
    public const ushort ResponseFlags = 0x8180;

    public static byte[] Name(string name)
    {
        var ms = new MemoryStream();
        foreach (var label in name.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.Latin1.GetBytes(label);
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0);
        return ms.ToArray();
    }

    public static byte[] U16(int v)
    {
        var b = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, (ushort)v);
        return b;
    }

    public static byte[] Header(ushort id, int flags, int questions, int answers) =>
        [.. U16(id), .. U16(flags), .. U16(questions), .. U16(answers), .. U16(0), .. U16(0)];

    public static byte[] Question(string name, DnsRecordType type) => [.. Name(name), .. U16((ushort)type), .. U16(1)];

    /// <summary>Eintrag mit Verweis auf den Namen der Frage (Offset 12).</summary>
    public static byte[] Record(int type, byte[] rdata, int cls = 1) =>
        [0xC0, 0x0C, .. U16(type), .. U16(cls), 0, 0, 0x0E, 0x10, .. U16(rdata.Length), .. rdata];

    public static byte[] Ptr(string name) => Record((int)DnsRecordType.Ptr, Name(name));

    public static byte[] Address(IPAddress ip) =>
        Record(ip.AddressFamily == AddressFamily.InterNetwork ? (int)DnsRecordType.A : (int)DnsRecordType.Aaaa, ip.GetAddressBytes());

    /// <summary>Vollständige Antwort mit Frage wie gestellt; RCODE in den unteren 4 Bit.</summary>
    public static byte[] Answer(ushort id, string name, DnsRecordType type, int rcode = 0, int flags = ResponseFlags, params byte[][] records) =>
        [.. Header(id, flags | rcode, 1, records.Length), .. Question(name, type), .. records.SelectMany(r => r)];
}

/// <summary>Eine beim Fake-Server eingegangene Anfrage.</summary>
internal sealed record DnsTestQuery(ushort Id, string Name, DnsRecordType Type, bool Tcp);

/// <summary>
/// DNS-Antwortgeber auf einer Loopback-Adresse: UDP und TCP auf demselben Port (wie der Client es erwartet). Protokolliert jede
/// Anfrage, auch unbeantwortete; <see cref="Udp"/> bzw. <see cref="Tcp"/> liefern die Antwort (null: schweigen).
/// Standard: Antwort aus <see cref="Ptrs"/> und <see cref="Addresses"/>, sonst NXDOMAIN.
/// </summary>
internal sealed class DnsTestServer : IAsyncDisposable
{
    private readonly UdpClient _udp;
    private readonly TcpListener _tcp;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _udpLoop;
    private readonly Task _tcpLoop;
    private readonly Lock _lock = new();
    private readonly List<DnsTestQuery> _queries = [];
    private readonly List<(int Count, TaskCompletionSource Done)> _waiters = [];

    public IPAddress Address { get; }
    public int Port { get; }
    public Dictionary<string, string[]> Ptrs { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, IPAddress[]> Addresses { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Func<DnsTestQuery, byte[]?> Udp { get; set; }
    public Func<DnsTestQuery, byte[]?>? Tcp { get; set; }

    private DnsTestServer(IPAddress address, UdpClient udp, TcpListener tcp)
    {
        Address = address;
        _udp = udp;
        _tcp = tcp;
        Port = ((IPEndPoint)tcp.LocalEndpoint).Port;
        Udp = Lookup;
        _udpLoop = Task.Run(UdpLoop);
        _tcpLoop = Task.Run(TcpLoop);
    }

    public IReadOnlyList<DnsTestQuery> Queries
    {
        get { lock (_lock) return _queries.ToArray(); }
    }

    /// <summary>Startet auf 127.0.0.1 (oder <paramref name="address"/>) mit freiem Port bzw. dem angegebenen.</summary>
    public static DnsTestServer Start(IPAddress? address = null, int port = 0)
    {
        address ??= IPAddress.Loopback;
        for (var attempt = 0; ; attempt++)
        {
            // Windows hands out TCP ports in sequence and reserves long UDP ranges (Hyper-V, WinNAT): once inside such a range,
            // every following port fails too. Random ports below the dynamic range avoid that.
            var tcp = new TcpListener(address, port == 0 ? Random.Shared.Next(20000, 49000) : port);
            try
            {
                tcp.Start();
                var bound = ((IPEndPoint)tcp.LocalEndpoint).Port;
                var udp = new UdpClient(new IPEndPoint(address, bound));
                return new DnsTestServer(address, udp, tcp);
            }
            catch (SocketException) when (attempt < 20 && port == 0)
            {
                tcp.Stop(); // UDP-Port belegt: anderen freien Port versuchen
            }
            catch
            {
                tcp.Stop();
                throw;
            }
        }
    }

    /// <summary>Erfüllt, sobald mindestens <paramref name="count"/> Anfragen eingegangen sind.</summary>
    public Task WaitForQueries(int count)
    {
        lock (_lock)
        {
            if (_queries.Count >= count) return Task.CompletedTask;
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add((count, tcs));
            return tcs.Task;
        }
    }

    private byte[]? Lookup(DnsTestQuery q)
    {
        if (q.Type == DnsRecordType.Ptr && Ptrs.TryGetValue(q.Name, out var names))
            return DnsWire.Answer(q.Id, q.Name, q.Type, records: names.Select(DnsWire.Ptr).ToArray());
        if (q.Type != DnsRecordType.Ptr && Addresses.TryGetValue(q.Name, out var ips))
            return DnsWire.Answer(q.Id, q.Name, q.Type, records: ips
                .Where(ip => (ip.AddressFamily == AddressFamily.InterNetwork) == (q.Type == DnsRecordType.A))
                .Select(DnsWire.Address).ToArray());
        return DnsWire.Answer(q.Id, q.Name, q.Type, rcode: 3);
    }

    private DnsTestQuery? Record(byte[] packet, bool tcp)
    {
        if (packet.Length < 12) return null;
        var pos = 12;
        var name = SafeDnsClient.ReadName(packet, ref pos);
        if (name is null || pos + 4 > packet.Length) return null;
        var q = new DnsTestQuery(BinaryPrimitives.ReadUInt16BigEndian(packet), name,
            (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(pos)), tcp);
        lock (_lock)
        {
            _queries.Add(q);
            foreach (var w in _waiters.Where(w => _queries.Count >= w.Count).ToList())
            {
                _waiters.Remove(w);
                w.Done.TrySetResult();
            }
        }
        return q;
    }

    private async Task UdpLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult r;
            try
            {
                r = await _udp.ReceiveAsync(_cts.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (SocketException)
            {
                continue; // z. B. ICMP „Port nicht erreichbar“ einer früheren Antwort
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            if (Record(r.Buffer, false) is not { } q || Udp(q) is not { } reply) continue;
            try
            {
                await _udp.SendAsync(reply, r.RemoteEndPoint, _cts.Token);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
            {
            }
        }
    }

    private async Task TcpLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _tcp.AcceptTcpClientAsync(_cts.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }
            _ = Task.Run(async () =>
            {
                using (client)
                {
                    try
                    {
                        var stream = client.GetStream();
                        var head = new byte[2];
                        await stream.ReadExactlyAsync(head, _cts.Token);
                        var request = new byte[BinaryPrimitives.ReadUInt16BigEndian(head)];
                        await stream.ReadExactlyAsync(request, _cts.Token);
                        if (Record(request, true) is not { } q || (Tcp ?? Udp)(q) is not { } reply) return;
                        await stream.WriteAsync(DnsWire.U16(reply.Length), _cts.Token);
                        await stream.WriteAsync(reply, _cts.Token);
                        await stream.FlushAsync(_cts.Token);
                    }
                    catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException or EndOfStreamException)
                    {
                    }
                }
            });
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        _udp.Dispose();
        _tcp.Stop();
        try
        {
            await Task.WhenAll(_udpLoop, _tcpLoop);
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }
        _cts.Dispose();
    }
}
