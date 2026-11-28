using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ItDoku.Tests.Support;

/// <summary>
/// Minimaler HTTP-Server auf 127.0.0.1 für Transport-Tests. Zählt Verbindungen und
/// merkt sich die Anfragezeilen. Antwortet mit einer festen Antwort je Anfrage.
/// Auch als "Proxy" nutzbar: Ein Proxy würde Anfragen der Form "GET http://..." erhalten.
/// </summary>
public sealed class TestHttpServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private readonly Func<string, string> _respond;
    private int _connections;

    public ConcurrentQueue<string> RequestLines { get; } = new();
    public int Connections => Volatile.Read(ref _connections);
    public int Port { get; }
    public Uri BaseUri => new($"http://127.0.0.1:{Port}/");

    public TestHttpServer(Func<string, string>? respond = null)
    {
        _respond = respond ?? (_ => Response(200, "{}"));
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _loop = Task.Run(AcceptLoop);
    }

    public static string Response(int status, string body = "", params string[] headers)
    {
        var sb = new StringBuilder();
        sb.Append($"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n");
        foreach (var h in headers) sb.Append(h).Append("\r\n");
        sb.Append("\r\n").Append(body);
        return sb.ToString();
    }

    private async Task AcceptLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
            catch { return; }
            Interlocked.Increment(ref _connections);
            _ = Task.Run(() => Handle(client));
        }
    }

    private async Task Handle(TcpClient client)
    {
        using (client)
        {
            var stream = client.GetStream();
            var buffer = new byte[8192];
            var received = new StringBuilder();
            while (!received.ToString().Contains("\r\n\r\n"))
            {
                var n = await stream.ReadAsync(buffer);
                if (n == 0) return;
                received.Append(Encoding.ASCII.GetString(buffer, 0, n));
            }
            var requestLine = received.ToString().Split("\r\n")[0];
            RequestLines.Enqueue(requestLine);
            var bytes = Encoding.UTF8.GetBytes(_respond(requestLine));
            await stream.WriteAsync(bytes);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        try { await _loop; } catch { /* beendet */ }
        _cts.Dispose();
    }
}
