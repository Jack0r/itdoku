using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ItDoku.Tests.Support;

/// <summary>
/// Minimaler HTTP-Server auf 127.0.0.1 für Transport-Tests. Zählt Verbindungen und
/// merkt sich die Anfragezeilen. Antwortet mit einer festen Antwort je Anfrage.
/// Auch als "Proxy" nutzbar: Ein Proxy würde Anfragen der Form "GET http://..." erhalten.
/// Mit <c>tls: true</c> HTTPS mit selbstsigniertem Zertifikat (wie bei Geräten und Veeam üblich).
/// </summary>
public sealed class TestHttpServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private readonly Func<string, string> _respond;
    private readonly Func<string, string>? _respondToRequest;
    private X509Certificate2? _certificate;
    private RSA? _key;
    /// <summary>Ersetzte Zertifikate und Schlüssel: erst am Ende freigeben, eine laufende Verbindung kann sie noch nutzen.</summary>
    private readonly List<IDisposable> _retired = [];
    private int _connections;

    public ConcurrentQueue<string> RequestLines { get; } = new();
    /// <summary>Ganze Anfragen (Kopf und Rumpf), z. B. um einen Anmelde-POST zu prüfen.</summary>
    public ConcurrentQueue<string> Requests { get; } = new();
    public int Connections => Volatile.Read(ref _connections);
    public int Port { get; }
    public Uri BaseUri => new($"{(_certificate is null ? "http" : "https")}://127.0.0.1:{Port}/");

    /// <summary>Server, dessen Antwort von der ganzen Anfrage (Kopf und Rumpf) abhängt, z. B. für SOAP.</summary>
    public static TestHttpServer ForRequests(Func<string, string> respond, bool tls = false) => new(null, tls, respond);

    public TestHttpServer(Func<string, string>? respond = null, bool tls = false) : this(respond, tls, null) { }

    private TestHttpServer(Func<string, string>? respond, bool tls, Func<string, string>? respondToRequest)
    {
        _respondToRequest = respondToRequest;
        _respond = respond ?? (_ => Response(200, "{}"));
        if (tls) (_key, _certificate) = SelfSigned(null);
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

    /// <summary>Aktuelles Zertifikat des Servers (für die Erwartung an den gespeicherten Fingerabdruck).</summary>
    public X509Certificate2 Certificate => _certificate ?? throw new InvalidOperationException("Server ohne TLS");

    /// <summary>
    /// Zertifikat wechseln wie nach einem Reset oder Firmware-Update: mit neuem Schlüssel (<paramref name="sameKey"/> false)
    /// oder neu ausgestellt mit demselben Schlüssel. Gilt ab der nächsten Verbindung.
    /// </summary>
    public void ReplaceCertificate(bool sameKey)
    {
        if (_certificate is not null) _retired.Add(_certificate);
        if (!sameKey && _key is not null) _retired.Add(_key);
        (_key, _certificate) = SelfSigned(sameKey ? _key : null);
    }

    private static (RSA Key, X509Certificate2 Certificate) SelfSigned(RSA? existing)
    {
        var key = existing ?? RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        // Laufzeit leicht verschieden: Ein neu ausgestelltes Zertifikat mit gleichem Schlüssel ist sicher ein anderes (Fingerabdruck).
        using var cert = request.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1).AddSeconds(Random.Shared.Next(1, 1000)));
        // SChannel braucht einen gespeicherten Schlüssel; ein flüchtiger reicht nicht.
        return (key, X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null));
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
            Stream stream = client.GetStream();
            if (_certificate is not null)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                try { await ssl.AuthenticateAsServerAsync(_certificate!); }
                catch { return; }
                stream = ssl;
            }
            await using var _ = stream;
            var buffer = new byte[8192];
            var received = new StringBuilder();
            int headerEnd;
            while ((headerEnd = received.ToString().IndexOf("\r\n\r\n", StringComparison.Ordinal)) < 0)
            {
                var n = await stream.ReadAsync(buffer);
                if (n == 0) return;
                received.Append(Encoding.UTF8.GetString(buffer, 0, n));
            }
            var head = received.ToString()[..headerEnd];
            var length = head.Split("\r\n")
                .Select(l => l.Split(':', 2))
                .Where(p => p.Length == 2 && p[0].Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                .Select(p => int.Parse(p[1].Trim(), System.Globalization.CultureInfo.InvariantCulture))
                .FirstOrDefault();
            while (Encoding.UTF8.GetByteCount(received.ToString()[(headerEnd + 4)..]) < length)
            {
                var n = await stream.ReadAsync(buffer);
                if (n == 0) break;
                received.Append(Encoding.UTF8.GetString(buffer, 0, n));
            }
            var requestLine = head.Split("\r\n")[0];
            RequestLines.Enqueue(requestLine);
            Requests.Enqueue(received.ToString());
            var bytes = Encoding.UTF8.GetBytes(_respondToRequest is null ? _respond(requestLine) : _respondToRequest(received.ToString()));
            await stream.WriteAsync(bytes);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _listener.Stop();
        try { await _loop; } catch { /* beendet */ }
        _cts.Dispose();
        _certificate?.Dispose();
        _key?.Dispose();
        foreach (var d in _retired) d.Dispose();
    }
}
