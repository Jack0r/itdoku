using System.Collections.Concurrent;
using System.Text;
using System.Xml.Linq;

namespace ItDoku.Tests.Support;

/// <summary>
/// Aufnahme und Wiedergabe von vSphere-SOAP-Antworten. Aufgenommen wird einmalig gegen den lokalen Simulator vcsim
/// (govmomi, Apache 2.0); der Simulator selbst liegt nicht im Repository. Schlüssel je Antwort: Methode, bei
/// RetrievePropertiesEx der erste angefragte Typ, bei Folgeseiten das Token. So bleiben die Aufnahmen gültig,
/// wenn sich die Liste der Eigenschaften ändert (neue Eigenschaften fehlen dann nur).
/// </summary>
public sealed class VimReplay
{
    private static readonly XNamespace Vim = "urn:vim25";
    private static readonly XNamespace Soap = "http://schemas.xmlsoap.org/soap/envelope/";

    public static string FixtureRoot => Path.Combine(AppContext.BaseDirectory, "Fixtures", "Vsphere");

    private readonly string _dir;

    public VimReplay(string mode) => _dir = Path.Combine(FixtureRoot, mode);

    /// <summary>Ersetzt die Antwort für einen Schlüssel (z. B. „Login“) durch Status und SOAP-Rumpf.</summary>
    public Dictionary<string, (int Status, string Body)> Overrides { get; } = new(StringComparer.Ordinal);

    /// <summary>Schlüssel aller beantworteten Anfragen in Reihenfolge.</summary>
    public ConcurrentQueue<string> Calls { get; } = new();

    /// <summary>Rümpfe aller Anfragen (z. B. um zu prüfen, dass kein Kennwort außerhalb von Login steht).</summary>
    public ConcurrentQueue<string> Bodies { get; } = new();

    /// <summary>Je Anfrage (in Reihenfolge) Schlüssel und mitgeschicktes Cookie (leer, wenn keins).</summary>
    public ConcurrentQueue<(string Key, string Cookie)> Cookies { get; } = new();

    /// <summary>Wird vor jeder Antwort mit dem Schlüssel aufgerufen (z. B. um mitten im Lesen abzubrechen).</summary>
    public Action<string>? OnCall { get; set; }

    public Func<string, string> Respond => request =>
    {
        var body = Body(request);
        Bodies.Enqueue(body);
        var key = Key(body);
        Calls.Enqueue(key);
        var cookie = request.Split("\r\n").FirstOrDefault(l => l.StartsWith("Cookie:", StringComparison.OrdinalIgnoreCase))?["Cookie:".Length..].Trim() ?? "";
        Cookies.Enqueue((key, cookie));
        OnCall?.Invoke(key);
        if (Overrides.TryGetValue(key, out var o)) return Http(o.Status, o.Body);
        var file = Path.Combine(_dir, FileName(key));
        if (!File.Exists(file)) return Http(500, Fault("NotFound", $"keine Aufnahme für {key}"));
        var lines = File.ReadAllText(file).Split('\n', 3);
        var status = int.Parse(lines[0], System.Globalization.CultureInfo.InvariantCulture);
        return Http(status, lines[2], lines[1].Length > 0 ? "Set-Cookie: " + lines[1] : null);
    };

    public static string Body(string request) => request[(request.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..];

    public static string Key(string body)
    {
        var call = XDocument.Parse(body).Root!.Element(Soap + "Body")!.Elements().Single();
        var method = call.Name.LocalName;
        return method switch
        {
            "RetrievePropertiesEx" => method + "-" + call.Descendants(Vim + "propSet").First().Element(Vim + "type")!.Value,
            "ContinueRetrievePropertiesEx" or "CancelRetrievePropertiesEx" => method + "-" + call.Element(Vim + "token")!.Value,
            _ => method,
        };
    }

    public static string FileName(string key) =>
        string.Concat(key.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '_')) + ".http";

    public static string Http(int status, string body, string? header = null)
    {
        var sb = new StringBuilder();
        sb.Append($"HTTP/1.1 {status} X\r\nContent-Type: text/xml; charset=utf-8\r\nConnection: close\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n");
        if (header is not null) sb.Append(header).Append("\r\n");
        sb.Append("\r\n").Append(body);
        return sb.ToString();
    }

    /// <summary>SOAP-Fehler wie vSphere ihn sendet (z. B. InvalidLogin, NoPermission, NotAuthenticated).</summary>
    public static string Fault(string type, string text = "Fehler") =>
        $"""<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{System.Security.SecurityElement.Escape(text)}</faultstring><detail><{type}Fault xmlns="urn:vim25" xsi:type="{type}"></{type}Fault></detail></soapenv:Fault></soapenv:Body></soapenv:Envelope>""";

    /// <summary>
    /// Aufnahme: leitet jede Anfrage an vcsim weiter und speichert Status, Sitzungs-Cookie und Rumpf. Das Kennwort der
    /// Login-Anfrage steht nur in der Anfrage, nie in einer gespeicherten Antwort.
    /// </summary>
    public static Func<string, string> Recorder(Uri sdk, string mode)
    {
        // Nur gegen den lokalen Simulator: Eine Aufnahme gegen ein echtes vCenter schriebe Kundendaten ins Repository.
        if (!sdk.IsLoopback) throw new InvalidOperationException("Aufnahme nur gegen vcsim auf diesem Rechner (127.0.0.1)");
        var dir = Path.Combine(SourceFixtureRoot(), mode);
        Directory.CreateDirectory(dir);
        var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true, UseCookies = false };
        var client = new HttpClient(handler);
        string? cookie = null;
        return request =>
        {
            var body = Body(request);
            using var message = new HttpRequestMessage(HttpMethod.Post, sdk) { Content = new StringContent(body, Encoding.UTF8, "text/xml") };
            message.Headers.TryAddWithoutValidation("SOAPAction", "urn:vim25/6.5");
            if (cookie is not null) message.Headers.TryAddWithoutValidation("Cookie", cookie);
            using var response = client.Send(message);
            var text = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            var setCookie = response.Headers.TryGetValues("Set-Cookie", out var v) ? v.First().Split(';')[0] : "";
            if (setCookie.Length > 0) cookie = setCookie;
            // Sitzungswert anonymisieren: Er ist zwar vom Simulator, soll aber nicht wie ein echtes Geheimnis aussehen.
            var stored = setCookie.Length > 0 ? "vmware_soap_session=\"zzzqa-sitzung\"" : "";
            // Ebenso Sitzungsschlüssel und Zeiten der Anmeldung.
            var storedText = System.Text.RegularExpressions.Regex.Replace(text, "<(key|loginTime|lastActiveTime)>[^<]*</", m =>
                $"<{m.Groups[1].Value}>{(m.Groups[1].Value == "key" ? "zzzqa-sitzung" : "2026-01-01T00:00:00Z")}</");
            if (Key(body) != "Login") storedText = text;
            File.WriteAllText(Path.Combine(dir, FileName(Key(body))), $"{(int)response.StatusCode}\n{stored}\n{storedText}", new UTF8Encoding(false));
            return Http((int)response.StatusCode, text, setCookie.Length > 0 ? "Set-Cookie: " + setCookie : null);
        };
    }

    /// <summary>Quellordner der Fixtures (für die Aufnahme; die Tests lesen die Kopie im Ausgabeordner).</summary>
    private static string SourceFixtureRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.Tests.csproj"))) dir = dir.Parent;
        return Path.Combine(dir?.FullName ?? throw new DirectoryNotFoundException("ItDoku.Tests.csproj nicht gefunden"), "Fixtures", "Vsphere");
    }
}
