using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>
/// TLS-Zertifikate nach "Trust on first use" je Kunde, Eintrag je tatsächlich verbundener IP-Adresse und Port (ein Gerät
/// kann auf zwei Ports verschiedene Zertifikate haben). Bewusst nicht der Name aus der Anfrage: Ein geänderter oder
/// vorgetäuschter DNS-Name (z. B. aus der Rückwärtsauflösung) machte sonst ein bekanntes Gerät wieder „neu“. Gespeichert wird der Fingerabdruck des öffentlichen Schlüssels (SPKI), nicht des
/// ganzen Zertifikats: Ein neu ausgestelltes Zertifikat mit demselben Schlüssel gilt so nicht als Abweichung.
/// Geprüft wird im TLS-Handshake, also bevor eine Anfrage mit Kennwort, Token oder Schlüssel das Gerät erreicht.
/// </summary>
public sealed class TlsCertificateStore : TofuStore
{
    public const string FileName = "tls-zertifikate.json";

    /// <summary>
    /// Ohne Prüfung und ohne Speichern, nur für die Gerätesuche (<see cref="TransportSettings.ForDiscovery"/>): Sie sendet
    /// keine Zugangsdaten, und eine dort abgelehnte Verbindung ließe das Gerät unerkannt, statt die Abweichung zu melden.
    /// </summary>
    internal static TlsCertificateStore Unchecked { get; } = new(null, enforce: false);

    private readonly bool _enforce;
    /// <summary>
    /// In diesem Lauf abgelehnte Verbindungen, je Ziel der Anfrage (Name oder Adresse und Port, wie in der URI): Eintrag und
    /// gesehener Fingerabdruck, für die Meldung nach dem gescheiterten Handshake.
    /// </summary>
    private readonly ConcurrentDictionary<string, (string Key, string Seen)> _mismatches = new();

    public TlsCertificateStore(string? path) : this(path, enforce: true) { }

    private TlsCertificateStore(string? path, bool enforce) : base(path) => _enforce = enforce;

    internal bool Enforced => _enforce;

    /// <summary>Datei des Kunden (Ordner mit seinen Laufordnern).</summary>
    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, FileName);

    /// <summary>Eintrag für Adresse und Port; IPv6 in eckigen Klammern, Namen ohne Rücksicht auf Groß-/Kleinschreibung.</summary>
    public static string Key(string host, int port) => $"{NormalizeHost(host)}:{port}";

    /// <summary>Adresse oder Name wie im Eintrag, ohne Port (IPv6 in eckigen Klammern, klein geschrieben).</summary>
    public static string NormalizeHost(string host)
    {
        var h = host.Trim('[', ']').ToLowerInvariant();
        return h.Contains(':') ? $"[{h}]" : h;
    }

    public static string Fingerprint(X509Certificate2 cert) =>
        "SPKI SHA256:" + Convert.ToBase64String(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));

    /// <summary>Im Handshake: true lässt die Verbindung zu. Eine gültige Kette (samt Name) ersetzt den gespeicherten Eintrag.</summary>
    /// <param name="key">Eintrag: verbundene IP-Adresse und Port.</param>
    /// <param name="requested">Ziel der Anfrage (Name oder Adresse und Port), unter dem eine Abweichung gemeldet wird.</param>
    internal bool Check(string key, string requested, X509Certificate2 cert, bool chainValid, IAuditSink audit)
    {
        var fingerprint = Fingerprint(cert);
        if (!_enforce)
        {
            audit.Record(key, "TLS", "Zertifikat ungeprüft (Gerätesuche, keine Zugangsdaten)", "ok", fingerprint);
            return true;
        }
        if (chainValid)
        {
            // Wer für den Namen ein gültiges Zertifikat einer vertrauten Zertifizierungsstelle hat, darf den Eintrag ersetzen.
            // Ein Wechsel steht trotzdem mit beiden Werten im Audit-Log, damit er nachvollziehbar bleibt.
            var old = Replace(key, fingerprint);
            _mismatches.TryRemove(requested, out _);
            audit.Record(key, "TLS", old is not null && old != fingerprint ? "Zertifikat mit gültiger Kette ersetzt gespeichertes" : "Zertifikat mit gültiger Kette",
                "ok", old is not null && old != fingerprint ? $"gespeichert {old}, jetzt {fingerprint}" : fingerprint);
            return true;
        }
        var known = KnownBeforeRun(key);
        if (Verify(key, fingerprint))
        {
            audit.Record(key, "TLS", known ? "Zertifikat bekannt" : "Zertifikat beim ersten Kontakt gespeichert", "ok", fingerprint);
            return true;
        }
        _mismatches[requested] = (key, fingerprint);
        audit.Record(key, "TLS", "Zertifikat weicht ab", "abgebrochen", $"gespeichert {Stored(key)}, jetzt {fingerprint}");
        return false;
    }

    /// <summary>
    /// Ausnahme für eine im Handshake abgelehnte Verbindung zu diesem Ziel, sonst null. Nur, wenn der Fehler tatsächlich
    /// aus dem Handshake stammt: Ein anderer Fehler (z. B. Zeitüberschreitung) bleibt, was er ist.
    /// </summary>
    internal IdentityChangedException? Changed(Exception ex, Uri uri)
    {
        // IdnHost: so steht das Ziel auch im Verbindungsaufbau (DnsEndPoint), auch bei Namen mit Umlauten.
        if (!_mismatches.TryGetValue(Key(uri.IdnHost, uri.Port), out var mismatch)) return null;
        var (key, seen) = mismatch;
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is System.Security.Authentication.AuthenticationException)
                return new IdentityChangedException(
                    $"{key}: TLS-Zertifikat hat sich geändert (gespeichert {Stored(key)}, jetzt {seen}). Abbruch wegen möglichem "
                    + "Mittelsmann, Zugangsdaten wurden nicht gesendet. Ist der Wechsel bekannt (Firmware-Update, neues Zertifikat, "
                    + "HA-Partner unter derselben Adresse), das gespeicherte Zertifikat unter „Erweitert“ bzw. mit itdoku-cli forget vergessen.");
        }
        return null;
    }

    /// <summary>
    /// Rückruf für <see cref="SslClientAuthenticationOptions.RemoteCertificateValidationCallback"/>. Ziel ist die tatsächlich
    /// verbundene Adresse aus dem Verbindungsaufbau, nicht der Name im Zertifikat. Lässt sich die Verbindung keinem Ziel
    /// zuordnen, wird sie abgelehnt.
    /// </summary>
    internal static RemoteCertificateValidationCallback Callback(TransportSettings settings) => (sender, cert, _, errors) =>
    {
        var store = settings.TlsCertificates;
        if (sender is not SslStream ssl || InnerStream(ssl) is not TargetStream target || cert is null)
        {
            settings.Audit.Record("?", "TLS", "Zertifikat keinem Ziel zuzuordnen", "abgebrochen");
            return false;
        }
        if (cert is X509Certificate2 c2) return store.Check(target.Key, target.Requested, c2, errors == SslPolicyErrors.None, settings.Audit);
        using var c = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
        return store.Check(target.Key, target.Requested, c, errors == SslPolicyErrors.None, settings.Audit);
    };

    /// <summary>
    /// Die Verbindung unter dem SslStream. Der Rückruf kennt sonst nur den Namen (TargetHostName), nicht den Port; die
    /// Eigenschaft ist dokumentiert, aber nur für abgeleitete Klassen sichtbar. Fehlt sie in einer künftigen .NET-Version,
    /// lehnt der Rückruf jede Verbindung ab (ein Test deckt das auf), statt ungeprüft zu verbinden.
    /// </summary>
    private static readonly System.Reflection.PropertyInfo? InnerStreamProperty =
        typeof(AuthenticatedStream).GetProperty("InnerStream", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);

    private static Stream? InnerStream(SslStream ssl) => InnerStreamProperty?.GetValue(ssl) as Stream;
}

/// <summary>Netzwerkverbindung mit dem Ziel, zu dem sie aufgebaut wurde (für die Zertifikatsprüfung im Handshake).</summary>
internal sealed class TargetStream : NetworkStream
{
    /// <param name="requestedHost">Name oder Adresse aus der Anfrage (DnsEndPoint).</param>
    public TargetStream(Socket socket, string requestedHost, int port) : base(socket, ownsSocket: true)
    {
        Requested = TlsCertificateStore.Key(requestedHost, port);
        var remote = (System.Net.IPEndPoint)socket.RemoteEndPoint!;
        // IPv4 über einen IPv6-Socket: als IPv4 speichern, damit dieselbe Adresse immer derselbe Eintrag ist.
        var ip = remote.Address.IsIPv4MappedToIPv6 ? remote.Address.MapToIPv4() : remote.Address;
        Key = TlsCertificateStore.Key(ip.ToString(), remote.Port);
    }

    /// <summary>Eintrag im Speicher: verbundene IP-Adresse und Port.</summary>
    public string Key { get; }

    /// <summary>Ziel der Anfrage, unter dem eine Abweichung gemeldet wird.</summary>
    public string Requested { get; }
}
