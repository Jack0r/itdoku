using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ItDoku.Core;

namespace ItDoku.Transports.Http;

/// <summary>
/// TLS certificates with "trust on first use" per customer, one entry per IP address actually connected and port (a device can
/// have different certificates on two ports). Deliberately not the name from the request: a changed or spoofed DNS name (e.g.
/// from reverse lookup) would otherwise make a known device "new" again. Stored is the fingerprint of the public key (SPKI),
/// not of the whole certificate: a newly issued certificate with the same key thus does not count as a mismatch.
/// Checking happens in the TLS handshake, i.e. before a request with password, token or key reaches the device.
/// </summary>
public sealed class TlsCertificateStore : TofuStore
{
    public const string FileName = "tls-certificates.json";

    /// <summary>
    /// Without checking and without storing, only for discovery (<see cref="TransportSettings.ForDiscovery"/>): it sends no
    /// credentials, and a connection rejected there would leave the device undetected instead of reporting the mismatch.
    /// </summary>
    internal static TlsCertificateStore Unchecked { get; } = new(null, enforce: false);

    private readonly bool _enforce;
    /// <summary>
    /// Connections rejected in this run, per target of the request (name or address and port, as in the URI): entry and seen
    /// fingerprint, for the message after the failed handshake.
    /// </summary>
    private readonly ConcurrentDictionary<string, (string Key, string Seen)> _mismatches = new();

    public TlsCertificateStore(string? path) : this(path, enforce: true) { }

    private TlsCertificateStore(string? path, bool enforce) : base(path) => _enforce = enforce;

    internal bool Enforced => _enforce;

    /// <summary>File of the customer (folder with its run folders).</summary>
    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, FileName);

    /// <summary>Entry for address and port; IPv6 in square brackets, names case-insensitive.</summary>
    public static string Key(string host, int port) => $"{NormalizeHost(host)}:{port}";

    /// <summary>Address or name as in the entry, without port (IPv6 in square brackets, lower case).</summary>
    public static string NormalizeHost(string host)
    {
        var h = host.Trim('[', ']').ToLowerInvariant();
        return h.Contains(':') ? $"[{h}]" : h;
    }

    public static string Fingerprint(X509Certificate2 cert) =>
        "SPKI SHA256:" + Convert.ToBase64String(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));

    /// <summary>In the handshake: true allows the connection. A valid chain (including name) replaces the stored
    /// entry.</summary>
    /// <param name="key">Entry: connected IP address and port.</param>
    /// <param name="requested">Target of the request (name or address and port) under which a mismatch is reported.</param>
    internal bool Check(string key, string requested, X509Certificate2 cert, bool chainValid, IAuditSink audit)
    {
        var fingerprint = Fingerprint(cert);
        if (!_enforce)
        {
            audit.Record(key, "TLS", Tr("Certificate not verified (device discovery, no credentials)"), "ok", fingerprint);
            return true;
        }
        if (chainValid)
        {
            // Whoever has a valid certificate from a trusted certificate authority for the name may replace the entry.
            // A change is still recorded with both values in the audit log, so that it remains traceable.
            var old = Replace(key, fingerprint);
            _mismatches.TryRemove(requested, out _);
            audit.Record(key, "TLS", old is not null && old != fingerprint ? Tr("Certificate with a valid chain replaces the stored one") : Tr("Certificate with a valid chain"),
                "ok", old is not null && old != fingerprint ? Tr($"stored {old}, now {fingerprint}") : fingerprint);
            return true;
        }
        var known = KnownBeforeRun(key);
        if (Verify(key, fingerprint))
        {
            audit.Record(key, "TLS", known ? Tr("Certificate known") : Tr("Certificate stored on first contact"), "ok", fingerprint);
            return true;
        }
        _mismatches[requested] = (key, fingerprint);
        audit.Record(key, "TLS", Tr("Certificate differs"), Tr("aborted"), Tr($"stored {Stored(key)}, now {fingerprint}"));
        return false;
    }

    /// <summary>
    /// Exception for a connection to this target rejected in the handshake, otherwise null. Only if the error actually comes
    /// from the handshake: another error (e.g. timeout) stays what it is.
    /// </summary>
    internal IdentityChangedException? Changed(Exception ex, Uri uri)
    {
        // IdnHost: that is how the target also appears in connection setup (DnsEndPoint), also for names with umlauts.
        if (!_mismatches.TryGetValue(Key(uri.IdnHost, uri.Port), out var mismatch)) return null;
        var (key, seen) = mismatch;
        for (var e = ex; e is not null; e = e.InnerException)
        {
            if (e is System.Security.Authentication.AuthenticationException)
                return new IdentityChangedException(
                    Tr($"{key}: the TLS certificate has changed (stored {Stored(key)}, now {seen}). Canceled because of a possible "
                       + $"man-in-the-middle; credentials were not sent. If the change is expected (firmware update, new certificate, "
                       + $"HA partner at the same address), forget the stored certificate under \"Advanced\" or with itdoku-cli forget."));
        }
        return null;
    }

    /// <summary>
    /// Callback for <see cref="SslClientAuthenticationOptions.RemoteCertificateValidationCallback"/>. The target is the address
    /// actually connected from connection setup, not the name in the certificate. If the connection cannot be assigned to a
    /// target, it is rejected.
    /// </summary>
    internal static RemoteCertificateValidationCallback Callback(TransportSettings settings) => (sender, cert, _, errors) =>
    {
        var store = settings.TlsCertificates;
        if (sender is not SslStream ssl || InnerStream(ssl) is not TargetStream target || cert is null)
        {
            settings.Audit.Record("?", "TLS", Tr("Certificate cannot be assigned to a target"), Tr("aborted"));
            return false;
        }
        if (cert is X509Certificate2 c2) return store.Check(target.Key, target.Requested, c2, errors == SslPolicyErrors.None, settings.Audit);
        using var c = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
        return store.Check(target.Key, target.Requested, c, errors == SslPolicyErrors.None, settings.Audit);
    };

    /// <summary>
    /// The connection underneath the SslStream. The callback otherwise knows only the name (TargetHostName), not the port; the
    /// property is documented but visible only to derived classes. If it is missing in a future .NET version, the callback
    /// rejects every connection (a test uncovers this) instead of connecting unchecked.
    /// </summary>
    private static readonly System.Reflection.PropertyInfo? InnerStreamProperty =
        typeof(AuthenticatedStream).GetProperty("InnerStream", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);

    private static Stream? InnerStream(SslStream ssl) => InnerStreamProperty?.GetValue(ssl) as Stream;
}

/// <summary>Network connection with the target to which it was established (for certificate checking in the
/// handshake).</summary>
internal sealed class TargetStream : NetworkStream
{
    /// <param name="requestedHost">Name or address from the request (DnsEndPoint).</param>
    public TargetStream(Socket socket, string requestedHost, int port) : base(socket, ownsSocket: true)
    {
        Requested = TlsCertificateStore.Key(requestedHost, port);
        var remote = (System.Net.IPEndPoint)socket.RemoteEndPoint!;
        // IPv4 over an IPv6 socket: store as IPv4, so that the same address is always the same entry.
        var ip = remote.Address.IsIPv4MappedToIPv6 ? remote.Address.MapToIPv4() : remote.Address;
        Key = TlsCertificateStore.Key(ip.ToString(), remote.Port);
    }

    /// <summary>Entry in the store: connected IP address and port.</summary>
    public string Key { get; }

    /// <summary>Target of the request under which a mismatch is reported.</summary>
    public string Requested { get; }
}
