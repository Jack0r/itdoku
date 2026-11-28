using System.Net;
using ItDoku.Core;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace ItDoku.Transports.Snmp;

public sealed record SnmpValue(string Oid, string Value, string Type);

/// <summary>
/// SNMP nur lesend: GET und Walk (GETNEXT/GETBULK). Diese Klasse bietet bewusst keinen
/// SET-Aufruf an. Unterstützt v2c (Community) und v3 (authPriv mit SHA-2/AES).
/// Hinweis: Falsche Communities erzeugen auf manchen Geräten Authentication-Failure-Traps.
/// </summary>
public sealed class SafeSnmp
{
    private const int MaxRepetitions = 20;
    private readonly TransportSettings _ctx;
    private readonly IPEndPoint _endpoint;
    private readonly CredentialProfile _credential;
    public string Host { get; }

    private SafeSnmp(TransportSettings ctx, string host, IPEndPoint endpoint, CredentialProfile credential)
    {
        _ctx = ctx;
        Host = host;
        _endpoint = endpoint;
        _credential = credential;
    }

    public static async Task<SafeSnmp> CreateAsync(TransportSettings ctx, string host, CredentialProfile credential, CancellationToken ct, int port = 161)
    {
        if (credential.Kind is not (CredentialKind.SnmpCommunity or CredentialKind.SnmpV3))
            throw new ArgumentException($"Profil {credential.Name} ist kein SNMP-Profil");
        AuthErrors.EnsureUsable(credential);
        var ip = await ScopedResolver.ResolveAllowedAsync(host, ctx.Scope, ct).ConfigureAwait(false);
        return new SafeSnmp(ctx, host, new IPEndPoint(ip, port), credential);
    }

    private bool _v3Verified;

    public async Task<IReadOnlyList<SnmpValue>> GetAsync(IEnumerable<string> oids, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(_credential);
        var vars = oids.Select(o => new Variable(new ObjectIdentifier(o))).ToList();
        var opText = "GET " + string.Join(",", vars.Select(v => v.Id));
        using var cts = Timeout(ct);
        try
        {
            IList<Variable> result;
            if (_credential.Kind == CredentialKind.SnmpCommunity)
            {
                result = await Messenger.GetAsync(VersionCode.V2, _endpoint, new OctetString(_credential.RevealSecret()), vars, cts.Token).ConfigureAwait(false);
            }
            else
            {
                var (priv, report) = await V3Async(cts.Token).ConfigureAwait(false);
                var request = new GetRequestMessage(VersionCode.V3, Messenger.NextMessageId, Messenger.NextRequestId,
                    new OctetString(_credential.UserName ?? ""), OctetString.Empty, vars, priv, Messenger.MaxMessageSize, report);
                var reply = await request.GetResponseAsync(_endpoint, cts.Token).ConfigureAwait(false);
                ThrowOnV3Error(reply);
                _v3Verified = true;
                result = reply.Pdu().Variables;
            }
            _ctx.Audit.Record(Host, "SNMP", opText, $"{result.Count} Werte");
            return result.Select(Convert).ToArray();
        }
        catch (Exception ex) when (ex is not AuthenticationFailedException)
        {
            // Nur der Typ: Meldungen der Bibliothek könnten Teile der Anfrage (Community) enthalten.
            _ctx.Audit.Record(Host, "SNMP", opText, "Fehler", ex.GetType().Name);
            throw;
        }
    }

    public async Task<IReadOnlyList<SnmpValue>> WalkAsync(string rootOid, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(_credential);
        // Ein Walk meldet USM-Fehler nicht als Report; deshalb v3 einmal per GET prüfen (sysUpTime).
        if (_credential.Kind == CredentialKind.SnmpV3 && !_v3Verified)
            await GetAsync(["1.3.6.1.2.1.1.3.0"], ct).ConfigureAwait(false);
        var list = new List<Variable>();
        var root = new ObjectIdentifier(rootOid);
        using var cts = Timeout(ct, factor: 6);
        try
        {
            if (_credential.Kind == CredentialKind.SnmpCommunity)
            {
                await Messenger.BulkWalkAsync(VersionCode.V2, _endpoint, new OctetString(_credential.RevealSecret()), OctetString.Empty,
                    // v2c braucht weder Privacy noch Report; die Bibliothek erwartet dort null.
                    root, list, MaxRepetitions, WalkMode.WithinSubtree, null!, null!, cts.Token).ConfigureAwait(false);
            }
            else
            {
                var (priv, report) = await V3Async(cts.Token).ConfigureAwait(false);
                await Messenger.BulkWalkAsync(VersionCode.V3, _endpoint, new OctetString(_credential.UserName ?? ""), OctetString.Empty,
                    root, list, MaxRepetitions, WalkMode.WithinSubtree, priv, report, cts.Token).ConfigureAwait(false);
            }
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", $"{list.Count} Werte");
            return list.Select(Convert).ToArray();
        }
        catch (Exception ex)
        {
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", "Fehler", ex.GetType().Name);
            throw;
        }
    }

    private async Task<(IPrivacyProvider Priv, ISnmpMessage Report)> V3Async(CancellationToken ct)
    {
        var discovery = Messenger.GetNextDiscovery(SnmpType.GetRequestPdu);
        var report = await discovery.GetResponseAsync(_endpoint, ct).ConfigureAwait(false);
        IAuthenticationProvider auth = _credential.SnmpAuth switch
        {
            SnmpAuthProtocol.None => DefaultAuthenticationProvider.Instance,
#pragma warning disable CS0618 // MD5/SHA-1 sind veraltet, aber auf vielen Bestandsgeräten die einzige Option
            SnmpAuthProtocol.Md5 => new MD5AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            SnmpAuthProtocol.Sha1 => new SHA1AuthenticationProvider(new OctetString(_credential.RevealSecret())),
#pragma warning restore CS0618
            SnmpAuthProtocol.Sha256 => new SHA256AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            SnmpAuthProtocol.Sha384 => new SHA384AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            SnmpAuthProtocol.Sha512 => new SHA512AuthenticationProvider(new OctetString(_credential.RevealSecret())),
            _ => throw new ArgumentOutOfRangeException(nameof(_credential.SnmpAuth)),
        };
        var privPhrase = new OctetString(_credential.RevealPrivacySecret());
        IPrivacyProvider priv = _credential.SnmpPriv switch
        {
            SnmpPrivProtocol.None => new DefaultPrivacyProvider(auth),
#pragma warning disable CS0618 // DES ist veraltet, aber auf Altgeräten noch im Einsatz
            SnmpPrivProtocol.Des => new DESPrivacyProvider(privPhrase, auth),
#pragma warning restore CS0618
            SnmpPrivProtocol.Aes128 => new AESPrivacyProvider(privPhrase, auth),
            SnmpPrivProtocol.Aes192 => new AES192PrivacyProvider(privPhrase, auth),
            SnmpPrivProtocol.Aes256 => new AES256PrivacyProvider(privPhrase, auth),
            _ => throw new ArgumentOutOfRangeException(nameof(_credential.SnmpPriv)),
        };
        return (priv, report);
    }

    private void ThrowOnV3Error(ISnmpMessage reply)
    {
        if (reply.Pdu().TypeCode != SnmpType.ReportPdu) return;
        // Report-PDU bei v3 = Fehler auf USM-Ebene (unbekannter Benutzer, falscher Digest …).
        _ctx.Audit.Record(Host, "SNMP", "v3-Anmeldung", "abgelehnt");
        throw AuthErrors.Fail(_credential, Host, "SNMPv3");
    }

    private CancellationTokenSource Timeout(CancellationToken ct, int factor = 1)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_ctx.Timeout * factor);
        return cts;
    }

    private static SnmpValue Convert(Variable v) => new(v.Id.ToString(), v.Data.ToString(), v.Data.TypeCode.ToString());
}
