using System.Net;
using System.Net.Sockets;
using ItDoku.Core;
using ItDoku.Core.Scope;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace ItDoku.Transports.Snmp;

/// <summary>Ein gelesener Wert. <paramref name="Raw"/>: Bytes bei Octet-Strings (MAC-Adressen, Port-Bitmaps), sonst null.</summary>
public sealed record SnmpValue(string Oid, string Value, string Type, byte[]? Raw = null)
{
    /// <summary>Kein Wert an dieser Stelle (noSuchObject, noSuchInstance, endOfMibView).</summary>
    public bool IsMissing => Type is nameof(SnmpType.NoSuchObject) or nameof(SnmpType.NoSuchInstance) or nameof(SnmpType.EndOfMibView)
        // Null: v1-artige Agenten geben bei Fehlern die Variablen leer zurück; sonst hieße ein Gerät „Null“.
        or nameof(SnmpType.Null);

    /// <summary>Der Wert ist eine OID (z. B. Alarmtyp), kein Text.</summary>
    public bool IsObjectId => Type == nameof(SnmpType.ObjectIdentifier);
}

/// <summary>Ergebnis eines Walks; <see cref="Truncated"/>, wenn die Obergrenze erreicht wurde.</summary>
public sealed record SnmpWalk(IReadOnlyList<SnmpValue> Values, bool Truncated);

/// <summary>Das Gerät hat nicht geantwortet: kein SNMP, Port gefiltert oder (bei v2c) falsche Community.</summary>
public sealed class SnmpNoResponseException(string message) : System.TimeoutException(message);

/// <summary>Das Gerät hat mit einem Fehlerstatus geantwortet (z. B. genErr); die Tabelle ist nicht vollständig gelesen.</summary>
public sealed class SnmpErrorException(string message) : Exception(message);

/// <summary>
/// SNMP nur lesend: GET und Walk (GETBULK). Diese Klasse bietet bewusst keinen SET-Aufruf an.
/// Unterstützt v2c (Community) und v3 (authPriv mit SHA-2/AES). Gelesen wird nur unterhalb fest erlaubter
/// OID-Bäume (<see cref="AllowedRoots"/>): So bleiben die SNMP-Verwaltungstabellen (Communities, v3-Benutzer,
/// Zugriffsrechte) und herstellereigene Bereiche mit Konfiguration oder Geheimnissen außen vor; aus Herstellerbäumen
/// sind nur einzelne Mess- und Kennwert-Gruppen freigegeben (CDP, USV-Werte von APC und Eaton).
/// Hinweis: Falsche Communities erzeugen auf manchen Geräten Authentication-Failure-Traps.
/// </summary>
public sealed class SafeSnmp
{
    private const int MaxRepetitions = 20;
    /// <summary>Längste übernommene Zeichenkette bzw. Bytefolge je Wert; mehr hat kein Standardobjekt (PortList: 512 Byte).</summary>
    internal const int MaxValueLength = 4096;
    internal const int MaxRawLength = 512;
    /// <summary>Ein verlorenes UDP-Paket soll nicht als „kein SNMP“ gelten: je Anfrage ein zweiter Versuch.</summary>
    private const int Attempts = 2;
    /// <summary>Engine-Zeit für v3 so lange wiederverwenden; Agenten erlauben 150 s Abweichung.</summary>
    private static readonly TimeSpan DiscoveryMaxAge = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Erlaubte OID-Bäume (Standard-MIBs für Netzwerkgeräte und USV). Bewusst nicht: 1.3.6.1.6.3 (SNMP-Rahmen:
    /// Communities, USM-Benutzer, VACM), HOST-RESOURCES (Prozesslisten), herstellereigene Bäume außer CDP und den
    /// USV-Messwerten von APC und Eaton.
    /// </summary>
    public static IReadOnlyList<string> AllowedRoots { get; } =
    [
        "1.3.6.1.2.1.1", // SNMPv2-MIB system
        "1.3.6.1.2.1.2", // IF-MIB interfaces
        "1.3.6.1.2.1.4", // IP-MIB, IP-FORWARD-MIB (Adressen, ARP, Routen)
        "1.3.6.1.2.1.17", // BRIDGE-MIB, Q-BRIDGE-MIB (VLANs, MAC-Tabelle)
        "1.3.6.1.2.1.31", // IF-MIB ifXTable
        // Nur entityPhysical: In entLogicalTable (47.1.2) stehen bei Cisco Communities je VLAN-Kontext.
        "1.3.6.1.2.1.47.1.1", // ENTITY-MIB entityPhysical
        "1.3.6.1.2.1.105", // POWER-ETHERNET-MIB
        "1.0.8802.1.1.2", // LLDP-MIB
        "1.2.840.10006.300.43", // IEEE8023-LAG-MIB
        "1.3.6.1.4.1.9.9.23", // CISCO-CDP-MIB (Nachbarn; viele Hersteller sprechen CDP)

        // USV. Nur Mess- und Kennwerte; Steuerung, Konfiguration und Test-Start bleiben außen vor (lesen könnte sie
        // nichts auslösen, aber dort stehen z. B. bei APC das Frontpanel-Kennwort und Trap-Communities).
        "1.3.6.1.2.1.33.1.1", // UPS-MIB upsIdent
        "1.3.6.1.2.1.33.1.2", // UPS-MIB upsBattery
        "1.3.6.1.2.1.33.1.3", // UPS-MIB upsInput
        "1.3.6.1.2.1.33.1.4", // UPS-MIB upsOutput
        "1.3.6.1.2.1.33.1.6", // UPS-MIB upsAlarm
        "1.3.6.1.2.1.33.1.7.3", // upsTestResultsSummary
        "1.3.6.1.2.1.33.1.7.4", // upsTestResultsDetail
        "1.3.6.1.2.1.33.1.9.5", // upsConfigOutputVA (Nennleistung)
        "1.3.6.1.2.1.33.1.9.6", // upsConfigOutputPower
        "1.3.6.1.4.1.318.1.1.1.1", // APC PowerNet upsIdent
        "1.3.6.1.4.1.318.1.1.1.2", // APC upsBattery
        "1.3.6.1.4.1.318.1.1.1.3", // APC upsInput
        "1.3.6.1.4.1.318.1.1.1.4", // APC upsOutput
        "1.3.6.1.4.1.318.1.1.1.7.2.3", // APC upsAdvTestDiagnosticsResults
        "1.3.6.1.4.1.318.1.1.1.7.2.4", // APC upsAdvTestLastDiagnosticsDate
        "1.3.6.1.4.1.534.1.1", // Eaton XUPS xupsIdent
        "1.3.6.1.4.1.534.1.2", // XUPS xupsBattery
        "1.3.6.1.4.1.534.1.3", // XUPS xupsInput
        "1.3.6.1.4.1.534.1.4", // XUPS xupsOutput
        "1.3.6.1.4.1.534.1.6.1", // xupsEnvAmbientTemp (der Rest von xupsEnvironment sind Kontakt-Beschreibungen)
        "1.3.6.1.4.1.534.1.7.1", // xupsAlarms (Anzahl; die Alarmtabelle wird nicht gelesen)
        "1.3.6.1.4.1.534.1.8.2", // xupsTestBatteryStatus
        "1.3.6.1.4.1.534.1.10.3", // xupsConfigOutputWatts (Nennleistung)
    ];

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
        // Nachweis im Audit: tatsächliche Adresse, nicht nur der Name.
        ctx.Audit.Record(host, "SNMP", $"Ziel {ip}:{port}", "ok");
        return new SafeSnmp(ctx, host, new IPEndPoint(ip, port), credential);
    }

    /// <summary>Liegt die OID in einem erlaubten Baum? (Punktgrenze: „1.3.6.1.2.1.10“ liegt nicht unter „1.3.6.1.2.1.1“.)</summary>
    public static bool IsAllowed(string oid) =>
        AllowedRoots.Any(r => oid == r || oid.StartsWith(r + ".", StringComparison.Ordinal));

    private static void EnsureAllowed(string oid)
    {
        if (!IsAllowed(oid)) throw new ReadOnlyViolationException($"SNMP-OID {oid} liegt außerhalb der freigegebenen Bereiche");
    }

    public async Task<IReadOnlyList<SnmpValue>> GetAsync(IEnumerable<string> oids, CancellationToken ct)
    {
        AuthErrors.EnsureUsable(_credential);
        var list = oids.ToList();
        foreach (var o in list) EnsureAllowed(o);
        var vars = list.Select(o => new Variable(new ObjectIdentifier(o))).ToList();
        var opText = "GET " + string.Join(",", list);
        try
        {
            var reply = await SendAsync(async (priv, report, token) =>
            {
                ISnmpMessage request = _credential.Kind == CredentialKind.SnmpCommunity
                    ? new GetRequestMessage(Messenger.NextRequestId, VersionCode.V2, Community(), vars)
                    : new GetRequestMessage(VersionCode.V3, Messenger.NextMessageId, Messenger.NextRequestId, User(), OctetString.Empty, vars, priv!,
                        Messenger.MaxMessageSize, report!);
                return await request.GetResponseAsync(_endpoint, token).ConfigureAwait(false);
            }, opText, ct).ConfigureAwait(false);
            var status = reply.Pdu().ErrorStatus.ToInt32();
            if (status != 0) throw new SnmpErrorException($"{Host}: Gerät meldet Fehler {(ErrorCode)status} bei GET");
            // Nur die angefragten Objekte, je eines: Was ein Gerät darüber hinaus schickt, liegt womöglich außerhalb der Freigabe.
            var asked = list.ToHashSet(StringComparer.Ordinal);
            var result = reply.Pdu().Variables.Where(v => asked.Remove(v.Id.ToString())).Select(Convert).ToArray();
            _ctx.Audit.Record(Host, "SNMP", opText, $"{result.Length} Werte");
            return result;
        }
        catch (Exception ex) when (IsForeign(ex))
        {
            _ctx.Audit.Record(Host, "SNMP", opText, "Fehler", ex.GetType().Name);
            throw Shielded(ex, "GET");
        }
    }

    /// <summary>Fehler der Bibliothek (nicht eigene, nicht Abbruch).</summary>
    private static bool IsForeign(Exception ex) =>
        ex is not (AuthenticationFailedException or ReadOnlyViolationException or ScopeViolationException or SnmpNoResponseException
            or SnmpErrorException or OperationCanceledException);

    /// <summary>
    /// Fester Text statt der Meldung der Bibliothek: Die könnte Teile der Nachricht (Community, Rohbytes) enthalten und
    /// ginge sonst über die Hinweise ins Dokument. Ohne InnerException aus demselben Grund.
    /// </summary>
    private SnmpErrorException Shielded(Exception ex, string op) => new($"{Host}: SNMP-Antwort nicht lesbar ({op}, {ex.GetType().Name})");

    /// <summary>
    /// Liest einen Teilbaum mit GETBULK, höchstens <paramref name="maxValues"/> Werte (MAC- und ARP-Tabellen können
    /// sehr groß sein). Bricht ab, wenn der Agent nicht vorankommt (fehlerhafte Agenten liefern dieselbe OID erneut).
    /// </summary>
    public async Task<SnmpWalk> WalkAsync(string rootOid, CancellationToken ct, int maxValues = 10_000)
    {
        AuthErrors.EnsureUsable(_credential);
        EnsureAllowed(rootOid);
        var root = new ObjectIdentifier(rootOid);
        var list = new List<SnmpValue>();
        var current = root;
        var truncated = false;
        var shrunk = false;
        // Erste Runde mit einer Zeile: Ist die Tabelle leer, kommt so nur ein Wert hinter dem Baum zurück statt 20
        // (GETBULK liefert stets die folgenden Objekte, auch außerhalb der Freigabe; sie werden verworfen).
        var repetitions = 1;
        try
        {
            while (true)
            {
                var start = current;
                var reps = repetitions;
                var reply = await SendAsync(async (priv, report, token) =>
                {
                    var vars = new List<Variable> { new(start) };
                    ISnmpMessage request = _credential.Kind == CredentialKind.SnmpCommunity
                        ? new GetBulkRequestMessage(Messenger.NextRequestId, VersionCode.V2, Community(), 0, reps, vars)
                        : new GetBulkRequestMessage(VersionCode.V3, Messenger.NextMessageId, Messenger.NextRequestId, User(), OctetString.Empty, 0,
                            reps, vars, priv!, Messenger.MaxMessageSize, report!);
                    return await request.GetResponseAsync(_endpoint, token).ConfigureAwait(false);
                }, $"WALK {rootOid}", ct).ConfigureAwait(false);
                var pdu = reply.Pdu();
                var status = pdu.ErrorStatus.ToInt32();
                if (status == (int)ErrorCode.TooBig && repetitions > 1)
                {
                    // Antwort zu groß für das Gerät: mit weniger Zeilen je Runde erneut, danach nicht wieder hoch.
                    repetitions = Math.Max(1, repetitions / 4);
                    shrunk = true;
                    continue;
                }
                // Sonst nicht still enden: Eine halb gelesene Tabelle sähe vollständig aus.
                if (status != 0) throw new SnmpErrorException($"{Host}: Gerät meldet Fehler {(ErrorCode)status} beim Lesen von {rootOid}");
                var progressed = false;
                var done = pdu.Variables.Count == 0;
                foreach (var v in pdu.Variables)
                {
                    if (v.Data.TypeCode == SnmpType.EndOfMibView || !IsBelow(v.Id, root) || v.Id.CompareTo(current) <= 0)
                    {
                        done = true;
                        break;
                    }
                    if (list.Count >= maxValues)
                    {
                        truncated = true;
                        done = true;
                        break;
                    }
                    list.Add(Convert(v));
                    current = v.Id;
                    progressed = true;
                }
                if (done || !progressed) break;
                if (!shrunk) repetitions = MaxRepetitions;
            }
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", $"{list.Count} Werte{(truncated ? " (gekürzt)" : "")}");
            return new SnmpWalk(list, truncated);
        }
        catch (Exception ex) when (ex is not (AuthenticationFailedException or ReadOnlyViolationException or SnmpNoResponseException
                                       or ScopeViolationException or OperationCanceledException))
        {
            _ctx.Audit.Record(Host, "SNMP", $"WALK {rootOid}", "Fehler", ex.GetType().Name);
            if (IsForeign(ex)) throw Shielded(ex, "WALK");
            throw;
        }
    }

    private static bool IsBelow(ObjectIdentifier oid, ObjectIdentifier root)
    {
        var a = oid.ToNumerical();
        var r = root.ToNumerical();
        return a.Length > r.Length && a.AsSpan(0, r.Length).SequenceEqual(r);
    }

    private (IPrivacyProvider Priv, ISnmpMessage Report, DateTimeOffset At)? _v3;

    /// <summary>
    /// Eine Anfrage mit Zeitlimit und einem zweiten Versuch. Bei v3 zuerst die Engine-Erkennung (ohne Geheimnis):
    /// Antwortet dort niemand, geht auch keine Anmeldung hinaus.
    /// </summary>
    private async Task<ISnmpMessage> SendAsync(Func<IPrivacyProvider?, ISnmpMessage?, CancellationToken, Task<ISnmpMessage>> send, string opText,
        CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(_ctx.Timeout);
            try
            {
                if (_credential.Kind == CredentialKind.SnmpCommunity) return await send(null, null, cts.Token).ConfigureAwait(false);
                var (priv, report) = await V3Async(cts.Token).ConfigureAwait(false);
                var reply = await send(priv, report, cts.Token).ConfigureAwait(false);
                if (IsNotInTimeWindow(reply))
                {
                    // RFC 3414, 3.2 Schritt 7: Gerät neu gestartet (oder Uhr abgelaufen). Keine Ablehnung: Sonst gälte nach
                    // jedem Neustart das richtige Profil hier als falsch. Der Report trägt die aktuelle Engine-Zeit (manche
                    // Engines nennen sie erst dort, nicht schon bei der Erkennung); erst wenn das nicht reicht, neu erkennen.
                    _v3 = (priv, reply, DateTimeOffset.UtcNow);
                    reply = await send(priv, reply, cts.Token).ConfigureAwait(false);
                    if (IsNotInTimeWindow(reply))
                    {
                        _v3 = null;
                        (priv, report) = await V3Async(cts.Token).ConfigureAwait(false);
                        reply = await send(priv, report, cts.Token).ConfigureAwait(false);
                    }
                }
                ThrowOnV3Error(reply);
                return reply;
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.HostUnreachable
                                                 or SocketError.NetworkUnreachable)
            {
                // ICMP „Port bzw. Host nicht erreichbar“: eindeutig kein SNMP, ohne zweiten Versuch.
                _ctx.Audit.Record(Host, "SNMP", opText, "keine Antwort", ex.SocketErrorCode.ToString());
                throw new SnmpNoResponseException($"{Host}: {SnmpTexts.NoAnswer} ({opText.Split(' ')[0]}, Port nicht erreichbar)");
            }
            catch (OperationCanceledException) when (cts.IsCancellationRequested && !ct.IsCancellationRequested)
            {
                if (attempt < Attempts) continue;
                _ctx.Audit.Record(Host, "SNMP", opText, "keine Antwort");
                throw new SnmpNoResponseException($"{Host}: {SnmpTexts.NoAnswer} ({opText.Split(' ')[0]})");
            }
        }
    }

    private async Task<(IPrivacyProvider Priv, ISnmpMessage Report)> V3Async(CancellationToken ct)
    {
        if (_v3 is { } cached && DateTimeOffset.UtcNow - cached.At < DiscoveryMaxAge) return (cached.Priv, cached.Report);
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
        _v3 = (priv, report, DateTimeOffset.UtcNow);
        return (priv, report);
    }

    private const string NotInTimeWindows = "1.3.6.1.6.3.15.1.1.2.0";

    private static bool IsNotInTimeWindow(ISnmpMessage reply) =>
        reply.Pdu().TypeCode == SnmpType.ReportPdu && reply.Pdu().Variables.Any(v => v.Id.ToString() == NotInTimeWindows);

    /// <summary>
    /// USM-Reports, die „dieses Profil passt hier nicht“ heißen (RFC 3414): unsupportedSecLevels, unknownUserNames,
    /// wrongDigests, decryptionErrors. Andere Reports (z. B. unknownEngineIDs) sind keine Ablehnung des Profils.
    /// </summary>
    private static readonly HashSet<string> RejectionReports =
        ["1.3.6.1.6.3.15.1.1.1.0", "1.3.6.1.6.3.15.1.1.3.0", "1.3.6.1.6.3.15.1.1.5.0", "1.3.6.1.6.3.15.1.1.6.0"];

    private void ThrowOnV3Error(ISnmpMessage reply)
    {
        if (reply.Pdu().TypeCode != SnmpType.ReportPdu) return;
        _v3 = null;
        if (!reply.Pdu().Variables.Any(v => RejectionReports.Contains(v.Id.ToString())))
        {
            _ctx.Audit.Record(Host, "SNMP", "v3-Anmeldung", "Report");
            throw new SnmpErrorException($"{Host}: SNMPv3-Gerät meldet einen Fehler (Report {string.Join(",", reply.Pdu().Variables.Select(v => v.Id))})");
        }
        // v3-Konten gehören dem Gerät: Die Ablehnung gilt nur hier (wie bei BMCs), das Profil bleibt für die übrigen
        // Geräte nutzbar. Reports sind nicht authentifiziert; ein gefälschter wirkt deshalb auch nur an diesem Gerät.
        _ctx.Audit.Record(Host, "SNMP", "v3-Anmeldung", "abgelehnt");
        throw AuthErrors.RejectedHere(Host, "SNMPv3");
    }

    private OctetString? _community;

    /// <summary>Einmal je Instanz: jede Anfrage eine neue Klartext-Kopie hinterließe tausende im Speicher.</summary>
    private OctetString Community() => _community ??= new(_credential.RevealSecret());

    private OctetString User() => new(_credential.UserName ?? "");

    // TimeTicks als Zahl (Hundertstelsekunden): ToString() der Bibliothek liefert einen formatierten Text.
    // Längen begrenzt: Ein Gerät, das riesige Werte schickt, soll nicht den Speicher des ganzen Laufs füllen.
    private static SnmpValue Convert(Variable v)
    {
        var text = v.Data is TimeTicks t ? t.ToUInt32().ToString(System.Globalization.CultureInfo.InvariantCulture) : v.Data.ToString();
        if (text.Length > MaxValueLength) text = text[..MaxValueLength];
        var raw = v.Data is OctetString s ? s.GetRaw() : null;
        return new(v.Id.ToString(), text, v.Data.TypeCode.ToString(), raw is { Length: > MaxRawLength } ? null : raw);
    }
}
