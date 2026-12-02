using System.Net;
using System.Net.Sockets;
using ItDoku.Core;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace ItDoku.Tests.Support;

/// <summary>Eine beim Agenten eingegangene Anfrage. <see cref="PduType"/> ist null, wenn der Inhalt nicht lesbar war
/// (verschlüsselt für einen unbekannten Benutzer, kaputtes Paket).</summary>
public sealed record SnmpAgentRequest(
    int Sequence,
    VersionCode Version,
    string? Community,
    string? UserName,
    SnmpType? PduType,
    IReadOnlyList<string> Oids,
    bool IsDiscovery,
    bool Answered,
    int? EngineBoots = null);

/// <summary>
/// Minimaler SNMP-Agent (UDP auf 127.0.0.1, zufälliger Port) für Transport- und Collector-Tests.
/// Hält einen numerisch sortierten OID-Baum und beantwortet GET, GETNEXT und GETBULK über v2c (Community) und
/// v3 (USM mit Engine-Erkennung). Protokolliert jede eingegangene Anfrage, auch unbeantwortete, damit Tests
/// „kein Paket“ oder „keine Anmeldung gesendet“ prüfen können. Schalter für stumme und fehlerhafte Agenten.
/// Nur erfundene Werte verwenden.
/// </summary>
public sealed class SnmpTestAgent : IAsyncDisposable
{
    public static readonly ObjectIdentifier UnknownEngineIds = new("1.3.6.1.6.3.15.1.1.4.0");
    public static readonly ObjectIdentifier UnknownUserNames = new("1.3.6.1.6.3.15.1.1.3.0");
    public static readonly ObjectIdentifier WrongDigests = new("1.3.6.1.6.3.15.1.1.5.0");
    public static readonly ObjectIdentifier NotInTimeWindows = new("1.3.6.1.6.3.15.1.1.2.0");
    public static readonly ObjectIdentifier DecryptionErrors = new("1.3.6.1.6.3.15.1.1.6.0");

    private readonly UdpClient _udp;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private readonly Lock _lock = new();
    private readonly SortedDictionary<uint[], ISnmpData> _tree = new(OidComparer.Instance);
    private readonly Dictionary<string, IPrivacyProvider> _users = new(StringComparer.Ordinal);
    private readonly List<SnmpAgentRequest> _requests = [];
    private readonly HashSet<string> _served = new(StringComparer.Ordinal);
    private readonly List<(int Count, TaskCompletionSource Done)> _waiters = [];
    private readonly DateTime _started = DateTime.UtcNow;
    private int _received;
    private int _wrongDigests;
    private int _unknownUsers;
    private int _unknownEngines;
    private int _notInTime;
    private int _decryptionErrors;

    /// <summary>Reports usmStatsDecryptionErrors (Digest stimmt, Entschlüsseln scheitert: falsches Privacy-Verfahren oder -Passphrase).</summary>
    public int DecryptionErrorReports => Volatile.Read(ref _decryptionErrors);

    /// <summary>GET wird mit diesem Fehlerstatus beantwortet (Variablen unverändert zurück, wie v1-artige Agenten).</summary>
    public ErrorCode? GetError { get; set; }

    /// <summary>GETs und GETBULKs (ab dieser OID), die eine dieser OIDs enthalten, bekommen genErr (wie alte Agenten bei einem unbekannten Objekt).</summary>
    public HashSet<string> ErrorOids { get; } = new(StringComparer.Ordinal);

    /// <summary>GETs, die eine dieser OIDs enthalten, bleiben ohne Antwort (Agent schweigt zu diesem Baum).</summary>
    public HashSet<string> DropOids { get; } = new(StringComparer.Ordinal);

    /// <summary>GETBULK ab einer dieser OIDs bleibt ohne Antwort; <see cref="BulkDropped"/> meldet das erste Mal.</summary>
    public HashSet<string> DropBulkFrom { get; } = new(StringComparer.Ordinal);

    private readonly TaskCompletionSource _bulkDropped = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Erfüllt, sobald eine GETBULK-Anfrage aus <see cref="DropBulkFrom"/> unbeantwortet blieb.</summary>
    public Task BulkDropped => _bulkDropped.Task;

    /// <summary>GETBULK mit mehr Wiederholungen als hier wird mit tooBig beantwortet.</summary>
    public int? TooBigAbove { get; set; }

    public SnmpTestAgent(string community = "zzzqa-public")
    {
        Community = community;
        _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
        _loop = Task.Run(ReceiveLoop);
    }

    public int Port { get; }
    public IPEndPoint EndPoint => new(IPAddress.Loopback, Port);

    /// <summary>v2c-Community; Anfragen mit anderer Community bleiben wie bei echten Geräten unbeantwortet.</summary>
    public string Community { get; set; }

    public OctetString EngineId { get; set; } = new([0x80, 0x00, 0x1f, 0x88, 0x80, 0x7a, 0x7a, 0x7a, 0x71, 0x61, 0x01]);
    public int EngineBoots { get; set; } = 3;

    /// <summary>Antwortet gar nicht (Gerät ohne SNMP, Port gefiltert). Anfragen werden trotzdem protokolliert.</summary>
    public bool Silent { get; set; }

    /// <summary>Die ersten n Pakete (auch v3-Engine-Erkennungen) gehen „verloren“; danach antwortet der Agent.</summary>
    public int DropFirstPackets { get; set; }

    /// <summary>Fehlerhafter Agent: GETNEXT/GETBULK liefern die angefragte OID selbst statt der folgenden.</summary>
    public bool RepeatRequestedOid { get; set; }

    /// <summary>
    /// Wie RFC 3414, 3.2 Schritt 7: Weichen engineBoots oder engineTime einer authentifizierten Anfrage ab (mehr als 150 s),
    /// antwortet der Agent mit einem Report usmStatsNotInTimeWindows. Ein Neustart lässt sich mit <c>EngineBoots++</c> nachstellen.
    /// </summary>
    public const int TimeWindowSeconds = 150;

    /// <summary>Jede authentifizierte Anfrage gilt als außerhalb des Zeitfensters (Gerät mit springender Uhr).</summary>
    public bool AlwaysOutOfTime { get; set; }

    /// <summary>Bekommt ein GETBULK eine Fehlerantwort (z. B. tooBig), bleibt die Variablenliste leer.</summary>
    public ErrorCode? BulkError { get; set; }

    public int EngineTime => (int)(DateTime.UtcNow - _started).TotalSeconds + 1000;

    public IReadOnlyList<SnmpAgentRequest> Requests
    {
        get { lock (_lock) return _requests.ToArray(); }
    }

    /// <summary>OIDs, deren Wert der Agent tatsächlich geschickt hat (auch GETBULK-Überhang hinter der angefragten Spalte).</summary>
    public IReadOnlySet<string> Served
    {
        get { lock (_lock) return _served.ToHashSet(StringComparer.Ordinal); }
    }

    // ---------- Baum befüllen ----------

    public SnmpTestAgent Set(string oid, ISnmpData value)
    {
        lock (_lock) _tree[new ObjectIdentifier(oid).ToNumerical()] = value;
        return this;
    }

    public SnmpTestAgent Remove(string oid)
    {
        lock (_lock) _tree.Remove(new ObjectIdentifier(oid).ToNumerical());
        return this;
    }

    public SnmpTestAgent SetInteger(string oid, int value) => Set(oid, new Integer32(value));
    public SnmpTestAgent SetText(string oid, string value) => Set(oid, new OctetString(value));
    public SnmpTestAgent SetBytes(string oid, byte[] value) => Set(oid, new OctetString(value));
    public SnmpTestAgent SetCounter32(string oid, uint value) => Set(oid, new Counter32(value));
    public SnmpTestAgent SetCounter64(string oid, ulong value) => Set(oid, new Counter64(value));
    public SnmpTestAgent SetGauge32(string oid, uint value) => Set(oid, new Gauge32(value));
    public SnmpTestAgent SetTimeTicks(string oid, uint hundredths) => Set(oid, new TimeTicks(hundredths));
    public SnmpTestAgent SetOid(string oid, string value) => Set(oid, new ObjectIdentifier(value));
    public SnmpTestAgent SetIp(string oid, string address) => Set(oid, new IP(address));

    /// <summary>
    /// Lädt eine snmprec-Datei (Format von snmpsim, wie der Mitschnitt sie schreibt): „OID|Typ|Wert“, Typ mit „x“ für
    /// hexadezimale Werte. Wirft bei allem, was das Format nicht vorsieht, damit ein Formatfehler im Test auffällt.
    /// </summary>
    public SnmpTestAgent LoadSnmprec(string text)
    {
        foreach (var line in text.Split('\n'))
        {
            if (line.Length == 0) continue;
            var parts = line.Split('|', 3);
            if (parts.Length != 3) throw new FormatException($"snmprec-Zeile ohne drei Felder: {line}");
            var hex = parts[1].EndsWith('x');
            var tag = int.Parse(hex ? parts[1][..^1] : parts[1], System.Globalization.CultureInfo.InvariantCulture);
            var value = parts[2];
            byte[] Bytes() => hex ? Convert.FromHexString(value) : System.Text.Encoding.ASCII.GetBytes(value);
            ISnmpData data = (tag, hex) switch
            {
                (2, false) => new Integer32(int.Parse(value, System.Globalization.CultureInfo.InvariantCulture)),
                (4, _) => new OctetString(Bytes()),
                (6, false) => new ObjectIdentifier(value),
                (64, _) => hex ? new IP(Bytes()) : new IP(value),
                (65, false) => new Counter32(uint.Parse(value, System.Globalization.CultureInfo.InvariantCulture)),
                (66, false) => new Gauge32(uint.Parse(value, System.Globalization.CultureInfo.InvariantCulture)),
                (67, false) => new TimeTicks(uint.Parse(value, System.Globalization.CultureInfo.InvariantCulture)),
                (70, false) => new Counter64(ulong.Parse(value, System.Globalization.CultureInfo.InvariantCulture)),
                _ => throw new FormatException($"snmprec-Typ {parts[1]} nicht vorgesehen: {line}"),
            };
            Set(parts[0], data);
        }
        return this;
    }

    // ---------- v3-Benutzer ----------

    /// <summary>Legt einen USM-Benutzer an (authPriv bzw. authNoPriv bei <see cref="SnmpPrivProtocol.None"/>).</summary>
    public SnmpTestAgent AddUser(string name, string authPhrase, string privPhrase,
        SnmpAuthProtocol auth = SnmpAuthProtocol.Sha256, SnmpPrivProtocol priv = SnmpPrivProtocol.Aes128)
    {
        IAuthenticationProvider a = auth switch
        {
            SnmpAuthProtocol.None => DefaultAuthenticationProvider.Instance,
#pragma warning disable CS0618
            SnmpAuthProtocol.Md5 => new MD5AuthenticationProvider(new OctetString(authPhrase)),
            SnmpAuthProtocol.Sha1 => new SHA1AuthenticationProvider(new OctetString(authPhrase)),
#pragma warning restore CS0618
            SnmpAuthProtocol.Sha256 => new SHA256AuthenticationProvider(new OctetString(authPhrase)),
            SnmpAuthProtocol.Sha384 => new SHA384AuthenticationProvider(new OctetString(authPhrase)),
            SnmpAuthProtocol.Sha512 => new SHA512AuthenticationProvider(new OctetString(authPhrase)),
            _ => throw new ArgumentOutOfRangeException(nameof(auth)),
        };
        var phrase = new OctetString(privPhrase);
        IPrivacyProvider p = priv switch
        {
            SnmpPrivProtocol.None => new DefaultPrivacyProvider(a),
#pragma warning disable CS0618
            SnmpPrivProtocol.Des => new DESPrivacyProvider(phrase, a),
#pragma warning restore CS0618
            SnmpPrivProtocol.Aes128 => new AESPrivacyProvider(phrase, a),
            SnmpPrivProtocol.Aes192 => new AES192PrivacyProvider(phrase, a),
            SnmpPrivProtocol.Aes256 => new AES256PrivacyProvider(phrase, a),
            _ => throw new ArgumentOutOfRangeException(nameof(priv)),
        };
        lock (_lock) _users[name] = p;
        return this;
    }

    /// <summary>Wie viele Reports der Agent je Grund verschickt hat.</summary>
    public (int UnknownEngine, int UnknownUser, int WrongDigest, int NotInTimeWindow) Reports =>
        (Volatile.Read(ref _unknownEngines), Volatile.Read(ref _unknownUsers), Volatile.Read(ref _wrongDigests), Volatile.Read(ref _notInTime));

    /// <summary>Wartet, bis mindestens <paramref name="count"/> Anfragen protokolliert sind (statt fester Wartezeit).</summary>
    public Task WaitForRequestsAsync(int count, CancellationToken ct)
    {
        lock (_lock)
        {
            if (_requests.Count >= count) return Task.CompletedTask;
            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiters.Add((count, tcs));
            return tcs.Task.WaitAsync(ct);
        }
    }

    // ---------- Empfang ----------

    private async Task ReceiveLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult packet;
            try
            {
                packet = await _udp.ReceiveAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; } // ICMP „Port unreachable“ einer alten Antwort

            byte[]? reply = null;
            try
            {
                reply = Handle(packet.Buffer);
            }
            catch (Exception)
            {
                // Kaputte Pakete werden wie bei echten Geräten verworfen (protokolliert hat Handle schon).
            }
            if (reply is null) continue;
            try
            {
                await _udp.SendAsync(reply, packet.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { return; }
            catch (SocketException) { }
        }
    }

    private byte[]? Handle(byte[] data)
    {
        var number = Interlocked.Increment(ref _received);
        var mute = Silent || number <= DropFirstPackets;
        VersionCode version = VersionCode.V1;
        string? community = null, user = null;
        SnmpType? pduType = null;
        IReadOnlyList<string> oids = [];
        var discovery = false;
        int? requestBoots = null;
        byte[]? reply = null;
        try
        {
            var body = (Sequence)DataFactory.CreateSnmpData(data);
            version = (VersionCode)((Integer32)body[0]).ToInt32();
            if (version != VersionCode.V3)
            {
                community = ((OctetString)body[1]).ToString();
                var message = MessageFactory.ParseMessages(data, new UserRegistry())[0];
                var pdu = message.Pdu();
                pduType = pdu.TypeCode;
                oids = pdu.Variables.Select(v => v.Id.ToString()).ToArray();
                if (mute || community != Community) return null;
                var (status, index, vars) = Answer(pdu);
                if (vars is null) return null;
                reply = new ResponseMessage(pdu.RequestId.ToInt32(), version, new OctetString(community), status, index, vars).ToBytes();
                return reply;
            }

            var header = new Header(body[1]);
            var parameters = new SecurityParameters((OctetString)body[2]);
            user = parameters.UserName.ToString();
            var messageId = header.MessageId;
            if (parameters.EngineId is null || parameters.EngineId.GetRaw().Length == 0)
            {
                discovery = true;
                if (body[3] is Sequence plain)
                {
                    var scope = new Scope(plain);
                    pduType = scope.Pdu.TypeCode;
                    oids = scope.Pdu.Variables.Select(v => v.Id.ToString()).ToArray();
                }
                if (mute) return null;
                Interlocked.Increment(ref _unknownEngines);
                reply = Report(messageId, 0, OctetString.Empty, UnknownEngineIds, _unknownEngines);
                return reply;
            }

            IPrivacyProvider? privacy;
            lock (_lock) _users.TryGetValue(user, out privacy);
            if (privacy is null)
            {
                if (mute) return null;
                Interlocked.Increment(ref _unknownUsers);
                reply = Report(messageId, 0, parameters.UserName, UnknownUserNames, _unknownUsers);
                return reply;
            }

            var registry = new UserRegistry();
            registry.Add(parameters.UserName, privacy);
            ISnmpMessage parsed;
            try
            {
                parsed = MessageFactory.ParseMessages(data, registry)[0];
            }
            catch (Exception) when (!mute)
            {
                // Wie echte Geräte (RFC 3414, 3.2 Schritt 8): Report statt Schweigen, wenn das Entschlüsseln scheitert.
                Interlocked.Increment(ref _decryptionErrors);
                reply = Report(messageId, 0, parameters.UserName, DecryptionErrors, _decryptionErrors);
                return reply;
            }
            if (parsed is MalformedMessage || parsed.Parameters.IsInvalid)
            {
                if (mute) return null;
                Interlocked.Increment(ref _wrongDigests);
                reply = Report(messageId, 0, parameters.UserName, WrongDigests, _wrongDigests);
                return reply;
            }
            var request = parsed.Pdu();
            pduType = request.TypeCode;
            oids = request.Variables.Select(v => v.Id.ToString()).ToArray();
            var boots = parsed.Parameters.EngineBoots?.ToInt32();
            var time = parsed.Parameters.EngineTime?.ToInt32();
            requestBoots = boots;
            if (mute) return null;
            if (AlwaysOutOfTime || boots != EngineBoots || time is null || Math.Abs(time.Value - EngineTime) > TimeWindowSeconds)
            {
                Interlocked.Increment(ref _notInTime);
                reply = Report(messageId, request.RequestId.ToInt32(), parameters.UserName, NotInTimeWindows, _notInTime);
                return reply;
            }
            var (st, ix, answer) = Answer(request);
            if (answer is null) return null;
            reply = new ResponseMessage(
                VersionCode.V3,
                new Header(new Integer32(messageId), new Integer32(Messenger.MaxMessageSize), privacy.ToSecurityLevel()),
                new SecurityParameters(EngineId, new Integer32(EngineBoots), new Integer32(EngineTime), parameters.UserName,
                    privacy.AuthenticationProvider.CleanDigest, privacy.Salt),
                new Scope(EngineId, OctetString.Empty, new ResponsePdu(request.RequestId.ToInt32(), st, ix, answer)),
                privacy, true, null).ToBytes();
            return reply;
        }
        finally
        {
            Log(new SnmpAgentRequest(number, version, community, user, pduType, oids, discovery, reply is not null, requestBoots));
        }
    }

    private byte[] Report(int messageId, int requestId, OctetString user, ObjectIdentifier counter, int count) =>
        new ReportMessage(
            VersionCode.V3,
            new Header(new Integer32(messageId), new Integer32(Messenger.MaxMessageSize), (Levels)0),
            new SecurityParameters(EngineId, new Integer32(EngineBoots), new Integer32(EngineTime), user, OctetString.Empty, OctetString.Empty),
            new Scope(EngineId, OctetString.Empty, new ReportPdu(requestId, ErrorCode.NoError, 0, [new Variable(counter, new Counter32((uint)count))])),
            DefaultPrivacyProvider.DefaultPair,
            null).ToBytes();

    private void Log(SnmpAgentRequest entry)
    {
        List<TaskCompletionSource> done = [];
        lock (_lock)
        {
            _requests.Add(entry);
            for (var i = _waiters.Count - 1; i >= 0; i--)
            {
                if (_requests.Count < _waiters[i].Count) continue;
                done.Add(_waiters[i].Done);
                _waiters.RemoveAt(i);
            }
        }
        foreach (var t in done) t.TrySetResult();
    }

    // ---------- Antworten aus dem Baum ----------

    /// <summary>Variablen der Antwort; null = nicht beantworten (z. B. SET, das ein Lesewerkzeug nie senden darf).</summary>
    private (ErrorCode Status, int Index, IList<Variable>? Vars) Answer(ISnmpPdu pdu)
    {
        lock (_lock)
        {
            switch (pdu.TypeCode)
            {
                case SnmpType.GetRequestPdu:
                    if (GetError is { } getError) return (getError, 1, pdu.Variables.ToList());
                    if (pdu.Variables.Any(v => DropOids.Contains(v.Id.ToString()))) return (ErrorCode.NoError, 0, null);
                    var bad = pdu.Variables.ToList().FindIndex(v => ErrorOids.Contains(v.Id.ToString()));
                    if (bad >= 0) return (ErrorCode.GenError, bad + 1, pdu.Variables.ToList());
                    return (ErrorCode.NoError, 0, pdu.Variables.Select(v => Exact(v.Id)).ToList());
                case SnmpType.GetNextRequestPdu:
                    return (ErrorCode.NoError, 0, pdu.Variables.Select(v => Next(v.Id)).ToList());
                case SnmpType.GetBulkRequestPdu:
                {
                    if (BulkError is { } error) return (error, 1, []);
                    if (pdu.Variables.Any(v => ErrorOids.Contains(v.Id.ToString()))) return (ErrorCode.GenError, 1, []);
                    if (pdu.Variables.Any(v => DropBulkFrom.Contains(v.Id.ToString())))
                    {
                        _bulkDropped.TrySetResult();
                        return (ErrorCode.NoError, 0, null);
                    }
                    // In GetBulkRequestPdu stehen nonRepeaters und maxRepetitions in ErrorStatus und ErrorIndex.
                    var nonRepeaters = Math.Clamp(pdu.ErrorStatus.ToInt32(), 0, pdu.Variables.Count);
                    var maxRepetitions = Math.Max(0, pdu.ErrorIndex.ToInt32());
                    if (maxRepetitions > TooBigAbove) return (ErrorCode.TooBig, 0, []);
                    var result = new List<Variable>();
                    for (var i = 0; i < nonRepeaters; i++) result.Add(Next(pdu.Variables[i].Id));
                    var cursors = pdu.Variables.Skip(nonRepeaters).Select(v => v.Id).ToArray();
                    for (var r = 0; r < maxRepetitions && cursors.Length > 0; r++)
                    {
                        for (var c = 0; c < cursors.Length; c++)
                        {
                            var next = Next(cursors[c]);
                            result.Add(next);
                            cursors[c] = next.Id;
                        }
                    }
                    return (ErrorCode.NoError, 0, result);
                }
                default:
                    return (ErrorCode.NoError, 0, null);
            }
        }
    }

    private Variable Exact(ObjectIdentifier id)
    {
        var key = id.ToNumerical();
        if (_tree.TryGetValue(key, out var value))
        {
            _served.Add(id.ToString());
            return new Variable(id, value);
        }
        // Objekt bekannt (es gibt Instanzen mit derselben Spalte), nur diese Instanz fehlt → noSuchInstance.
        var parent = key.AsSpan(0, Math.Max(0, key.Length - 1)).ToArray();
        var objectExists = key.Length > 1 && _tree.Keys.Any(k => k.Length > parent.Length && k.AsSpan(0, parent.Length).SequenceEqual(parent));
        return new Variable(id, objectExists ? new NoSuchInstance() : new NoSuchObject());
    }

    private Variable Next(ObjectIdentifier id)
    {
        var key = id.ToNumerical();
        if (RepeatRequestedOid && _tree.TryGetValue(key, out var same)) return new Variable(id, same);
        foreach (var (k, v) in _tree)
        {
            if (OidComparer.Instance.Compare(k, key) > 0)
            {
                var found = new ObjectIdentifier(k);
                _served.Add(found.ToString());
                return new Variable(found, v);
            }
        }
        return new Variable(id, new EndOfMibView());
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _udp.Dispose();
        try
        {
            await _loop.ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }
        _cts.Dispose();
    }

    /// <summary>Numerische Ordnung wie im SNMP-Standard (1.2 vor 1.10), nicht nach Text.</summary>
    public sealed class OidComparer : IComparer<uint[]>
    {
        public static readonly OidComparer Instance = new();

        public int Compare(uint[]? x, uint[]? y)
        {
            if (ReferenceEquals(x, y)) return 0;
            if (x is null) return -1;
            if (y is null) return 1;
            for (var i = 0; i < Math.Min(x.Length, y.Length); i++)
            {
                var c = x[i].CompareTo(y[i]);
                if (c != 0) return c;
            }
            return x.Length.CompareTo(y.Length);
        }
    }
}
