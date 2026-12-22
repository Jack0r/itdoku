using System.Net;
using System.Net.Sockets;
using ItDoku.Core;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace ItDoku.Tests.Support;

/// <summary>A request received by the agent. <see cref="PduType"/> is null if the content was not readable (encrypted for an
/// unknown user, broken packet).</summary>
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
/// Minimal SNMP agent (UDP on 127.0.0.1, random port) for transport and collector tests. Holds a numerically sorted OID tree
/// and answers GET, GETNEXT and GETBULK over v2c (community) and v3 (USM with engine discovery). Logs every received request,
/// including unanswered ones, so tests can check "no packet" or "no logon sent". Switches for silent and faulty agents. Use
/// invented values only.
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

    /// <summary>Reports usmStatsDecryptionErrors (digest matches, decryption fails: wrong privacy algorithm or
    /// passphrase).</summary>
    public int DecryptionErrorReports => Volatile.Read(ref _decryptionErrors);

    /// <summary>GET is answered with this error status (variables returned unchanged, like v1-style agents).</summary>
    public ErrorCode? GetError { get; set; }

    /// <summary>GETs and GETBULKs (from this OID) containing one of these OIDs get genErr (like old agents on an unknown
    /// object).</summary>
    public HashSet<string> ErrorOids { get; } = new(StringComparer.Ordinal);

    /// <summary>GETs containing one of these OIDs get no answer (agent stays silent on this tree).</summary>
    public HashSet<string> DropOids { get; } = new(StringComparer.Ordinal);

    /// <summary>GETBULK from one of these OIDs gets no answer; <see cref="BulkDropped"/> signals the first time.</summary>
    public HashSet<string> DropBulkFrom { get; } = new(StringComparer.Ordinal);

    private readonly TaskCompletionSource _bulkDropped = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Completes as soon as a GETBULK request from <see cref="DropBulkFrom"/> remained unanswered.</summary>
    public Task BulkDropped => _bulkDropped.Task;

    /// <summary>GETBULK with more repetitions than this is answered with tooBig.</summary>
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

    /// <summary>v2c community; requests with a different community remain unanswered, as with real devices.</summary>
    public string Community { get; set; }

    public OctetString EngineId { get; set; } = new([0x80, 0x00, 0x1f, 0x88, 0x80, 0x7a, 0x7a, 0x7a, 0x71, 0x61, 0x01]);
    public int EngineBoots { get; set; } = 3;

    /// <summary>Does not answer at all (device without SNMP, port filtered). Requests are logged nevertheless.</summary>
    public bool Silent { get; set; }

    /// <summary>The first n packets (including v3 engine discoveries) get "lost"; after that the agent answers.</summary>
    public int DropFirstPackets { get; set; }

    /// <summary>Faulty agent: GETNEXT/GETBULK return the requested OID itself instead of the following one.</summary>
    public bool RepeatRequestedOid { get; set; }

    /// <summary>
    /// Like RFC 3414, 3.2 step 7: if engineBoots or engineTime of an authenticated request differ (more than 150 s), the agent
    /// answers with a report usmStatsNotInTimeWindows. A restart can be simulated with <c>EngineBoots++</c>.
    /// </summary>
    public const int TimeWindowSeconds = 150;

    /// <summary>Every authenticated request counts as outside the time window (device with a jumping clock).</summary>
    public bool AlwaysOutOfTime { get; set; }

    /// <summary>If a GETBULK gets an error response (e.g. tooBig), the variable list stays empty.</summary>
    public ErrorCode? BulkError { get; set; }

    public int EngineTime => (int)(DateTime.UtcNow - _started).TotalSeconds + 1000;

    public IReadOnlyList<SnmpAgentRequest> Requests
    {
        get { lock (_lock) return _requests.ToArray(); }
    }

    /// <summary>OIDs whose value the agent actually sent (including GETBULK overhang beyond the requested column).</summary>
    public IReadOnlySet<string> Served
    {
        get { lock (_lock) return _served.ToHashSet(StringComparer.Ordinal); }
    }

    // ---------- Filling the tree ----------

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
    /// Loads an snmprec file (snmpsim format, as the capture writes it): "OID|type|value", type with "x" for hexadecimal
    /// values. Throws on anything the format does not provide for, so that a format error shows up in the test.
    /// </summary>
    public SnmpTestAgent LoadSnmprec(string text)
    {
        foreach (var line in text.Split('\n'))
        {
            if (line.Length == 0) continue;
            var parts = line.Split('|', 3);
            if (parts.Length != 3) throw new FormatException($"snmprec line without three fields: {line}");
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
                _ => throw new FormatException($"snmprec type {parts[1]} not supported: {line}"),
            };
            Set(parts[0], data);
        }
        return this;
    }

    // ---------- v3 users ----------

    /// <summary>Creates a USM user (authPriv, or authNoPriv with <see cref="SnmpPrivProtocol.None"/>).</summary>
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

    /// <summary>How many reports the agent sent per reason.</summary>
    public (int UnknownEngine, int UnknownUser, int WrongDigest, int NotInTimeWindow) Reports =>
        (Volatile.Read(ref _unknownEngines), Volatile.Read(ref _unknownUsers), Volatile.Read(ref _wrongDigests), Volatile.Read(ref _notInTime));

    /// <summary>Waits until at least <paramref name="count"/> requests are logged (instead of a fixed wait time).</summary>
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

    // ---------- Receiving ----------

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
            catch (SocketException) { continue; } // ICMP "Port unreachable" of an old response

            byte[]? reply = null;
            try
            {
                reply = Handle(packet.Buffer);
            }
            catch (Exception)
            {
                // Broken packets are discarded as with real devices (Handle has already logged them).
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
                // Like real devices (RFC 3414, 3.2 step 8): report instead of silence if decryption fails.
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

    // ---------- Responses from the tree ----------

    /// <summary>Variables of the response; null = do not answer (e.g. SET, which a read tool must never send).</summary>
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
                    // In GetBulkRequestPdu, nonRepeaters and maxRepetitions are in ErrorStatus and ErrorIndex.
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
        // Object known (there are instances with the same column), only this instance is missing → noSuchInstance.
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

    /// <summary>Numeric order as in the SNMP standard (1.2 before 1.10), not by text.</summary>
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
