using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Masks SNMP values for the capture, consistently across all devices of a run (one key per run, random and not stored
/// anywhere): the same address, MAC or name is replaced the same way everywhere, so that network map and assignments stay the
/// same on replay. First <see cref="Learn"/> for all devices, then <see cref="Mask"/>.
/// <list type="bullet">
/// <item>IPv4: prefix-preserving (two addresses in the same subnet stay so, with any mask), last octet and private ranges
/// (10/8, 172.16/12, 192.168/16, 100.64/10) are kept; masks, 0/8, loopback, APIPA and from 224 upwards unchanged.</item>
/// <item>MAC: the vendor part (OUI) is kept, the rest is replaced uniquely.</item>
/// <item>Names (sysName, LLDP/CDP names, target names) per name part, free texts (location, contact, port descriptions) as a
/// whole, serial numbers replaced preserving their shape; in all other texts addresses, MACs, email addresses and the known
/// names and texts.</item>
/// <item>Addresses and MACs in OID indexes (ARP, routes, MAC table, LLDP addresses) as in the values.</item>
/// </list>
/// Unknown free texts in vendor subtrees are only searched this way, not replaced: they may contain further customer data.
/// </summary>
internal sealed class SnmpMasker
{
    private const string IpType = "IPAddress";
    private const string OctetType = "OctetString";
    private const string MaskedEmail = "zzzqa@example.invalid";

    // Columns or scalars (without index) whose content has a role.
    private static readonly string[] NameColumns =
    [
        "1.3.6.1.2.1.1.5", // sysName
        "1.0.8802.1.1.2.1.3.3", // lldpLocSysName
        "1.0.8802.1.1.2.1.4.1.1.9", // lldpRemSysName
        "1.3.6.1.4.1.9.9.23.1.2.1.1.6", // cdpCacheDeviceId
        "1.3.6.1.4.1.14179.2.2.1.1.3", // AireOS bsnAPName
    ];

    private static readonly string[] FreeColumns =
    [
        "1.3.6.1.2.1.1.4", // sysContact
        "1.3.6.1.2.1.1.6", // sysLocation
        "1.3.6.1.2.1.31.1.1.1.18", // ifAlias
        "1.0.8802.1.1.2.1.3.7.1.4", // lldpLocPortDesc
        "1.0.8802.1.1.2.1.4.1.1.8", // lldpRemPortDesc (usually the port description of the neighbor)
        "1.3.6.1.2.1.47.1.1.1.1.14", // entPhysicalAlias
        "1.3.6.1.2.1.47.1.1.1.1.15", // entPhysicalAssetID
        "1.3.6.1.2.1.33.1.1.5", // upsIdentName
        "1.3.6.1.2.1.33.1.1.6", // upsIdentAttachedDevices
        "1.3.6.1.4.1.318.1.1.1.1.1.2", // APC upsBasicIdentName
        "1.3.6.1.4.1.14179.2.1.1.1.2", // AireOS bsnDot11EssSsid
        "1.3.6.1.4.1.14179.2.1.1.1.42", // AireOS bsnDot11EssInterfaceName (like the name in the index of the interfaces)
        "1.3.6.1.4.1.14179.2.2.1.1.30", // AireOS bsnAPGroupVlanName (AP group)
        "1.3.6.1.4.1.9.9.512.1.1.1.1.3", // AireOS cLWlanProfileName
    ];

    /// <summary>
    /// Port descriptions are replaced but not learned as text: otherwise "Uplink" or "Printer" would be replaced in every other
    /// text without being customer data.
    /// </summary>
    private static readonly string[] PortDescriptionColumns =
    [
        "1.3.6.1.2.1.31.1.1.1.18", // ifAlias
        "1.0.8802.1.1.2.1.3.7.1.4", // lldpLocPortDesc
        "1.0.8802.1.1.2.1.4.1.1.8", // lldpRemPortDesc
    ];

    private static readonly string[] StandardSerialColumns =
    [
        "1.3.6.1.2.1.47.1.1.1.1.11", // entPhysicalSerialNum
        "1.3.6.1.4.1.318.1.1.1.1.2.3", // APC upsAdvIdentSerialNumber
        "1.3.6.1.4.1.534.1.1.6", // Eaton xupsIdentSerialNumber
        "1.3.6.1.4.1.14179.1.1.1.4", // AireOS agentInventorySerialNumber
        "1.3.6.1.4.1.14179.2.2.1.1.17", // AireOS bsnAPSerialNumber
    ];

    /// <summary>
    /// Tables with a name in the index (length, then the characters): AireOS interfaces and local management accounts.
    /// The name is replaced like a free text, so that the index and references to it (bsnDot11EssInterfaceName) stay the same.
    /// </summary>
    private static readonly string[] TextIndexTables =
    [
        "1.3.6.1.4.1.14179.1.2.13.1", // agentInterfaceConfigEntry
        "1.3.6.1.4.1.14179.2.5.11.1", // bsnLocalManagementUserEntry
    ];

    /// <summary>Columns that always contain a MAC (even if the bytes happen to be readable).</summary>
    private static readonly string[] MacColumns =
    [
        "1.3.6.1.2.1.2.2.1.6", // ifPhysAddress
        "1.3.6.1.2.1.17.1.1", // dot1dBaseBridgeAddress
        "1.3.6.1.2.1.4.22.1.2", // ipNetToMediaPhysAddress
        "1.3.6.1.4.1.14179.2.2.1.1.33", // AireOS bsnAPEthernetMacAddress
    ];

    /// <summary>LLDP IDs: depending on the subtype MAC, network address (1 + IPv4) or name; "Gi0/10" also has six
    /// bytes.</summary>
    private static readonly string[] IdColumns =
    [
        "1.0.8802.1.1.2.1.3.2", // lldpLocChassisId
        "1.0.8802.1.1.2.1.3.7.1.3", // lldpLocPortId
        "1.0.8802.1.1.2.1.4.1.1.5", // lldpRemChassisId
        "1.0.8802.1.1.2.1.4.1.1.7", // lldpRemPortId
    ];

    private const string Stp = "1.3.6.1.2.1.17.2"; // Bridge IDs (8 bytes: priority and MAC)
    private const string CdpAddress = "1.3.6.1.4.1.9.9.23.1.2.1.1.4";

    /// <summary>Ranges that are neither left nor entered during masking; the first four stay entirely unchanged.</summary>
    private static readonly (uint Net, int Len)[] Kept = [(Ip(0, 0, 0, 0), 8), (Ip(127, 0, 0, 0), 8), (Ip(169, 254, 0, 0), 16), (Ip(224, 0, 0, 0), 3)];
    private static readonly (uint Net, int Len)[] Private = [(Ip(10, 0, 0, 0), 8), (Ip(172, 16, 0, 0), 12), (Ip(192, 168, 0, 0), 16), (Ip(100, 64, 0, 0), 10)];
    private static readonly (uint Net, int Len)[] Special = [.. Kept, .. Private];

    private static readonly Regex EmailPattern = new(@"[\w.+-]+@[\w-]+(\.[\w-]+)+", RegexOptions.CultureInvariant);
    private static readonly Regex MacTextPattern = new(
        @"(?<![0-9A-Fa-f:.-])(?:[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}([.-])[0-9A-Fa-f]{4}\2[0-9A-Fa-f]{4}|[0-9A-Fa-f]{6}-[0-9A-Fa-f]{6}|[0-9A-Fa-f]{12})(?![0-9A-Fa-f:.-])",
        RegexOptions.CultureInvariant);
    private static readonly Regex IpTextPattern = new(@"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)", RegexOptions.CultureInvariant);

    /// <summary>Generic name parts that are not replaced in texts ("Local Area Connection"); in the name itself they
    /// are.</summary>
    private static readonly HashSet<string> GenericLabels = new(StringComparer.OrdinalIgnoreCase)
    {
        "local", "localdomain", "lan", "intern", "internal", "corp", "home", "domain", "com", "net", "org", "int", "edu", "gov", "biz", "info",
    };

    private readonly byte[] _key;
    private readonly string[] _serialColumns;
    private readonly string[] _freeColumns = [.. FreeColumns, .. ProfileNameColumns()];
    private readonly List<byte[]> _secrets = [];
    private readonly HashSet<uint> _ips = [];
    private readonly HashSet<string> _ip6 = new(StringComparer.Ordinal);
    private readonly HashSet<ulong> _macs = [];
    private readonly Dictionary<string, string> _texts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(string, int, ulong), bool> _bits = [];
    private Regex? _textPattern;

    /// <param name="key">Key of the run (tests: fixed, so that results are comparable).</param>
    /// <param name="serialColumns">Additional serial number columns (from the device profiles).</param>
    /// <param name="secrets">Credentials of the run (communities, v3 users and passphrases): values that contain one of them
    /// are dropped entirely (<see cref="ContainsSecret"/>). A vendor subtree without researched blocks may contain
    /// them.</param>
    public SnmpMasker(byte[] key, IEnumerable<string>? serialColumns = null, IEnumerable<string>? secrets = null)
    {
        _key = key;
        _serialColumns = [.. StandardSerialColumns, .. serialColumns ?? []];
        // Shorter secrets would hit too many values by chance; as a community or passphrase they practically never occur.
        foreach (var secret in secrets ?? [])
            if (secret.Length >= 3)
            {
                _secrets.Add(Encoding.UTF8.GetBytes(secret));
                _secrets.Add(Encoding.Latin1.GetBytes(secret));
            }
    }

    /// <summary>Pattern for identifiers in profiles: serial number, service tag (Dell), SN/ESN (Huawei), system ID
    /// (Extreme).</summary>
    private static readonly Regex IdentifierObject = new(@"(serial|servicetag|service-tag|sn$|esn$|systemid)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static bool IsIdentifier(string label, string obj) =>
        label.StartsWith("Serial number", StringComparison.Ordinal) || label.Contains("Service tag", StringComparison.Ordinal) || IdentifierObject.IsMatch(obj);

    /// <summary>Serial numbers and equivalent identifiers of all device profiles (columns or scalars without .0).</summary>
    public static IEnumerable<string> ProfileSerialColumns() =>
        DeviceProfiles.All.SelectMany(p =>
            p.Values.Where(v => v.Key == "serial" || IsIdentifier(v.Label, v.Object)).Select(v => Column(v.Oid))
                .Concat(p.Tables.SelectMany(t => t.Columns.Where(c => IsIdentifier(c.Label, c.Object)).Select(c => c.Oid(t)))));

    /// <summary>
    /// Customer-assigned names in profiles (volume, RAID, enclosure, HA group, name of an HA member): replaced as free text.
    /// Model, sensor and module names come from the vendor and are kept.
    /// </summary>
    internal static IEnumerable<string> ProfileNameColumns() =>
        DeviceProfiles.All.SelectMany(p =>
            p.Values.Where(v => IsCustomerName(v.Label, v.Object)).Select(v => Column(v.Oid))
                .Concat(p.Tables.SelectMany(t => t.Columns.Where(c => IsCustomerName(c.Label, c.Object)).Select(c => c.Oid(t)))));

    private static bool IsCustomerName(string label, string obj) =>
        label is "Name" or "HA group" || obj.EndsWith("Hostname", StringComparison.OrdinalIgnoreCase) || obj.EndsWith("GroupName", StringComparison.Ordinal);

    // For scalars the OID without ".0", so that they are checked like a column.
    private static string Column(string oid) => oid.EndsWith(".0", StringComparison.Ordinal) ? oid[..^2] : oid;

    // ---------- Learning ----------

    /// <summary>Remembers addresses, MACs, names and free texts of a device so that they are replaced everywhere.</summary>
    public void Learn(IEnumerable<SnmpValue> values, string target, string? hostName)
    {
        _textPattern = null;
        if (TryParseIp(target, out var t)) AddIp(t);
        else LearnName(target);
        if (hostName is { Length: > 0 }) LearnName(hostName);
        foreach (var v in values)
        {
            var arcs = Arcs(v.Oid);
            if (arcs is null) continue;
            foreach (var (start, length) in IndexFields(arcs))
            {
                if (start + length > arcs.Length || arcs.AsSpan(start, length).ContainsAnyExceptInRange(0u, 255u)) continue;
                var field = arcs.AsSpan(start, length).ToArray().Select(x => (byte)x).ToArray();
                if (length == 4) AddIp(BinaryPrimitives.ReadUInt32BigEndian(field));
                else if (length == 6) AddMac(Mac(field, 0));
                else _ip6.Add(Convert.ToHexString(field));
            }
            if (IndexText(arcs) is { } indexText) LearnFree(indexText.Text.TrimEnd('\0'));
            if (v.Type == IpType && TryParseIp(v.Value, out var a)) AddIp(a);
            if (v.Type != OctetType) continue;
            var bytes = Bytes(v);
            if (In(v.Oid, NameColumns)) LearnName(Decode(bytes));
            else if (In(v.Oid, PortDescriptionColumns)) continue;
            else if (In(v.Oid, _freeColumns)) LearnFree(Decode(bytes));
            else if (In(v.Oid, _serialColumns)) LearnSerial(Decode(bytes));
            else if (In(v.Oid, MacColumns) && bytes.Length == 6) AddMac(Mac(bytes, 0));
            else if (In(v.Oid, IdColumns) && bytes is [1, _, _, _, _] && !IsText(bytes)) AddIp(BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(1)));
            else if (IsUnder(v.Oid, Stp) && bytes.Length == 8) AddMac(Mac(bytes, 2));
            else if (IsUnder(v.Oid, CdpAddress) && bytes.Length == 4) AddIp(BinaryPrimitives.ReadUInt32BigEndian(bytes));
            else if (IsUnder(v.Oid, CdpAddress) && bytes.Length == 16) _ip6.Add(Convert.ToHexString(bytes));
            else if (In(v.Oid, IdColumns) && bytes.Length == 17 && bytes[0] == 2) _ip6.Add(Convert.ToHexString(bytes, 1, 16));
            else if (bytes.Length == 6 && !IsText(bytes)) AddMac(Mac(bytes, 0));
        }
    }

    private void AddIp(uint ip)
    {
        if (!IsKept(ip)) _ips.Add(ip);
    }

    private void AddMac(ulong mac)
    {
        if (mac is not (0 or 0xFFFF_FFFF_FFFF)) _macs.Add(mac);
    }

    private void LearnName(string name)
    {
        name = name.Trim();
        if (name.Length < 3) return;
        _texts.TryAdd(name, MapName(name));
        foreach (var label in name.Split('.'))
            if (label.Length >= 3 && !label.All(char.IsAsciiDigit) && !GenericLabels.Contains(label)) _texts.TryAdd(label, MapName(label));
    }

    private void LearnSerial(string serial)
    {
        serial = serial.Trim();
        if (serial.Length >= 5) _texts.TryAdd(serial, Shape(serial));
    }

    /// <summary>Customer name of the project: as a whole and its longer words (often appear in VLAN names and
    /// banners).</summary>
    public void LearnCustomer(string customer)
    {
        _textPattern = null;
        LearnFree(customer);
        foreach (var word in customer.Split([' ', '-', '_', '.', ','], StringSplitOptions.RemoveEmptyEntries))
            if (word.Length >= 4 && !CompanyForms.Contains(word)) _texts.TryAdd(word, Token(word));
    }

    /// <summary>User name from the credentials (e.g. SNMPv3 user): replaced in vendor texts and tables.</summary>
    public void LearnUser(string user)
    {
        _textPattern = null;
        user = user.Trim();
        if (user.Length >= 3) _texts.TryAdd(user, Token(user));
    }

    /// <summary>Deletes the secrets once all values have been checked.</summary>
    public void ForgetSecrets()
    {
        foreach (var secret in _secrets) CryptographicOperations.ZeroMemory(secret);
        _secrets.Clear();
    }

    private static readonly HashSet<string> CompanyForms = new(StringComparer.OrdinalIgnoreCase) { "gmbh", "mbh", "kgaa", "gbr", "e.v.", "ohg", "holding", "group", "gruppe" };

    private void LearnFree(string text)
    {
        text = text.Trim();
        if (text.Length >= 4) _texts.TryAdd(text, Token(text));
    }

    // ---------- Masking ----------

    /// <summary>Value or OID index contains a credential of the run: the value does not belong in the capture.</summary>
    public bool ContainsSecret(SnmpValue v)
    {
        if (_secrets.Count == 0) return false;
        var bytes = v.Raw ?? Encoding.UTF8.GetBytes(v.Value);
        var text = Encoding.UTF8.GetBytes(v.Value);
        // In the index, strings are stored as one position per byte (e.g. community tables of a vendor).
        var arcs = Arcs(v.Oid) ?? [];
        return _secrets.Any(secret => bytes.AsSpan().IndexOf(secret) >= 0 || text.AsSpan().IndexOf(secret) >= 0
                                      || arcs.AsSpan().IndexOf(secret.Select(b => (uint)b).ToArray()) >= 0);
    }

    public SnmpValue Mask(SnmpValue v)
    {
        var oid = MaskOid(v.Oid);
        if (v.Type == IpType)
            return TryParseIp(v.Value, out var a) ? v with { Oid = oid, Value = Text(MapIp(a)) } : v with { Oid = oid };
        // OID values (e.g. lldpLocManAddrOID, vendor references) can carry an index with an address.
        if (v.Type == "ObjectIdentifier") return v with { Oid = oid, Value = MaskOid(v.Value) };
        if (v.Type != OctetType) return v with { Oid = oid };
        var bytes = Bytes(v);
        if (bytes.Length == 0) return v with { Oid = oid, Raw = [] };
        if (In(v.Oid, NameColumns)) return TextValue(oid, v, MapName(Decode(bytes).Trim()), Encoding.UTF8);
        if (In(v.Oid, _freeColumns)) return TextValue(oid, v, Token(Decode(bytes).Trim()), Encoding.UTF8);
        if (In(v.Oid, _serialColumns)) return TextValue(oid, v, Shape(Decode(bytes)), Encoding.UTF8);
        if (In(v.Oid, MacColumns) && bytes.Length == 6) return BytesValue(oid, v, MacBytes(bytes, 0));
        if (In(v.Oid, IdColumns) && bytes is [1, _, _, _, _] && !IsText(bytes))
            return BytesValue(oid, v, [1, .. IpBytes(MapIp(BinaryPrimitives.ReadUInt32BigEndian(bytes.AsSpan(1))))]);
        if (IsUnder(v.Oid, Stp) && bytes.Length == 8) return BytesValue(oid, v, MacBytes(bytes, 2));
        if (IsUnder(v.Oid, CdpAddress) && bytes.Length == 4) return BytesValue(oid, v, IpBytes(MapIp(BinaryPrimitives.ReadUInt32BigEndian(bytes))));
        if (bytes.Length == 16 && _ip6.Contains(Convert.ToHexString(bytes))) return BytesValue(oid, v, MapIp6(bytes));
        if (bytes.Length == 17 && bytes[0] == 2 && _ip6.Contains(Convert.ToHexString(bytes, 1, 16)))
            return BytesValue(oid, v, [2, .. MapIp6(bytes[1..])]);
        if (bytes.Length == 6 && (!IsText(bytes) || _macs.Contains(Mac(bytes, 0)))) return BytesValue(oid, v, MacBytes(bytes, 0));
        if (bytes.Length == 4 && !IsText(bytes) && _ips.Contains(BinaryPrimitives.ReadUInt32BigEndian(bytes)))
            return BytesValue(oid, v, IpBytes(MapIp(BinaryPrimitives.ReadUInt32BigEndian(bytes))));
        // Byte sequences without text (port lists, key IDs) are kept; text is searched, in its encoding (UTF-8 or, on older
        // devices with umlauts, Latin-1).
        return TextEncoding(bytes) is { } encoding ? TextValue(oid, v, Scrub(encoding.GetString(bytes).TrimEnd('\0')), encoding) : v with { Oid = oid };
    }

    private static SnmpValue TextValue(string oid, SnmpValue v, string text, Encoding encoding) =>
        v with { Oid = oid, Value = text, Raw = encoding.GetBytes(text) };

    private static SnmpValue BytesValue(string oid, SnmpValue v, byte[] bytes) =>
        v with { Oid = oid, Value = string.Join(" ", bytes.Select(b => b.ToString("X2", CultureInfo.InvariantCulture))), Raw = bytes };

    /// <summary>Target (address or name) for files and overview.</summary>
    public string MaskTarget(string target) => TryParseIp(target, out var a) ? Text(MapIp(a)) : MapName(target);

    /// <summary>
    /// Known addresses and MACs in the OID index: in the standard tables exactly at the positions of their index layout (a
    /// search would also hit counters or ifIndex sequences there that happen to look like an address); in vendor subtrees,
    /// whose index layout is unknown, anywhere from the third position below the vendor number.
    /// </summary>
    internal string MaskOid(string oid)
    {
        var arcs = Arcs(oid);
        if (arcs is not null && TextIndexStart(arcs) is { } indexStart)
        {
            // An index that does not look as expected (without length, positions above 255) is replaced as a whole instead of
            // being let through.
            var text = IndexText(arcs)?.Text.TrimEnd('\0').Trim() ?? string.Join(".", arcs[indexStart..]);
            var masked = Encoding.ASCII.GetBytes(Token(text));
            return string.Join(".", arcs[..indexStart].Select(a => a.ToString(CultureInfo.InvariantCulture))
                .Append(masked.Length.ToString(CultureInfo.InvariantCulture)).Concat(masked.Select(b => b.ToString(CultureInfo.InvariantCulture))));
        }
        if (arcs is null || (_ips.Count == 0 && _macs.Count == 0 && _ip6.Count == 0)) return oid;
        var changed = false;
        if (Starts(arcs, Enterprises))
        {
            for (var i = 9; i < arcs.Length; i++)
            {
                var length = Replace(arcs, i, 16) ? 16 : Replace(arcs, i, 6) ? 6 : Replace(arcs, i, 4) ? 4 : 0;
                if (length == 0) continue;
                changed = true;
                i += length - 1;
            }
        }
        else
        {
            foreach (var (start, length) in IndexFields(arcs))
                changed |= Replace(arcs, start, length);
        }
        return changed ? string.Join(".", arcs) : oid;
    }

    private const string Enterprises = "1.3.6.1.4.1";

    /// <summary>Position of the index (after the column) in a <see cref="TextIndexTables"/> table, otherwise null.</summary>
    private static int? TextIndexStart(uint[] arcs)
    {
        foreach (var table in TextIndexTables)
            if (Starts(arcs, table) && arcs.Length > Arcs(table)!.Length + 1)
                return Arcs(table)!.Length + 1;
        return null;
    }

    /// <summary>Name in the index of a <see cref="TextIndexTables"/> table (length, then the characters); Start is the position
    /// of the length.</summary>
    private static (string Text, int Start)? IndexText(uint[] arcs)
    {
        if (TextIndexStart(arcs) is not { } start) return null;
        if (arcs[start] != arcs.Length - start - 1 || arcs.AsSpan(start + 1).ContainsAnyExceptInRange(0u, 255u)) return null;
        return (Encoding.UTF8.GetString([.. arcs[(start + 1)..].Select(x => (byte)x)]), start);
    }

    /// <summary>Replaces a known address (4), MAC (6) or IPv6 address (16) from <paramref name="start"/>.</summary>
    private bool Replace(uint[] arcs, int start, int length)
    {
        if (start + length > arcs.Length || arcs.AsSpan(start, length).ContainsAnyExceptInRange(0u, 255u)) return false;
        var field = arcs.AsSpan(start, length).ToArray().Select(x => (byte)x).ToArray();
        byte[]? mapped = length switch
        {
            4 when _ips.Contains(BinaryPrimitives.ReadUInt32BigEndian(field)) => IpBytes(MapIp(BinaryPrimitives.ReadUInt32BigEndian(field))),
            6 when _macs.Contains(Mac(field, 0)) => MacBytes(field, 0),
            16 when _ip6.Contains(Convert.ToHexString(field)) => MapIp6(field),
            _ => null,
        };
        if (mapped is null) return false;
        for (var k = 0; k < length; k++) arcs[start + k] = mapped[k];
        return true;
    }

    private const string LldpRemManAddr = "1.0.8802.1.1.2.1.4.2.1";
    private const string LldpLocManAddr = "1.0.8802.1.1.2.1.3.8.1";

    /// <summary>
    /// Positions of addresses (4), MACs (6) and IPv6 addresses (16) in the index of the known tables (masks in the index of
    /// ipCidrRouteTable are left out). LLDP addresses follow the subtype (1 = IPv4, 2 = IPv6) with a length position, some
    /// devices omit the length; the total length distinguishes the two forms.
    /// </summary>
    private static IEnumerable<(int Start, int Length)> IndexFields(uint[] a)
    {
        if (Starts(a, "1.3.6.1.2.1.4.20.1") || Starts(a, "1.3.6.1.2.1.4.21.1")) yield return (10, 4); // ipAddrTable, ipRouteTable
        else if (Starts(a, "1.3.6.1.2.1.4.22.1")) yield return (11, 4); // ipNetToMediaTable: ifIndex, address
        else if (Starts(a, "1.3.6.1.2.1.4.24.4.1")) // ipCidrRouteTable: destination, mask, ToS, next hop
        {
            yield return (11, 4);
            yield return (20, 4);
        }
        else if (Starts(a, "1.3.6.1.2.1.17.4.3.1")) yield return (11, 6); // dot1dTpFdbTable
        // Only for learning: MACs below enterprises are replaced at every position (MaskOid).
        else if (Starts(a, "1.3.6.1.4.1.14179.2.2.1.1") || Starts(a, "1.3.6.1.4.1.14179.2.2.2.1")) yield return (12, 6); // AireOS APs and radios: base MAC
        else if (Starts(a, "1.3.6.1.4.1.9.9.513.1.2.1.1")) yield return (14, 6); // cLAp11Cap…: AP MAC
        else if (Starts(a, "1.3.6.1.2.1.17.7.1.2.2.1")) yield return (14, 6); // dot1qTpFdbTable: FDB ID, MAC
        else if (Starts(a, LldpRemManAddr) && a.Length > 15) // Column, TimeMark, port, index, subtype, [length,] address
        {
            if (LldpAddress(a, 14) is { } field) yield return field;
        }
        else if (Starts(a, LldpLocManAddr) && a.Length > 12) // Column, subtype, [length,] address
        {
            if (LldpAddress(a, 11) is { } field) yield return field;
        }
    }

    private static (int Start, int Length)? LldpAddress(uint[] a, int subtype)
    {
        var length = a[subtype] switch { 1 => 4, 2 => 16, 6 => 6, _ => 0 }; // IPv4, IPv6, MAC (all802)
        if (length == 0) return null;
        if (a.Length == subtype + 2 + length && a[subtype + 1] == length) return (subtype + 2, length);
        if (a.Length == subtype + 1 + length) return (subtype + 1, length);
        return null;
    }

    private static bool Starts(uint[] arcs, string prefix)
    {
        var p = Arcs(prefix)!;
        return arcs.Length > p.Length && arcs.AsSpan(0, p.Length).SequenceEqual(p);
    }

    /// <summary>Searches a text for email addresses, known names and texts, MACs and addresses.</summary>
    internal string Scrub(string text)
    {
        text = EmailPattern.Replace(text, MaskedEmail);
        if (TextPattern() is { } names) text = names.Replace(text, m => _texts.TryGetValue(m.Value, out var r) ? r : m.Value);
        text = MacTextPattern.Replace(text, m =>
        {
            var hex = new string(m.Value.Where(char.IsAsciiHexDigit).ToArray());
            var mac = ulong.Parse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            // Twelve digits without separators can also be a serial number: known MACs only.
            if (m.Value.Length == 12 && !_macs.Contains(mac)) return m.Value;
            var mapped = MapMac(mac).ToString("X12", CultureInfo.InvariantCulture);
            if (m.Value.All(c => !char.IsAsciiLetterUpper(c))) mapped = mapped.ToLowerInvariant();
            // Separators at the same positions as in the original.
            var sb = new StringBuilder(m.Value.Length);
            var d = 0;
            foreach (var c in m.Value) sb.Append(char.IsAsciiHexDigit(c) ? mapped[d++] : c);
            return sb.ToString();
        });
        return IpTextPattern.Replace(text, m =>
        {
            if (!TryParseIp(m.Value, out var ip) || IsKept(ip)) return m.Value;
            // Version numbers such as "16.10.0.9" look like addresses: replace only known and private addresses.
            return _ips.Contains(ip) || In(ip, Private) ? Text(MapIp(ip)) : m.Value;
        });
    }

    private Regex? TextPattern()
    {
        if (_textPattern is not null || _texts.Count == 0) return _textPattern;
        var alternatives = _texts.Keys.OrderByDescending(k => k.Length).Select(Regex.Escape);
        _textPattern = new Regex($@"(?<![\p{{L}}\p{{N}}_-])(?:{string.Join("|", alternatives)})(?![\p{{L}}\p{{N}}_-])",
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        return _textPattern;
    }

    // ---------- Mappings ----------

    /// <summary>Name per name part (case-insensitive), so that "sw1" and "sw1.example.com" match each other.</summary>
    internal string MapName(string name) =>
        string.Join(".", name.Split('.').Select(l => l.Length == 0 ? l : "zzzqa-" + Hex("name", l.ToLowerInvariant(), 5)));

    // Case-insensitive as with recognition in texts; 5 bytes, so that two texts practically never coincide.
    private string Token(string text) => text.Length == 0 ? text : "zzzqa-text-" + Hex("text", text.ToLowerInvariant(), 5);

    /// <summary>Same length and character types (digit, upper case, lower case letter), so that profiles still recognize the
    /// format.</summary>
    internal string Shape(string serial)
    {
        var stream = Hmac("serial", serial);
        var sb = new StringBuilder(serial.Length);
        for (var i = 0; i < serial.Length; i++)
        {
            var c = serial[i];
            var b = stream[i % stream.Length] + i / stream.Length;
            sb.Append(char.IsAsciiDigit(c) ? (char)('0' + b % 10)
                : char.IsAsciiLetterUpper(c) ? (char)('A' + b % 26)
                : char.IsAsciiLetterLower(c) ? (char)('a' + b % 26)
                : c);
        }
        return sb.ToString();
    }

    /// <summary>
    /// Prefix-preserving over the first 24 bits: bit i is flipped depending only on the bits before it (uniquely reversible),
    /// never as long as the address can still lead into a special range. This way every address stays in its range and none
    /// gets into one; the last octet is kept so that network and host part of small networks are preserved.
    /// </summary>
    internal uint MapIp(uint ip)
    {
        if (IsKept(ip)) return ip;
        var result = ip;
        for (var i = 0; i < 24; i++)
        {
            var prefix = i == 0 ? 0u : ip >> (32 - i);
            if (Special.Any(s => s.Len > i && (i == 0 || s.Net >> (32 - i) == prefix))) continue;
            if (Bit("ip", i, prefix)) result ^= 1u << (31 - i);
        }
        return result;
    }

    /// <summary>
    /// IPv6: the first 16 bits are kept (address type, e.g. fe80 or 2001), the rest is replaced per address. Not
    /// prefix-preserving (the network map only calculates with IPv4); also hides the MAC in EUI-64 addresses.
    /// </summary>
    internal byte[] MapIp6(byte[] address)
    {
        if (address.All(b => b == 0)) return address;
        var hash = Hmac("ip6", address);
        return [address[0], address[1], .. hash.AsSpan(0, 14)];
    }

    internal ulong MapMac(ulong mac)
    {
        if (mac is 0 or 0xFFFF_FFFF_FFFF) return mac;
        var oui = mac >> 24;
        var result = mac;
        for (var i = 0; i < 24; i++)
        {
            var prefix = (oui << i) | (i == 0 ? 0 : (mac & 0xFF_FFFF) >> (24 - i));
            if (Bit("mac", i, prefix)) result ^= 1ul << (23 - i);
        }
        return result;
    }

    private bool Bit(string domain, int i, ulong prefix)
    {
        lock (_bits)
        {
            if (_bits.TryGetValue((domain, i, prefix), out var bit)) return bit;
            Span<byte> input = stackalloc byte[12];
            BinaryPrimitives.WriteInt32BigEndian(input, i);
            BinaryPrimitives.WriteUInt64BigEndian(input[4..], prefix);
            bit = (Hmac(domain, input)[0] & 1) == 1;
            _bits[(domain, i, prefix)] = bit;
            return bit;
        }
    }

    private byte[] Hmac(string domain, ReadOnlySpan<byte> data)
    {
        var d = Encoding.UTF8.GetBytes(domain + "\0");
        var input = new byte[d.Length + data.Length];
        d.CopyTo(input, 0);
        data.CopyTo(input.AsSpan(d.Length));
        return HMACSHA256.HashData(_key, input);
    }

    private byte[] Hmac(string domain, string text) => Hmac(domain, Encoding.UTF8.GetBytes(text));

    private string Hex(string domain, string text, int bytes) => Convert.ToHexStringLower(Hmac(domain, text).AsSpan(0, bytes));

    private byte[] MacBytes(byte[] bytes, int offset)
    {
        var mapped = MapMac(Mac(bytes, offset));
        var result = (byte[])bytes.Clone();
        for (var k = 0; k < 6; k++) result[offset + k] = (byte)(mapped >> (8 * (5 - k)));
        return result;
    }

    // ---------- Helpers ----------

    private static ulong Mac(byte[] b, int offset)
    {
        ulong v = 0;
        for (var k = 0; k < 6; k++) v = (v << 8) | b[offset + k];
        return v;
    }

    private static byte[] IpBytes(uint ip)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, ip);
        return b;
    }

    private static uint Ip(byte a, byte b, byte c, byte d) => ((uint)a << 24) | ((uint)b << 16) | ((uint)c << 8) | d;

    private static string Text(uint ip) => new IPAddress(IpBytes(ip)).ToString();

    private static bool TryParseIp(string text, out uint ip)
    {
        ip = 0;
        var parts = text.Split('.');
        if (parts.Length != 4) return false;
        foreach (var p in parts)
        {
            if (p.Length is 0 or > 3 || !p.All(char.IsAsciiDigit) || !byte.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var b)) return false;
            ip = (ip << 8) | b;
        }
        return true;
    }

    /// <summary>Unchanged: special ranges and netmasks (contiguous ones), e.g. in ipAdEntNetMask.</summary>
    private static bool IsKept(uint ip) => In(ip, Kept) || (~ip & (~ip + 1)) == 0;

    private static bool In(uint ip, (uint Net, int Len)[] ranges) => ranges.Any(r => ip >> (32 - r.Len) == r.Net >> (32 - r.Len));

    private static bool In(string oid, IEnumerable<string> columns) => columns.Any(c => IsUnder(oid, c));

    private static bool IsUnder(string oid, string root) => SafeSnmp.IsUnder(oid, root);

    private static uint[]? Arcs(string oid)
    {
        var parts = oid.Split('.');
        var arcs = new uint[parts.Length];
        for (var i = 0; i < parts.Length; i++)
            if (!uint.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out arcs[i])) return null;
        return arcs;
    }

    private static byte[] Bytes(SnmpValue v) => v.Raw ?? Encoding.UTF8.GetBytes(v.Value);

    private static string Decode(byte[] bytes) => Encoding.UTF8.GetString(bytes).TrimEnd('\0');

    /// <summary>Readable text: valid UTF-8 without control characters except line break and tab (a trailing null is
    /// common).</summary>
    internal static bool IsText(byte[] bytes) => TextEncoding(bytes) == Encoding.UTF8 || bytes.Length == 0;

    /// <summary>
    /// Encoding of a readable text: UTF-8, otherwise Latin-1 (older devices write umlauts that way); null for byte sequences
    /// that yield no text without control characters in either.
    /// </summary>
    internal static Encoding? TextEncoding(byte[] bytes)
    {
        var trimmed = bytes.AsSpan().TrimEnd((byte)0);
        if (trimmed.Length == 0) return null;
        static bool Readable(string text) => text.All(c => !char.IsControl(c) || c is '\r' or '\n' or '\t');
        try
        {
            return Readable(new UTF8Encoding(false, true).GetString(trimmed)) ? Encoding.UTF8 : null;
        }
        catch (DecoderFallbackException)
        {
            // Latin-1: 0x80–0x9F are control characters and thus drop out; what remains is text with umlauts.
            return Readable(Encoding.Latin1.GetString(trimmed)) ? Encoding.Latin1 : null;
        }
    }
}
