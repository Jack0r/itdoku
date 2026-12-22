using System.Globalization;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ItDoku.Transports.Ldap;

namespace ItDoku.Collectors.ActiveDirectory;

/// <summary>Conversions for AD values (pure functions, testable without a connection).</summary>
internal static class AdValues
{
    // FILETIME 0 and Int64.MaxValue mean "never" in AD (e.g. lastLogonTimestamp, accountExpires).
    public static DateTimeOffset? FileTime(long? value)
    {
        if (value is null or <= 0 or long.MaxValue) return null;
        try
        {
            return DateTimeOffset.FromFileTime(value.Value).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>
    /// Time spans such as maxPwdAge are stored as negative 100 ns ticks. Result in minutes (project rule).
    /// Int64.MinValue is not a measured value but "unlimited" (see <see cref="IsUnlimited"/>) and yields null here.
    /// </summary>
    public static long? IntervalMinutes(long? ticks)
    {
        if (ticks is null or long.MinValue) return null;
        return Math.Abs(ticks.Value) / TimeSpan.TicksPerMinute;
    }

    /// <summary>
    /// Int64.MinValue: for maxPwdAge "password never expires", for lockoutDuration "locked until an admin unlocks".
    /// Must be distinguishable from "not read" in the raw data.
    /// </summary>
    public static bool IsUnlimited(long? ticks) => ticks == long.MinValue;

    /// <summary>Writes a time span as "&lt;key&gt;" (minutes) and, if unlimited, "&lt;key&gt;Unlimited" = true.</summary>
    public static void SetInterval(JsonObject target, string key, long? ticks)
    {
        target[key] = IntervalMinutes(ticks);
        if (IsUnlimited(ticks)) target[key + "Unlimited"] = true;
    }

    /// <summary>GeneralizedTime like "20240131120000.0Z" (whenCreated, whenChanged).</summary>
    public static DateTimeOffset? GeneralizedTime(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length < 14) return null;
        return DateTimeOffset.TryParseExact(value[..14], "yyyyMMddHHmmss", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;
    }

    /// <summary>
    /// Parts of a DN as (type, value). Escaped characters ("\,") belong to the value; hex escapes ("\0A", "\C3\A4") are UTF-8
    /// bytes. Only the first '=' of a part separates type and value.
    /// </summary>
    public static IReadOnlyList<(string Type, string Value)> DnParts(string dn)
    {
        var parts = new List<(string, string)>();
        var current = new StringBuilder();
        var bytes = new List<byte>();
        for (var i = 0; i < dn.Length; i++)
        {
            if (dn[i] == '\\' && i + 2 < dn.Length && Uri.IsHexDigit(dn[i + 1]) && Uri.IsHexDigit(dn[i + 2]))
            {
                bytes.Add(Convert.ToByte(dn.Substring(i + 1, 2), 16));
                i += 2;
                continue;
            }
            FlushBytes();
            if (dn[i] == '\\' && i + 1 < dn.Length)
            {
                current.Append(dn[i + 1]);
                i++;
            }
            else if (dn[i] == ',')
            {
                Add();
            }
            else
            {
                current.Append(dn[i]);
            }
        }
        FlushBytes();
        Add();
        return parts;

        void FlushBytes()
        {
            if (bytes.Count == 0) return;
            current.Append(Encoding.UTF8.GetString(bytes.ToArray()));
            bytes.Clear();
        }

        void Add()
        {
            var text = current.ToString().Trim();
            current.Clear();
            var eq = text.IndexOf('=');
            if (eq > 0) parts.Add((text[..eq].Trim(), text[(eq + 1)..].Trim()));
        }
    }

    /// <summary>
    /// Deleted objects carry "\nDEL:&lt;GUID&gt;" in their name. For FSMO role holders and replication partners this means:
    /// the DC was removed without cleaning up roles or connections. A finding the documentation must show.
    /// </summary>
    private static string Readable(string value)
    {
        var del = value.IndexOf("\nDEL:", StringComparison.Ordinal);
        return del < 0 ? value : Tr($"{value[..del]} (deleted)");
    }

    /// <summary>"DC=corp,DC=example,DC=com" → "corp.example.com".</summary>
    public static string DnsName(string dn) =>
        string.Join('.', DnParts(dn).Where(p => p.Type.Equals("DC", StringComparison.OrdinalIgnoreCase)).Select(p => p.Value));

    /// <summary>First value of a DN ("CN=DC1,CN=Servers,…" → "DC1").</summary>
    public static string FirstValue(string dn) => DnParts(dn) is [var first, ..] ? first.Value : dn;

    /// <summary>
    /// Server from an NTDS Settings DN as named by fSMORoleOwner and replication partners:
    /// "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Site,…" → ("DC1", "Site").
    /// </summary>
    public static (string? Server, string? Site) ServerOfDsa(string? dsaDn)
    {
        if (string.IsNullOrEmpty(dsaDn)) return (null, null);
        var p = DnParts(dsaDn);
        if (p.Count == 0) return (null, null);
        var ntds = p[0].Value.StartsWith("NTDS Settings", StringComparison.OrdinalIgnoreCase);
        var server = ntds && p.Count > 1 ? p[1].Value : p[0].Value;
        // If only the NTDS object is deleted (but not the server part), the DC still counts as removed.
        if (ntds && p[0].Value.Contains("\nDEL:", StringComparison.Ordinal) && !server.Contains("\nDEL:", StringComparison.Ordinal))
            server += "\nDEL:";
        var serversIndex = p.ToList().FindIndex(x => x.Value.Equals("Servers", StringComparison.OrdinalIgnoreCase));
        var site = serversIndex >= 0 && serversIndex + 1 < p.Count ? p[serversIndex + 1].Value : null;
        return (Readable(server), site);
    }

    /// <summary>Escape a value for an LDAP search filter (RFC 4515).</summary>
    public static string Escape(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var c in value)
            sb.Append(c switch
            {
                '\\' => @"\5c",
                '*' => @"\2a",
                '(' => @"\28",
                ')' => @"\29",
                '\0' => @"\00",
                _ => c.ToString(),
            });
        return sb.ToString();
    }

    /// <summary>SID as a filter value in binary form (\01\05…), which every DC understands.</summary>
    public static string SidFilterValue(SecurityIdentifier sid)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return string.Concat(bytes.Select(b => "\\" + b.ToString("x2", CultureInfo.InvariantCulture)));
    }

    public static string? Sid(byte[]? bytes)
    {
        if (bytes is null || bytes.Length < 8) return null;
        try
        {
            return new SecurityIdentifier(bytes, 0).Value;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// gPLink: "[LDAP://cn={GUID},cn=policies,…;0][…]". Status 1 = link disabled, 2 = enforced.
    /// </summary>
    public static IReadOnlyList<(string Guid, bool Disabled, bool Enforced)> GpoLinks(string? gPLink)
    {
        var result = new List<(string, bool, bool)>();
        if (string.IsNullOrEmpty(gPLink)) return result;
        foreach (var raw in gPLink.Split('[', StringSplitOptions.RemoveEmptyEntries))
        {
            var link = raw.TrimEnd(']');
            var semi = link.LastIndexOf(';');
            if (semi < 0) continue;
            var open = link.IndexOf('{');
            var close = link.IndexOf('}');
            if (open < 0 || close < open) continue;
            int.TryParse(link[(semi + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var status);
            result.Add((link[open..(close + 1)].ToUpperInvariant(), (status & 1) != 0, (status & 2) != 0));
        }
        return result;
    }

    /// <summary>
    /// A value of msDS-NCReplInboundNeighbors (XML as text) as a replication partner.
    /// DTDs are forbidden: the response comes from the network, entities must neither read files nor blow up memory.
    /// </summary>
    public static JsonObject? ReplicationNeighbor(string xml)
    {
        XElement root;
        try
        {
            var settings = new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null };
            // Values can end with \0 (C string); that is not an error of the partner.
            using var reader = System.Xml.XmlReader.Create(new StringReader(xml.TrimEnd('\0')), settings);
            root = XDocument.Load(reader).Root!;
        }
        catch (System.Xml.XmlException)
        {
            return null;
        }
        string? Text(string name) => root.Element(name)?.Value;
        var (server, site) = ServerOfDsa(Text("pszSourceDsaDN"));
        return new JsonObject
        {
            ["namingContext"] = Text("pszNamingContext"),
            ["sourceServer"] = server,
            ["sourceSite"] = site,
            ["sourceAddress"] = Text("pszSourceDsaAddress"),
            ["lastSuccess"] = IsoTime(Text("ftimeLastSyncSuccess")),
            ["lastAttempt"] = IsoTime(Text("ftimeLastSyncAttempt")),
            ["lastResult"] = Long(Text("dwLastSyncResult")),
            ["consecutiveFailures"] = Long(Text("cNumConsecutiveSyncFailures")),
        };
    }

    private static JsonNode? IsoTime(string? text)
    {
        if (!DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t))
            return null;
        // 1601-01-01 stands for "never yet".
        return t.Year <= 1601 ? null : JsonValue.Create(t);
    }

    private static JsonNode? Long(string? text) =>
        long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? JsonValue.Create(v) : null;

    public static JsonNode? Time(DateTimeOffset? t) => t is null ? null : JsonValue.Create(t.Value);

    /// <summary>userAccountControl bits that the documentation evaluates.</summary>
    public const long UacDisabled = 0x2;
    public const long UacPasswordNotRequired = 0x20;
    public const long UacPasswordNeverExpires = 0x10000;

    public static bool Has(LdapEntry e, long flag) => ((e.Long("userAccountControl") ?? 0) & flag) != 0;
}
