using System.Globalization;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ItDoku.Transports.Ldap;

namespace ItDoku.Collectors.ActiveDirectory;

/// <summary>Umrechnungen für AD-Werte (reine Funktionen, ohne Verbindung testbar).</summary>
internal static class AdValues
{
    // FILETIME 0 und Int64.MaxValue bedeuten in AD „nie“ (z. B. lastLogonTimestamp, accountExpires).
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
    /// Zeitspannen wie maxPwdAge stehen als negative 100-ns-Ticks. Ergebnis in Minuten (Projektregel).
    /// Int64.MinValue ist kein Messwert, sondern „unbegrenzt“ (siehe <see cref="IsUnlimited"/>) und ergibt hier null.
    /// </summary>
    public static long? IntervalMinutes(long? ticks)
    {
        if (ticks is null or long.MinValue) return null;
        return Math.Abs(ticks.Value) / TimeSpan.TicksPerMinute;
    }

    /// <summary>
    /// Int64.MinValue: bei maxPwdAge „Kennwort läuft nie ab“, bei lockoutDuration „gesperrt bis ein Admin entsperrt“.
    /// Muss sich in den Rohdaten von „nicht gelesen“ unterscheiden.
    /// </summary>
    public static bool IsUnlimited(long? ticks) => ticks == long.MinValue;

    /// <summary>Schreibt eine Zeitspanne als "&lt;key&gt;" (Minuten) und, falls unbegrenzt, "&lt;key&gt;Unlimited" = true.</summary>
    public static void SetInterval(JsonObject target, string key, long? ticks)
    {
        target[key] = IntervalMinutes(ticks);
        if (IsUnlimited(ticks)) target[key + "Unlimited"] = true;
    }

    /// <summary>GeneralizedTime wie "20240131120000.0Z" (whenCreated, whenChanged).</summary>
    public static DateTimeOffset? GeneralizedTime(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length < 14) return null;
        return DateTimeOffset.TryParseExact(value[..14], "yyyyMMddHHmmss", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t) ? t : null;
    }

    /// <summary>
    /// Teile eines DN als (Typ, Wert). Maskierte Zeichen ("\,") gehören zum Wert; Hex-Maskierungen ("\0A", "\C3\A4")
    /// sind UTF-8-Bytes. Nur der erste '=' eines Teils trennt Typ und Wert.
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
    /// Gelöschte Objekte tragen im Namen "\nDEL:&lt;GUID&gt;". Bei FSMO-Inhabern und Replikationspartnern heißt das:
    /// Der DC wurde entfernt, ohne Rollen bzw. Verbindungen zu bereinigen. Ein Befund, den die Doku zeigen muss.
    /// </summary>
    private static string Readable(string value)
    {
        var del = value.IndexOf("\nDEL:", StringComparison.Ordinal);
        return del < 0 ? value : value[..del] + " (gelöscht)";
    }

    /// <summary>"DC=corp,DC=example,DC=com" → "corp.example.com".</summary>
    public static string DnsName(string dn) =>
        string.Join('.', DnParts(dn).Where(p => p.Type.Equals("DC", StringComparison.OrdinalIgnoreCase)).Select(p => p.Value));

    /// <summary>Erster Wert eines DN ("CN=DC1,CN=Servers,…" → "DC1").</summary>
    public static string FirstValue(string dn) => DnParts(dn) is [var first, ..] ? first.Value : dn;

    /// <summary>
    /// Server aus einem NTDS-Settings-DN, wie ihn fSMORoleOwner und Replikationspartner nennen:
    /// "CN=NTDS Settings,CN=DC1,CN=Servers,CN=Standort,…" → ("DC1", "Standort").
    /// </summary>
    public static (string? Server, string? Site) ServerOfDsa(string? dsaDn)
    {
        if (string.IsNullOrEmpty(dsaDn)) return (null, null);
        var p = DnParts(dsaDn);
        if (p.Count == 0) return (null, null);
        var ntds = p[0].Value.StartsWith("NTDS Settings", StringComparison.OrdinalIgnoreCase);
        var server = ntds && p.Count > 1 ? p[1].Value : p[0].Value;
        // Ist schon das NTDS-Objekt gelöscht (Server-Teil aber nicht), gilt der DC trotzdem als entfernt.
        if (ntds && p[0].Value.Contains("\nDEL:", StringComparison.Ordinal) && !server.Contains("\nDEL:", StringComparison.Ordinal))
            server += "\nDEL:";
        var serversIndex = p.ToList().FindIndex(x => x.Value.Equals("Servers", StringComparison.OrdinalIgnoreCase));
        var site = serversIndex >= 0 && serversIndex + 1 < p.Count ? p[serversIndex + 1].Value : null;
        return (Readable(server), site);
    }

    /// <summary>Wert für einen LDAP-Suchfilter maskieren (RFC 4515).</summary>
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

    /// <summary>SID als Filterwert in Binärform (\01\05…), die jeder DC versteht.</summary>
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
    /// gPLink: "[LDAP://cn={GUID},cn=policies,…;0][…]". Status 1 = Verknüpfung deaktiviert, 2 = erzwungen.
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
    /// Ein Wert von msDS-NCReplInboundNeighbors (XML in Textform) als Replikationspartner.
    /// DTDs sind verboten: Die Antwort kommt vom Netz, Entitäten sollen weder Dateien lesen noch Speicher sprengen.
    /// </summary>
    public static JsonObject? ReplicationNeighbor(string xml)
    {
        XElement root;
        try
        {
            var settings = new System.Xml.XmlReaderSettings { DtdProcessing = System.Xml.DtdProcessing.Prohibit, XmlResolver = null };
            // Werte können mit \0 enden (C-Zeichenkette); das ist kein Fehler des Partners.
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
        // 1601-01-01 steht für „noch nie“.
        return t.Year <= 1601 ? null : JsonValue.Create(t);
    }

    private static JsonNode? Long(string? text) =>
        long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? JsonValue.Create(v) : null;

    public static JsonNode? Time(DateTimeOffset? t) => t is null ? null : JsonValue.Create(t.Value);

    /// <summary>userAccountControl-Bits, die die Doku auswertet.</summary>
    public const long UacDisabled = 0x2;
    public const long UacPasswordNotRequired = 0x20;
    public const long UacPasswordNeverExpires = 0x10000;

    public static bool Has(LdapEntry e, long flag) => ((e.Long("userAccountControl") ?? 0) & flag) != 0;
}
