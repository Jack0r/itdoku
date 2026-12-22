using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Device profile of a vendor: which vendor-specific objects are read in addition to the standard MIBs (model, serial number,
/// firmware, sensors, HA, licenses). A new vendor is a JSON file under Snmp/Profiles, embedded in the program. Every OID must
/// also be in the allow list of SafeSnmp; a test checks both in both directions. Unknown fields in a file are an error
/// (otherwise a misspelled OID would be lost silently).
/// </summary>
internal sealed record DeviceProfile
{
    /// <summary>Vendor name in the document.</summary>
    public required string Vendor { get; init; }
    /// <summary>Product family if a vendor has several profiles (e.g. "EdgeOS").</summary>
    public string? Family { get; init; }
    /// <summary>MIB file the objects come from.</summary>
    public required string Mib { get; init; }
    /// <summary>Where the MIB was read (evidence for review and maintenance).</summary>
    public required string Source { get; init; }
    /// <summary>network or storage.</summary>
    public required string Class { get; init; }
    public required ProfileMatch Match { get; init; }
    public IReadOnlyList<ProfileValue> Values { get; init; } = [];
    public IReadOnlyList<ProfileTable> Tables { get; init; } = [];
    /// <summary>Dangerous subtrees of this vendor (side effects when read, secrets); must be in SafeSnmp.DeniedRoots.</summary>
    public IReadOnlyList<ProfileDenied> Denied { get; init; } = [];

    public string Name => Family is null ? Vendor : $"{Vendor} {Family}";
}

/// <summary>
/// Matching: prefixes of the sysObjectID; optionally also a probe (a scalar of the vendor). If a matching profile has a probe,
/// it is always queried (shared prefixes such as FASTPATH 4413); with <see cref="ProbeGeneric"/> also on devices with a generic
/// identifier (Net-SNMP 8072: Synology, QNAP, UniFi).
/// </summary>
internal sealed record ProfileMatch
{
    public IReadOnlyList<string> ObjectIds { get; init; } = [];
    public string? Probe { get; init; }
    /// <summary>Try the probe also on devices with a generic identifier (Net-SNMP).</summary>
    public bool ProbeGeneric { get; init; }
}

/// <summary>A scalar (OID with .0).</summary>
internal sealed record ProfileValue
{
    /// <summary>model, serial or firmware: fills the key data of the device; otherwise null.</summary>
    public string? Key { get; init; }
    public required string Label { get; init; }
    public required string Oid { get; init; }
    /// <summary>Name of the object in the MIB (evidence; checked against a deny list of words).</summary>
    public required string Object { get; init; }
    public string? Unit { get; init; }
    /// <summary>Factor for the raw value (e.g. 0.1 for tenths).</summary>
    public decimal? Scale { get; init; }
    /// <summary>Enumeration: raw value → text.</summary>
    public IReadOnlyDictionary<string, string>? States { get; init; }
    /// <summary>Raw values that indicate a problem (hint in the document); text values case-insensitive.</summary>
    public IReadOnlyList<string> Problems { get; init; } = [];
    /// <summary>bytes or kilobytes: as a size with binary prefix (KB, MB, GB …) instead of a number.</summary>
    public string? Format { get; init; }
}

/// <summary>
/// A table; only the named columns are read. <see cref="Read"/> says how: preferably via GET with known indexes, because a walk
/// always fetches one object beyond the column from the device at the end (and some objects trigger something just by being
/// read, e.g. MikroTik mtxrScriptRun).
/// </summary>
internal sealed record ProfileTable
{
    public required string Title { get; init; }
    /// <summary>Entry OID (table + .1).</summary>
    public required string Entry { get; init; }
    public required string Object { get; init; }
    /// <summary>
    /// entity: the index is entPhysicalIndex (from the device's ENTITY-MIB); sequence: 0, 1, 2 … (or from <see cref="Starts"/>)
    /// via GET until a whole block is missing; walk: walk in single steps, only with <see cref="Anchor"/>.
    /// </summary>
    public required string Read { get; init; }
    /// <summary>
    /// For sequence only: start indexes if the vendor counts with gaps (e.g. Cisco per stack member 1001, 2001 …); from each
    /// start it reads up to the first empty block. Without a value, from 0.
    /// </summary>
    public IReadOnlyList<int>? Starts { get; init; }
    /// <summary>For entity only: entPhysicalClass of the rows (e.g. 3 chassis, 8 sensor); without a value all that were
    /// read.</summary>
    public IReadOnlyList<int>? EntityClasses { get; init; }
    /// <summary>
    /// For walk only: a scalar of this profile that lies after the table. The walk only runs if the anchor has answered in this
    /// run; the overshoot then lands there at the latest and never in a blocked subtree in between.
    /// </summary>
    public string? Anchor { get; init; }
    public required IReadOnlyList<ProfileColumn> Columns { get; init; }
}

internal sealed record ProfileDenied
{
    public required string Oid { get; init; }
    public required string Object { get; init; }
    public required string Reason { get; init; }
}

internal sealed record ProfileColumn
{
    public required int Column { get; init; }
    public required string Label { get; init; }
    public required string Object { get; init; }
    public string? Unit { get; init; }
    public decimal? Scale { get; init; }
    public IReadOnlyDictionary<string, string>? States { get; init; }
    public IReadOnlyList<string> Problems { get; init; } = [];
    /// <summary>As for <see cref="ProfileValue.Format"/>.</summary>
    public string? Format { get; init; }
    /// <summary>This column names the row in hints (otherwise the first text column).</summary>
    public bool Name { get; init; }

    public string Oid(ProfileTable table) => $"{table.Entry}.{Column.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
}

internal static class DeviceProfiles
{
    internal const string NetSnmpPrefix = "1.3.6.1.4.1.8072.";
    /// <summary>At most this many probes per device (one request each; a silent probe ends probing anyway).</summary>
    internal const int MaxProbes = 6;
    internal const int MaxRows = 200;
    internal static readonly string[] ReadModes = ["entity", "sequence", "walk"];
    internal static readonly string[] Formats = ["bytes", "kilobytes"];

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };

    private static readonly Lazy<IReadOnlyList<DeviceProfile>> Loaded = new(Load);

    public static IReadOnlyList<DeviceProfile> All => Loaded.Value;

    /// <summary>Reads the embedded profiles; a faulty profile is a program error (a test checks all of them).</summary>
    internal static IReadOnlyList<DeviceProfile> Load()
    {
        var assembly = typeof(DeviceProfiles).Assembly;
        return assembly.GetManifestResourceNames()
            .Where(n => n.Contains(".Snmp.Profiles.", StringComparison.Ordinal) && n.EndsWith(".json", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal)
            .Select(n => Parse(assembly, n))
            .ToList();
    }

    private static DeviceProfile Parse(Assembly assembly, string resource)
    {
        using var stream = assembly.GetManifestResourceStream(resource)!;
        using var reader = new StreamReader(stream);
        return Parse(reader.ReadToEnd(), resource);
    }

    /// <summary>A profile from JSON, strict: unknown fields, missing required fields and unknown read modes are
    /// errors.</summary>
    internal static DeviceProfile Parse(string json, string name)
    {
        try
        {
            var profile = JsonSerializer.Deserialize<DeviceProfile>(json, Options) ?? throw new JsonException(Tr("empty"));
            foreach (var v in profile.Values)
            {
                if (v.Format is { } f && (!Formats.Contains(f) || v.States is not null || v.Scale is not null || v.Unit is not null))
                    throw new JsonException(Tr($"Value {v.Object}: format {f} unknown or combined with states/scale/unit"));
                if (v.States is not null && v.Problems.Any(p => !v.States.ContainsKey(p)))
                    throw new JsonException(Tr($"Value {v.Object}: problem value without state"));
            }
            if (profile.Values.GroupBy(v => v.Oid).FirstOrDefault(g => g.Count() > 1) is { } dupValue)
                throw new JsonException(Tr($"Value {dupValue.Key} duplicated"));
            foreach (var t in profile.Tables)
            {
                if (!ReadModes.Contains(t.Read)) throw new JsonException(Tr($"Table {t.Object}: read mode {t.Read} unknown"));
                if ((t.Read == "walk") != (t.Anchor is not null)) throw new JsonException(Tr($"Table {t.Object}: anchor exactly with walk"));
                if (t.Anchor is { } a && profile.Values.All(v => v.Oid != a)) throw new JsonException(Tr($"Table {t.Object}: anchor {a} is missing under values"));
                if (t.Starts is not null && (t.Read != "sequence" || t.Starts.Count == 0 || t.Starts.Any(i => i < 0) || t.Starts.Distinct().Count() != t.Starts.Count))
                    throw new JsonException(Tr($"Table {t.Object}: starts only with sequence, not empty, not negative, without "
                                               + $"duplicates"));
                if (t.EntityClasses is not null && (t.Read != "entity" || t.EntityClasses.Count == 0))
                    throw new JsonException(Tr($"Table {t.Object}: entityClasses only with entity, not empty"));
                if (t.Columns.Count == 0 || t.Columns.GroupBy(c => c.Column).Any(g => g.Count() > 1))
                    throw new JsonException(Tr($"Table {t.Object}: columns missing or duplicated"));
                foreach (var c in t.Columns)
                {
                    if (c.Format is { } f && (!Formats.Contains(f) || c.States is not null || c.Scale is not null || c.Unit is not null))
                        throw new JsonException(Tr($"Column {c.Object}: format {f} unknown or combined with states/scale/unit"));
                    if (c.States is not null && c.Problems.Any(p => !c.States.ContainsKey(p)))
                        throw new JsonException(Tr($"Column {c.Object}: problem value without state"));
                }
                if (t.Columns.Count(c => c.Name) > 1) throw new JsonException(Tr($"Table {t.Object}: more than one name column"));
            }
            return profile;
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException(Tr($"Device profile {name} is invalid: {ex.Message}"), ex);
        }
    }

    /// <summary>Profiles whose sysObjectID prefix matches (longest prefix first).</summary>
    internal static IReadOnlyList<DeviceProfile> ByObjectId(string? objectId) =>
        objectId is null ? [] : All
            .Select(p => (Profile: p, Length: p.Match.ObjectIds.Where(prefix => Matches(objectId, prefix)).Select(x => x.Length).DefaultIfEmpty(-1).Max()))
            .Where(x => x.Length >= 0)
            .OrderByDescending(x => x.Length)
            // With prefixes of equal length, those with a probe first: a profile without a probe takes any device and is the
            // fallback.
            .ThenBy(x => x.Profile.Match.Probe is null)
            .Select(x => x.Profile)
            .ToList();

    internal static bool IsGeneric(string? objectId) =>
        objectId is null || objectId.StartsWith(NetSnmpPrefix, StringComparison.Ordinal) || objectId == "1.3.6.1.4.1";

    private static bool Matches(string objectId, string prefix) =>
        objectId == prefix || objectId.StartsWith(prefix + ".", StringComparison.Ordinal);

    /// <summary>All OIDs that profiles read (scalars and table columns).</summary>
    internal static IEnumerable<string> Oids(DeviceProfile p) =>
        p.Values.Select(v => v.Oid)
            .Concat(p.Tables.SelectMany(t => t.Columns.Select(c => c.Oid(t))))
            .Concat(p.Match.Probe is { } probe ? [probe] : []);
}
