using System.Text.RegularExpressions;
using ItDoku.Collectors.NetCli;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.StorageCli;

/// <summary>How the commands reach the storage system.</summary>
public enum StorageAccess
{
    /// <summary>Interactive device shell (MSA/ME, ETERNUS): the CLI accepts commands only in a dialog.</summary>
    Shell,
    /// <summary>One exec channel per command (Nimble: restricted Linux shell).</summary>
    Exec,
}

/// <summary>
/// A storage system for the SSH CLI: fixed commands (literal, no patterns), so that the allow list contains exactly what is
/// sent. No commands that change settings, not even for the session: "set cli-parameters" (MSA) saves the setting with the
/// user; therefore ITDoku pages with spaces.
/// </summary>
/// <param name="Prompt">Prompt pattern of the device shell (only <see cref="StorageAccess.Shell"/>).</param>
public sealed record StoragePlatform(string Id, string Vendor, string Family, StorageAccess Access, string? Prompt, IReadOnlyList<NetRead> Reads)
{
    public string Name => $"{Vendor} {Family}";

    public IReadOnlyList<string> Commands => Reads.Select(r => r.Command).ToArray();

    public IReadOnlyList<string> AllowPatterns => Commands.Select(Regex.Escape).ToArray();

    public Regex? PromptRegex => Prompt is null ? null : new Regex(Prompt, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
}

/// <summary>The supported storage systems and detection from the list and SNMP (SSH banners are not unambiguous here).</summary>
public static partial class StoragePlatforms
{
    public const string HpeMsa = "hpe-msa";
    public const string DellMe = "dell-me";
    public const string Nimble = "hpe-nimble";
    public const string Eternus = "fujitsu-eternus";

    /// <summary>Attribute on the target for listed storage systems (from the project list).</summary>
    public const string ListedFingerprint = "storagecli.platform";

    /// <summary>Stored value "address|platform" from the SNMP run.</summary>
    public const string SnmpPublishedKey = "storagecli.snmp-platform";

    /// <summary>MSA and PowerVault ME have the same CLI (same manufacturer of the controllers).</summary>
    private static readonly IReadOnlyList<NetRead> MsaReads =
    [
        new("system", "show system"),
        new("versions", "show versions"),
        new("controllers", "show controllers"),
        new("enclosures", "show enclosures"),
        new("disks", "show disks"),
        new("pools", "show pools"),
        new("diskGroups", "show disk-groups"),
        new("volumes", "show volumes"),
        new("initiators", "show initiators"),
        new("maps", "show maps"),
        new("ports", "show ports"),
        new("events", "show events last 50"),
    ];

    /// <summary>MSA/ME: default prompt "#"; with "set prompt" a name can precede it.</summary>
    private const string MsaPrompt = @"^[\w.\-]{0,32}#$";

    public static IReadOnlyList<StoragePlatform> All { get; } =
    [
        new(HpeMsa, "HPE", "MSA", StorageAccess.Shell, MsaPrompt, MsaReads),
        new(DellMe, "Dell", "PowerVault ME", StorageAccess.Shell, MsaPrompt, MsaReads),
        new(Nimble, "HPE", "Nimble / Alletra 6000", StorageAccess.Exec, null,
        [
            new("group", "group --info"),
            new("arrays", "array --list"),
            new("controllers", "ctrlr --list"),
            new("disks", "disk --list"),
            new("pools", "pool --list"),
            new("volumes", "vol --list"),
            new("initiatorGroups", "initiatorgroup --list"),
            new("volumeCollections", "volcoll --list"),
            new("partners", "partner --list"),
        ]),
        new(Eternus, "Fujitsu", "ETERNUS DX/AF", StorageAccess.Shell, "^CLI>$",
        [
            new("status", "show status"),
            new("name", "show storage-system-name"),
            new("enclosure", "show enclosure-status"),
            new("disks", "show disks"),
            new("raidGroups", "show raid-groups"),
            new("pools", "show thin-pro-pools"),
            new("volumes", "show volumes"),
            new("hostAffinity", "show host-affinity"),
        ]),
    ];

    public static StoragePlatform? Find(string? id) =>
        id is null ? null : All.FirstOrDefault(p => string.Equals(p.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));

    public static IReadOnlyList<string> Ids => All.Select(p => p.Id).ToArray();

    /// <summary>
    /// Platform from sysObjectID and sysDescr. The texts decide (MSA/ME report different identifiers depending on firmware);
    /// Nimble additionally via its enterprise number. The names must stand alone: "Linux msa2040-mgmt" or "nimblestorage-bkp"
    /// as a host name are not a storage system; ETERNUS only DX/AF (not LT, CS).
    /// </summary>
    public static string? FromSnmp(string? objectId, string? description)
    {
        var oid = objectId?.TrimStart('.') ?? "";
        var descr = description ?? "";
        if (MsaText().IsMatch(descr)) return HpeMsa;
        if (MeText().IsMatch(descr)) return DellMe;
        if (oid.StartsWith("1.3.6.1.4.1.37447.", StringComparison.Ordinal) || NimbleText().IsMatch(descr)) return Nimble;
        if (EternusText().IsMatch(descr)) return Eternus;
        return null;
    }

    [GeneratedRegex(@"(?<![\w.\-])MSA\s?(?:\d{4}|Storage)(?![\w.\-])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex MsaText();

    [GeneratedRegex(@"(?<![\w.\-])(?:PowerVault\s+ME|ME[45]\d{3})(?![\w.\-])", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex MeText();

    [GeneratedRegex(@"(?<![\w.\-])(?:Nimble\s+Storage|Nimble\s*OS|Alletra\s*6\d{3})(?![\w.\-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex NimbleText();

    [GeneratedRegex(@"(?<![\w.\-])ETERNUS\s*(?:DX|AF)\d", RegexOptions.CultureInvariant, matchTimeoutMilliseconds: 1000)]
    private static partial Regex EternusText();

    /// <summary>Which platform a target has: listed before SNMP. Null means "no known storage system".</summary>
    public static (StoragePlatform Platform, string Source)? Detect(Target target, IReadOnlyDictionary<string, string> snmpPublished)
    {
        if (Find(target.Fingerprint(ListedFingerprint)) is { } listed) return (listed, NetPlatforms.SourceListed);
        var prefix = target.Address.Trim() + "|";
        foreach (var value in snmpPublished.Keys)
            if (value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && Find(value[prefix.Length..]) is { } snmp)
                return (snmp, "SNMP");
        return null;
    }
}
