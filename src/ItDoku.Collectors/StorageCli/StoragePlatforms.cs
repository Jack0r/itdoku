using System.Text.RegularExpressions;
using ItDoku.Collectors.NetCli;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.StorageCli;

/// <summary>Wie die Befehle das Speichersystem erreichen.</summary>
public enum StorageAccess
{
    /// <summary>Interaktive Geräte-Shell (MSA/ME, ETERNUS): Die CLI nimmt Befehle nur im Dialog an.</summary>
    Shell,
    /// <summary>Je Befehl ein eigener Exec-Kanal (Nimble: eingeschränkte Linux-Shell).</summary>
    Exec,
}

/// <summary>
/// Ein Speichersystem für die SSH-CLI: feste Befehle (wörtlich, keine Muster), damit die Freigabeliste genau das enthält, was
/// gesendet wird. Keine Befehle, die Einstellungen ändern, auch nicht für die Sitzung: „set cli-parameters“ (MSA) speichert
/// die Einstellung beim Benutzer; deshalb blättert ITDoku mit Leerzeichen.
/// </summary>
/// <param name="Prompt">Prompt-Muster der Geräte-Shell (nur <see cref="StorageAccess.Shell"/>).</param>
public sealed record StoragePlatform(string Id, string Vendor, string Family, StorageAccess Access, string? Prompt, IReadOnlyList<NetRead> Reads)
{
    public string Name => $"{Vendor} {Family}";

    public IReadOnlyList<string> Commands => Reads.Select(r => r.Command).ToArray();

    public IReadOnlyList<string> AllowPatterns => Commands.Select(Regex.Escape).ToArray();

    public Regex? PromptRegex => Prompt is null ? null : new Regex(Prompt, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
}

/// <summary>Die unterstützten Speichersysteme und die Erkennung aus Liste und SNMP (SSH-Banner sind hier nicht eindeutig).</summary>
public static partial class StoragePlatforms
{
    public const string HpeMsa = "hpe-msa";
    public const string DellMe = "dell-me";
    public const string Nimble = "hpe-nimble";
    public const string Eternus = "fujitsu-eternus";

    /// <summary>Merkmal am Ziel für eingetragene Speichersysteme (aus der Projektliste).</summary>
    public const string ListedFingerprint = "storagecli.platform";

    /// <summary>Hinterlegter Wert „Adresse|Plattform“ aus dem SNMP-Lauf.</summary>
    public const string SnmpPublishedKey = "storagecli.snmp-platform";

    /// <summary>MSA und PowerVault ME haben dieselbe CLI (gleicher Hersteller der Controller).</summary>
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

    /// <summary>MSA/ME: Standard-Prompt „#“; mit „set prompt“ kann ein Name davor stehen.</summary>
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
    /// Plattform aus sysObjectID und sysDescr. Die Texte entscheiden (MSA/ME melden je nach Firmware verschiedene Kennungen);
    /// Nimble zusätzlich über seine Enterprise-Nummer. Die Namen müssen allein stehen: „Linux msa2040-mgmt“ oder
    /// „nimblestorage-bkp“ als Rechnername sind kein Speichersystem; ETERNUS nur DX/AF (nicht LT, CS).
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

    /// <summary>Welche Plattform ein Ziel hat: eingetragen vor SNMP. Null heißt „kein bekanntes Speichersystem“.</summary>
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
