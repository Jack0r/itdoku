namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Hersteller aus der Enterprise-Nummer in sysObjectID (1.3.6.1.4.1.&lt;Nummer&gt;…), Nummern nach IANA. Nur verbreitete
/// Hersteller; unbekannte Nummern erscheinen als „Enterprise &lt;Nummer&gt;“.
/// </summary>
internal static class SnmpVendors
{
    private const string EnterprisePrefix = "1.3.6.1.4.1.";

    private static readonly Dictionary<int, string> Names = new()
    {
        [2] = "IBM",
        [9] = "Cisco",
        [11] = "HP",
        [43] = "3Com",
        [171] = "D-Link",
        [207] = "Allied Telesis",
        [248] = "Hirschmann",
        [311] = "Microsoft",
        [318] = "APC",
        [534] = "Eaton",
        [674] = "Dell",
        [890] = "Zyxel",
        [1916] = "Extreme Networks",
        [1991] = "Brocade (Foundry)",
        [2011] = "Huawei",
        [2620] = "Check Point",
        [2636] = "Juniper",
        [3375] = "F5",
        [4329] = "Siemens",
        [4526] = "Netgear",
        [5624] = "Enterasys",
        [6027] = "Dell (Force10)",
        [6486] = "Alcatel-Lucent",
        [6574] = "Synology",
        [6876] = "VMware",
        [8072] = "Net-SNMP",
        [8691] = "Moxa",
        [8741] = "SonicWall",
        [11863] = "TP-Link",
        [12356] = "Fortinet",
        [14823] = "Aruba",
        [14988] = "MikroTik",
        [24681] = "QNAP",
        [25053] = "Ruckus",
        [25461] = "Palo Alto Networks",
        [25506] = "H3C",
        [29671] = "Cisco Meraki",
        [30065] = "Arista",
        [41112] = "Ubiquiti",
    };

    /// <summary>Hersteller zu einer sysObjectID; null, wenn die OID nicht unter „enterprises“ liegt.</summary>
    internal static string? FromObjectId(string? objectId) =>
        Enterprise(objectId) is { } number ? Names.TryGetValue(number, out var name) ? name : $"Enterprise {number}" : null;

    /// <summary>Enterprise-Nummer aus einer sysObjectID; null, wenn die OID nicht unter „enterprises“ liegt.</summary>
    internal static int? Enterprise(string? objectId)
    {
        if (objectId is null || !objectId.StartsWith(EnterprisePrefix, StringComparison.Ordinal)) return null;
        var rest = objectId[EnterprisePrefix.Length..];
        var end = rest.IndexOf('.');
        return int.TryParse(end < 0 ? rest : rest[..end], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture,
            out var number) ? number : null;
    }
}
