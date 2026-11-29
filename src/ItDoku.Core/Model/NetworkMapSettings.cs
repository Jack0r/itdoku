namespace ItDoku.Core.Model;

/// <summary>
/// Einstellungen der Netzwerkkarte je Projekt. Werden vom SNMP-Collector in die Rohdaten übernommen, damit das Dokument
/// auch bei „report --run“ mit den Werten des Laufs rechnet.
/// </summary>
public sealed class NetworkMapSettings
{
    public const int DefaultUplinkMacs = 5;

    /// <summary>
    /// Ab so vielen gelernten MAC-Adressen gilt ein Port ohne LLDP/CDP-Nachbarn als Uplink (meist ein nicht verwalteter
    /// Switch dahinter): Bekannte Systeme werden dann lieber einem anderen Port zugeordnet. Mit dem Gerät selbst und
    /// seinen bekannten VMs nicht mitgezählt.
    /// </summary>
    public int UplinkMacs { get; set; } = DefaultUplinkMacs;

    public IEnumerable<string> Problems()
    {
        if (UplinkMacs is < 2 or > 1000) yield return "Netzwerkkarte: Uplink ab 2 bis 1000 MAC-Adressen.";
    }
}
