namespace ItDoku.Core.Model;

/// <summary>
/// Network map settings per project. The SNMP collector copies them into the raw data so that the document also uses the values
/// of the run with "report --run".
/// </summary>
public sealed class NetworkMapSettings
{
    public const int DefaultUplinkMacs = 5;

    /// <summary>
    /// From this many learned MAC addresses on, a port without LLDP/CDP neighbours counts as an uplink (usually an unmanaged
    /// switch behind it): known systems are then preferably assigned to another port. The device itself and its known VMs are
    /// not counted.
    /// </summary>
    public int UplinkMacs { get; set; } = DefaultUplinkMacs;

    public IEnumerable<string> Problems()
    {
        if (UplinkMacs is < 2 or > 1000) yield return Tr("Network map: uplink threshold 2 to 1000 MAC addresses.");
    }
}
