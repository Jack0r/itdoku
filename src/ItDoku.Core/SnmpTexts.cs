namespace ItDoku.Core;

/// <summary>Texts by which transport, collector and report recognize the same situation.</summary>
public static class SnmpTexts
{
    /// <summary>
    /// Marker "the device did not answer" in error messages: the report summarizes such targets in one paragraph instead of
    /// listing each as an error (many discovered systems simply have no SNMP).
    /// </summary>
    public static string NoAnswer => Tr("no SNMP response");
}
