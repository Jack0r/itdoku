namespace ItDoku.Core;

/// <summary>Texte, an denen Transport, Collector und Bericht dieselbe Lage erkennen.</summary>
public static class SnmpTexts
{
    /// <summary>
    /// Kennzeichen „das Gerät hat nicht geantwortet“ in Fehlermeldungen: Der Bericht fasst solche Ziele in einem Absatz
    /// zusammen, statt jedes als Fehler aufzuführen (viele gefundene Systeme haben schlicht kein SNMP).
    /// </summary>
    public const string NoAnswer = "keine SNMP-Antwort";
}
