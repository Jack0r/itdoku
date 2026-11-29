namespace ItDoku.Core.Model;

/// <summary>
/// Ab wann das Dokument bei einer USV einen Hinweis gibt; je Projekt einstellbar. Die Standardwerte sind die mit dem
/// Nutzer abgestimmten Richtwerte (Batterien halten 3 bis 5 Jahre, 80 % Last als übliche Reserve der Hersteller).
/// </summary>
public sealed class UpsThresholds
{
    public const int DefaultRuntimeMinutes = 10;
    public const int DefaultLoadPercent = 80;
    public const int DefaultBatteryAgeYears = 4;

    /// <summary>Hinweis, wenn die Restlaufzeit bei aktueller Last darunter liegt.</summary>
    public int RuntimeMinutes { get; set; } = DefaultRuntimeMinutes;
    /// <summary>Hinweis ab dieser Last (höchste Phase).</summary>
    public int LoadPercent { get; set; } = DefaultLoadPercent;
    /// <summary>Hinweis ab diesem Batteriealter (aus Tausch- oder Herstelldatum).</summary>
    public int BatteryAgeYears { get; set; } = DefaultBatteryAgeYears;

    /// <summary>Fehlermeldungen für unplausible Werte (leer = in Ordnung).</summary>
    public IEnumerable<string> Problems()
    {
        if (RuntimeMinutes is < 1 or > 240) yield return "USV-Restlaufzeit: 1 bis 240 Minuten.";
        if (LoadPercent is < 10 or > 100) yield return "USV-Last: 10 bis 100 %.";
        if (BatteryAgeYears is < 1 or > 15) yield return "USV-Batteriealter: 1 bis 15 Jahre.";
    }
}
