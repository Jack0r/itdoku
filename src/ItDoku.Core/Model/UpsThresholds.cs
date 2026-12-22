namespace ItDoku.Core.Model;

/// <summary>
/// When the document adds a note for a UPS; configurable per project. The default values are the guide values agreed with the
/// owner (batteries last 3 to 5 years, 80% load as the manufacturers' usual reserve).
/// </summary>
public sealed class UpsThresholds
{
    public const int DefaultRuntimeMinutes = 10;
    public const int DefaultLoadPercent = 80;
    public const int DefaultBatteryAgeYears = 4;

    /// <summary>Note if the remaining runtime at the current load is below this.</summary>
    public int RuntimeMinutes { get; set; } = DefaultRuntimeMinutes;
    /// <summary>Note from this load on (highest phase).</summary>
    public int LoadPercent { get; set; } = DefaultLoadPercent;
    /// <summary>Note from this battery age on (from replacement or manufacture date).</summary>
    public int BatteryAgeYears { get; set; } = DefaultBatteryAgeYears;

    /// <summary>Error messages for implausible values (empty = fine).</summary>
    public IEnumerable<string> Problems()
    {
        if (RuntimeMinutes is < 1 or > 240) yield return Tr("UPS remaining runtime: 1 to 240 minutes.");
        if (LoadPercent is < 10 or > 100) yield return Tr("UPS load: 10 to 100%.");
        if (BatteryAgeYears is < 1 or > 15) yield return Tr("UPS battery age: 1 to 15 years.");
    }
}
