namespace ItDoku.Core.Model;

/// <summary>
/// Projektangaben ohne Geheimnisse; wird im Laufordner als project.json abgelegt.
/// </summary>
public sealed class ProjectDefinition
{
    // Standardwerte an einer Stelle; RunOptions verweist hierauf.
    public const int DefaultParallelism = 8;
    public const int DefaultCollectorTimeoutMinutes = 10;

    public string Customer { get; set; } = "";
    public List<string> Ranges { get; set; } = [];
    public List<string> Exclusions { get; set; } = [];
    /// <summary>Öffentliche Adressbereiche zulassen (nur wenn der Kunde intern solche nutzt).</summary>
    public bool AllowPublicRanges { get; set; }
    public string OutputDirectory { get; set; } = "";

    /// <summary>Wie viele Ziele gleichzeitig abgefragt werden.</summary>
    public int Parallelism { get; set; } = DefaultParallelism;
    /// <summary>Zeitlimit je Einzelverbindung in Sekunden.</summary>
    public int ConnectionTimeoutSeconds { get; set; } = 30;
    /// <summary>Zeitlimit je Collector und Ziel in Minuten.</summary>
    public int CollectorTimeoutMinutes { get; set; } = DefaultCollectorTimeoutMinutes;
}
