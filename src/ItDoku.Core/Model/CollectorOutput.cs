using System.Text.Json.Nodes;

namespace ItDoku.Core.Model;

/// <summary>Covered: Ziel ohne eigene Anmeldung, weil ein anderer Auftrag es schon dokumentiert (z. B. ESXi über vCenter).</summary>
public enum CollectStatus { Ok, Partial, Failed, Skipped, Covered }

public enum CollectorCategory { Hardware, Windows, Directory, Virtualization, Backup, Linux, Network, Storage, Power }

/// <summary>
/// Ergebnis eines Collectors für ein Ziel. Wird unverändert als Rohdaten gespeichert,
/// damit Auswertung und Dokument ohne neuen Lauf beim Kunden verbessert werden können.
/// </summary>
public sealed class CollectorOutput
{
    /// <summary>Version des Datenformats je Collector; bei Formatänderungen erhöhen.</summary>
    public int Schema { get; init; } = 1;
    public required string Collector { get; init; }
    public required string Target { get; init; }
    public string? HostName { get; init; }
    public CollectorCategory Category { get; init; }
    public DateTimeOffset CollectedAt { get; init; } = DateTimeOffset.Now;
    public CollectStatus Status { get; set; } = CollectStatus.Ok;
    /// <summary>Name des verwendeten Zugangsprofils (nie das Geheimnis).</summary>
    public string? CredentialProfile { get; set; }
    public JsonObject Data { get; init; } = [];
    public List<string> Warnings { get; init; } = [];
    public List<string> Errors { get; init; } = [];
    public long DurationMs { get; set; }
    /// <summary>Fehlerart des letzten Versuchs (für die Behebung); null bei Erfolg oder unbekannter Ursache. Ältere Rohdaten haben das Feld nicht.</summary>
    public Access.CollectProblem? Problem { get; set; }
    /// <summary>Schlüssel des passenden Eintrags in <see cref="Access.AccessCatalog"/>.</summary>
    public string? AccessGuide { get; set; }
}
