using System.Text.Json.Nodes;

namespace ItDoku.Core.Model;

/// <summary>Covered: target without its own logon because another job already documents it (e.g. ESXi via vCenter).</summary>
public enum CollectStatus { Ok, Partial, Failed, Skipped, Covered }

public enum CollectorCategory { Hardware, Windows, Directory, Virtualization, Backup, Linux, Network, Storage, Power }

/// <summary>
/// Result of a collector for one target. Saved unchanged as raw data so that evaluation and document can be improved without a
/// new run at the customer.
/// </summary>
public sealed class CollectorOutput
{
    /// <summary>Version of the data format per collector; increase on format changes.</summary>
    public int Schema { get; init; } = 1;
    public required string Collector { get; init; }
    public required string Target { get; init; }
    public string? HostName { get; init; }
    public CollectorCategory Category { get; init; }
    public DateTimeOffset CollectedAt { get; init; } = DateTimeOffset.Now;
    public CollectStatus Status { get; set; } = CollectStatus.Ok;
    /// <summary>Name of the credential profile used (never the secret).</summary>
    public string? CredentialProfile { get; set; }
    public JsonObject Data { get; init; } = [];
    public List<string> Warnings { get; init; } = [];
    public List<string> Errors { get; init; } = [];
    public long DurationMs { get; set; }
    /// <summary>Kind of error of the last attempt (for the remedy); null on success or unknown cause. Older raw data does not
    /// have the field.</summary>
    public Access.CollectProblem? Problem { get; set; }
    /// <summary>Key of the matching entry in <see cref="Access.AccessCatalog"/>.</summary>
    public string? AccessGuide { get; set; }
}
