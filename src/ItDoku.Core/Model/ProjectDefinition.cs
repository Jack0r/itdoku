namespace ItDoku.Core.Model;

/// <summary>
/// Project details without secrets; stored as project.json in the run folder.
/// </summary>
public sealed class ProjectDefinition
{
    // Default values in one place; RunOptions refers to these.
    public const int DefaultParallelism = 8;
    public const int DefaultCollectorTimeoutMinutes = 10;

    public string Customer { get; set; } = "";
    public List<string> Ranges { get; set; } = [];
    public List<string> Exclusions { get; set; } = [];
    /// <summary>Allow public address ranges (only if the customer uses such ranges internally).</summary>
    public bool AllowPublicRanges { get; set; }
    public string OutputDirectory { get; set; } = "";

    /// <summary>How many targets are queried at the same time.</summary>
    public int Parallelism { get; set; } = DefaultParallelism;
    /// <summary>Time limit per single connection in seconds.</summary>
    public int ConnectionTimeoutSeconds { get; set; } = 30;
    /// <summary>Time limit per collector and target in minutes.</summary>
    public int CollectorTimeoutMinutes { get; set; } = DefaultCollectorTimeoutMinutes;
    /// <summary>Thresholds for UPS notes in the document.</summary>
    public UpsThresholds Ups { get; set; } = new();
    /// <summary>Network map settings.</summary>
    public NetworkMapSettings Map { get; set; } = new();
    /// <summary>SNMP capture for this run (default off); recorded as such in the run's project.json.</summary>
    public SnmpCaptureMode SnmpCapture { get; set; } = SnmpCaptureMode.Off;

    /// <summary>
    /// Linux: "sudo -n" for the script's fixed read commands (firewall rules, LVM, serial number, crontabs, containers).
    /// Default off: without an entry in sudoers, sudo reports every attempt in the auth log and by mail to root.
    /// </summary>
    public bool LinuxSudo { get; set; }
    /// <summary>
    /// Manually entered network devices for the SSH CLI (address and platform). Needed for devices that identify themselves
    /// like a Linux server with OpenSSH and have no SNMP (Aruba CX, Dell OS10); otherwise ITDoku detects them itself.
    /// </summary>
    public List<NetworkDeviceEntry> NetworkDevices { get; set; } = [];
    /// <summary>
    /// Customer's DNS servers (IP addresses in the target range) for names via reverse lookup. Empty: as before the Windows
    /// resolver, and only if the computer uses private DNS servers.
    /// </summary>
    public List<string> DnsServers { get; set; } = [];

    /// <summary>Shallow copy with a different device list (for a run's project.json, without changing the caller's
    /// project).</summary>
    public ProjectDefinition WithNetworkDevices(IEnumerable<NetworkDeviceEntry> devices)
    {
        var copy = (ProjectDefinition)MemberwiseClone();
        copy.NetworkDevices = [.. devices];
        return copy;
    }
    /// <summary>RVTools exports (xlsx) that are additionally imported; without network access.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public List<string> RvToolsFiles { get; set; } = [];
    /// <summary>Only the file names for project.json: the full path often contains the user name on the jump host.</summary>
    public IReadOnlyList<string> RvToolsFileNames => RvToolsFiles.Select(f => Path.GetFileName(f)).ToList();
}

/// <summary>A manually entered network device; <see cref="Platform"/> is a short name such as "cisco-ios".</summary>
public sealed record NetworkDeviceEntry(string Address, string Platform);
