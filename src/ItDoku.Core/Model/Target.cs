using System.Text.Json.Serialization;

namespace ItDoku.Core.Model;

public enum TargetKind { Unknown, Windows, Linux, Bmc, NetworkDevice, Hypervisor, Storage, Ups, Printer, Other }

/// <summary>A discovered or entered target system.</summary>
public sealed class Target
{
    /// <summary>IP address or name, as used to connect.</summary>
    public required string Address { get; init; }
    /// <summary>DNS name (FQDN), if known. Decisive for Kerberos.</summary>
    public string? HostName { get; set; }
    public TargetKind Kind { get; set; } = TargetKind.Unknown;
    public SortedSet<int> OpenPorts { get; init; } = [];
    /// <summary>Attributes from discovery, e.g. "redfish.vendor" = "Dell Inc.", "ssh.banner".</summary>
    public SortedDictionary<string, string> Fingerprints { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Deselected by the technician: is not queried.</summary>
    public bool Excluded { get; set; }

    [JsonIgnore]
    public string DisplayName => HostName ?? Address;

    /// <summary>The name for Kerberos connections, otherwise the address.</summary>
    [JsonIgnore]
    public string ConnectName => HostName ?? Address;

    public string? Fingerprint(string key) => Fingerprints.TryGetValue(key, out var v) ? v : null;

    public override string ToString() => HostName is null ? Address : $"{HostName} ({Address})";
}
