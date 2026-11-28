using System.Text.Json.Serialization;

namespace ItDoku.Core.Model;

public enum TargetKind { Unknown, Windows, Linux, Bmc, NetworkDevice, Hypervisor, Storage, Ups, Printer, Other }

/// <summary>Ein gefundenes oder eingegebenes Zielsystem.</summary>
public sealed class Target
{
    /// <summary>IP-Adresse oder Name, wie verbunden wird.</summary>
    public required string Address { get; init; }
    /// <summary>DNS-Name (FQDN), sofern bekannt. Für Kerberos maßgeblich.</summary>
    public string? HostName { get; set; }
    public TargetKind Kind { get; set; } = TargetKind.Unknown;
    public SortedSet<int> OpenPorts { get; init; } = [];
    /// <summary>Merkmale aus der Discovery, z. B. "redfish.vendor" = "Dell Inc.", "ssh.banner".</summary>
    public SortedDictionary<string, string> Fingerprints { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Vom Techniker abgewählt: wird nicht abgefragt.</summary>
    public bool Excluded { get; set; }

    [JsonIgnore]
    public string DisplayName => HostName ?? Address;

    /// <summary>Für Verbindungen per Kerberos der Name, sonst die Adresse.</summary>
    [JsonIgnore]
    public string ConnectName => HostName ?? Address;

    public string? Fingerprint(string key) => Fingerprints.TryGetValue(key, out var v) ? v : null;

    public override string ToString() => HostName is null ? Address : $"{HostName} ({Address})";
}
