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
    /// <summary>Schwellen für USV-Hinweise im Dokument.</summary>
    public UpsThresholds Ups { get; set; } = new();
    /// <summary>Einstellungen der Netzwerkkarte.</summary>
    public NetworkMapSettings Map { get; set; } = new();
    /// <summary>SNMP-Mitschnitt für diesen Lauf (Standard aus); steht so in project.json des Laufs.</summary>
    public SnmpCaptureMode SnmpCapture { get; set; } = SnmpCaptureMode.Off;

    /// <summary>
    /// Linux: „sudo -n“ für die festen Lesebefehle des Skripts (Firewall-Regeln, LVM, Seriennummer, Crontabs, Container).
    /// Standard aus: Ohne Eintrag in sudoers meldet sudo jeden Versuch im Auth-Log und per Mail an root.
    /// </summary>
    public bool LinuxSudo { get; set; }
    /// <summary>
    /// Fest eingetragene Netzwerkgeräte für die SSH-CLI (Adresse und Plattform). Nötig für Geräte, die sich wie ein
    /// Linux-Server mit OpenSSH melden und kein SNMP haben (Aruba-CX, Dell OS10); sonst erkennt ITDoku sie selbst.
    /// </summary>
    public List<NetworkDeviceEntry> NetworkDevices { get; set; } = [];
    /// <summary>
    /// DNS-Server des Kunden (IP-Adressen im Zielbereich) für Namen per Rückwärtsauflösung. Leer: wie bisher der
    /// Windows-Resolver, und nur, wenn der Rechner private DNS-Server nutzt.
    /// </summary>
    public List<string> DnsServers { get; set; } = [];

    /// <summary>Flache Kopie mit anderer Geräteliste (für project.json eines Laufs, ohne das Projekt des Aufrufers zu ändern).</summary>
    public ProjectDefinition WithNetworkDevices(IEnumerable<NetworkDeviceEntry> devices)
    {
        var copy = (ProjectDefinition)MemberwiseClone();
        copy.NetworkDevices = [.. devices];
        return copy;
    }
    /// <summary>RVTools-Exporte (xlsx), die zusätzlich übernommen werden; ohne Netzwerkzugriff.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public List<string> RvToolsFiles { get; set; } = [];
    /// <summary>Für project.json nur die Dateinamen: Der volle Pfad enthält oft den Benutzernamen auf dem Jump-Host.</summary>
    public IReadOnlyList<string> RvToolsFileNames => RvToolsFiles.Select(f => Path.GetFileName(f)).ToList();
}

/// <summary>Ein fest eingetragenes Netzwerkgerät; <see cref="Platform"/> ist ein Kurzname wie „cisco-ios“.</summary>
public sealed record NetworkDeviceEntry(string Address, string Platform);
