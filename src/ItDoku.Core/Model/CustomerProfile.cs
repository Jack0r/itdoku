using System.Text;
using System.Text.Json;

namespace ItDoku.Core.Model;

/// <summary>
/// Kundenprofil (kunde.json im Kundenordner neben den Laufordnern): was ein erneuter Lauf beim selben Kunden wieder braucht.
/// Bewusst ohne Geheimnisse: Zugangsprofile nur mit Namen, Art und Benutzer, Kennwörter gibt der Techniker je Lauf neu ein.
/// SNMP-Mitschnitt und sudo fehlen ebenfalls: Sie gelten nur für den Lauf, für den sie gewählt wurden.
/// </summary>
public sealed class CustomerProfile
{
    public const string FileName = "kunde.json";
    /// <summary>
    /// Aufbau der Datei; ein späteres ITDoku erkennt daran ältere Profile. Steigt mit jedem neuen Feld: Ein älteres ITDoku würde es
    /// beim Zurückschreiben still verlieren und lehnt das Profil deshalb ab. 2: DNS-Server des Kunden.
    /// </summary>
    public const int CurrentVersion = 2;

    public int Version { get; set; } = CurrentVersion;
    public string Customer { get; set; } = "";
    /// <summary>Zuletzt beim Laufstart gespeichert.</summary>
    public DateTimeOffset? Saved { get; set; }

    public List<string> Ranges { get; set; } = [];
    public List<string> Exclusions { get; set; } = [];
    public List<string> ManualTargets { get; set; } = [];
    public bool UseDiscovery { get; set; } = true;
    /// <summary>Liste „Adresse=Plattform“ unter „Erweitert“.</summary>
    public List<NetworkDeviceEntry> NetworkDevices { get; set; } = [];
    /// <summary>DNS-Server des Kunden (IP-Adressen) für die Namen der Geräte; leer: Windows-Resolver wie bisher.</summary>
    public List<string> DnsServers { get; set; } = [];

    public int Parallelism { get; set; } = ProjectDefinition.DefaultParallelism;
    public int ConnectionTimeoutSeconds { get; set; } = new ProjectDefinition().ConnectionTimeoutSeconds;
    public int CollectorTimeoutMinutes { get; set; } = ProjectDefinition.DefaultCollectorTimeoutMinutes;
    public UpsThresholds Ups { get; set; } = new();
    public NetworkMapSettings Map { get; set; } = new();

    /// <summary>Im Schritt Geräte in der Zeile gewählte Plattformen (Vorschlag für den nächsten Lauf).</summary>
    public List<NetworkDeviceEntry> DevicePlatforms { get; set; } = [];
    /// <summary>Im letzten Lauf abgewählte Adressen (Vorschlag: wieder abgewählt).</summary>
    public List<string> Deselected { get; set; } = [];
    /// <summary>Alle Adressen der Geräteliste des letzten Laufs; was danach dazukommt, markiert der Assistent als neu.</summary>
    public List<string> KnownTargets { get; set; } = [];

    /// <summary>Zugangsprofile ohne Kennwort, Schlüssel oder Community: Vorlagen für den nächsten Lauf.</summary>
    public List<SavedCredential> Credentials { get; set; } = [];

    /// <summary>Bekannte Läufe; Einträge verschwinden nur, wenn der Techniker sie aus der Liste nimmt.</summary>
    public List<RunEntry> Runs { get; set; } = [];
    /// <summary>Weitere Ablageorte (z. B. Archiv), in denen „Automatisch suchen“ nach verschobenen Läufen sucht.</summary>
    public List<string> RunLocations { get; set; } = [];

    public string ToJson() => JsonSerializer.Serialize(this, RunStore.Json);
}

/// <summary>Zugangsprofil ohne Geheimnis (Allowlist der Felder, nie das <see cref="CredentialProfile"/> selbst).</summary>
public sealed record SavedCredential(
    string Name,
    CredentialKind Kind,
    string? UserName,
    CredentialPurpose Purpose,
    SnmpAuthProtocol SnmpAuth,
    SnmpPrivProtocol SnmpPriv,
    string? KeyFile,
    List<string>? RestrictTo)
{
    public static SavedCredential From(CredentialProfile p) =>
        new(p.Name, p.Kind, p.UserName, p.Purpose, p.SnmpAuth, p.SnmpPriv, p.KeyFile, p.RestrictTo?.Order(StringComparer.OrdinalIgnoreCase).ToList());
}

/// <summary>Ein Lauf des Kunden. <see cref="Path"/> relativ zum Kundenordner, wenn der Lauf darin liegt, sonst vollständig.</summary>
public sealed record RunEntry(Guid? RunId, DateTimeOffset Started, string Path);

/// <summary>Lesen und Schreiben von kunde.json; jede Änderung liest die Datei frisch und schreibt sie als Ganzes neu.</summary>
public static class CustomerProfiles
{
    private static readonly Lock WriteLock = new();

    public static string PathIn(string customerDirectory) => Path.Combine(customerDirectory, CustomerProfile.FileName);

    /// <summary>Profil des Kunden; null, wenn es keins gibt. Eine unlesbare oder fremde Datei ist ein Fehler (IOException).</summary>
    public static CustomerProfile? Load(string outputRoot, string customer)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        // Ein Kundenordner als Verknüpfung kann auf eine Freigabe zeigen: schon File.Exists darin wäre eine Anmeldung dort.
        if (LocalPaths.IsLink(dir)) throw new IOException($"{dir} ist eine Verknüpfung: Kundenprofil nicht gelesen.");
        var path = PathIn(dir);
        var profile = Read(path);
        if (profile is not null && !SameCustomer(profile.Customer, customer))
            throw new IOException($"{path} gehört zum Kunden „{profile.Customer}“ (gleicher Ordnername).");
        return profile;
    }

    /// <summary>Kunden mit Profil im Ausgabeordner (Ordner mit kunde.json); unlesbare werden übergangen.</summary>
    public static IReadOnlyList<string> Customers(string outputRoot)
    {
        if (string.IsNullOrWhiteSpace(outputRoot) || !Directory.Exists(outputRoot)) return [];
        var names = new List<string>();
        try
        {
            foreach (var dir in new DirectoryInfo(outputRoot).EnumerateDirectories("*", new EnumerationOptions { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }))
            {
                try
                {
                    if (Read(PathIn(dir.FullName)) is { Customer: { Length: > 0 } name }) names.Add(name);
                }
                catch (IOException)
                {
                    // Eine beschädigte Datei darf die Liste der übrigen Kunden nicht verhindern.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
        return names.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>
    /// Liest das Profil frisch, wendet <paramref name="change"/> an und schreibt es (über eine Zwischendatei) zurück.
    /// Liefert den Stand vor der Änderung (null bei neuem Profil). Eine unlesbare Datei wird nie überschrieben, sonst gingen
    /// die Einträge der Laufliste still verloren.
    /// </summary>
    public static CustomerProfile? Update(string outputRoot, string customer, Action<CustomerProfile> change)
    {
        var dir = RunStore.CustomerDirectory(outputRoot, customer);
        var path = PathIn(dir);
        lock (WriteLock)
        {
            var before = Load(outputRoot, customer);
            // Mit einer neueren ITDoku-Version gespeichert: Unbekannte Felder gingen beim Zurückschreiben verloren.
            if (before is { Version: > CustomerProfile.CurrentVersion })
                throw new IOException($"{path} stammt von einer neueren ITDoku-Version (Aufbau {before.Version}): nicht überschrieben.");
            // Eigene Kopie: before bleibt der Stand vor der Änderung.
            var profile = (before is null ? null : Read(path)) ?? new CustomerProfile { Customer = customer };
            change(profile);
            profile.Customer = before?.Customer ?? customer;
            profile.Version = CustomerProfile.CurrentVersion;
            Directory.CreateDirectory(dir);
            AtomicFile.RemoveStaleTemps(dir);
            AtomicFile.WriteText(path, profile.ToJson());
            return before;
        }
    }

    /// <summary>
    /// Übernimmt die Angaben eines eben gestarteten Laufs ins Profil (Assistent und Befehlszeile, innerhalb von <see cref="Update"/>):
    /// alles aus <paramref name="now"/>, bekannte Adressen bleiben bekannt, der Lauf kommt vorn in die Laufliste.
    /// </summary>
    public static void RecordRun(CustomerProfile p, CustomerProfile now, Guid runId, DateTimeOffset started, string customerDirectory, string runDirectory)
    {
        p.Ranges = now.Ranges;
        p.Exclusions = now.Exclusions;
        p.ManualTargets = now.ManualTargets;
        p.UseDiscovery = now.UseDiscovery;
        p.NetworkDevices = now.NetworkDevices;
        p.DnsServers = now.DnsServers;
        p.Parallelism = now.Parallelism;
        p.ConnectionTimeoutSeconds = now.ConnectionTimeoutSeconds;
        p.CollectorTimeoutMinutes = now.CollectorTimeoutMinutes;
        p.Ups = now.Ups;
        p.Map = now.Map;
        p.DevicePlatforms = now.DevicePlatforms;
        p.Deselected = now.Deselected;
        // Bekannt bleibt bekannt: Ein Lauf mit kleinerer Auswahl soll beim nächsten Mal nicht alles als neu zeigen.
        p.KnownTargets = p.KnownTargets.Union(now.KnownTargets, StringComparer.OrdinalIgnoreCase).ToList();
        p.Credentials = now.Credentials;
        var runs = RunLocator.WithFolderRuns(p.Runs, customerDirectory, now.Customer)
            .Where(e => !RunLocator.Same(e, runId, started)).ToList();
        runs.Insert(0, new RunEntry(runId, started, RunLocator.StoredPath(customerDirectory, runDirectory)));
        p.Runs = runs;
        p.Saved = DateTimeOffset.Now;
    }

    private static CustomerProfile? Read(string path)
    {
        if (!File.Exists(path)) return null;
        if (LocalPaths.IsLink(path)) throw new IOException($"{path} ist eine Verknüpfung: nicht gelesen.");
        try
        {
            var profile = JsonSerializer.Deserialize<CustomerProfile>(File.ReadAllText(path), RunStore.Json)
                          ?? throw new IOException($"{path} ist leer.");
            Normalize(profile);
            return profile;
        }
        catch (JsonException ex)
        {
            throw new IOException($"{path} ist nicht lesbar ({ex.Message}). Die Datei bleibt unverändert; bitte prüfen oder umbenennen.", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new IOException($"{path}: kein Zugriff ({ex.Message}).", ex);
        }
    }

    /// <summary>Von Hand bearbeitete Dateien können null-Listen enthalten.</summary>
    private static void Normalize(CustomerProfile p)
    {
        p.Customer ??= "";
        p.Ranges = Clean(p.Ranges);
        p.Exclusions = Clean(p.Exclusions);
        p.ManualTargets = Clean(p.ManualTargets);
        p.Deselected = Clean(p.Deselected);
        p.KnownTargets = Clean(p.KnownTargets);
        p.RunLocations = Clean(p.RunLocations);
        p.DnsServers = Clean(p.DnsServers);
        p.NetworkDevices = p.NetworkDevices?.Where(e => e is { Address: not null, Platform: not null }).ToList() ?? [];
        p.DevicePlatforms = p.DevicePlatforms?.Where(e => e is { Address: not null, Platform: not null }).ToList() ?? [];
        p.Credentials = p.Credentials?.Where(c => c is { Name: not null }).ToList() ?? [];
        p.Runs = p.Runs?.Where(r => r is { Path: not null }).ToList() ?? [];
        p.Ups ??= new UpsThresholds();
        p.Map ??= new NetworkMapSettings();
    }

    internal static List<string> Clean(List<string>? list) => list?.Where(s => !string.IsNullOrWhiteSpace(s)).ToList() ?? [];

    internal static bool SameCustomer(string a, string b) => string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase);
}

/// <summary>Hinweis beim Laufstart, was sich am Kundenprofil geändert hat.</summary>
public static class ProfileChanges
{
    public static IReadOnlyList<string> Changed(CustomerProfile before, CustomerProfile now)
    {
        var changed = new List<string>();
        void Check(string label, object a, object b)
        {
            if (JsonSerializer.Serialize(a, RunStore.Json) != JsonSerializer.Serialize(b, RunStore.Json)) changed.Add(label);
        }
        Check("Zielbereiche", before.Ranges, now.Ranges);
        Check("Ausnahmen", before.Exclusions, now.Exclusions);
        Check("Systeme von Hand", before.ManualTargets, now.ManualTargets);
        Check("Suche", before.UseDiscovery, now.UseDiscovery);
        Check("Liste der Netzwerkgeräte", before.NetworkDevices, now.NetworkDevices);
        Check("DNS-Server", before.DnsServers, now.DnsServers);
        Check("Einstellungen", Settings(before), Settings(now));
        Check("Plattformen", Sorted(before.DevicePlatforms), Sorted(now.DevicePlatforms));
        Check("abgewählte Geräte", Sorted(before.Deselected), Sorted(now.Deselected));
        Check("Zugangsprofile", before.Credentials, now.Credentials);
        return changed;
    }

    public static string Describe(CustomerProfile? before, CustomerProfile now)
    {
        if (before is null) return "Kundenprofil angelegt (ohne Kennwörter), Lauf eingetragen.";
        var changed = Changed(before, now);
        return changed.Count == 0
            ? "Kundenprofil unverändert, Lauf eingetragen."
            : $"Kundenprofil aktualisiert ({string.Join(", ", changed)}), Lauf eingetragen.";
    }

    private static object Settings(CustomerProfile p) =>
        new { p.Parallelism, p.ConnectionTimeoutSeconds, p.CollectorTimeoutMinutes, p.Ups, p.Map };

    private static List<string> Sorted(IEnumerable<string> list) => list.Order(StringComparer.OrdinalIgnoreCase).ToList();

    private static List<string> Sorted(IEnumerable<NetworkDeviceEntry> list) =>
        list.Select(e => $"{e.Address}={e.Platform}").Order(StringComparer.OrdinalIgnoreCase).ToList();
}
