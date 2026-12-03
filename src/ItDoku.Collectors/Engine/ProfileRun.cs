using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>Einzelwerte der Befehlszeile, die das Kundenprofil für diesen Lauf überschreiben (null: Wert aus dem Profil).</summary>
public sealed record ProfileOverrides(int? UpsRuntimeMinutes = null, int? UpsLoadPercent = null, int? UpsBatteryAgeYears = null, int? UplinkMacs = null);

/// <summary>
/// Lauf aus dem Kundenprofil ohne Assistenten (<c>itdoku-cli run --kunde</c>): Das Profil liefert die Projektangaben, die
/// Befehlszeile ergänzt Listen und überschreibt Einzelwerte. Was der Techniker im Assistenten entschieden hat, gilt weiter:
/// Abwahl und je Gerät gewählte Plattform. Rein (ohne Datei- oder Netzwerkzugriff), damit testbar.
/// </summary>
public static class ProfileRun
{
    /// <summary>
    /// Projekt für den Lauf: Bereiche, Ausnahmen und Geräteliste aus Profil und Befehlszeile (ein Eintrag der Befehlszeile ersetzt
    /// den des Profils für dieselbe Adresse; ein WLAN-Controller-Eintrag nur einen WLAN-Eintrag, wie bei der Doppelt-Prüfung), Parallelität und Zeitlimits aus dem Profil, Schwellen aus der Befehlszeile, sonst aus
    /// dem Profil. SNMP-Mitschnitt, sudo und RVTools gelten nur je Lauf und kommen nie aus dem Profil.
    /// </summary>
    /// <param name="cli">Angaben der Befehlszeile (Ausgabeordner, Listen, Mitschnitt, sudo, RVTools).</param>
    public static ProjectDefinition Project(CustomerProfile profile, ProjectDefinition cli, ProfileOverrides overrides) => new()
    {
        Customer = profile.Customer,
        OutputDirectory = cli.OutputDirectory,
        Ranges = Merge(profile.Ranges, cli.Ranges),
        Exclusions = Merge(profile.Exclusions, cli.Exclusions),
        NetworkDevices = [.. cli.NetworkDevices, .. profile.NetworkDevices.Where(e => !cli.NetworkDevices.Any(c => SameSlot(c, e)))],
        // --dns ersetzt die Server des Profils (Reihenfolge = Reihenfolge der Abfrage), statt sie zu ergänzen.
        DnsServers = cli.DnsServers.Count > 0 ? [.. cli.DnsServers] : [.. profile.DnsServers],
        Parallelism = profile.Parallelism,
        ConnectionTimeoutSeconds = profile.ConnectionTimeoutSeconds,
        CollectorTimeoutMinutes = profile.CollectorTimeoutMinutes,
        Ups = new UpsThresholds
        {
            RuntimeMinutes = overrides.UpsRuntimeMinutes ?? profile.Ups.RuntimeMinutes,
            LoadPercent = overrides.UpsLoadPercent ?? profile.Ups.LoadPercent,
            BatteryAgeYears = overrides.UpsBatteryAgeYears ?? profile.Ups.BatteryAgeYears,
        },
        Map = new NetworkMapSettings { UplinkMacs = overrides.UplinkMacs ?? profile.Map.UplinkMacs },
        SnmpCapture = cli.SnmpCapture,
        LinuxSudo = cli.LinuxSudo,
        RvToolsFiles = [.. cli.RvToolsFiles],
    };

    /// <summary>Systeme von Hand: aus dem Profil und von der Befehlszeile (--target).</summary>
    public static List<string> ManualTargets(CustomerProfile profile, IEnumerable<string> cliTargets) => Merge(profile.ManualTargets, cliTargets);

    /// <summary>
    /// Gesucht wird, wenn das Profil die Suche vorsieht oder die Befehlszeile einen Bereich ergänzt, und es überhaupt einen Bereich
    /// gibt. Anders als ohne Profil schaltet --target die Suche nicht ab: Es ergänzt die Systeme von Hand.
    /// </summary>
    /// <param name="ranges">
    /// Die Bereiche wie eingegeben (Profil plus Befehlszeile), vor <see cref="RunPlanning.Validate"/>: Für einen reinen
    /// localhost-Lauf ergänzt die Prüfung 127.0.0.1 als Zielbereich; darin wird nicht gesucht (sonst stünde derselbe Rechner
    /// zweimal im Lauf), und ins Profil gehört er auch nicht.
    /// </param>
    public static bool Discover(CustomerProfile profile, IReadOnlyCollection<string> ranges, IReadOnlyCollection<string> cliRanges) =>
        ranges.Count > 0 && (profile.UseDiscovery || cliRanges.Count > 0);

    /// <summary>
    /// Im Assistenten abgewählte Adressen. Wie dort gilt die Abwahl nur für gefundene Geräte: Von Hand eingetragene Systeme und
    /// Einträge der Geräteliste sind eine ausdrückliche Wahl und werden gelesen.
    /// </summary>
    public static List<string> Deselected(CustomerProfile profile, IReadOnlyCollection<string> manualTargets, ProjectDefinition project) =>
        profile.Deselected
            .Where(a => !manualTargets.Any(m => DeviceList.SameAddress(m, a)) && !project.NetworkDevices.Any(e => DeviceList.SameAddress(e.Address, a)))
            .ToList();

    /// <summary>Gefundene ohne die abgewählten, dazu die Systeme von Hand (eine Adresse nur einmal).</summary>
    public static IReadOnlyList<Target> Targets(IReadOnlyList<Target> discovered, IReadOnlyCollection<string> manualTargets, IReadOnlyCollection<string> deselected)
    {
        var list = discovered.Where(t => !deselected.Any(d => DeviceList.SameAddress(d, t.Address))).ToList();
        foreach (var t in RunPlanning.ManualTargets(manualTargets))
            if (!list.Any(x => DeviceList.SameAddress(x.Address, t.Address))) list.Add(t);
        return list;
    }

    /// <summary>
    /// Geräteliste des Projekts plus die im Assistenten je Gerät gewählten Plattformen – diese nur für Geräte, die in diesem Lauf
    /// gelesen werden (sonst holte die Liste ein nicht mehr gefundenes Gerät wieder in den Lauf), und wie im Assistenten nur
    /// bekannte Plattformen ohne Port oder Kennung: Aus einer veränderten Datei würde sonst ein beliebiges Gerät still zur
    /// Firewall oder zum Controller mit frei gewähltem Port, an den dann deren Schlüssel gingen.
    /// </summary>
    public static List<NetworkDeviceEntry> Devices(ProjectDefinition project, CustomerProfile profile, IReadOnlyList<Target> targets) =>
    [
        .. project.NetworkDevices,
        .. profile.DevicePlatforms.Where(e => DeviceList.Ids.Contains(e.Platform.Trim(), StringComparer.OrdinalIgnoreCase)
                                              && targets.Any(t => DeviceList.SameAddress(t.Address, e.Address))
                                              && !project.NetworkDevices.Any(n => DeviceList.SameAddress(n.Address, e.Address))),
    ];

    /// <summary>
    /// Adressen dieses Laufs wie in der Geräteliste des Assistenten: gefundene (auch abgewählte), von Hand eingetragene und die der
    /// Geräteliste. Sie gelten danach als bekannt.
    /// </summary>
    public static List<string> Known(IReadOnlyList<Target> discovered, IReadOnlyCollection<string> manualTargets, ProjectDefinition project)
    {
        var known = new List<string>();
        foreach (var a in discovered.Select(t => t.Address).Concat(manualTargets).Concat(project.NetworkDevices.Select(e => e.Address)).Select(a => a.Trim()))
            if (!known.Any(k => DeviceList.SameAddress(k, a))) known.Add(a);
        return known;
    }

    /// <summary>Adressen, die das Profil noch nicht kennt (ohne bekannte Liste, also beim ersten Profil, ist nichts „neu“).</summary>
    public static List<string> NewAddresses(CustomerProfile profile, IEnumerable<string> known) =>
        profile.KnownTargets.Count == 0
            ? []
            : known.Where(a => !profile.KnownTargets.Any(k => DeviceList.SameAddress(k, a))).ToList();

    /// <summary>
    /// Vorlagen für Geräte allgemein und gerätegebundene. Gerätegebundene werden ohne Assistenten nicht verwendet: Unter derselben
    /// Adresse kann inzwischen ein anderes Gerät stehen, und markieren kann hier niemand.
    /// </summary>
    public static (List<SavedCredential> Usable, List<SavedCredential> Bound) Templates(IEnumerable<SavedCredential> templates)
    {
        var usable = new List<SavedCredential>();
        var bound = new List<SavedCredential>();
        foreach (var t in templates) (t.RestrictTo is { Count: > 0 } ? bound : usable).Add(t);
        return (usable, bound);
    }

    /// <summary>
    /// Welche Tresor-Einträge verwendet werden: nicht gerätegebundene, für die es noch kein gleichnamiges Profil gibt (eins von der
    /// Befehlszeile gilt für diesen Lauf). Die gerätegebundenen werden nur benannt.
    /// </summary>
    public static (List<VaultEntry> Use, List<string> Bound) FromVault(IEnumerable<VaultEntry> entries, IEnumerable<string> present)
    {
        var names = new HashSet<string>(present, StringComparer.OrdinalIgnoreCase);
        var use = new List<VaultEntry>();
        var bound = new List<string>();
        foreach (var e in entries)
        {
            if (e.Credential.RestrictTo is { Count: > 0 }) bound.Add(e.Credential.Name);
            else if (names.Add(e.Credential.Name)) use.Add(e);
        }
        return (use, bound);
    }

    /// <summary>
    /// Vorlagen, deren Geheimnis abgefragt wird: die verwendbaren ohne gleichnamiges Profil. <paramref name="present"/> sind die
    /// schon fertigen Profile (Befehlszeile und erfolgreich aus dem Tresor übernommene); ein Tresor-Eintrag, der nicht ging,
    /// zählt nicht, seine Vorlage wird dann abgefragt.
    /// </summary>
    public static List<SavedCredential> ToPrompt(IEnumerable<SavedCredential> usable, IEnumerable<string> present)
    {
        var names = new HashSet<string>(present, StringComparer.OrdinalIgnoreCase);
        return usable.Where(t => !names.Contains(t.Name)).ToList();
    }

    /// <summary>
    /// Eingetragene Firewalls und WLAN-Controller, die mit diesen Profilen nicht gelesen würden (sie werden nur eingetragen gelesen
    /// und fehlten sonst still im Dokument).
    /// </summary>
    public static IEnumerable<string> UnreadListings(IReadOnlyList<NetworkDeviceEntry> devices, IReadOnlyList<CredentialProfile> profiles)
    {
        foreach (var entry in devices)
        {
            var name = Firewall.FirewallPlatforms.Parse(entry.Platform)?.Platform.Name ?? Wlan.WlanPlatforms.Parse(entry.Platform)?.Platform.Name;
            if (name is null) continue;
            var target = DeviceList.Apply([new Target { Address = entry.Address.Trim() }], [entry]);
            if (CollectorCatalog.Plan(target, profiles).Count == 0)
                yield return $"{entry.Address} ({name}) wird ohne passendes Zugangsprofil nicht gelesen.";
        }
    }

    /// <summary>
    /// Vorlagen fürs Zurückschreiben: Anders als im Assistenten gibt es hier kein „Entfernen“, darum bleiben alle bisherigen
    /// (auch übergangene und gerätegebundene); die Profile dieses Laufs kommen dazu bzw. ersetzen gleichnamige.
    /// </summary>
    public static List<SavedCredential> MergeTemplates(IEnumerable<SavedCredential> existing, IEnumerable<CredentialProfile> used)
    {
        var result = existing.ToList();
        foreach (var p in used)
        {
            var saved = SavedCredential.From(p);
            var index = result.FindIndex(t => string.Equals(t.Name, p.Name, StringComparison.OrdinalIgnoreCase));
            // Ein gleichnamiges Profil ohne Gerätebindung ersetzt eine gebundene Vorlage nicht: deren Adressen gingen sonst verloren.
            if (index >= 0 && result[index].RestrictTo is { Count: > 0 } && saved.RestrictTo is not { Count: > 0 }) continue;
            if (index >= 0) result[index] = saved;
            else result.Add(saved);
        }
        return result;
    }

    /// <summary>
    /// Stand für das Zurückschreiben ins Profil (<see cref="CustomerProfiles.RecordRun"/>) wie im Assistenten: Projektangaben
    /// dieses Laufs samt Ergänzungen der Befehlszeile. Abwahl und Plattformen je Gerät bleiben, wie sie im Assistenten gewählt
    /// wurden (hier wählt niemand neu).
    /// </summary>
    /// <param name="ranges">Bereiche wie eingegeben (siehe <see cref="Discover"/>), nicht das um 127.0.0.1 ergänzte Projekt.</param>
    /// <param name="known">Adressen dieses Laufs (<see cref="Known"/>).</param>
    public static CustomerProfile Snapshot(CustomerProfile profile, ProjectDefinition project, IReadOnlyCollection<string> ranges,
        IReadOnlyCollection<string> manualTargets, bool discover, IEnumerable<string> known, IEnumerable<CredentialProfile> used) => new()
    {
        Customer = profile.Customer,
        Ranges = [.. ranges],
        Exclusions = [.. project.Exclusions],
        ManualTargets = [.. manualTargets],
        UseDiscovery = profile.UseDiscovery || discover,
        NetworkDevices = [.. project.NetworkDevices],
        DnsServers = [.. project.DnsServers],
        Parallelism = project.Parallelism,
        ConnectionTimeoutSeconds = project.ConnectionTimeoutSeconds,
        CollectorTimeoutMinutes = project.CollectorTimeoutMinutes,
        Ups = project.Ups,
        Map = project.Map,
        DevicePlatforms = [.. profile.DevicePlatforms],
        Deselected = [.. profile.Deselected],
        KnownTargets = [.. known],
        Credentials = MergeTemplates(profile.Credentials, used),
    };

    private static bool SameSlot(NetworkDeviceEntry a, NetworkDeviceEntry b) =>
        DeviceList.SameAddress(a.Address, b.Address) && (Wlan.WlanPlatforms.Parse(a.Platform) is null) == (Wlan.WlanPlatforms.Parse(b.Platform) is null);

    private static List<string> Merge(IEnumerable<string> first, IEnumerable<string> second)
    {
        var result = new List<string>();
        foreach (var item in first.Concat(second).Select(s => s.Trim()).Where(s => s.Length > 0))
            if (!result.Contains(item, StringComparer.OrdinalIgnoreCase)) result.Add(item);
        return result;
    }
}
