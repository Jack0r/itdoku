using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.ViewModels;

/// <summary>
/// Kundenprofil (kunde.json im Kundenordner): Projektangaben laden, beim Laufstart speichern, frühere Läufe wiederfinden.
/// Geladen wird nur auf Knopfdruck, damit nichts Eingetipptes überschrieben wird; Kennwörter stehen nie im Profil.
/// </summary>
public sealed partial class WizardViewModel
{
    private readonly ICustomerProfiles _profiles;
    private CustomerProfile? _profile;
    /// <summary>Ausgabeordner und Kunde, zu denen <see cref="_profile"/> gehört.</summary>
    private (string Output, string Customer)? _profileKey;
    private int _customerListGeneration;
    private int _profileRunsGeneration;

    /// <summary>Kunden mit Profil im Ausgabeordner (Auswahl im Feld „Kunde“).</summary>
    public ObservableCollection<string> KnownCustomers { get; } = [];
    public ObservableCollection<ProfileRunItem> ProfileRuns { get; } = [];
    public ObservableCollection<string> RunLocations { get; } = [];
    public ObservableCollection<SavedCredentialItem> SavedCredentials { get; } = [];

    public bool HasProfile => _profile is not null;
    public bool HasSavedCredentials => SavedCredentials.Count > 0;

    /// <summary>Meldung zum Profil in Schritt 1 (geladen, nicht lesbar, Pfad korrigiert …).</summary>
    [ObservableProperty] public partial string ProfileStatus { get; set; } = "";
    /// <summary>Was beim Laufstart ins Profil ging (Ergebnis-Schritt).</summary>
    [ObservableProperty] public partial string ProfileSaveNote { get; set; } = "";
    /// <summary>Hinweis nach dem Übernehmen einer Vorlage im Zugangsdaten-Bereich.</summary>
    [ObservableProperty] public partial string CredentialTemplateNote { get; set; } = "";

    // ---------- Kundenliste und Laden ----------

    [RelayCommand]
    private async Task RefreshCustomersAsync()
    {
        var output = OutputDirectory.Trim();
        var generation = ++_customerListGeneration;
        IReadOnlyList<string> names;
        try
        {
            // Nicht bei jedem Tastendruck eine Freigabe ansprechen (Anmeldung, auch mit halb getipptem Namen); laden geht per Knopf.
            names = output.Length == 0 || !LocalPaths.IsLocal(output) ? [] : await Task.Run(() => _profiles.Customers(output));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            names = [];
        }
        // Inzwischen anderer Ausgabeordner: Die ältere Antwort darf die neuere nicht überschreiben.
        if (generation != _customerListGeneration || KnownCustomers.SequenceEqual(names)) return;
        // Die editierbare Auswahl leert ihren Text, wenn das gewählte Element verschwindet: Kunde danach wiederherstellen.
        var customer = Customer;
        KnownCustomers.Clear();
        foreach (var name in names) KnownCustomers.Add(name);
        if (Customer != customer) Customer = customer;
    }

    [RelayCommand]
    private async Task LoadProfileAsync()
    {
        var customer = Customer.Trim();
        var output = OutputDirectory.Trim();
        if (customer.Length == 0 || output.Length == 0)
        {
            ProfileStatus = "Zuerst Kunde und Ausgabeordner angeben.";
            return;
        }
        CustomerProfile? profile;
        try
        {
            profile = await Task.Run(() => _profiles.Load(output, customer));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ProfileStatus = "Kundenprofil nicht lesbar: " + ex.Message;
            return;
        }
        if (!IsCurrent(output, customer)) return;
        if (profile is null)
        {
            ProfileStatus = "Für diesen Kunden gibt es noch kein Profil. Es wird beim Start des ersten Laufs angelegt.";
            return;
        }
        ApplyProfile(profile);
        SetProfile(profile, output, customer);
        ProfileStatus = (profile.Saved is { } saved ? $"Profil geladen (gespeichert am {saved.ToLocalTime():dd.MM.yyyy HH:mm}). " : "Profil geladen. ")
                        + LoadedSummary(profile) + " Kennwörter und Schlüssel bitte im Schritt Geräte neu eingeben.";
        // Was unter „Erweitert“ übernommen wurde, soll sichtbar sein (Plattformen bestimmen, wohin Zugangsdaten gehen).
        if (profile.NetworkDevices.Count > 0) AdvancedExpanded = true;
        await ReloadProfileRunsAsync();
    }

    /// <summary>„Erweitert“ in Schritt 1 aufgeklappt.</summary>
    [ObservableProperty] public partial bool AdvancedExpanded { get; set; }

    /// <summary>Was übernommen wurde, in Zahlen: Eine Zeile weit unten in einer langen Liste fiele sonst kaum auf.</summary>
    private static string LoadedSummary(CustomerProfile p)
    {
        var parts = new List<string> { Count(p.Ranges.Count, "Zielbereich", "Zielbereiche"), Count(p.Exclusions.Count, "Ausnahme", "Ausnahmen") };
        if (p.ManualTargets.Count > 0) parts.Add(Count(p.ManualTargets.Count, "System von Hand", "Systeme von Hand"));
        if (p.NetworkDevices.Count > 0) parts.Add(Count(p.NetworkDevices.Count, "Eintrag unter „Erweitert“", "Einträge unter „Erweitert“"));
        var text = "Übernommen: " + string.Join(", ", parts) + ".";
        var suggested = new List<string>();
        if (p.DevicePlatforms.Count > 0) suggested.Add(Count(p.DevicePlatforms.Count, "Plattform", "Plattformen"));
        if (p.Deselected.Count > 0) suggested.Add(Count(p.Deselected.Count, "Abwahl", "Abwahlen"));
        return suggested.Count == 0 ? text : text + $" Im Schritt Geräte vorgeschlagen und dort gekennzeichnet: {string.Join(", ", suggested)}.";
    }

    private static string Count(int n, string one, string many) => $"{n} {(n == 1 ? one : many)}";

    /// <summary>Projektangaben aus dem Profil; SNMP-Mitschnitt und sudo bleiben, wie sie sind (gelten nur je Lauf).</summary>
    private void ApplyProfile(CustomerProfile p)
    {
        RangesText = string.Join(Environment.NewLine, p.Ranges);
        ExclusionsText = string.Join(Environment.NewLine, p.Exclusions);
        ManualTargetsText = string.Join(Environment.NewLine, p.ManualTargets);
        UseDiscovery = p.UseDiscovery;
        NetworkDevicesText = string.Join(Environment.NewLine, p.NetworkDevices.Select(e => $"{e.Address}={e.Platform}"));
        Parallelism = p.Parallelism;
        ConnectionTimeoutSeconds = p.ConnectionTimeoutSeconds;
        CollectorTimeoutMinutes = p.CollectorTimeoutMinutes;
        UpsRuntimeMinutes = p.Ups.RuntimeMinutes;
        UpsLoadPercent = p.Ups.LoadPercent;
        UpsBatteryAgeYears = p.Ups.BatteryAgeYears;
        UplinkMacs = p.Map.UplinkMacs;
    }

    private void SetProfile(CustomerProfile profile, string output, string customer)
    {
        _profile = profile;
        _profileKey = (output, customer);
        SavedCredentials.Clear();
        foreach (var c in profile.Credentials) SavedCredentials.Add(new SavedCredentialItem(c));
        RunLocations.Clear();
        foreach (var l in profile.RunLocations) RunLocations.Add(l);
        OnPropertyChanged(nameof(HasProfile));
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    /// <summary>Kunde oder Ausgabeordner geändert: Das geladene Profil gehört nicht mehr dazu.</summary>
    private void ForgetProfileIfOther()
    {
        if (_profile is null || IsCurrent(_profileKey!.Value.Output, _profileKey.Value.Customer)) return;
        _profile = null;
        _profileKey = null;
        SavedCredentials.Clear();
        ProfileRuns.Clear();
        RunLocations.Clear();
        CredentialTemplateNote = "";
        ProfileStatus = "Kunde oder Ausgabeordner geändert: Profil bei Bedarf neu laden.";
        OnPropertyChanged(nameof(HasProfile));
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    private bool IsCurrent(string output, string customer) =>
        string.Equals(output, OutputDirectory.Trim(), StringComparison.OrdinalIgnoreCase)
        && string.Equals(customer, Customer.Trim(), StringComparison.OrdinalIgnoreCase);

    // ---------- Geräteliste: Vorschläge aus dem Profil ----------

    /// <summary>
    /// Für eine neue Zeile: Plattform und Abwahl aus dem letzten Lauf übernehmen, Geräte markieren, die das Profil nicht kennt.
    /// Die Abwahl ist ein Vorschlag wie eine Entscheidung des Technikers: Die automatische Auswahl ändert sie nicht.
    /// </summary>
    /// <param name="manual">Von Hand eingetragen: Diese ausdrückliche Wahl hebt eine Abwahl aus dem Profil nicht auf.</param>
    private void ApplyProfileTo(TargetItem item, bool manual)
    {
        if (_profile is null) return;
        var notes = new List<string>();
        if (item.PlatformEditable
            && _profile.DevicePlatforms.FirstOrDefault(e => DeviceList.SameAddress(e.Address, item.Address)) is { } saved
            && PlatformOption.Options.FirstOrDefault(o => string.Equals(o.Id, saved.Platform, StringComparison.OrdinalIgnoreCase)) is { } option)
        {
            item.Platform = option;
            notes.Add("Plattform aus Profil");
        }
        if (!manual && _profile.Deselected.Any(a => DeviceList.SameAddress(a, item.Address)))
        {
            item.Suggest(false);
            notes.Add("abgewählt laut Profil");
        }
        // Ohne bekannte Liste (erstes Profil) wäre sonst alles „neu“.
        item.IsNew = _profile.KnownTargets.Count > 0 && !_profile.KnownTargets.Any(a => DeviceList.SameAddress(a, item.Address));
        if (item.IsNew) notes.Insert(0, "neu");
        // Vorschläge sichtbar machen: Sie wirken sonst still (Plattform bestimmt, wohin Zugangsdaten gehen).
        item.ProfileNote = string.Join(", ", notes);
    }

    // ---------- Zugangsdaten: Vorlagen ----------

    /// <summary>
    /// Füllt das Formular mit einer Vorlage aus dem Profil; das Kennwort gibt der Techniker ein und fügt wie gewohnt hinzu.
    /// Eine Vorlage nur für bestimmte Geräte wird nicht still wieder an dieselben Adressen gebunden: Inzwischen kann dort
    /// ein anderes Gerät stehen. „Nur markierte Geräte“ ist dann vorgewählt, markieren muss der Techniker selbst.
    /// </summary>
    [RelayCommand]
    private void ApplySavedCredential(SavedCredentialItem? item)
    {
        if (item is null) return;
        var c = item.Credential;
        if (KindOption.Options.FirstOrDefault(o => o.Value == c.Kind) is not { } kind) return;
        NewKind = kind;
        NewProfileName = c.Name;
        NewUserName = c.Kind is CredentialKind.SnmpCommunity or CredentialKind.ApiKey ? "" : c.UserName ?? "";
        if (c.Kind == CredentialKind.UserPassword)
            NewPurpose = PurposeOption.Options.FirstOrDefault(o => o.Value == c.Purpose) ?? NewPurpose;
        if (c.Kind == CredentialKind.SshKey)
        {
            NewSshPurpose = PurposeOption.SshOptions.FirstOrDefault(o => o.Value == c.Purpose) ?? NewSshPurpose;
            NewKeyFile = c.KeyFile ?? "";
        }
        if (c.Kind == CredentialKind.SnmpV3)
        {
            NewSnmpAuth = SnmpAuthOption.Options.FirstOrDefault(o => o.Value == c.SnmpAuth) ?? SnmpAuthOption.Default;
            NewSnmpPriv = SnmpPrivOption.Options.FirstOrDefault(o => o.Value == c.SnmpPriv) ?? SnmpPrivOption.Default;
        }
        if (c.Kind == CredentialKind.ApiKey)
            NewKeyPlatform = KeyPlatforms.FirstOrDefault(p => string.Equals(p.Id, c.UserName, StringComparison.OrdinalIgnoreCase)) ?? NewKeyPlatform;
        var secret = c.Kind switch
        {
            CredentialKind.SnmpCommunity => "die Community",
            CredentialKind.ApiKey => "den API-Schlüssel",
            CredentialKind.ApiToken => "das Secret",
            CredentialKind.SnmpV3 => "die Passphrasen",
            CredentialKind.SshKey => c.Purpose == CredentialPurpose.Network ? "die Passphrase (falls nötig) und gegebenenfalls das enable-Kennwort" : "die Passphrase (falls nötig)",
            _ when c.Purpose == CredentialPurpose.Network => "das Kennwort und gegebenenfalls das enable-Kennwort",
            _ => "das Kennwort",
        };
        if (c.RestrictTo is { Count: > 0 } only)
        {
            NewOnlyMarked = true;
            CredentialTemplateNote = $"Vorlage „{c.Name}“ übernommen. Sie galt nur für {string.Join(", ", only)}. Bitte prüfen, ob die Adressen noch zu "
                                     + $"denselben Geräten gehören, diese in der Liste markieren, dann {secret} eingeben und hinzufügen.";
        }
        else
        {
            NewOnlyMarked = false;
            CredentialTemplateNote = $"Vorlage „{c.Name}“ übernommen: {secret} eingeben und hinzufügen.";
        }
    }

    // ---------- Speichern beim Laufstart ----------

    /// <summary>
    /// Schreibt Projektangaben, Geräteauswahl, Zugangsprofile ohne Geheimnis und den neuen Lauf ins Profil. Ein Fehler hier hält
    /// den Lauf nicht auf; er erscheint im Ergebnis.
    /// </summary>
    private async Task SaveProfileAsync(IRunHandle run, IReadOnlyCollection<string> deselected)
    {
        var project = _project!;
        var customer = project.Customer;
        var output = project.OutputDirectory;
        var now = new CustomerProfile
        {
            Customer = customer,
            // Wie eingegeben: Ohne Bereich ergänzt die Prüfung den eigenen Rechner, das gehört nicht ins Profil.
            Ranges = RunPlanning.SplitList(RangesText),
            Exclusions = RunPlanning.SplitList(ExclusionsText),
            ManualTargets = RunPlanning.SplitList(ManualTargetsText),
            UseDiscovery = UseDiscovery,
            NetworkDevices = [.. project.NetworkDevices],
            Parallelism = project.Parallelism,
            ConnectionTimeoutSeconds = project.ConnectionTimeoutSeconds,
            CollectorTimeoutMinutes = project.CollectorTimeoutMinutes,
            Ups = project.Ups,
            Map = project.Map,
            DevicePlatforms = Targets.Where(t => t.PlatformEditable && t.Platform.Id is not null).Select(t => new NetworkDeviceEntry(t.Address, t.Platform.Id!)).ToList(),
            Deselected = [.. deselected],
            KnownTargets = Targets.Select(t => t.Address).ToList(),
            Credentials = Credentials.Select(c => SavedCredential.From(c.Profile)).ToList(),
        };
        var runId = run.RunId;
        var started = run.Started;
        var runDirectory = run.Directory;
        try
        {
            var (before, after) = await Task.Run(() =>
            {
                var customerDir = RunStore.CustomerDirectory(output, customer);
                var before = _profiles.Update(output, customer, p =>
                {
                    p.Ranges = now.Ranges;
                    p.Exclusions = now.Exclusions;
                    p.ManualTargets = now.ManualTargets;
                    p.UseDiscovery = now.UseDiscovery;
                    p.NetworkDevices = now.NetworkDevices;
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
                    var runs = RunLocator.WithFolderRuns(p.Runs, customerDir, customer).Where(e => !RunLocator.Same(e, runId, started)).ToList();
                    runs.Insert(0, new RunEntry(runId, started, RunLocator.StoredPath(customerDir, runDirectory)));
                    p.Runs = runs;
                    p.Saved = DateTimeOffset.Now;
                });
                return (before, _profiles.Load(output, customer));
            });
            if (after is not null && IsCurrent(output, customer)) SetProfile(after, output, customer);
            ProfileSaveNote = ProfileChanges.Describe(before, now);
            // Ein eben angelegter Kunde soll gleich in der Auswahl stehen.
            if (before is null) _ = RefreshCustomersAsync();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ProfileSaveNote = "Kundenprofil nicht gespeichert: " + ex.Message;
        }
    }

    // ---------- Frühere Läufe ----------

    private async Task ReloadProfileRunsAsync()
    {
        if (_profile is not { } profile || _profileKey is not { } key)
        {
            ProfileRuns.Clear();
            return;
        }
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        // Nur die jüngste Anfrage zeigt ihr Ergebnis: Ein älteres Neuladen (z. B. aus „Neuer Lauf“) darf eine frischere Liste nicht überschreiben.
        var generation = ++_profileRunsGeneration;
        List<ProfileRunItem> items;
        try
        {
            items = await Task.Run(() => RunLocator.WithFolderRuns(profile.Runs, customerDir, key.Customer)
                .Select(e => FullPathOf(customerDir, e) is { } full
                    ? LocalPaths.IsLocal(full)
                        ? new ProfileRunItem(e, full, RunLocator.Matches(full, key.Customer, e))
                        : new ProfileRunItem(e, full, false, remote: true)
                    : new ProfileRunItem(e, e.Path, false))
                .ToList());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            if (generation == _profileRunsGeneration) ProfileStatus = "Läufe nicht lesbar: " + ex.Message;
            return;
        }
        if (_profileKey != key || generation != _profileRunsGeneration) return;
        ProfileRuns.Clear();
        foreach (var item in items) ProfileRuns.Add(item);
    }

    /// <summary>Null bei einem Pfad, den Windows nicht kennt (von Hand bearbeitete Datei).</summary>
    private static string? FullPathOf(string customerDir, RunEntry entry)
    {
        try
        {
            return RunLocator.FullPath(customerDir, entry);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    /// <summary>Weitere Laufordner aus dem Profil für die Auswahl „Mit früherem Lauf vergleichen“.</summary>
    private List<string> ProfileRunDirectories()
    {
        if (_profile is not { } profile || _profileKey is not { } key) return [];
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        return profile.Runs.Select(e => FullPathOf(customerDir, e)).OfType<string>().Where(LocalPaths.IsLocal).ToList();
    }

    [RelayCommand]
    private async Task OpenProfileRunAsync(ProfileRunItem? item)
    {
        // Nochmals prüfen: Seit dem Anzeigen kann der Ordner gewechselt haben.
        if (item is null || _profileKey is not { } key || !await Task.Run(() => RunLocator.Matches(item.FullPath, key.Customer, item.Entry))) return;
        // Außerhalb des Kundenordners (Archiv, von Hand eingetragen): erst nach Rückfrage mit dem vollen Pfad.
        var customerDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(RunStore.CustomerDirectory(key.Output, key.Customer)));
        if (!item.FullPath.StartsWith(customerDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            && !_shell.Confirm($"Diesen Laufordner außerhalb des Kundenordners im Explorer öffnen?\n\n{item.FullPath}"))
            return;
        _shell.Open(item.FullPath);
    }

    /// <summary>Neuen Ort von Hand wählen; übernommen wird er nur, wenn dort genau dieser Lauf liegt.</summary>
    [RelayCommand]
    private async Task CorrectRunPathAsync(ProfileRunItem? item)
    {
        if (item is null || _profileKey is not { } key) return;
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        var folder = _shell.PickFolder(Directory.Exists(customerDir) ? customerDir : key.Output, "Neuen Ort des Laufordners wählen");
        if (folder is null) return;
        if (!LocalPaths.IsLocal(folder))
        {
            ProfileStatus = "Läufe auf Netzwerkfreigaben prüft ITDoku nicht (das wäre eine Anmeldung ohne Zielbereich-Prüfung). Nichts geändert.";
            return;
        }
        if (!await Task.Run(() => RunLocator.Matches(folder, key.Customer, item.Entry)))
        {
            ProfileStatus = $"In {folder} liegt nicht der Lauf vom {item.Label} (run.json fehlt oder gehört zu einem anderen Kunden oder Lauf). Nichts geändert.";
            return;
        }
        await UpdateProfileAsync(key, p => Relocate(p, customerDir, key.Customer, item.Entry, folder), $"Pfad des Laufs vom {item.Label} korrigiert.");
    }

    /// <summary>Sucht alle nicht gefundenen Läufe im Kundenordner und in den Ablageorten (an der Lauf-ID).</summary>
    [RelayCommand]
    private async Task SearchMissingRunsAsync()
    {
        if (_profile is not { } profile || _profileKey is not { } key) return;
        var missing = ProfileRuns.Where(r => r.Missing).Select(r => r.Entry).ToList();
        if (missing.Count == 0)
        {
            ProfileStatus = "Alle Läufe sind an ihrem Ort.";
            return;
        }
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        var locations = profile.RunLocations.ToList();
        List<(RunEntry Entry, string? Dir)> found;
        try
        {
            found = await Task.Run(() => missing
                .Select(e => (Entry: e, Dir: RunLocator.Search(customerDir, key.Customer, e, locations)))
                .Where(x => x.Dir is not null).ToList());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ProfileStatus = "Suche nicht möglich: " + ex.Message;
            return;
        }
        if (found.Count == 0)
        {
            ProfileStatus = $"{missing.Count} nicht gefunden. Einen Ablageort hinzufügen oder den Pfad von Hand korrigieren.";
            return;
        }
        await UpdateProfileAsync(key, p =>
        {
            foreach (var (entry, dir) in found) Relocate(p, customerDir, key.Customer, entry, dir!);
        }, $"{found.Count} von {missing.Count} wiedergefunden.");
    }

    /// <summary>Nimmt nur den Eintrag aus der Liste; der Laufordner bleibt unberührt.</summary>
    [RelayCommand]
    private async Task RemoveProfileRunAsync(ProfileRunItem? item)
    {
        if (item is null || _profileKey is not { } key) return;
        var customerDir = RunStore.CustomerDirectory(key.Output, key.Customer);
        // Nur ablehnen, was beim nächsten Speichern ohnehin wieder aufgenommen würde (dieselbe Regel wie in WithFolderRuns).
        if (item.Found && string.Equals(Path.GetDirectoryName(item.FullPath), Path.TrimEndingDirectorySeparator(Path.GetFullPath(customerDir)), StringComparison.OrdinalIgnoreCase)
            && await Task.Run(() => RunLocator.HasRawData(item.FullPath)))
        {
            ProfileStatus = "Dieser Lauf liegt im Kundenordner und erscheint deshalb immer in der Liste.";
            return;
        }
        if (!_shell.Confirm($"Den Lauf vom {item.Label} aus der Liste des Kundenprofils nehmen?\n\n{item.FullPath}\n\nDer Laufordner selbst wird nicht gelöscht oder verändert."))
            return;
        await UpdateProfileAsync(key, p => p.Runs.RemoveAll(e => RunLocator.Same(e, item.Entry.RunId, item.Entry.Started)), $"Lauf vom {item.Label} aus der Liste genommen.");
    }

    [RelayCommand]
    private async Task AddRunLocationAsync()
    {
        if (_profileKey is not { } key) return;
        var folder = _shell.PickFolder(key.Output, "Ablageort für frühere Läufe wählen");
        if (folder is null) return;
        if (!LocalPaths.IsLocal(folder))
        {
            ProfileStatus = "Netzwerkfreigaben als Ablageort durchsucht ITDoku nicht (das wäre eine Anmeldung ohne Zielbereich-Prüfung). Den Ordner vorher lokal oder auf den Stick kopieren.";
            return;
        }
        string full;
        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            ProfileStatus = "Ungültiger Ordner: " + ex.Message;
            return;
        }
        await UpdateProfileAsync(key, p =>
        {
            if (!p.RunLocations.Contains(full, StringComparer.OrdinalIgnoreCase)) p.RunLocations.Add(full);
        }, $"Ablageort {full} hinzugefügt. „Fehlende suchen“ sucht auch dort.");
    }

    [RelayCommand]
    private async Task RemoveRunLocationAsync(string? location)
    {
        if (location is null || _profileKey is not { } key) return;
        await UpdateProfileAsync(key, p => p.RunLocations.RemoveAll(l => string.Equals(l, location, StringComparison.OrdinalIgnoreCase)),
            $"Ablageort {location} entfernt (die Ordner bleiben).");
    }

    private static void Relocate(CustomerProfile p, string customerDir, string customer, RunEntry entry, string folder)
    {
        if (RunLocator.EntryFor(customerDir, customer, folder) is not { } moved) return;
        p.Runs.RemoveAll(e => RunLocator.Same(e, entry.RunId, entry.Started));
        p.Runs.Add(moved);
        p.Runs = p.Runs.OrderByDescending(e => e.Started).ToList();
    }

    private async Task UpdateProfileAsync((string Output, string Customer) key, Action<CustomerProfile> change, string done)
    {
        try
        {
            var after = await Task.Run(() =>
            {
                _profiles.Update(key.Output, key.Customer, change);
                return _profiles.Load(key.Output, key.Customer);
            });
            if (_profileKey != key) return;
            if (after is not null) SetProfile(after, key.Output, key.Customer);
            ProfileStatus = done;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            ProfileStatus = "Kundenprofil nicht gespeichert: " + ex.Message;
            return;
        }
        await ReloadProfileRunsAsync();
    }
}
