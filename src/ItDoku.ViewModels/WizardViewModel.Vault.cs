using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.ViewModels;

/// <summary>
/// Optionaler Tresor je Kunde: Geheimnisse ausgewählter Zugangsprofile verschlüsselt im Kundenordner. Standard bleibt „nicht
/// speichern“; geöffnet wird nur über „Tresor öffnen“ mit dem Hauptkennwort, gespeichert beim Laufstart. Ein Wechsel von
/// Kunde oder Ausgabeordner schließt ihn und nimmt seine Profile und Vorlagen aus der Liste, damit Angaben des einen Kunden
/// weder an Geräte noch in Tresor oder Profil eines anderen gehen.
/// </summary>
public sealed partial class WizardViewModel
{
    private readonly ICustomerVaults _vaults;
    private VaultSession? _vault;
    /// <summary>Für welchen Kunden zuletzt ein Tresor offen war (auch nach dem Schließen, bis Kunde oder Ordner wechseln).</summary>
    private (string Output, string Customer)? _vaultFor;
    /// <summary>Einträge des offenen Tresors; Vorlagen nur für bestimmte Geräte holen ihr Geheimnis von hier.</summary>
    private readonly Dictionary<string, VaultEntry> _vaultEntries = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Fenster geschlossen: Eine danach fertig gewordene Schlüsselableitung wird sofort wieder verworfen.</summary>
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VaultCanCreate), nameof(VaultCanOpen))]
    public partial bool VaultExists { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VaultCanCreate), nameof(VaultCanOpen))]
    public partial bool VaultOpen { get; set; }

    /// <summary>Schlüsselableitung läuft (spürbar): Tresor-Knöpfe und Weiter/Zurück gesperrt, damit kein Lauf ohne seine Profile startet.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VaultIdle))]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand))]
    public partial bool VaultBusy { get; set; }

    public bool VaultIdle => !VaultBusy;
    public bool VaultCanCreate => !VaultExists && !VaultOpen;
    public bool VaultCanOpen => VaultExists && !VaultOpen;
    [ObservableProperty] public partial string VaultStatus { get; set; } = "";
    /// <summary>Ergebnis des Speicherns beim Laufstart (im Ergebnis-Schritt).</summary>
    [ObservableProperty] public partial string VaultSaveNote { get; set; } = "";

    public int VaultMinPasswordLength => CustomerVaults.MinPasswordLength;

    private const string VaultUnusable = "Tresor nicht verwendbar: ";

    private (string Output, string Customer)? VaultTarget()
    {
        var output = OutputDirectory.Trim();
        var customer = Customer.Trim();
        return output.Length == 0 || customer.Length == 0 ? null : (output, customer);
    }

    private static bool IsVaultProblem(Exception ex) => IsFileProblem(ex) || ex is ObjectDisposedException;

    /// <summary>Gibt es für den Kunden einen Tresor? (Beim Schritt Geräte und nach einem Kundenwechsel.)</summary>
    public async Task RefreshVaultAsync()
    {
        if (VaultOpen) return;
        if (VaultTarget() is not { } t)
        {
            VaultExists = false;
            VaultStatus = "";
            return;
        }
        try
        {
            var exists = await Task.Run(() => _vaults.Exists(t.Output, t.Customer));
            if (!IsCurrent(t.Output, t.Customer) || VaultOpen) return;
            VaultExists = exists;
            if (VaultStatus.StartsWith(VaultUnusable, StringComparison.Ordinal)) VaultStatus = "";
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            if (!IsCurrent(t.Output, t.Customer)) return;
            VaultExists = false;
            VaultStatus = VaultUnusable + ex.Message;
        }
    }

    /// <summary>Legt den Tresor an (Hauptkennwort zweimal); danach ist er offen und noch leer.</summary>
    public async Task<bool> CreateVaultAsync(SecureString password, SecureString repeat)
    {
        if (VaultTarget() is not { } t || VaultOpen || VaultBusy) return false;
        if (CustomerVaults.PasswordProblem(password, repeat) is { } problem)
        {
            VaultStatus = problem;
            return false;
        }
        VaultBusy = true;
        try
        {
            var session = await Task.Run(() => _vaults.Create(t.Output, t.Customer, password));
            if (!SetVault(session, t))
            {
                VaultStatus = $"Tresor für „{t.Customer}“ angelegt, aber inzwischen geschlossen (Kunde oder Ordner gewechselt).";
                return false;
            }
            VaultStatus = "Tresor angelegt. Profile mit Häkchen „Im Tresor“ werden beim Laufstart verschlüsselt gespeichert. "
                          + "Das Hauptkennwort lässt sich nicht wiederherstellen.";
            return true;
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            VaultStatus = "Tresor nicht angelegt: " + ex.Message;
            return false;
        }
        finally
        {
            VaultBusy = false;
        }
    }

    /// <summary>Öffnet den Tresor: Profile für alle passenden Geräte kommen gleich in die Liste, gerätegebundene über ihre Vorlage.</summary>
    public async Task<bool> OpenVaultAsync(SecureString password)
    {
        if (VaultTarget() is not { } t || VaultOpen || VaultBusy) return false;
        if (password.Length == 0)
        {
            VaultStatus = "Bitte das Hauptkennwort eingeben.";
            return false;
        }
        VaultBusy = true;
        try
        {
            var (session, entries) = await Task.Run(() => _vaults.Open(t.Output, t.Customer, password));
            if (!SetVault(session, t))
            {
                foreach (var e in entries) e.Dispose();
                return false;
            }
            VaultStatus = TakeVaultEntries(entries);
            return true;
        }
        catch (VaultUnlockException)
        {
            // GCM unterscheidet nicht zwischen falschem Kennwort und veränderter Datei; angelegt wird hier nie etwas.
            VaultStatus = "Hauptkennwort falsch oder Tresor beschädigt. Der Tresor bleibt unverändert.";
            return false;
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            VaultStatus = "Tresor nicht geöffnet: " + ex.Message;
            return false;
        }
        finally
        {
            VaultBusy = false;
        }
    }

    /// <summary>Neues Hauptkennwort; der Inhalt bleibt.</summary>
    public async Task<bool> ChangeVaultPasswordAsync(SecureString password, SecureString repeat)
    {
        if (_vault is not { } old || VaultBusy) return false;
        if (CustomerVaults.PasswordProblem(password, repeat) is { } problem)
        {
            VaultStatus = problem;
            return false;
        }
        VaultBusy = true;
        try
        {
            var next = await Task.Run(() => _vaults.ChangePassword(old, password));
            // Ehrlich bleiben: Sicherungen oder alte Kopien der Datei öffnet weiter das alte Kennwort.
            const string copies = " Ältere Kopien der Datei (Sicherungen) bleiben mit dem alten lesbar; bei Verdacht die Gerätekennwörter ändern.";
            if (_vault != old || _disposed)
            {
                // Inzwischen Kunde oder Ordner gewechselt (oder Fenster zu): Der Status gehört jetzt dem neuen Kunden.
                next.Dispose();
                return true;
            }
            _vault = next;
            old.Dispose();
            VaultStatus = "Hauptkennwort geändert. Diese Datei öffnet nur noch das neue." + copies;
            return true;
        }
        catch (Exception ex) when (IsVaultProblem(ex))
        {
            VaultStatus = "Hauptkennwort nicht geändert: " + ex.Message;
            return false;
        }
        finally
        {
            VaultBusy = false;
        }
    }

    [RelayCommand]
    private void CloseVault()
    {
        CloseVaultSession();
        VaultStatus = "Tresor geschlossen. Die Profile daraus bleiben für diesen Lauf in der Liste, gespeichert wird nichts.";
    }

    [RelayCommand]
    private async Task DeleteVaultAsync()
    {
        if (VaultTarget() is not { } t || VaultBusy) return;
        if (!_shell.Confirm($"Tresor des Kunden „{t.Customer}“ endgültig löschen?\n\nDie darin gespeicherten Kennwörter und Schlüssel sind danach "
                            + "weg; es gibt keine Wiederherstellung. Die Profile in der Liste dieses Laufs bleiben.")) return;
        VaultBusy = true;
        try
        {
            await Task.Run(() => _vaults.Delete(t.Output, t.Customer));
            if (!IsCurrent(t.Output, t.Customer)) return;
            CloseVaultSession();
            // Die Profile bleiben für diesen Lauf, aber ohne Häkchen und ohne Herkunft „Tresor“: Ein im selben Lauf neu
            // angelegter Tresor bekäme sonst genau die eben ausdrücklich gelöschten Geheimnisse zurück.
            foreach (var c in Credentials)
            {
                c.FromVault = false;
                c.SaveInVault = false;
            }
            VaultExists = false;
            VaultStatus = "Tresor gelöscht.";
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            VaultStatus = "Tresor nicht gelöscht: " + ex.Message;
        }
        finally
        {
            VaultBusy = false;
        }
    }

    /// <summary>Übernimmt die neue Sitzung, wenn Kunde und Ordner noch dieselben sind und das Fenster offen ist; sonst verworfen.</summary>
    private bool SetVault(VaultSession session, (string Output, string Customer) target)
    {
        if (_disposed || !IsCurrent(target.Output, target.Customer))
        {
            session.Dispose();
            return false;
        }
        _vault = session;
        _vaultFor = target;
        VaultExists = true;
        VaultOpen = true;
        return true;
    }

    /// <summary>Übernimmt die Einträge; liefert den Hinweis, was übernommen wurde und was nicht.</summary>
    private string TakeVaultEntries(List<VaultEntry> entries)
    {
        var added = new List<string>();
        var present = new List<string>();
        var bound = new List<string>();
        var failed = new List<string>();
        foreach (var e in entries)
        {
            var c = e.Credential;
            RememberVaultEntry(e);
            // Gerätegebunden: nie still wieder an dieselben Adressen (dort kann inzwischen ein anderes Gerät stehen).
            if (c.RestrictTo is { Count: > 0 })
            {
                bound.Add(c.Name);
                continue;
            }
            // z. B. nach „Schließen“ und erneutem Öffnen: Das Profil steht schon in der Liste.
            if (Credentials.Any(x => string.Equals(x.Name, c.Name, StringComparison.OrdinalIgnoreCase)))
            {
                present.Add(c.Name);
                continue;
            }
            if (CredentialFromVault(e, onlyMarked: false, out var item, out _) is { } problem)
            {
                failed.Add($"{c.Name}: {problem}");
                continue;
            }
            Credentials.Add(item!);
            added.Add(c.Name);
        }
        var text = entries.Count == 0
            ? "Tresor geöffnet; er ist noch leer."
            : $"Tresor geöffnet: {Count(added.Count, "Zugangsprofil", "Zugangsprofile")} übernommen.";
        if (present.Count > 0) text += $" Schon in der Liste: {string.Join(", ", present)}.";
        if (bound.Count > 0)
            text += $" Nur für bestimmte Geräte (Geräte markieren, dann bei der Vorlage „Übernehmen“): {string.Join(", ", bound)}.";
        if (failed.Count > 0) text += " Nicht übernommen: " + string.Join(" ", failed);
        return text;
    }

    /// <summary>Eintrag (übernimmt die Freigabe) samt Vorlage „Geheimnis im Tresor“.</summary>
    private void RememberVaultEntry(VaultEntry e)
    {
        if (_vaultEntries.Remove(e.Credential.Name, out var older)) older.Dispose();
        _vaultEntries[e.Credential.Name] = e;
        ShowAsTemplate(e.Credential, inVault: true);
    }

    /// <summary>Profil aus einem Tresor-Eintrag über dieselbe Prüfung wie das Formular (ein SSH-Schlüssel ohne Passphrase hat kein Geheimnis).</summary>
    private string? CredentialFromVault(VaultEntry e, bool onlyMarked, out CredentialItem? item, out List<string> skipped)
    {
        using var empty = new SecureString();
        return TryCreateCredential(SpecOf(e.Credential), onlyMarked, e.Secret ?? empty, e.Privacy, e.Enable, out item, out skipped, fromVault: true);
    }

    private static CredentialSpec SpecOf(SavedCredential c) => new(c.Name, c.Kind, c.UserName ?? "", c.Purpose, c.KeyFile, c.SnmpAuth, c.SnmpPriv);

    private static VaultEntry ToVaultEntry(CredentialProfile p) =>
        new(SavedCredential.From(p), p.Secret?.Copy(), p.PrivacySecret?.Copy(), p.EnableSecret?.Copy());

    /// <summary>Vorlage anzeigen oder (mit der Fassung aus dem Tresor) ersetzen.</summary>
    private void ShowAsTemplate(SavedCredential c, bool inVault)
    {
        var item = new SavedCredentialItem(c, inVault);
        var index = SavedCredentials.ToList().FindIndex(s => string.Equals(s.Name, c.Name, StringComparison.OrdinalIgnoreCase));
        if (index < 0) SavedCredentials.Add(item);
        else SavedCredentials[index] = item;
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    /// <summary>
    /// Vorlage mit Geheimnis aus dem offenen Tresor: gleich als Profil hinzufügen. Gerätegebundene erst, wenn Geräte markiert
    /// sind; sonst bleibt die Vorlage mit „Nur markierte“ im Formular und der Hinweis sagt, was fehlt. Liefert false, wenn es
    /// keine solche Vorlage ist.
    /// </summary>
    private bool TryApplyFromVault(SavedCredentialItem item)
    {
        var c = item.Credential;
        if (_vault is null || !item.InVault || !_vaultEntries.TryGetValue(c.Name, out var e)) return false;
        var bound = c.RestrictTo is { Count: > 0 };
        // Auch wenn der Techniker danach das Kennwort von Hand eingibt: Ein gerätegebundenes Profil gilt nie still für alle.
        NewOnlyMarked = bound;
        if (bound && MarkedCount == 0)
        {
            CredentialTemplateNote = $"„{c.Name}“ galt nur für {string.Join(", ", c.RestrictTo!)}. Bitte prüfen, ob die Adressen noch zu denselben "
                                     + "Geräten gehören, diese in der Liste markieren und dann erneut „Übernehmen“ (das Geheimnis kommt aus dem Tresor).";
            return true;
        }
        if (CredentialFromVault(e, bound, out var created, out var skipped) is { } problem)
        {
            CredentialTemplateNote = $"„{c.Name}“ aus dem Tresor nicht hinzugefügt: {problem}";
            return true;
        }
        Credentials.Add(created!);
        ResetCredentialForm();
        CredentialTemplateNote = $"„{c.Name}“ mit Geheimnis aus dem Tresor hinzugefügt." + (skipped.Count > 0 ? " Es " + NotForText(skipped) : "");
        return true;
    }

    /// <summary>Beim Laufstart: angehakte Profile in den Tresor, abgehakte aus dem Tresor; alle übrigen Einträge bleiben.</summary>
    private async Task SaveVaultAsync()
    {
        VaultSaveNote = "";
        var keep = Credentials.Where(c => c.SaveInVault).ToList();
        var drop = Credentials.Where(c => c.FromVault && !c.SaveInVault).ToList();
        if (keep.Count == 0 && drop.Count == 0) return;
        if (_vault is not { } vault)
        {
            if (keep.Count > 0) VaultSaveNote = "Tresor nicht offen: Profile mit Häkchen „Im Tresor“ wurden nicht gespeichert.";
            return;
        }
        var upserts = keep.Select(c => ToVaultEntry(c.Profile)).ToList();
        var remove = drop.Select(c => c.Profile.Name).ToList();
        try
        {
            await Task.Run(() => _vaults.Save(vault, upserts, remove));
            // Ab jetzt wie aus dem Tresor geholt (Häkchen weg entfernt beim nächsten Speichern); Vorlagen auf den neuen Stand.
            foreach (var c in keep)
            {
                c.FromVault = true;
                if (_vault == vault) RememberVaultEntry(ToVaultEntry(c.Profile));
            }
            foreach (var c in drop)
            {
                c.FromVault = false;
                if (_vaultEntries.Remove(c.Profile.Name, out var gone))
                {
                    gone.Dispose();
                    ShowAsTemplate(gone.Credential, inVault: false);
                }
            }
            VaultSaveNote = $"Tresor gespeichert: {Count(keep.Count, "Zugangsprofil", "Zugangsprofile")}"
                            + (drop.Count > 0 ? $", {drop.Count} entfernt" : "") + ".";
        }
        catch (Exception ex) when (IsVaultProblem(ex))
        {
            VaultSaveNote = "Tresor nicht gespeichert: " + ex.Message;
        }
        finally
        {
            foreach (var u in upserts) u.Dispose();
        }
    }

    /// <summary>Schlüssel überschreiben, Einträge freigeben; Vorlagen zeigen danach wieder „ohne Kennwort“.</summary>
    private void CloseVaultSession()
    {
        _vault?.Dispose();
        _vault = null;
        foreach (var e in _vaultEntries.Values) e.Dispose();
        _vaultEntries.Clear();
        foreach (var s in SavedCredentials.Where(s => s.InVault).ToList()) ShowAsTemplate(s.Credential, inVault: false);
        VaultOpen = false;
    }

    /// <summary>
    /// Kunde oder Ausgabeordner gewechselt: Tresor schließen, seine Profile und die nur aus ihm stammenden Vorlagen entfernen und
    /// kein Profil mehr zum Speichern vormerken. Sonst gingen Angaben dieses Kunden an Geräte, Tresor oder Profil des nächsten.
    /// </summary>
    private void ForgetVaultIfOther()
    {
        if (_vaultFor is { } t && IsCurrent(t.Output, t.Customer)) return;
        if (_vaultFor is not null)
        {
            DropVaultOnlyTemplates();
            CloseVaultSession();
            foreach (var c in Credentials.Where(c => c.FromVault).ToList()) RemoveCredential(c);
            foreach (var c in Credentials) c.SaveInVault = false;
            _vaultFor = null;
            VaultStatus = "Kunde oder Ausgabeordner geändert: Tresor geschlossen, seine Profile aus der Liste genommen.";
        }
        VaultExists = false;
    }

    /// <summary>Vorlagen, die nur aus dem Tresor stammen (nicht im geladenen Kundenprofil), aus der Liste nehmen.</summary>
    private void DropVaultOnlyTemplates()
    {
        foreach (var s in SavedCredentials.Where(s => !InCurrentProfile(s.Name)).ToList()) SavedCredentials.Remove(s);
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    private bool InCurrentProfile(string name) =>
        _profile?.Credentials.Any(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) == true;
}
