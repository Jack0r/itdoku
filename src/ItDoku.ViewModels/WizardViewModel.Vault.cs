using System.Security;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.ViewModels;

/// <summary>
/// Optional vault per customer: secrets of selected credential profiles encrypted in the customer folder. The default stays "do
/// not save"; it is only opened via "Open vault" with the master password, saved at run start. A change of customer or output
/// folder closes it and removes its profiles and templates from the list, so that one customer's details go neither to devices
/// nor into another's vault or profile.
/// </summary>
public sealed partial class WizardViewModel
{
    private readonly ICustomerVaults _vaults;
    private VaultSession? _vault;
    /// <summary>For which customer a vault was last open (also after closing, until customer or folder change).</summary>
    private (string Output, string Customer)? _vaultFor;
    /// <summary>Entries of the open vault; templates only for certain devices fetch their secret from here.</summary>
    private readonly Dictionary<string, VaultEntry> _vaultEntries = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Window closed: a key derivation finishing afterwards is discarded immediately.</summary>
    private bool _disposed;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VaultCanCreate), nameof(VaultCanOpen))]
    public partial bool VaultExists { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VaultCanCreate), nameof(VaultCanOpen))]
    public partial bool VaultOpen { get; set; }

    /// <summary>Key derivation is running (noticeably): vault buttons and Next/Back disabled so that no run starts without its
    /// profiles.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(VaultIdle))]
    [NotifyCanExecuteChangedFor(nameof(NextCommand), nameof(BackCommand))]
    public partial bool VaultBusy { get; set; }

    public bool VaultIdle => !VaultBusy;
    public bool VaultCanCreate => !VaultExists && !VaultOpen;
    public bool VaultCanOpen => VaultExists && !VaultOpen;
    [ObservableProperty] public partial string VaultStatus { get; set; } = "";
    /// <summary>Result of saving at run start (in the Result step).</summary>
    [ObservableProperty] public partial string VaultSaveNote { get; set; } = "";

    public int VaultMinPasswordLength => CustomerVaults.MinPasswordLength;

    private static string VaultUnusable => Tr("Vault not usable: ");

    private (string Output, string Customer)? VaultTarget()
    {
        var output = OutputDirectory.Trim();
        var customer = Customer.Trim();
        return output.Length == 0 || customer.Length == 0 ? null : (output, customer);
    }

    private static bool IsVaultProblem(Exception ex) => IsFileProblem(ex) || ex is ObjectDisposedException;

    /// <summary>Is there a vault for the customer? (At the Devices step and after a customer change.)</summary>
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

    /// <summary>Creates the vault (master password twice); afterwards it is open and still empty.</summary>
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
                VaultStatus = Tr($"Vault for \"{t.Customer}\" created, but meanwhile closed (customer or folder changed).");
                return false;
            }
            VaultStatus = Tr("Vault created. Profiles with \"Save in vault\" checked are saved encrypted when the run starts. The master "
                             + "password cannot be recovered.");
            return true;
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            VaultStatus = Tr($"Vault not created: {ex.Message}");
            return false;
        }
        finally
        {
            VaultBusy = false;
        }
    }

    /// <summary>Opens the vault: profiles for all matching devices go straight into the list, device-bound ones via their
    /// template.</summary>
    public async Task<bool> OpenVaultAsync(SecureString password)
    {
        if (VaultTarget() is not { } t || VaultOpen || VaultBusy) return false;
        if (password.Length == 0)
        {
            VaultStatus = Tr("Enter the master password.");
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
            // GCM does not distinguish between a wrong password and a modified file; nothing is ever created here.
            VaultStatus = Tr("Master password wrong or vault damaged. The vault remains unchanged.");
            return false;
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            VaultStatus = Tr($"Vault not opened: {ex.Message}");
            return false;
        }
        finally
        {
            VaultBusy = false;
        }
    }

    /// <summary>New master password; the content stays.</summary>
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
            // Stay honest: backups or old copies of the file are still opened by the old password.
            string copies = Tr(" Older copies of the file (backups) remain readable with the old one; if in doubt, change the "
                                     + "device passwords.");
            if (_vault != old || _disposed)
            {
                // Customer or folder changed in the meantime (or window closed): the status now belongs to the new customer.
                next.Dispose();
                return true;
            }
            _vault = next;
            old.Dispose();
            VaultStatus = Tr($"Master password changed. Only the new one opens this file now.{copies}");
            return true;
        }
        catch (Exception ex) when (IsVaultProblem(ex))
        {
            VaultStatus = Tr($"Master password not changed: {ex.Message}");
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
        VaultStatus = Tr("Vault closed. Its profiles remain in the list for this run, nothing is saved.");
    }

    [RelayCommand]
    private async Task DeleteVaultAsync()
    {
        if (VaultTarget() is not { } t || VaultBusy) return;
        if (!_shell.Confirm(Tr($"Permanently delete the vault of customer \"{t.Customer}\"?\n\nThe passwords and keys stored in it "
                               + $"will then be gone; there is no recovery. The profiles in this run's list remain."))) return;
        VaultBusy = true;
        try
        {
            await Task.Run(() => _vaults.Delete(t.Output, t.Customer));
            if (!IsCurrent(t.Output, t.Customer)) return;
            CloseVaultSession();
            // The profiles stay for this run, but without checkbox and without the origin "vault": a vault newly created in
            // the same run would otherwise get back exactly the secrets just explicitly deleted.
            foreach (var c in Credentials)
            {
                c.FromVault = false;
                c.SaveInVault = false;
            }
            VaultExists = false;
            VaultStatus = Tr("Vault deleted.");
        }
        catch (Exception ex) when (IsFileProblem(ex))
        {
            VaultStatus = Tr($"Vault not deleted: {ex.Message}");
        }
        finally
        {
            VaultBusy = false;
        }
    }

    /// <summary>Takes over the new session if customer and folder are still the same and the window is open; otherwise
    /// discarded.</summary>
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

    /// <summary>Takes over the entries; returns the hint on what was taken over and what not.</summary>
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
            // Device-bound: never silently bound to the same addresses again (a different device may be there by now).
            if (c.RestrictTo is { Count: > 0 })
            {
                bound.Add(c.Name);
                continue;
            }
            // E.g. after "Close" and reopening: the profile is already in the list.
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
            ? Tr("Vault opened; it is still empty.")
            : Tr($"Vault opened: {Count(added.Count, Tr("credential profile"), Tr("credential profiles"))} added.");
        if (present.Count > 0) text += Tr($" Already in the list: {string.Join(", ", present)}.");
        if (bound.Count > 0)
            text += Tr($" Only for certain devices (mark the devices, then \"Apply\" on the template): {string.Join(", ", bound)}.");
        if (failed.Count > 0) text += Tr($" Not added: {string.Join(" ", failed)}");
        return text;
    }

    /// <summary>Entry (takes over the release) together with the template "Secret in vault".</summary>
    private void RememberVaultEntry(VaultEntry e)
    {
        if (_vaultEntries.Remove(e.Credential.Name, out var older)) older.Dispose();
        _vaultEntries[e.Credential.Name] = e;
        ShowAsTemplate(e.Credential, inVault: true);
    }

    /// <summary>Profile from a vault entry via the same check as the form (an SSH key without passphrase has no
    /// secret).</summary>
    private string? CredentialFromVault(VaultEntry e, bool onlyMarked, out CredentialItem? item, out List<string> skipped)
    {
        using var empty = new SecureString();
        return TryCreateCredential(SpecOf(e.Credential), onlyMarked, e.Secret ?? empty, e.Privacy, e.Enable, out item, out skipped, fromVault: true);
    }

    private static CredentialSpec SpecOf(SavedCredential c) => new(c.Name, c.Kind, c.UserName ?? "", c.Purpose, c.KeyFile, c.SnmpAuth, c.SnmpPriv);

    private static VaultEntry ToVaultEntry(CredentialProfile p) =>
        new(SavedCredential.From(p), p.Secret?.Copy(), p.PrivacySecret?.Copy(), p.EnableSecret?.Copy());

    /// <summary>Show the template or replace it (with the version from the vault).</summary>
    private void ShowAsTemplate(SavedCredential c, bool inVault)
    {
        var item = new SavedCredentialItem(c, inVault);
        var index = SavedCredentials.ToList().FindIndex(s => string.Equals(s.Name, c.Name, StringComparison.OrdinalIgnoreCase));
        if (index < 0) SavedCredentials.Add(item);
        else SavedCredentials[index] = item;
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    /// <summary>
    /// Template with secret from the open vault: add it as a profile right away. Device-bound ones only once devices are
    /// marked; otherwise the template stays in the form with "Marked only" and the hint says what is missing. Returns false if
    /// it is not such a template.
    /// </summary>
    private bool TryApplyFromVault(SavedCredentialItem item)
    {
        var c = item.Credential;
        if (_vault is null || !item.InVault || !_vaultEntries.TryGetValue(c.Name, out var e)) return false;
        var bound = c.RestrictTo is { Count: > 0 };
        // Even if the technician then enters the password by hand: a device-bound profile never silently applies to all.
        NewOnlyMarked = bound;
        if (bound && MarkedCount == 0)
        {
            CredentialTemplateNote = Tr($"\"{c.Name}\" applied only to {string.Join(", ", c.RestrictTo!)}. Check whether the "
                                        + $"addresses still belong to the same devices, mark those in the list and then choose "
                                        + $"\"Apply\" again (the secret comes from the vault).");
            return true;
        }
        if (CredentialFromVault(e, bound, out var created, out var skipped) is { } problem)
        {
            CredentialTemplateNote = Tr($"\"{c.Name}\" from the vault not added: {problem}");
            return true;
        }
        Credentials.Add(created!);
        ResetCredentialForm();
        CredentialTemplateNote = Tr($"\"{c.Name}\" added with the secret from the vault.{(skipped.Count > 0 ? Tr($" It {NotForText(skipped)}") : "")}");
        return true;
    }

    /// <summary>At run start: checked profiles into the vault, unchecked ones out of the vault; all other entries
    /// stay.</summary>
    private async Task SaveVaultAsync()
    {
        VaultSaveNote = "";
        var keep = Credentials.Where(c => c.SaveInVault).ToList();
        var drop = Credentials.Where(c => c.FromVault && !c.SaveInVault).ToList();
        if (keep.Count == 0 && drop.Count == 0) return;
        if (_vault is not { } vault)
        {
            if (keep.Count > 0) VaultSaveNote = Tr("Vault not open: profiles with \"Save in vault\" checked were not saved.");
            return;
        }
        var upserts = keep.Select(c => ToVaultEntry(c.Profile)).ToList();
        var remove = drop.Select(c => c.Profile.Name).ToList();
        try
        {
            await Task.Run(() => _vaults.Save(vault, upserts, remove));
            // From now on as if fetched from the vault (clearing the checkbox removes it at the next save); templates to the
            // new state.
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
            VaultSaveNote = Tr($"Vault saved: {Count(keep.Count, Tr("credential profile"), Tr("credential profiles"))}{(drop.Count > 0 ? Tr($", {drop.Count} removed") : "")}.");
        }
        catch (Exception ex) when (IsVaultProblem(ex))
        {
            VaultSaveNote = Tr($"Vault not saved: {ex.Message}");
        }
        finally
        {
            foreach (var u in upserts) u.Dispose();
        }
    }

    /// <summary>Overwrite keys, release entries; templates then show "without password" again.</summary>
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
    /// Customer or output folder changed: close the vault, remove its profiles and the templates that come only from it, and no
    /// longer keep a profile marked for saving. Otherwise this customer's details would go to devices, vault or profile of the
    /// next one.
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
            VaultStatus = Tr("Customer or output folder changed: vault closed, its profiles removed from the list.");
        }
        VaultExists = false;
    }

    /// <summary>Remove templates that come only from the vault (not in the loaded customer profile) from the list.</summary>
    private void DropVaultOnlyTemplates()
    {
        foreach (var s in SavedCredentials.Where(s => !InCurrentProfile(s.Name)).ToList()) SavedCredentials.Remove(s);
        OnPropertyChanged(nameof(HasSavedCredentials));
    }

    private bool InCurrentProfile(string name) =>
        _profile?.Credentials.Any(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) == true;
}
