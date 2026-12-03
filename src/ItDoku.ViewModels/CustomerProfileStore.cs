using System.Security;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.ViewModels;

/// <summary>Ablage der Kundenprofile (kunde.json); in Tests durch eine Attrappe ersetzbar.</summary>
public interface ICustomerProfiles
{
    IReadOnlyList<string> Customers(string outputRoot);
    /// <summary>Null, wenn es kein Profil gibt; IOException bei unlesbarer Datei.</summary>
    CustomerProfile? Load(string outputRoot, string customer);
    /// <summary>Liest frisch, ändert und schreibt; liefert den Stand davor.</summary>
    CustomerProfile? Update(string outputRoot, string customer, Action<CustomerProfile> change);
}

public sealed class FileCustomerProfiles : ICustomerProfiles
{
    public IReadOnlyList<string> Customers(string outputRoot) => CustomerProfiles.Customers(outputRoot);
    public CustomerProfile? Load(string outputRoot, string customer) => CustomerProfiles.Load(outputRoot, customer);
    public CustomerProfile? Update(string outputRoot, string customer, Action<CustomerProfile> change) => CustomerProfiles.Update(outputRoot, customer, change);
}

/// <summary>Tresor je Kunde (kunde-tresor.json); in Tests durch eine Attrappe ohne Verschlüsselung ersetzbar.</summary>
public interface ICustomerVaults
{
    bool Exists(string outputRoot, string customer);
    VaultSession Create(string outputRoot, string customer, SecureString password);
    /// <summary>Falsches Hauptkennwort: <see cref="VaultUnlockException"/>.</summary>
    (VaultSession Session, List<VaultEntry> Entries) Open(string outputRoot, string customer, SecureString password);
    void Save(VaultSession session, IReadOnlyList<VaultEntry> upserts, IReadOnlyCollection<string> remove);
    VaultSession ChangePassword(VaultSession session, SecureString newPassword);
    void Delete(string outputRoot, string customer);
}

public sealed class FileCustomerVaults : ICustomerVaults
{
    public bool Exists(string outputRoot, string customer) => CustomerVaults.Exists(outputRoot, customer);
    public VaultSession Create(string outputRoot, string customer, SecureString password) => CustomerVaults.Create(outputRoot, customer, password);
    public (VaultSession Session, List<VaultEntry> Entries) Open(string outputRoot, string customer, SecureString password) => CustomerVaults.Open(outputRoot, customer, password);
    public void Save(VaultSession session, IReadOnlyList<VaultEntry> upserts, IReadOnlyCollection<string> remove) => CustomerVaults.Save(session, upserts, remove);
    public VaultSession ChangePassword(VaultSession session, SecureString newPassword) => CustomerVaults.ChangePassword(session, newPassword);
    public void Delete(string outputRoot, string customer) => CustomerVaults.Delete(outputRoot, customer);
}

/// <summary>Ein Lauf aus dem Kundenprofil, wie er in Schritt 1 erscheint.</summary>
public sealed class ProfileRunItem(RunEntry entry, string fullPath, bool found, bool remote = false)
{
    public RunEntry Entry { get; } = entry;
    public string FullPath { get; } = fullPath;
    /// <summary>Am gespeicherten Ort liegt genau dieser Lauf (run.json mit Kunde und Lauf-ID).</summary>
    public bool Found { get; } = found;
    public bool Missing => !Found;
    public string Label => $"{Entry.Started.ToLocalTime():dd.MM.yyyy HH:mm}";
    /// <summary>Netzwerkpfad (oder hinter einer Verknüpfung ins Netz): wird nie geprüft oder geöffnet.</summary>
    public bool Remote { get; } = remote;
    public string State => Found ? "vorhanden" : Remote ? "im Netzwerk, nicht geprüft" : "nicht gefunden";
}

/// <summary>Zugangsprofil aus dem Kundenprofil: Vorlage ohne Kennwort, bei offenem Tresor mit Geheimnis von dort.</summary>
public sealed class SavedCredentialItem(SavedCredential credential, bool inVault = false)
{
    public SavedCredential Credential { get; } = credential;
    public bool InVault { get; } = inVault;
    public string Name => Credential.Name;
    public string Details => string.Join(" · ", new[]
    {
        KindOption.Options.FirstOrDefault(o => o.Value == Credential.Kind)?.Label,
        Credential.Kind == CredentialKind.ApiKey ? null : Credential.UserName,
        Credential.RestrictTo is { Count: > 0 } only ? $"nur für {string.Join(", ", only.Take(3))}{(only.Count > 3 ? " …" : "")}" : null,
        InVault ? "Geheimnis im Tresor" : null,
    }.Where(s => !string.IsNullOrEmpty(s)));
}
