using System.Security;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.ViewModels;

/// <summary>Storage of the customer profiles (customer.json); replaceable by a fake in tests.</summary>
public interface ICustomerProfiles
{
    IReadOnlyList<string> Customers(string outputRoot);
    /// <summary>Null if there is no profile; IOException for an unreadable file.</summary>
    CustomerProfile? Load(string outputRoot, string customer);
    /// <summary>Reads afresh, changes and writes; returns the previous state.</summary>
    CustomerProfile? Update(string outputRoot, string customer, Action<CustomerProfile> change);
}

public sealed class FileCustomerProfiles : ICustomerProfiles
{
    public IReadOnlyList<string> Customers(string outputRoot) => CustomerProfiles.Customers(outputRoot);
    public CustomerProfile? Load(string outputRoot, string customer) => CustomerProfiles.Load(outputRoot, customer);
    public CustomerProfile? Update(string outputRoot, string customer, Action<CustomerProfile> change) => CustomerProfiles.Update(outputRoot, customer, change);
}

/// <summary>Vault per customer (customer-vault.json); replaceable in tests by a fake without encryption.</summary>
public interface ICustomerVaults
{
    bool Exists(string outputRoot, string customer);
    VaultSession Create(string outputRoot, string customer, SecureString password);
    /// <summary>Wrong master password: <see cref="VaultUnlockException"/>.</summary>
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

/// <summary>A run from the customer profile as it appears in step 1.</summary>
public sealed class ProfileRunItem(RunEntry entry, string fullPath, bool found, bool remote = false)
{
    public RunEntry Entry { get; } = entry;
    public string FullPath { get; } = fullPath;
    /// <summary>Exactly this run is at the stored location (run.json with customer and run ID).</summary>
    public bool Found { get; } = found;
    public bool Missing => !Found;
    public string Label => $"{Entry.Started.ToLocalTime().ToString(Texts.DateTimeFormat, Texts.Culture)}";
    /// <summary>Network path (or behind a link into the network): never checked or opened.</summary>
    public bool Remote { get; } = remote;
    public string State => Found ? Tr("present") : Remote ? Tr("on the network, not checked") : Tr("not found");
}

/// <summary>Credential profile from the customer profile: template without password, with an open vault with the secret from
/// there.</summary>
public sealed class SavedCredentialItem(SavedCredential credential, bool inVault = false)
{
    public SavedCredential Credential { get; } = credential;
    public bool InVault { get; } = inVault;
    public string Name => Credential.Name;
    public string Details => string.Join(" · ", new[]
    {
        KindOption.Options.FirstOrDefault(o => o.Value == Credential.Kind)?.Label,
        Credential.Kind == CredentialKind.ApiKey ? null : Credential.UserName,
        Credential.RestrictTo is { Count: > 0 } only ? Tr($"only for {string.Join(", ", only.Take(3))}{(only.Count > 3 ? " …" : "")}") : null,
        InVault ? Tr("Secret in vault") : null,
    }.Where(s => !string.IsNullOrEmpty(s)));
}
