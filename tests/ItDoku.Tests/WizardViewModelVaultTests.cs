using System.Net;
using System.Security;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>
/// Vault in the wizard (fake without encryption; CustomerVaultTests checks the real one): default "do not save", only ticked
/// profiles go into the vault, a wrong password changes nothing, a customer switch removes the vault and its profiles.
/// </summary>
public sealed partial class WizardViewModelTests
{
    private const string VaultPassword = "ZZZ-QA-master-password-1";

    /// <summary>Vaults in memory; secrets as plain text, for tests only.</summary>
    private sealed class FakeVaults : ICustomerVaults
    {
        public sealed record Stored(SavedCredential Credential, string? Secret, string? Privacy, string? Enable);

        public Dictionary<string, (string Password, List<Stored> Entries)> Stores { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<VaultSession> Sessions { get; } = [];
        public bool FailSave { get; set; }
        public int Saves { get; private set; }
        /// <summary>Set: Create, Open and ChangePassword wait for it (like an ongoing key derivation); Entered signals that it
        /// is waiting.</summary>
        public ManualResetEventSlim? Gate { get; set; }
        public ManualResetEventSlim Entered { get; } = new();
        /// <summary>All entries handed out, to check their release.</summary>
        public List<VaultEntry> Handed { get; } = [];

        private static string Key(string output, string customer) => output.Trim() + "|" + customer.Trim();
        private static string? Plain(SecureString? s) => s is null ? null : new NetworkCredential("", s).Password;

        public void Put(string output, string customer, string password, params Stored[] entries) => Stores[Key(output, customer)] = (password, [.. entries]);
        public List<Stored> Entries(string output, string customer = "ZZZ QA Customer") => Stores[Key(output, customer)].Entries;

        private VaultSession NewSession(string output, string customer)
        {
            var session = new VaultSession(output, customer, new byte[16], new byte[32]);
            Sessions.Add(session);
            return session;
        }

        public bool Exists(string outputRoot, string customer) => Stores.ContainsKey(Key(outputRoot, customer));

        public VaultSession Create(string outputRoot, string customer, SecureString password)
        {
            if (Exists(outputRoot, customer)) throw new IOException("ZZZ QA: vault already exists");
            Stores[Key(outputRoot, customer)] = (Plain(password)!, []);
            Wait();
            return NewSession(outputRoot, customer);
        }

        public (VaultSession Session, List<VaultEntry> Entries) Open(string outputRoot, string customer, SecureString password)
        {
            if (!Stores.TryGetValue(Key(outputRoot, customer), out var store)) throw new IOException("ZZZ QA: no vault");
            if (store.Password != Plain(password)) throw new VaultUnlockException("ZZZ QA: wrong password");
            Wait();
            var entries = store.Entries.Select(e => new VaultEntry(e.Credential, Secure(e.Secret), Secure(e.Privacy), Secure(e.Enable))).ToList();
            Handed.AddRange(entries);
            return (NewSession(outputRoot, customer), entries);
        }

        private static SecureString? Secure(string? s) => s is null ? null : CredentialProfile.ToSecure(s);

        public void Save(VaultSession session, IReadOnlyList<VaultEntry> upserts, IReadOnlyCollection<string> remove)
        {
            if (session.IsClosed) throw new ObjectDisposedException("ZZZ QA: session closed");
            if (FailSave) throw new IOException("ZZZ QA: stick removed");
            var key = Key(session.OutputRoot, session.Customer);
            if (!Stores.TryGetValue(key, out var store)) throw new IOException("ZZZ QA: vault deleted");
            var names = new HashSet<string>(remove.Concat(upserts.Select(u => u.Credential.Name)), StringComparer.OrdinalIgnoreCase);
            Stores[key] = (store.Password, [.. store.Entries.Where(e => !names.Contains(e.Credential.Name)),
                .. upserts.Select(u => new Stored(u.Credential, Plain(u.Secret), Plain(u.Privacy), Plain(u.Enable)))]);
            Saves++;
        }

        public VaultSession ChangePassword(VaultSession session, SecureString newPassword)
        {
            var key = Key(session.OutputRoot, session.Customer);
            Stores[key] = (Plain(newPassword)!, Stores[key].Entries);
            Wait();
            return NewSession(session.OutputRoot, session.Customer);
        }

        private void Wait()
        {
            Entered.Set();
            Gate?.Wait(TimeSpan.FromSeconds(30));
        }

        public void Delete(string outputRoot, string customer) => Stores.Remove(Key(outputRoot, customer));
    }

    private static FakeVaults.Stored StoredWindows(string name, string secret, params string[] only) =>
        new(new SavedCredential(name, CredentialKind.UserPassword, @"ZZZQA\admin", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null,
            only.Length == 0 ? null : [.. only]), secret, null, null);

    private static async Task<(WizardViewModel Vm, FakeEngine Engine, FakeShell Shell, FakeVaults Vaults, FakeProfiles Profiles)> VaultSetup(Action<FakeVaults>? fill = null)
    {
        var vaults = new FakeVaults();
        fill?.Invoke(vaults);
        var profiles = new FakeProfiles();
        var (vm, engine, shell) = CreateWith(profiles, vaults: vaults);
        vm.ManualTargetsText = "10.0.0.5 10.0.0.6";
        vm.UseDiscovery = false;
        await GoToTargets(vm);
        return (vm, engine, shell, vaults, profiles);
    }

    [Fact]
    public async Task Without_a_vault_nothing_is_stored_and_checkboxes_do_nothing()
    {
        var (vm, _, _, vaults, profiles) = await VaultSetup();
        Assert.True(vm.VaultCanCreate);
        Assert.False(vm.VaultOpen);
        vm.NewUserName = @"ZZZQA\admin";
        Assert.True(vm.AddCredential(Secret("ZZZ-SECRET-1")));
        Assert.False(vm.Credentials.Single().SaveInVault); // default: do not save
        vm.Credentials.Single().SaveInVault = true;        // no effect without an open vault

        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.Empty(vaults.Stores);
        Assert.Contains("not open", vm.VaultSaveNote);
        Assert.DoesNotContain("ZZZ-SECRET", profiles.Json(FakeOutput, "ZZZ QA Customer")!);
    }

    [Fact]
    public async Task Created_vault_stores_only_checked_profiles()
    {
        var (vm, _, _, vaults, profiles) = await VaultSetup();
        Assert.False(await vm.CreateVaultAsync(Secret("ZZZ-short"), Secret("ZZZ-short")));
        Assert.False(await vm.CreateVaultAsync(Secret(VaultPassword), Secret(VaultPassword + "x")));
        Assert.Empty(vaults.Stores);
        Assert.True(await vm.CreateVaultAsync(Secret(VaultPassword), Secret(VaultPassword)));
        Assert.True(vm.VaultOpen);

        vm.NewProfileName = "With vault";
        vm.NewUserName = @"ZZZQA\admin";
        Assert.True(vm.AddCredential(Secret("ZZZ-SECRET-1")));
        vm.NewProfileName = "Without vault";
        vm.NewUserName = @"ZZZQA\other";
        Assert.True(vm.AddCredential(Secret("ZZZ-SECRET-2")));
        vm.Credentials[0].SaveInVault = true;

        await vm.NextCommand.ExecuteAsync(null);

        var stored = Assert.Single(vaults.Entries(FakeOutput));
        Assert.Equal("With vault", stored.Credential.Name);
        Assert.Equal("ZZZ-SECRET-1", stored.Secret);
        Assert.Contains("Vault saved", vm.VaultSaveNote);
        Assert.DoesNotContain("ZZZ-SECRET", profiles.Json(FakeOutput, "ZZZ QA Customer")!); // customer.json stays without a secret
    }

    [Fact]
    public async Task Wrong_password_changes_nothing_and_right_one_adds_profiles()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword,
            StoredWindows("Domain admin", "ZZZ-SECRET-A"), StoredWindows("Server 5 only", "ZZZ-SECRET-B", "10.0.0.5")));
        Assert.True(vm.VaultCanOpen);

        Assert.False(await vm.OpenVaultAsync(Secret("ZZZ-wrong-password")));
        Assert.Contains("password wrong", vm.VaultStatus);
        Assert.False(vm.VaultOpen);
        Assert.Empty(vm.Credentials);
        Assert.Equal(2, vaults.Entries(FakeOutput).Count);

        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        var item = Assert.Single(vm.Credentials); // device-bound ones not silently bound to the same address again
        Assert.Equal("Domain admin", item.Name);
        Assert.Equal("ZZZ-SECRET-A", item.Profile.RevealSecret());
        Assert.True(item.FromVault);
        Assert.True(item.SaveInVault);
        Assert.Contains("Server 5 only", vm.VaultStatus);

        var bound = vm.SavedCredentials.Single(s => s.Name == "Server 5 only");
        Assert.True(bound.InVault);
        vm.ApplySavedCredentialCommand.Execute(bound);
        Assert.Single(vm.Credentials);
        Assert.Contains("mark those in the list", vm.CredentialTemplateNote);
        // Positive control: marked, it is added with the secret from the vault.
        vm.Targets.Single(t => t.Address == "10.0.0.5").IsMarked = true;
        vm.ApplySavedCredentialCommand.Execute(vm.SavedCredentials.Single(s => s.Name == "Server 5 only"));
        var added = vm.Credentials.Single(c => c.Name == "Server 5 only");
        Assert.Equal(["10.0.0.5"], added.Profile.RestrictTo!);
        Assert.Equal("ZZZ-SECRET-B", added.Profile.RevealSecret());
    }

    [Fact]
    public async Task Unchecked_vault_profile_is_removed_and_others_stay()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword,
            StoredWindows("A", "ZZZ-SECRET-A"), StoredWindows("B", "ZZZ-SECRET-B"), StoredWindows("Bound", "ZZZ-SECRET-C", "10.0.0.5")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vm.Credentials.Single(c => c.Name == "A").SaveInVault = false;
        // Removed from the list is not removed from the vault.
        vm.RemoveCredentialCommand.Execute(vm.Credentials.Single(c => c.Name == "B"));

        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(["B", "Bound"], vaults.Entries(FakeOutput).Select(e => e.Credential.Name).Order());
        Assert.Contains("1 removed", vm.VaultSaveNote);
    }

    [Fact]
    public async Task Customer_change_closes_the_vault_and_drops_its_profiles()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vm.NewProfileName = "By hand";
        vm.NewUserName = @"ZZZQA\other";
        Assert.True(vm.AddCredential(Secret("ZZZ-SECRET-2")));
        vm.Credentials.Single(c => c.Name == "By hand").SaveInVault = true;
        var fromVault = vm.Credentials.Single(c => c.Name == "A").Profile;

        vm.Customer = "ZZZ QA Other Customer";

        Assert.False(vm.VaultOpen);
        Assert.True(vaults.Sessions.Single().IsClosed);
        Assert.Throws<ObjectDisposedException>(() => fromVault.Secret!.Length);
        var left = Assert.Single(vm.Credentials); // Counter-check: manually entered ones remain …
        Assert.Equal("By hand", left.Name);
        Assert.False(left.SaveInVault);           // … but no longer marked for a vault
        Assert.Contains("vault closed", vm.VaultStatus);
    }

    [Fact]
    public async Task Deleting_the_vault_needs_confirmation()
    {
        var (vm, _, shell, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        shell.ConfirmAnswer = false;
        await vm.DeleteVaultCommand.ExecuteAsync(null);
        Assert.True(vaults.Exists(FakeOutput, "ZZZ QA Customer"));
        Assert.Contains("Permanently delete", shell.Confirmations.Single());
        shell.ConfirmAnswer = true;
        await vm.DeleteVaultCommand.ExecuteAsync(null);
        Assert.False(vaults.Exists(FakeOutput, "ZZZ QA Customer"));
        Assert.True(vm.VaultCanCreate);
    }

    [Fact]
    public async Task Failed_vault_save_does_not_stop_the_run()
    {
        var (vm, engine, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vaults.FailSave = true;
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.NotNull(engine.LastRun);
        Assert.Contains("not saved", vm.VaultSaveNote);
    }

    [Fact]
    public async Task Changed_master_password_replaces_the_session()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        Assert.False(await vm.ChangeVaultPasswordAsync(Secret("ZZZ-short"), Secret("ZZZ-short")));
        Assert.True(await vm.ChangeVaultPasswordAsync(Secret("ZZZ-QA-new-password"), Secret("ZZZ-QA-new-password")));
        Assert.True(vaults.Sessions[0].IsClosed);
        Assert.False(vaults.Sessions[1].IsClosed);
        Assert.Equal("ZZZ-QA-new-password", vaults.Stores.Single().Value.Password);
    }

    [Fact]
    public async Task Next_and_back_wait_while_the_vault_opens_and_a_customer_change_meanwhile_discards_it()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        vaults.Gate = new ManualResetEventSlim();
        var open = vm.OpenVaultAsync(Secret(VaultPassword));
        Assert.True(vaults.Entered.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
        Assert.True(vm.VaultBusy);
        Assert.False(vm.NextCommand.CanExecute(null)); // no run start without the profiles that are about to arrive
        Assert.False(vm.BackCommand.CanExecute(null));
        vm.Customer = "ZZZ QA Other Customer";
        vaults.Gate.Set();
        Assert.False(await open);
        Assert.True(vm.NextCommand.CanExecute(null)); // Counter-check: free again afterwards
        Assert.False(vm.VaultOpen);
        Assert.Empty(vm.Credentials);
        Assert.True(vaults.Sessions.Single().IsClosed);
        Assert.All(vaults.Handed, e => Assert.Throws<ObjectDisposedException>(() => e.Secret!.Length));
    }

    [Fact]
    public async Task Bound_vault_template_keeps_only_marked_even_when_typed_by_hand()
    {
        var (vm, _, _, _, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword,
            StoredWindows("Free", "ZZZ-SECRET-A"), StoredWindows("Server 5 only", "ZZZ-SECRET-B", "10.0.0.5")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vm.ApplySavedCredentialCommand.Execute(vm.SavedCredentials.Single(s => s.Name == "Server 5 only"));
        Assert.True(vm.NewOnlyMarked);
        // Continue by hand: without a mark no profile for all.
        Assert.False(vm.AddCredential(Secret("ZZZ-by-hand")));
        Assert.Contains("No devices marked", vm.Error);
    }

    [Fact]
    public async Task Customer_change_without_profile_removes_templates_from_the_vault()
    {
        var (vm, _, _, _, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("Server 5 only", "ZZZ-SECRET-B", "10.0.0.5")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        Assert.NotEmpty(vm.SavedCredentials); // Counter-check: there as a template before
        vm.Customer = "ZZZ QA Other Customer";
        Assert.Empty(vm.SavedCredentials);
        Assert.False(vm.HasSavedCredentials);
    }

    [Fact]
    public async Task Same_customer_in_other_case_keeps_the_vault_open()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vm.Customer = "zzz qa customer ";
        Assert.True(vm.VaultOpen);
        Assert.Single(vm.Credentials);
        vm.OutputDirectory = FakeOutput + "-other"; // Counter-check: a different output folder closes
        Assert.False(vm.VaultOpen);
        Assert.True(vaults.Sessions.Single().IsClosed);
    }

    [Fact]
    public async Task New_run_and_dispose_close_the_vault()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        await vm.NextCommand.ExecuteAsync(null);
        vm.NewRunCommand.Execute(null);
        Assert.False(vm.VaultOpen);
        Assert.Equal("", vm.VaultStatus);
        Assert.True(vaults.Sessions[0].IsClosed);
        Assert.All(vaults.Handed, e => Assert.Throws<ObjectDisposedException>(() => e.Secret!.Length));

        await GoToTargets(vm);
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        Assert.False(vaults.Sessions[1].IsClosed);
        vm.Dispose();
        Assert.True(vaults.Sessions[1].IsClosed);
    }

    [Fact]
    public async Task Reopening_after_close_adds_no_duplicates_and_closed_vault_saves_nothing()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vm.CloseVaultCommand.Execute(null);
        Assert.Single(vm.Credentials); // stays for this run
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        Assert.Single(vm.Credentials);
        Assert.Contains("Already in the list: A", vm.VaultStatus);
        vm.CloseVaultCommand.Execute(null);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(0, vaults.Saves);
    }

    [Fact]
    public async Task Secret_of_one_customer_never_reaches_the_vault_of_another()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v =>
        {
            v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A"));
            v.Put(FakeOutput, "ZZZ QA Customer B", VaultPassword);
        });
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vm.Customer = "ZZZ QA Customer B";
        await vm.RefreshVaultAsync();
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vm.NewProfileName = "B";
        vm.NewUserName = @"ZZZQA\b";
        Assert.True(vm.AddCredential(Secret("ZZZ-SECRET-B")));
        vm.Credentials.Single().SaveInVault = true;
        await vm.NextCommand.ExecuteAsync(null);
        var stored = vaults.Entries(FakeOutput, "ZZZ QA Customer B");
        Assert.Equal(["B"], stored.Select(e => e.Credential.Name)); // Positive control: it is saved
        Assert.DoesNotContain(stored, e => e.Secret == "ZZZ-SECRET-A");
    }

    [Fact]
    public async Task Loading_the_profile_keeps_vault_templates_until_the_vault_closes()
    {
        var vaults = new FakeVaults();
        vaults.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("Server 5 only", "ZZZ-SECRET-B", "10.0.0.5"));
        var profiles = new FakeProfiles();
        profiles.Put(FakeOutput, new CustomerProfile
        {
            Customer = "ZZZ QA Customer", ManualTargets = ["10.0.0.5"], UseDiscovery = false,
            Credentials = [new SavedCredential("Server 5 only", CredentialKind.UserPassword, @"ZZZQA\admin", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null, ["10.0.0.5"])],
        });
        var (vm, _, _) = CreateWith(profiles, vaults: vaults);
        await GoToTargets(vm);
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        await vm.LoadProfileCommand.ExecuteAsync(null);
        Assert.True(vm.SavedCredentials.Single().InVault);
        vm.CloseVaultCommand.Execute(null);
        Assert.False(vm.SavedCredentials.Single().InVault); // Counter-check
    }

    [Fact]
    public async Task Deleted_secrets_do_not_return_with_a_new_vault_in_the_same_run()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        await vm.DeleteVaultCommand.ExecuteAsync(null);
        var item = Assert.Single(vm.Credentials); // stays for this run
        Assert.False(item.SaveInVault);
        Assert.False(item.FromVault);
        Assert.True(await vm.CreateVaultAsync(Secret(VaultPassword), Secret(VaultPassword)));
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Empty(vaults.Entries(FakeOutput));
    }

    [Fact]
    public async Task Deleted_vault_profile_is_saved_again_only_when_ticked_again()
    {
        // Positive control to the test above: whoever explicitly ticks it again gets it into the new vault.
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        await vm.DeleteVaultCommand.ExecuteAsync(null);
        Assert.True(await vm.CreateVaultAsync(Secret(VaultPassword), Secret(VaultPassword)));
        vm.Credentials.Single().SaveInVault = true;
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal("ZZZ-SECRET-A", vaults.Entries(FakeOutput).Single().Secret);
    }

    [Fact]
    public async Task New_run_drops_templates_that_came_only_from_the_vault()
    {
        var (vm, _, _, _, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("Server 5 only", "ZZZ-SECRET-B", "10.0.0.5")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        Assert.NotEmpty(vm.SavedCredentials); // Counter-check: there before
        await vm.NextCommand.ExecuteAsync(null);
        vm.NewRunCommand.Execute(null);
        Assert.Empty(vm.SavedCredentials);
    }

    [Fact]
    public async Task Customer_change_while_creating_discards_the_new_session()
    {
        var (vm, _, _, vaults, _) = await VaultSetup();
        vaults.Gate = new ManualResetEventSlim();
        var create = vm.CreateVaultAsync(Secret(VaultPassword), Secret(VaultPassword));
        Assert.True(vaults.Entered.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
        vm.Customer = "ZZZ QA Other Customer";
        vaults.Gate.Set();
        Assert.False(await create);
        Assert.False(vm.VaultOpen);
        Assert.True(vaults.Sessions.Single().IsClosed);
    }

    [Fact]
    public async Task Customer_change_while_changing_the_password_keeps_the_new_customers_status()
    {
        var (vm, _, _, vaults, _) = await VaultSetup(v => v.Put(FakeOutput, "ZZZ QA Customer", VaultPassword, StoredWindows("A", "ZZZ-SECRET-A")));
        Assert.True(await vm.OpenVaultAsync(Secret(VaultPassword)));
        vaults.Entered.Reset();
        vaults.Gate = new ManualResetEventSlim();
        var change = vm.ChangeVaultPasswordAsync(Secret("ZZZ-QA-New-Password"), Secret("ZZZ-QA-New-Password"));
        Assert.True(vaults.Entered.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
        vm.Customer = "ZZZ QA Other Customer";
        var status = vm.VaultStatus;
        vaults.Gate.Set();
        Assert.True(await change);
        Assert.Equal(status, vm.VaultStatus);
        Assert.False(vm.VaultOpen);
        Assert.All(vaults.Sessions, s => Assert.True(s.IsClosed)); // the new session is discarded too
    }
}
