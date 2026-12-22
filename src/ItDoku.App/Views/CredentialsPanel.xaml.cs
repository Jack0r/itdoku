using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ItDoku.ViewModels;

namespace ItDoku.App.Views;

public partial class CredentialsPanel : UserControl
{
    public CredentialsPanel() => InitializeComponent();

    /// <summary>Discard passwords that were typed but not added (change of step or kind, closing).</summary>
    public void ClearSecrets()
    {
        PasswordInput.Clear();
        PrivacyInput.Clear();
        EnableInput.Clear();
        VaultNewInput.Clear();
        VaultRepeatInput.Clear();
        VaultOpenInput.Clear();
        VaultChangeInput.Clear();
        VaultChangeRepeatInput.Clear();
    }

    // Master passwords, like the other passwords, only as SecureString; the fields are cleared in any case.

    private async void OnCreateVault(object sender, RoutedEventArgs e)
    {
        if (DataContext is not WizardViewModel vm) return;
        using var password = VaultNewInput.SecurePassword;
        using var repeat = VaultRepeatInput.SecurePassword;
        VaultNewInput.Clear();
        VaultRepeatInput.Clear();
        await vm.CreateVaultAsync(password, repeat);
    }

    private async void OnOpenVault(object sender, RoutedEventArgs e)
    {
        if (DataContext is not WizardViewModel vm) return;
        using var password = VaultOpenInput.SecurePassword;
        VaultOpenInput.Clear();
        await vm.OpenVaultAsync(password);
    }

    private async void OnChangeVaultPassword(object sender, RoutedEventArgs e)
    {
        if (DataContext is not WizardViewModel vm) return;
        using var password = VaultChangeInput.SecurePassword;
        using var repeat = VaultChangeRepeatInput.SecurePassword;
        VaultChangeInput.Clear();
        VaultChangeRepeatInput.Clear();
        await vm.ChangeVaultPasswordAsync(password, repeat);
    }

    private void OnVaultKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        OnOpenVault(sender, e);
    }

    /// <summary>
    /// Pass the password directly from the PasswordBox as a SecureString; it is never bound to a string.
    /// SecurePassword returns a new copy on every access: that copy is released here.
    /// </summary>
    private void OnAddCredential(object sender, RoutedEventArgs e)
    {
        if (DataContext is not WizardViewModel vm) return;
        using var password = PasswordInput.SecurePassword;
        using var privacy = PrivacyInput.SecurePassword;
        using var enable = EnableInput.SecurePassword;
        if (!vm.AddCredential(password, privacy, vm.NewShowsEnable ? enable : null)) return;
        ClearSecrets();
    }

    /// <summary>Bring expanded hints into view: otherwise they are below the visible area.</summary>
    private void OnHintsExpanded(object sender, RoutedEventArgs e)
    {
        if (sender is Expander expander) expander.Dispatcher.BeginInvoke(() => expander.BringIntoView(), System.Windows.Threading.DispatcherPriority.Loaded);
    }

    private void OnPasswordKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        OnAddCredential(sender, e);
    }
}
