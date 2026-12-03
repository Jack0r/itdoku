using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ItDoku.ViewModels;

namespace ItDoku.App.Views;

public partial class CredentialsPanel : UserControl
{
    public CredentialsPanel() => InitializeComponent();

    /// <summary>Eingetippte, nicht hinzugefügte Kennwörter verwerfen (Schritt- oder Artwechsel, Schließen).</summary>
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

    // Hauptkennwörter wie die übrigen Kennwörter nur als SecureString; die Felder werden in jedem Fall geleert.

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
    /// Kennwort direkt als SecureString aus der PasswordBox übergeben; es wird nie an einen string gebunden.
    /// SecurePassword liefert bei jedem Zugriff eine neue Kopie: die wird hier freigegeben.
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

    /// <summary>Aufgeklappte Hinweise ins Bild holen: Sie liegen sonst unterhalb des sichtbaren Bereichs.</summary>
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
