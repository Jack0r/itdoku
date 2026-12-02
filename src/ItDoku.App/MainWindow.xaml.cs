using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using ItDoku.ViewModels;

namespace ItDoku.App;

public partial class MainWindow : Window
{
    /// <summary>So lange wartet das Schließen höchstens auf das Ende eines abgebrochenen Laufs (samt Bericht).</summary>
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(60);

    private readonly WizardViewModel _vm;
    private bool _closeConfirmed;

    public MainWindow(bool smokeExit = false)
    {
        InitializeComponent();
        _vm = new WizardViewModel(new RunEngine(), new WpfShell(this));
        DataContext = _vm;
        _vm.Events.CollectionChanged += OnEventsChanged;
        _vm.PropertyChanged += OnViewModelChanged;
        Loaded += (_, _) =>
        {
            if (smokeExit) Close();
            else CustomerBox.Focus();
        };
        Closing += OnClosing;
        Closed += (_, _) =>
        {
            PasswordInput.Clear();
            PrivacyInput.Clear();
            EnableInput.Clear();
            _vm.Dispose();
        };
    }

    /// <summary>
    /// Kennwort direkt als SecureString aus der PasswordBox übergeben; es wird nie an einen string gebunden.
    /// SecurePassword liefert bei jedem Zugriff eine neue Kopie: die wird hier freigegeben.
    /// </summary>
    private void OnAddCredential(object sender, RoutedEventArgs e)
    {
        using var password = PasswordInput.SecurePassword;
        using var privacy = PrivacyInput.SecurePassword;
        using var enable = EnableInput.SecurePassword;
        if (!_vm.AddCredential(password, privacy, _vm.NewShowsEnable ? enable : null)) return;
        PasswordInput.Clear();
        PrivacyInput.Clear();
        EnableInput.Clear();
    }

    private void OnPasswordKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        OnAddCredential(sender, e);
    }

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        // Ein eingetipptes, aber nicht hinzugefügtes Kennwort nicht über den Schritt hinaus stehen lassen.
        // Ebenso beim Wechsel der Art: Ein Kennwort soll nicht als Token-Secret mitgehen und umgekehrt.
        if (e.PropertyName == nameof(WizardViewModel.Step) && _vm.Step != WizardStep.Credentials
            || e.PropertyName == nameof(WizardViewModel.NewKind))
        {
            PasswordInput.Clear();
            PrivacyInput.Clear();
            EnableInput.Clear();
        }
    }

    private void OnEventsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action != NotifyCollectionChangedAction.Add || e.NewItems is not { Count: > 0 } items) return;
        // Nicht hier scrollen: Dieser Handler kann vor dem der Liste laufen; ScrollIntoView misst dann die Liste mit der
        // neuen Anzahl, bevor sie vom neuen Eintrag weiß („ItemsControl ist nicht konsistent“, bei der Suche gesehen).
        var last = items[items.Count - 1];
        Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            if (EventList.IsVisible && EventList.Items.Contains(last)) EventList.ScrollIntoView(last);
        });
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_closeConfirmed || !_vm.IsBusy) return;
        e.Cancel = true;
        var answer = MessageBox.Show(this, "Ein Lauf ist aktiv. Abbrechen und beenden? Bereits gelesene Daten kommen ins Dokument, Rohdaten bleiben im Laufordner.",
            "ITDoku", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;
        // Erst abbrechen und warten, dann freigeben: laufende Abfragen nutzen Ablage, Audit-Log und Kennwörter noch.
        IsEnabled = false;
        await _vm.StopAsync(StopTimeout);
        _closeConfirmed = true;
        Close();
    }
}
