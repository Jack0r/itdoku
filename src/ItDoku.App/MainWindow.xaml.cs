using System.ComponentModel;
using System.Windows;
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
        _vm.PropertyChanged += OnViewModelChanged;
        SourceInitialized += (_, _) =>
        {
            DarkTitleBar.Apply(this);
            FitToWorkArea();
        };
        Loaded += (_, _) =>
        {
            if (smokeExit) Close();
            else ProjectView.FocusCustomer();
        };
        Closing += OnClosing;
        Closed += (_, _) =>
        {
            TargetsView.ClearSecrets();
            _vm.Dispose();
        };
    }

    /// <summary>
    /// Auf kleinen Bildschirmen (RDP mit 1366×768, 125 % Skalierung) passt das Fenster sonst nicht ganz hinein und die
    /// Fußzeile mit „Weiter“ läge außerhalb.
    /// </summary>
    private void FitToWorkArea()
    {
        var area = SystemParameters.WorkArea;
        MinWidth = Math.Min(MinWidth, area.Width);
        MinHeight = Math.Min(MinHeight, area.Height);
        Width = Math.Min(Width, area.Width);
        Height = Math.Min(Height, area.Height);
        Left = area.Left + (area.Width - Width) / 2;
        Top = area.Top + (area.Height - Height) / 2;
    }

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        // Ein eingetipptes, aber nicht hinzugefügtes Kennwort nicht über den Schritt hinaus stehen lassen.
        // Ebenso beim Wechsel von Art, Zweck oder Gerät: Ein Kennwort soll nicht als Token-Secret, ein FortiGate-Schlüssel
        // nicht an UniFi mitgehen und umgekehrt.
        if (e.PropertyName == nameof(WizardViewModel.Step) && _vm.Step != WizardStep.Targets
            || e.PropertyName is nameof(WizardViewModel.NewKind) or nameof(WizardViewModel.NewPurpose)
                or nameof(WizardViewModel.NewKeyPlatform) or nameof(WizardViewModel.NewSshPurpose))
        {
            TargetsView.ClearSecrets();
        }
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
