using System.ComponentModel;
using System.Windows;
using ItDoku.ViewModels;

namespace ItDoku.App;

public partial class MainWindow : Window
{
    /// <summary>Closing waits at most this long for a canceled run (including the report) to end.</summary>
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(60);

    private readonly WizardViewModel _vm;
    private readonly WpfShell _shell;
    private bool _closeConfirmed;
    /// <summary>The next window has taken over the wizard: closing must not release it.</summary>
    private bool _replaced;

    public MainWindow(bool smokeExit = false) : this(new WpfShell(), null, smokeExit)
    {
    }

    /// <param name="vm">Wizard of the previous window after a change of the language; null: a new one.</param>
    private MainWindow(WpfShell shell, WizardViewModel? vm, bool smokeExit)
    {
        InitializeComponent();
        _shell = shell;
        _shell.Owner = this;
        _vm = vm ?? new WizardViewModel(new RunEngine(), shell);
        DataContext = _vm;
        _vm.PropertyChanged += OnViewModelChanged;
        _vm.LanguageChanged += OnLanguageChanged;
        SourceInitialized += (_, _) =>
        {
            DarkTitleBar.Apply(this);
            if (vm is null) FitToWorkArea();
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
            _vm.PropertyChanged -= OnViewModelChanged;
            _vm.LanguageChanged -= OnLanguageChanged;
            if (!_replaced) _vm.Dispose();
        };
    }

    /// <summary>
    /// The views read their texts once when they are built, so a new window takes over the wizard with everything entered.
    /// Deferred: the change comes from a control of this window, which must not disappear while it is still reporting.
    /// </summary>
    private void OnLanguageChanged(object? sender, EventArgs e) => Dispatcher.BeginInvoke(() =>
    {
        if (_replaced) return;
        _replaced = true;
        var next = new MainWindow(_shell, _vm, smokeExit: false) { WindowStartupLocation = WindowStartupLocation.Manual };
        var bounds = WindowState == WindowState.Normal ? new Rect(Left, Top, Width, Height) : RestoreBounds;
        (next.MinWidth, next.MinHeight) = (MinWidth, MinHeight);
        (next.Left, next.Top, next.Width, next.Height) = (bounds.Left, bounds.Top, bounds.Width, bounds.Height);
        next.WindowState = WindowState;
        next.Show();
        if (Application.Current is { } app) app.MainWindow = next;
        Close();
    });

    /// <summary>
    /// On small screens (RDP at 1366×768, 125% scaling) the window would otherwise not fit completely and the footer with
    /// "Next" would be outside.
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
        // Do not leave a password that was typed but not added standing beyond the step.
        // Likewise when changing kind, purpose or device: a password should not go along as a token secret, a FortiGate key
        // not to UniFi, and vice versa.
        if (e.PropertyName == nameof(WizardViewModel.Step) && _vm.Step != WizardStep.Targets
            || e.PropertyName is nameof(WizardViewModel.NewKind) or nameof(WizardViewModel.NewPurpose)
                or nameof(WizardViewModel.NewKeyPlatform) or nameof(WizardViewModel.NewSshPurpose))
        {
            TargetsView.ClearSecrets();
        }
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_replaced || _closeConfirmed || !_vm.IsBusy) return;
        e.Cancel = true;
        var answer = MessageBox.Show(this, Tr("A run is active. Cancel it and exit? Data already read goes into the document, raw "
                                              + "data stays in the run folder."),
            "ITDoku", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;
        // First cancel and wait, then release: running queries still use storage, audit log and passwords.
        IsEnabled = false;
        await _vm.StopAsync(StopTimeout);
        _closeConfirmed = true;
        Close();
    }
}
