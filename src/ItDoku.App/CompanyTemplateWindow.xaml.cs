using System.Windows;
using ItDoku.ViewModels;

namespace ItDoku.App;

/// <summary>Modal window "Company template"; closes after a successful save, otherwise stays open with the message.</summary>
public partial class CompanyTemplateWindow : Window
{
    public CompanyTemplateWindow(CompanyTemplateViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
        vm.Saved += OnSaved;
        Closed += (_, _) => vm.Saved -= OnSaved;
        SourceInitialized += (_, _) => DarkTitleBar.Apply(this);
        // Do not close while saving (Esc, X, Cancel): the file would be written anyway.
        Closing += (_, e) => e.Cancel |= vm.Busy;
    }

    private void OnSaved(object? sender, EventArgs e) => DialogResult = true;
}
