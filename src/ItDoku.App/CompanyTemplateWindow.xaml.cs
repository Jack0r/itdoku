using System.Windows;
using ItDoku.ViewModels;

namespace ItDoku.App;

/// <summary>Modales Fenster „Firmenvorlage“; schließt sich nach erfolgreichem Speichern, sonst bleibt es mit der Meldung offen.</summary>
public partial class CompanyTemplateWindow : Window
{
    public CompanyTemplateWindow(CompanyTemplateViewModel vm)
    {
        InitializeComponent();
        DataContext = vm;
        vm.Saved += OnSaved;
        Closed += (_, _) => vm.Saved -= OnSaved;
        SourceInitialized += (_, _) => DarkTitleBar.Apply(this);
    }

    private void OnSaved(object? sender, EventArgs e) => DialogResult = true;
}
