using System.Windows.Controls;
using ItDoku.ViewModels;

namespace ItDoku.App.Views;

public partial class TargetsStep : UserControl
{
    public TargetsStep() => InitializeComponent();

    /// <summary>Eingetippte, nicht hinzugefügte Kennwörter im Seitenbereich verwerfen.</summary>
    public void ClearSecrets() => CredentialsView.ClearSecrets();

    /// <summary>
    /// Die markierten Zeilen (Klick, Strg, Umschalt) sind die Geräte für „Nur für markierte Geräte“. Die Markierung lebt im
    /// ViewModel, damit die Zuordnung ohne Oberfläche prüfbar ist.
    /// </summary>
    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        // Hochgereichte Auswahl der Plattform-Auswahlfelder in den Zeilen betrifft die Markierung nicht.
        if (!ReferenceEquals(e.OriginalSource, sender)) return;
        foreach (var item in e.RemovedItems.OfType<TargetItem>()) item.IsMarked = false;
        foreach (var item in e.AddedItems.OfType<TargetItem>()) item.IsMarked = true;
    }
}
