using System.Windows.Controls;
using ItDoku.ViewModels;

namespace ItDoku.App.Views;

public partial class TargetsStep : UserControl
{
    public TargetsStep() => InitializeComponent();

    /// <summary>Discard passwords typed but not added in the side area.</summary>
    public void ClearSecrets() => CredentialsView.ClearSecrets();

    /// <summary>
    /// The marked rows (click, Ctrl, Shift) are the devices for "Only for marked devices". The marking lives in the ViewModel
    /// so that the assignment can be tested without a UI.
    /// </summary>
    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        // Selection bubbling up from the platform selection boxes in the rows does not affect the marking.
        if (!ReferenceEquals(e.OriginalSource, sender)) return;
        foreach (var item in e.RemovedItems.OfType<TargetItem>()) item.IsMarked = false;
        foreach (var item in e.AddedItems.OfType<TargetItem>()) item.IsMarked = true;
    }
}
