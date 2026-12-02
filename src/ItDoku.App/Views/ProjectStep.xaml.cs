using System.Windows.Controls;

namespace ItDoku.App.Views;

public partial class ProjectStep : UserControl
{
    public ProjectStep() => InitializeComponent();

    public void FocusCustomer() => CustomerBox.Focus();
}
