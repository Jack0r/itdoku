using System.Collections.Specialized;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using ItDoku.ViewModels;

namespace ItDoku.App.Views;

public partial class RunStep : UserControl
{
    private WizardViewModel? _vm;

    public RunStep()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (_vm is not null) _vm.Events.CollectionChanged -= OnEventsChanged;
        _vm = e.NewValue as WizardViewModel;
        if (_vm is not null) _vm.Events.CollectionChanged += OnEventsChanged;
    }

    private void OnEventsChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (e.Action != NotifyCollectionChangedAction.Add || e.NewItems is not { Count: > 0 } items) return;
        // Do not scroll here: this handler can run before the list's; ScrollIntoView then measures the list with the new count
        // before it knows about the new entry ("ItemsControl is inconsistent", seen during discovery).
        var last = items[items.Count - 1];
        Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            if (EventList.IsVisible && EventList.Items.Contains(last)) EventList.ScrollIntoView(last);
        });
    }
}
