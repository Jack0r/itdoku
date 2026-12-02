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
        // Nicht hier scrollen: Dieser Handler kann vor dem der Liste laufen; ScrollIntoView misst dann die Liste mit der
        // neuen Anzahl, bevor sie vom neuen Eintrag weiß („ItemsControl ist nicht konsistent“, bei der Suche gesehen).
        var last = items[items.Count - 1];
        Dispatcher.BeginInvoke(DispatcherPriority.Background, () =>
        {
            if (EventList.IsVisible && EventList.Items.Contains(last)) EventList.ScrollIntoView(last);
        });
    }
}
