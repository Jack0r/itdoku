using System.Windows;
using System.Windows.Threading;

namespace ItDoku.App;

public partial class App : Application
{
    private bool _showingError;

    public App()
    {
        // Show unexpected errors instead of silently ending the program (and a run in progress).
        DispatcherUnhandledException += OnUnhandled;
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        e.Handled = true;
        if (Program.SmokeExit)
        {
            // Unattended trace test: no dialog that would leave it hanging, but an exit code.
            Shutdown(2);
            return;
        }
        // Only to the error output (no file, no traces): whoever starts ITDoku with redirected output sees the location.
        Console.Error.WriteLine(e.Exception);
        // The dialog keeps processing messages; if e.g. the layout throws again meanwhile, there would be dialog upon dialog
        // until the stack overflows and the program ends without a message.
        if (_showingError) return;
        _showingError = true;
        try
        {
            MessageBox.Show(e.Exception.Message, Tr("ITDoku – unexpected error"), MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _showingError = false;
        }
    }
}
