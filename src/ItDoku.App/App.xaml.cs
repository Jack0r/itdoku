using System.Windows;
using System.Windows.Threading;

namespace ItDoku.App;

public partial class App : Application
{
    public App()
    {
        // Unerwartete Fehler anzeigen statt das Programm (und einen laufenden Lauf) still zu beenden.
        DispatcherUnhandledException += OnUnhandled;
    }

    private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        e.Handled = true;
        if (Program.SmokeExit)
        {
            // Unbeaufsichtigter Spurentest: kein Dialog, der ihn hängen ließe, sondern Exit-Code.
            Shutdown(2);
            return;
        }
        MessageBox.Show(e.Exception.Message, "ITDoku – unerwarteter Fehler", MessageBoxButton.OK, MessageBoxImage.Error);
    }
}
