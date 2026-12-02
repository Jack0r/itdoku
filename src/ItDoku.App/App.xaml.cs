using System.Windows;
using System.Windows.Threading;

namespace ItDoku.App;

public partial class App : Application
{
    private bool _showingError;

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
        // Nur auf die Fehlerausgabe (keine Datei, keine Spuren): wer ITDoku mit umgeleiteter Ausgabe startet, sieht die Stelle.
        Console.Error.WriteLine(e.Exception);
        // Der Dialog verarbeitet weiter Nachrichten; wirft z. B. das Layout dabei erneut, käme sonst Dialog über Dialog,
        // bis der Stapel überläuft und das Programm ohne Meldung endet.
        if (_showingError) return;
        _showingError = true;
        try
        {
            MessageBox.Show(e.Exception.Message, "ITDoku – unerwarteter Fehler", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _showingError = false;
        }
    }
}
