using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using ItDoku.Core;

namespace ItDoku.App;

public static class Program
{
    /// <summary>Nur für den Spurentest: Fenster öffnen und sofort wieder schließen, Fehler ohne Dialog melden.</summary>
    internal static bool SmokeExit { get; private set; }

    /// <summary>
    /// Härtung zuerst, noch vor WPF: WPF und das eingebettete PowerShell lesen TEMP und die
    /// Telemetrie-Variablen beim Laden. OnStartup wäre dafür zu spät. Main kennt deshalb keine
    /// WPF-Typen; die stehen in <see cref="RunApp"/>, die erst nach der Härtung übersetzt wird.
    /// </summary>
    [STAThread]
    public static int Main(string[] args)
    {
        SmokeExit = args.Contains("--smoke-exit", StringComparer.OrdinalIgnoreCase);
        try
        {
            ProcessHardening.Apply(ProcessHardening.DefaultWorkDirectory());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // z. B. schreibgeschützter Stick: verständlich melden statt abzustürzen (Absturz = Eintrag im Ereignisprotokoll).
            ShowStartError("ITDoku kann seinen Arbeitsordner neben dem Programm nicht anlegen. Bitte von einem beschreibbaren Ort starten.\n\n" + ex.Message);
            return 2;
        }
        // Unbehandelte Fehler außerhalb des UI-Threads: selbst beenden, bevor Windows-Fehlerberichterstattung
        // einen Bericht mit Pfaden und Hostnamen im Profil ablegt.
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (!SmokeExit) ShowStartError("Unerwarteter Fehler, ITDoku wird beendet. Bereits gelesene Rohdaten bleiben im Laufordner.\n\n" + (e.ExceptionObject as Exception)?.Message);
            Environment.Exit(3);
        };
        TaskScheduler.UnobservedTaskException += (_, e) => e.SetObserved();
        return RunApp();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int RunApp()
    {
        var app = new App();
        app.InitializeComponent();
        return app.Run(new MainWindow(SmokeExit));
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ShowStartError(string text) =>
        MessageBox.Show(text, "ITDoku", MessageBoxButton.OK, MessageBoxImage.Error);
}
