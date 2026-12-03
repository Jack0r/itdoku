using ItDoku.Core;

// Härtung zuerst: vor dem ersten Zugriff auf PowerShell-Typen (siehe ProcessHardening).
ProcessHardening.Apply(ProcessHardening.DefaultWorkDirectory());

// Unerwartete Fehler selbst melden und beenden: Ein unbehandelter Absturz legte sonst einen Eintrag im Ereignisprotokoll
// (und gegebenenfalls einen Fehlerbericht) auf dem Kundenrechner ab – wie in der Oberfläche.
AppDomain.CurrentDomain.UnhandledException += (_, e) =>
{
    Console.Error.WriteLine("Unerwarteter Fehler, ITDoku wird beendet. Bereits gelesene Rohdaten bleiben im Laufordner. "
                            + (e.ExceptionObject as Exception)?.Message);
    Environment.Exit(3);
};
TaskScheduler.UnobservedTaskException += (_, e) => e.SetObserved();

return await ItDoku.Cli.CliMain.RunAsync(args);
