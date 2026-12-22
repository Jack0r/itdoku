using ItDoku.Core;

// Hardening first: before the first access to PowerShell types (see ProcessHardening).
ProcessHardening.Apply(ProcessHardening.DefaultWorkDirectory());

// Report unexpected errors ourselves and terminate: an unhandled crash would otherwise leave an entry in the event log
// (and possibly an error report) on the customer's machine – as in the UI.
AppDomain.CurrentDomain.UnhandledException += (_, e) =>
{
    Console.Error.WriteLine(Tr($"Unexpected error, ITDoku will close. Raw data already read stays in the run folder. "
                               + $"{(e.ExceptionObject as Exception)?.Message}"));
    Environment.Exit(3);
};
TaskScheduler.UnobservedTaskException += (_, e) => e.SetObserved();

return await ItDoku.Cli.CliMain.RunAsync(args);
