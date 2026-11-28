using ItDoku.Core;

// Härtung zuerst: vor dem ersten Zugriff auf PowerShell-Typen (siehe ProcessHardening).
ProcessHardening.Apply(ProcessHardening.DefaultWorkDirectory());

return await ItDoku.Cli.CliMain.RunAsync(args);
