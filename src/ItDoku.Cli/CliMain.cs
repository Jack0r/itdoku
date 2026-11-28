using ItDoku.Core;
using ItDoku.Transports.Preflight;

namespace ItDoku.Cli;

internal static class CliMain
{
    public static Task<int> RunAsync(string[] args)
    {
        var command = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
        return command switch
        {
            "preflight" => Task.FromResult(Preflight(args.Skip(1).ToArray())),
            _ => Task.FromResult(Help()),
        };
    }

    private static int Preflight(string[] args)
    {
        var output = args.Length > 0 ? args[0] : Path.Combine(AppContext.BaseDirectory, "Ausgabe");
        var results = PreflightRunner.Run(output);
        foreach (var r in results)
            Console.WriteLine($"[{Label(r.Status)}] {r.Name}: {r.Message}");
        return results.Any(r => r.Status == CheckStatus.Error) ? 1 : 0;
    }

    private static string Label(CheckStatus s) => s switch
    {
        CheckStatus.Ok => " OK ",
        CheckStatus.Info => "INFO",
        CheckStatus.Warning => "WARN",
        _ => "FEHL",
    };

    private static int Help()
    {
        Console.WriteLine("itdoku-cli preflight [Ausgabeordner]   Vorabprüfung dieses Rechners");
        return 0;
    }
}
