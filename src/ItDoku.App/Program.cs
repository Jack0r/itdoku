using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using ItDoku.Core;

namespace ItDoku.App;

public static class Program
{
    /// <summary>Only for the trace test: open the window and close it again immediately, report errors without a
    /// dialog.</summary>
    internal static bool SmokeExit { get; private set; }

    /// <summary>
    /// Hardening first, even before WPF: WPF and the embedded PowerShell read TEMP and the telemetry variables when loading.
    /// OnStartup would be too late for that. Main therefore knows no WPF types; they are in <see cref="RunApp"/>, which is
    /// compiled only after the hardening.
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
            // e.g. write-protected USB stick: report it understandably instead of crashing (a crash = an entry in the event
            // log).
            ShowStartError(Tr($"ITDoku cannot create its working folder next to the program. Start it from a writable location.\n\n{ex.Message}"));
            return 2;
        }
        // E.g. a shortcut with "--lang de"; nothing is stored on the computer.
        var lang = Array.FindIndex(args, a => a.Equals("--lang", StringComparison.OrdinalIgnoreCase));
        if (lang >= 0 && lang + 1 < args.Length && Texts.Parse(args[lang + 1]) is { } language) Texts.SetDefault(language);
        // Unhandled errors outside the UI thread: terminate ourselves before Windows Error Reporting stores a report with
        // paths and host names in the profile.
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (!SmokeExit) ShowStartError(Tr($"Unexpected error, ITDoku will close. Raw data already read stays in the run "
                                              + $"folder.\n\n{(e.ExceptionObject as Exception)?.Message}"));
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
