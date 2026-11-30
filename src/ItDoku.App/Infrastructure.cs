using System.IO;
using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using ItDoku.ViewModels;
using Microsoft.Win32;

namespace ItDoku.App;

/// <summary>Explorer und Ordnerauswahl für das ViewModel.</summary>
internal sealed class WpfShell(Window owner) : IShell
{
    public void Open(string path)
    {
        // Welche Pfade erlaubt sind (nur der Laufordner und seine Dokumente), prüft das ViewModel.
        if (!File.Exists(path) && !Directory.Exists(path)) return;
        // Über explorer.exe statt direkt: Word bzw. Browser starten dann nicht als unser Kindprozess und erben
        // nicht das umgelenkte TEMP (sonst legt Word seine Temp-Dateien in den Arbeitsordner und blockiert den Stick).
        var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        var start = new ProcessStartInfo(explorer) { UseShellExecute = false };
        start.ArgumentList.Add(path);
        Process.Start(start)?.Dispose();
    }

    public string? PickFolder(string initialDirectory)
    {
        // AddToRecent = false: keine Liste zuletzt benutzter Ordner im Profil des Jump-Hosts.
        var dialog = new OpenFolderDialog { Title = "Ausgabeordner wählen", AddToRecent = false };
        if (Directory.Exists(initialDirectory)) dialog.InitialDirectory = initialDirectory;
        return dialog.ShowDialog(owner) == true ? dialog.FolderName : null;
    }

    public IReadOnlyList<string> PickRvToolsFiles()
    {
        // Nur lesen; AddToRecent = false wie oben (keine Spuren in den zuletzt benutzten Dateien).
        var dialog = new OpenFileDialog
        {
            Title = "RVTools-Export wählen",
            Filter = "RVTools-Export (*.xlsx)|*.xlsx",
            Multiselect = true,
            AddToRecent = false,
            CheckFileExists = true,
        };
        return dialog.ShowDialog(owner) == true ? dialog.FileNames : [];
    }

    public bool Confirm(string message) =>
        MessageBox.Show(owner, message, "ITDoku", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;
}

/// <summary>Sichtbar, wenn der aktuelle Schritt dem Parameter entspricht.</summary>
public sealed class StepVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is WizardStep step && parameter is string name && Enum.TryParse<WizardStep>(name, out var expected) && step == expected
            ? Visibility.Visible
            : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Schrittanzeige: "current", "done" oder "todo" für den Schritt im Parameter.</summary>
public sealed class StepStateConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not WizardStep step || parameter is not string name || !Enum.TryParse<WizardStep>(name, out var p)) return "todo";
        return step == p ? "current" : step > p ? "done" : "todo";
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Feste bool-Werte für CommandParameter in XAML.</summary>
public static class Boxes
{
    public static readonly object True = true;
    public static readonly object False = false;
}

/// <summary>Meldung als Zeile wie in run.log.</summary>
public sealed class EventTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is ItDoku.Core.Model.RunEvent e ? e.Format() : "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class LevelBrushConverter : IValueConverter
{
    private static readonly System.Windows.Media.Brush Error = Freeze(0xC0, 0x00, 0x00);
    private static readonly System.Windows.Media.Brush Warning = Freeze(0x9C, 0x57, 0x00);
    private static readonly System.Windows.Media.Brush Success = Freeze(0x37, 0x86, 0x3C);
    private static readonly System.Windows.Media.Brush Step = Freeze(0x70, 0x70, 0x70);
    private static readonly System.Windows.Media.Brush Normal = Freeze(0x20, 0x20, 0x20);

    private static System.Windows.Media.Brush Freeze(byte r, byte g, byte b)
    {
        var brush = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ItDoku.Core.Model.RunEventLevel.Error => Error,
        ItDoku.Core.Model.RunEventLevel.Warning => Warning,
        ItDoku.Core.Model.RunEventLevel.Success => Success,
        ItDoku.Core.Model.RunEventLevel.Step => Step,
        _ => Normal,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

public sealed class CheckStatusConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ItDoku.Core.CheckStatus.Ok => "OK",
        ItDoku.Core.CheckStatus.Info => "Info",
        ItDoku.Core.CheckStatus.Warning => "Warnung",
        ItDoku.Core.CheckStatus.Error => "Fehler",
        _ => "",
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}
