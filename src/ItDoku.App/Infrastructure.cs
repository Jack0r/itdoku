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

    public string? PickFolder(string initialDirectory, string? title = null)
    {
        // AddToRecent = false: keine Liste zuletzt benutzter Ordner im Profil des Jump-Hosts.
        var dialog = new OpenFolderDialog { Title = title ?? "Ausgabeordner wählen", AddToRecent = false };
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

    public string? PickImageFile()
    {
        var dialog = new OpenFileDialog
        {
            Title = "Logo wählen",
            Filter = "Bild (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg",
            AddToRecent = false,
            // Eine .lnk nicht schon im Dialog auflösen (ihr Ziel könnte im Netzwerk liegen); sie scheitert danach am Bildformat.
            DereferenceLinks = false,
            CheckFileExists = true,
        };
        return dialog.ShowDialog(owner) == true ? dialog.FileName : null;
    }

    public bool Confirm(string message) =>
        MessageBox.Show(owner, message, "ITDoku", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    public bool EditCompanyTemplate(CompanyTemplateViewModel template) =>
        new CompanyTemplateWindow(template) { Owner = owner }.ShowDialog() == true;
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
        if (value is not StepView view || parameter is not string name || !Enum.TryParse<WizardStep>(name, out var p)) return "todo";
        return view.StateOf(p);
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

/// <summary>Farbe einer Meldung; die Farben stehen im Leitstand-Design (Themes/Leitstand.xaml).</summary>
public sealed class LevelBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => ThemeBrush(value switch
    {
        ItDoku.Core.Model.RunEventLevel.Error => "LevelError",
        ItDoku.Core.Model.RunEventLevel.Warning => "LevelWarning",
        ItDoku.Core.Model.RunEventLevel.Success => "LevelSuccess",
        ItDoku.Core.Model.RunEventLevel.Step => "LevelStep",
        _ => "LevelNormal",
    });

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;

    internal static object ThemeBrush(string key) => Application.Current?.TryFindResource(key) ?? DependencyProperty.UnsetValue;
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

/// <summary>Farbe des Prüfergebnisses der Vorabprüfung.</summary>
public sealed class CheckStatusBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => LevelBrushConverter.ThemeBrush(value switch
    {
        ItDoku.Core.CheckStatus.Ok => "LevelSuccess",
        ItDoku.Core.CheckStatus.Warning => "LevelWarning",
        ItDoku.Core.CheckStatus.Error => "LevelError",
        _ => "LevelInfo",
    });

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Sichtbar bei 0 (Hinweis „noch keine …“), sonst ausgeblendet; mit Parameter "invert" umgekehrt.</summary>
public sealed class ZeroVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        (value is 0) != (parameter as string == "invert") ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Sichtbar nur mit Text: Leere Hinweiszeilen sollen keinen Platz belegen.</summary>
public sealed class TextVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is string { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Umgekehrte Sichtbarkeit zu einem Wahrheitswert (z. B. Text statt Auswahlfeld, wenn die Plattform gesperrt ist).</summary>
public sealed class InverseBoolVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is true ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}
