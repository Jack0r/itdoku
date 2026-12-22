using System.IO;
using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Data;
using ItDoku.ViewModels;
using Microsoft.Win32;

namespace ItDoku.App;

/// <summary>Explorer and folder selection for the ViewModel.</summary>
internal sealed class WpfShell : IShell
{
    /// <summary>Current main window; changes with the language.</summary>
    public Window Owner { get; set; } = null!;

    public void Open(string path)
    {
        // Which paths are allowed (only the run folder and its documents) is checked by the ViewModel.
        if (!File.Exists(path) && !Directory.Exists(path)) return;
        // Via explorer.exe instead of directly: Word or the browser then do not start as our child process and do not inherit
        // the redirected TEMP (otherwise Word puts its temp files into the working folder and blocks the USB stick).
        var explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        var start = new ProcessStartInfo(explorer) { UseShellExecute = false };
        start.ArgumentList.Add(path);
        Process.Start(start)?.Dispose();
    }

    public string? PickFolder(string initialDirectory, string? title = null)
    {
        // AddToRecent = false: no list of recently used folders in the jump host's profile.
        var dialog = new OpenFolderDialog { Title = title ?? Tr("Select output folder"), AddToRecent = false };
        if (Directory.Exists(initialDirectory)) dialog.InitialDirectory = initialDirectory;
        return dialog.ShowDialog(Owner) == true ? dialog.FolderName : null;
    }

    public IReadOnlyList<string> PickRvToolsFiles()
    {
        // Read only; AddToRecent = false as above (no traces in the recently used files).
        var dialog = new OpenFileDialog
        {
            Title = Tr("Select RVTools export"),
            Filter = Tr("RVTools export (*.xlsx)|*.xlsx"),
            Multiselect = true,
            AddToRecent = false,
            CheckFileExists = true,
        };
        return dialog.ShowDialog(Owner) == true ? dialog.FileNames : [];
    }

    public string? PickImageFile()
    {
        var dialog = new OpenFileDialog
        {
            Title = Tr("Select logo"),
            Filter = Tr("Image (*.png;*.jpg;*.jpeg)|*.png;*.jpg;*.jpeg"),
            AddToRecent = false,
            // Do not resolve a .lnk already in the dialog (its target could be on the network); it then fails on the image
            // format.
            DereferenceLinks = false,
            CheckFileExists = true,
        };
        return dialog.ShowDialog(Owner) == true ? dialog.FileName : null;
    }

    public bool Confirm(string message) =>
        MessageBox.Show(Owner, message, "ITDoku", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes;

    public bool EditCompanyTemplate(CompanyTemplateViewModel template) =>
        new CompanyTemplateWindow(template) { Owner = Owner }.ShowDialog() == true;
}

/// <summary>Visible when the current step matches the parameter.</summary>
public sealed class StepVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is WizardStep step && parameter is string name && Enum.TryParse<WizardStep>(name, out var expected) && step == expected
            ? Visibility.Visible
            : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Step indicator: "current", "done" or "todo" for the step in the parameter.</summary>
public sealed class StepStateConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is not StepView view || parameter is not string name || !Enum.TryParse<WizardStep>(name, out var p)) return "todo";
        return view.StateOf(p);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Fixed bool values for CommandParameter in XAML.</summary>
public static class Boxes
{
    public static readonly object True = true;
    public static readonly object False = false;
}

/// <summary>Message as a line like in run.log.</summary>
public sealed class EventTextConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is ItDoku.Core.Model.RunEvent e ? e.Format() : "";

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Color of a message; the colors are in the Control Room design (Themes/ControlRoom.xaml).</summary>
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
        ItDoku.Core.CheckStatus.Warning => Tr("Warning"),
        ItDoku.Core.CheckStatus.Error => Tr("Error"),
        _ => "",
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Color of the preflight check result.</summary>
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

/// <summary>Visible at 0 (hint "no … yet"), otherwise hidden; reversed with the parameter "invert".</summary>
public sealed class ZeroVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        (value is 0) != (parameter as string == "invert") ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Visible only with text: empty hint lines should not take up space.</summary>
public sealed class TextVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is string { Length: > 0 } ? Visibility.Visible : Visibility.Collapsed;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}

/// <summary>Inverse visibility of a boolean value (e.g. text instead of a selection box when the platform is fixed).</summary>
public sealed class InverseBoolVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value is true ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) => Binding.DoNothing;
}
