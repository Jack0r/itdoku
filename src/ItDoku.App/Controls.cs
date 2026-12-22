using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace ItDoku.App;

/// <summary>One step of the step indicator; its appearance is in Themes/ControlRoom.xaml.</summary>
public sealed class StepIndicator : Control
{
    public static readonly DependencyProperty NumberProperty = DependencyProperty.Register(nameof(Number), typeof(string), typeof(StepIndicator));
    public static readonly DependencyProperty TitleProperty = DependencyProperty.Register(nameof(Title), typeof(string), typeof(StepIndicator));
    /// <summary>"current", "done" or "todo" (StepStateConverter).</summary>
    public static readonly DependencyProperty StateProperty = DependencyProperty.Register(nameof(State), typeof(string), typeof(StepIndicator));

    public string Number { get => (string)GetValue(NumberProperty); set => SetValue(NumberProperty, value); }
    public string Title { get => (string)GetValue(TitleProperty); set => SetValue(TitleProperty, value); }
    public string State { get => (string)GetValue(StateProperty); set => SetValue(StateProperty, value); }
}

/// <summary>
/// Light animations (step change, new rows, activity dot). Off when Windows has animations turned off, in a Remote Desktop
/// session (jump host: every frame goes over the network) and without graphics acceleration.
/// </summary>
public static class Motion
{
    public static bool Enabled =>
        SystemParameters.ClientAreaAnimation && !SystemParameters.IsRemoteSession && RenderCapability.Tier >> 16 > 0;

    private static readonly IEasingFunction Ease = Freeze(new CubicEase { EasingMode = EasingMode.EaseOut });

    private static IEasingFunction Freeze(CubicEase ease)
    {
        ease.Freeze();
        return ease;
    }

    /// <summary>Briefly fade in and slide up slightly when becoming visible (step change).</summary>
    public static readonly DependencyProperty EnterOnShowProperty = DependencyProperty.RegisterAttached(
        "EnterOnShow", typeof(bool), typeof(Motion), new PropertyMetadata(false, OnEnterOnShowChanged));

    public static bool GetEnterOnShow(DependencyObject d) => (bool)d.GetValue(EnterOnShowProperty);
    public static void SetEnterOnShow(DependencyObject d, bool value) => d.SetValue(EnterOnShowProperty, value);

    private static void OnEnterOnShowChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not UIElement element) return;
        element.IsVisibleChanged -= OnBecameVisible;
        if ((bool)e.NewValue) element.IsVisibleChanged += OnBecameVisible;
    }

    private static void OnBecameVisible(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.NewValue is not true || sender is not UIElement element || !Enabled) return;
        // The step elements otherwise have no RenderTransform; a different one would be replaced here.
        var shift = element.RenderTransform as TranslateTransform;
        if (shift is null || shift.IsFrozen)
        {
            shift = new TranslateTransform();
            element.RenderTransform = shift;
        }
        element.BeginAnimation(UIElement.OpacityProperty, Animation(0, 1, 220));
        shift.BeginAnimation(TranslateTransform.YProperty, Animation(10, 0, 260));
    }

    /// <summary>Briefly fade in a new row (list, table).</summary>
    public static readonly DependencyProperty FadeInOnLoadProperty = DependencyProperty.RegisterAttached(
        "FadeInOnLoad", typeof(bool), typeof(Motion), new PropertyMetadata(false, OnFadeInOnLoadChanged));

    public static bool GetFadeInOnLoad(DependencyObject d) => (bool)d.GetValue(FadeInOnLoadProperty);
    public static void SetFadeInOnLoad(DependencyObject d, bool value) => d.SetValue(FadeInOnLoadProperty, value);

    private static void OnFadeInOnLoadChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not FrameworkElement element) return;
        element.Loaded -= OnRowLoaded;
        if ((bool)e.NewValue) element.Loaded += OnRowLoaded;
    }

    private static void OnRowLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is UIElement element && Enabled) element.BeginAnimation(UIElement.OpacityProperty, Animation(0, 1, 260));
    }

    /// <summary>Pulse while visible (activity dot during discovery and run). Without animations, steadily visible.</summary>
    public static readonly DependencyProperty PulseProperty = DependencyProperty.RegisterAttached(
        "Pulse", typeof(bool), typeof(Motion), new PropertyMetadata(false, OnPulseChanged));

    public static bool GetPulse(DependencyObject d) => (bool)d.GetValue(PulseProperty);
    public static void SetPulse(DependencyObject d, bool value) => d.SetValue(PulseProperty, value);

    private static void OnPulseChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not UIElement element) return;
        element.IsVisibleChanged -= OnPulseVisibility;
        if ((bool)e.NewValue) element.IsVisibleChanged += OnPulseVisibility;
    }

    private static void OnPulseVisibility(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (sender is not UIElement element) return;
        if (e.NewValue is true && Enabled)
        {
            var pulse = new DoubleAnimation(1, 0.25, TimeSpan.FromMilliseconds(800)) { AutoReverse = true, RepeatBehavior = RepeatBehavior.Forever };
            element.BeginAnimation(UIElement.OpacityProperty, pulse);
        }
        else
        {
            // Invisible: stop the animation so that it does not keep requesting frames in the background.
            element.BeginAnimation(UIElement.OpacityProperty, null);
        }
    }

    private static DoubleAnimation Animation(double from, double to, int milliseconds) =>
        new(from, to, TimeSpan.FromMilliseconds(milliseconds)) { EasingFunction = Ease, FillBehavior = FillBehavior.Stop };
}

/// <summary>Dark title bar matching the Control Room design (Windows 10 from 20H1, Windows 11; otherwise no effect).</summary>
internal static class DarkTitleBar
{
    private const int DwmwaUseImmersiveDarkMode = 20;

    [DllImport("dwmapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    public static void Apply(Window window)
    {
        var handle = new WindowInteropHelper(window).Handle;
        if (handle == IntPtr.Zero) return;
        var on = 1;
        // Return value deliberately ignored: older Windows versions do not know the attribute, the bar then stays light.
        _ = DwmSetWindowAttribute(handle, DwmwaUseImmersiveDarkMode, ref on, sizeof(int));
    }
}
