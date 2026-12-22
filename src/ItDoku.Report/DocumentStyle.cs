using System.Globalization;
using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>Effective company template of a document (customer before global, already merged) with read and checked company
/// logo.</summary>
public sealed record DocumentStyle(CompanyTemplate Company, byte[]? CompanyLogo = null)
{
    /// <summary>
    /// Without template: colors of headings and tables as before the company template; cover page, header and footer belong to
    /// the fixed design and appear even then (cover page only with title, customer and date). New on each call (the template is
    /// mutable).
    /// </summary>
    public static DocumentStyle Default => new(new CompanyTemplate());

    public AccentColors Colors => AccentColors.From(Company.AccentColor);

    /// <summary>Details below the company name (address lines, phone, e-mail, web); one place for Word and HTML.</summary>
    public IReadOnlyList<string> CompanyDetails()
    {
        var lines = new List<string>();
        if (Company.Address is { } address) lines.AddRange(address.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0));
        if (Company.Phone is { } phone) lines.Add(Tr($"Phone: {phone}"));
        if (Company.Email is { } email) lines.Add(Tr($"Email: {email}"));
        if (Company.Web is { } web) lines.Add(web);
        return lines;
    }
}

/// <summary>
/// Colors of the document derived from the accent color. Readability is ensured automatically: headings are in the accent color
/// on white, so it needs at least 4.5 : 1 contrast (WCAG AA for text); a color that is too light is darkened within the same
/// hue until this holds. Table heads get a very light shade of the same color with dark text. Fixed rule, deliberately not a
/// setting.
/// </summary>
/// <param name="Title">Title and heading 1 (RRGGBB, without #).</param>
/// <param name="Heading">Headings 2 and 3.</param>
/// <param name="TableHead">Fill of the table heads.</param>
/// <param name="HtmlAccent">Accent of the HTML file (lines, links).</param>
/// <param name="Custom">false: no accent color set, colors as before.</param>
public sealed record AccentColors(string Title, string Heading, string TableHead, string HtmlAccent, bool Custom)
{
    public const double MinContrast = 4.5;
    /// <summary>Share of white in the fill of the table heads.</summary>
    private const double HeadTint = 0.88;

    public static AccentColors Default { get; } = new("1F3864", "2F5496", "F2F2F2", "0B5CAD", false);

    public static AccentColors From(string? color)
    {
        if (CompanyTemplate.NormalizeColor(color) is not { } normalized) return Default;
        var readable = Readable(normalized[1..]);
        return new AccentColors(readable, readable, Tint(readable, HeadTint), readable, true);
    }

    /// <summary>Hint for the UI when the color is adjusted for readability; null: stays as entered.</summary>
    public static string? AdjustmentNote(string? color)
    {
        if (CompanyTemplate.NormalizeColor(color) is not { } normalized) return null;
        var readable = Readable(normalized[1..]);
        return readable == normalized[1..] ? null
            : Tr($"Darkened to #{readable} for readability on white (contrast at least {MinContrast.ToString("0.0", Texts.Culture)} : "
                 + $"1).");
    }

    /// <summary>Contrast against white according to WCAG 2.x.</summary>
    public static double ContrastOnWhite(string rgb) => 1.05 / (Luminance(rgb) + 0.05);

    /// <summary>The same color, same hue and only as much darker as necessary, with at least <see cref="MinContrast"/> on
    /// white.</summary>
    internal static string Readable(string rgb)
    {
        if (ContrastOnWhite(rgb) >= MinContrast) return rgb;
        var (h, s, l) = ToHsl(rgb);
        // In small steps: as close as possible to the desired color. Black (l = 0) always satisfies the condition.
        for (var step = l; step > 0; step -= 0.005)
        {
            var candidate = FromHsl(h, s, step);
            if (ContrastOnWhite(candidate) >= MinContrast) return candidate;
        }
        return "000000";
    }

    private static string Tint(string rgb, double white)
    {
        var (r, g, b) = Channels(rgb);
        int Mix(int c) => (int)Math.Round(c + (255 - c) * white);
        return Hex(Mix(r), Mix(g), Mix(b));
    }

    private static double Luminance(string rgb)
    {
        var (r, g, b) = Channels(rgb);
        static double Lin(int c)
        {
            var v = c / 255.0;
            return v <= 0.04045 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        }
        return 0.2126 * Lin(r) + 0.7152 * Lin(g) + 0.0722 * Lin(b);
    }

    private static (int R, int G, int B) Channels(string rgb) =>
        (int.Parse(rgb[..2], NumberStyles.HexNumber, CultureInfo.InvariantCulture),
         int.Parse(rgb[2..4], NumberStyles.HexNumber, CultureInfo.InvariantCulture),
         int.Parse(rgb[4..6], NumberStyles.HexNumber, CultureInfo.InvariantCulture));

    private static string Hex(int r, int g, int b) => $"{Math.Clamp(r, 0, 255):X2}{Math.Clamp(g, 0, 255):X2}{Math.Clamp(b, 0, 255):X2}";

    private static (double H, double S, double L) ToHsl(string rgb)
    {
        var (ri, gi, bi) = Channels(rgb);
        double r = ri / 255.0, g = gi / 255.0, b = bi / 255.0;
        var max = Math.Max(r, Math.Max(g, b));
        var min = Math.Min(r, Math.Min(g, b));
        var l = (max + min) / 2;
        if (max == min) return (0, 0, l);
        var d = max - min;
        var s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
        var h = max == r ? (g - b) / d + (g < b ? 6 : 0) : max == g ? (b - r) / d + 2 : (r - g) / d + 4;
        return (h / 6, s, l);
    }

    private static string FromHsl(double h, double s, double l)
    {
        if (s == 0)
        {
            var v = (int)Math.Round(l * 255);
            return Hex(v, v, v);
        }
        static double Hue(double p, double q, double t)
        {
            if (t < 0) t += 1;
            if (t > 1) t -= 1;
            return t < 1 / 6.0 ? p + (q - p) * 6 * t : t < 0.5 ? q : t < 2 / 3.0 ? p + (q - p) * (2 / 3.0 - t) * 6 : p;
        }
        var q = l < 0.5 ? l * (1 + s) : l + s - l * s;
        var p = 2 * l - q;
        return Hex((int)Math.Round(Hue(p, q, h + 1 / 3.0) * 255), (int)Math.Round(Hue(p, q, h) * 255), (int)Math.Round(Hue(p, q, h - 1 / 3.0) * 255));
    }
}
