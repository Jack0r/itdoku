using System.Globalization;
using ItDoku.Core.Model;

namespace ItDoku.Report;

/// <summary>Wirksame Firmenvorlage eines Dokuments (Kunde vor global, schon zusammengeführt) mit gelesenem, geprüftem Firmenlogo.</summary>
public sealed record DocumentStyle(CompanyTemplate Company, byte[]? CompanyLogo = null)
{
    /// <summary>
    /// Ohne Vorlage: Farben von Überschriften und Tabellen wie vor der Firmenvorlage; Deckblatt, Kopf- und Fußzeile gehören zum
    /// festen Design und erscheinen auch dann (Deckblatt nur mit Titel, Kunde und Datum). Je Aufruf neu (die Vorlage ist veränderlich).
    /// </summary>
    public static DocumentStyle Default => new(new CompanyTemplate());

    public AccentColors Colors => AccentColors.From(Company.AccentColor);

    /// <summary>Angaben unter dem Firmennamen (Anschriftzeilen, Telefon, E-Mail, Web); eine Stelle für Word und HTML.</summary>
    public IReadOnlyList<string> CompanyDetails()
    {
        var lines = new List<string>();
        if (Company.Address is { } address) lines.AddRange(address.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0));
        if (Company.Phone is { } phone) lines.Add("Telefon: " + phone);
        if (Company.Email is { } email) lines.Add("E-Mail: " + email);
        if (Company.Web is { } web) lines.Add(web);
        return lines;
    }
}

/// <summary>
/// Farben des Dokuments aus der Akzentfarbe. Lesbarkeit wird automatisch gesichert: Überschriften stehen in der Akzentfarbe auf
/// Weiß, sie braucht daher mindestens 4,5 : 1 Kontrast (WCAG AA für Text); eine zu helle Farbe wird im selben Farbton so weit
/// abgedunkelt, bis das gilt. Tabellenköpfe bekommen eine sehr helle Stufe derselben Farbe mit dunkler Schrift. Feste Regel,
/// bewusst keine Einstellung.
/// </summary>
/// <param name="Title">Titel und Überschrift 1 (RRGGBB, ohne #).</param>
/// <param name="Heading">Überschrift 2 und 3.</param>
/// <param name="TableHead">Füllung der Tabellenköpfe.</param>
/// <param name="HtmlAccent">Akzent der HTML-Datei (Linien, Verweise).</param>
/// <param name="Custom">false: keine Akzentfarbe eingestellt, Farben wie bisher.</param>
public sealed record AccentColors(string Title, string Heading, string TableHead, string HtmlAccent, bool Custom)
{
    public const double MinContrast = 4.5;
    /// <summary>Anteil Weiß in der Füllung der Tabellenköpfe.</summary>
    private const double HeadTint = 0.88;

    public static AccentColors Default { get; } = new("1F3864", "2F5496", "F2F2F2", "0B5CAD", false);

    public static AccentColors From(string? color)
    {
        if (CompanyTemplate.NormalizeColor(color) is not { } normalized) return Default;
        var readable = Readable(normalized[1..]);
        return new AccentColors(readable, readable, Tint(readable, HeadTint), readable, true);
    }

    /// <summary>Hinweis für die Oberfläche, wenn die Farbe für die Lesbarkeit angepasst wird; null: bleibt wie eingegeben.</summary>
    public static string? AdjustmentNote(string? color)
    {
        if (CompanyTemplate.NormalizeColor(color) is not { } normalized) return null;
        var readable = Readable(normalized[1..]);
        return readable == normalized[1..] ? null
            : $"Für die Lesbarkeit auf Weiß abgedunkelt auf #{readable} (Kontrast mindestens {MinContrast.ToString("0.0", CultureInfo.GetCultureInfo("de-DE"))} : 1).";
    }

    /// <summary>Kontrast gegen Weiß nach WCAG 2.x.</summary>
    public static double ContrastOnWhite(string rgb) => 1.05 / (Luminance(rgb) + 0.05);

    /// <summary>Dieselbe Farbe, im Farbton gleich und so wenig dunkler wie nötig, mit mindestens <see cref="MinContrast"/> auf Weiß.</summary>
    internal static string Readable(string rgb)
    {
        if (ContrastOnWhite(rgb) >= MinContrast) return rgb;
        var (h, s, l) = ToHsl(rgb);
        // In kleinen Schritten: so nah wie möglich an der gewünschten Farbe. Schwarz (l = 0) erfüllt die Bedingung immer.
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
