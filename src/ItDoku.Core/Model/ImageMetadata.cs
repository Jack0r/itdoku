using System.Buffers.Binary;

namespace ItDoku.Core.Model;

/// <summary>
/// Entfernt Metadaten aus PNG- und JPEG-Logos, ohne die Bilddaten anzufassen: EXIF, XMP, IPTC, Kommentare, Textabschnitte
/// und alles hinter dem Bildende. Sonst gingen Autor, Software, Pfade oder GPS-Daten des Bilds (oder angehängte Fremddaten)
/// unverändert in jedes Dokument beim Kunden. Behalten wird nur, was die Darstellung braucht (Farbprofil, Transparenz,
/// Auflösung). Die EXIF-Drehung fällt mit weg; Logos sind praktisch nie darauf angewiesen. Füllbytes (FF FF) zwischen Abschnitten
/// fallen weg, die Bilddaten selbst bleiben bytegleich. Nicht bereinigt: Name und Beschreibung eines eingebetteten Farbprofils.
/// </summary>
public static class ImageMetadata
{
    /// <summary>PNG-Abschnitte, die bleiben (alle anderen Hilfsabschnitte wie tEXt, iTXt, zTXt, eXIf, tIME fallen weg).</summary>
    private static readonly HashSet<string> PngKeep =
        ["IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "cICP", "sBIT", "pHYs", "bKGD"];

    /// <summary>Abschnitte mit fester Länge laut PNG-Spezifikation.</summary>
    private static readonly Dictionary<string, uint> PngFixedLength = new()
    {
        ["IHDR"] = 13, ["IEND"] = 0, ["gAMA"] = 4, ["cHRM"] = 32, ["sRGB"] = 1, ["pHYs"] = 9, ["cICP"] = 4,
    };

    /// <summary>Bereinigtes Bild; null, wenn es kein vollständiges PNG oder JPEG ist (Aufbau nicht lesbar).</summary>
    public static byte[]? Strip(ReadOnlySpan<byte> image) =>
        CustomerRedactions.LogoName(image) switch
        {
            "logo.png" => StripPng(image),
            "logo.jpg" => StripJpeg(image),
            _ => null,
        };

    private static byte[]? StripPng(ReadOnlySpan<byte> png)
    {
        var output = new MemoryStream(png.Length);
        output.Write(png[..8]);
        var i = 8;
        var first = true;
        while (i + 12 <= png.Length)
        {
            var length = BinaryPrimitives.ReadUInt32BigEndian(png[i..]);
            if (length > int.MaxValue || i + 12 + (long)length > png.Length) return null;
            var type = System.Text.Encoding.ASCII.GetString(png.Slice(i + 4, 4));
            if (first && type != "IHDR") return null;
            first = false;
            var total = 12 + (int)length;
            // Feste Längen prüfen: Sonst reisen in einem behaltenen Abschnitt (etwa IEND mit Inhalt) beliebige Daten mit.
            if (PngFixedLength.TryGetValue(type, out var fixedLength) && length != fixedLength) return null;
            if (PngKeep.Contains(type)) output.Write(png.Slice(i, total));
            // Ein unbekannter kritischer Abschnitt (Großbuchstabe vorn) gehört zum Bild: ohne ihn wäre es kaputt.
            else if (char.IsAsciiLetterUpper(type[0])) return null;
            i += total;
            // Alles hinter IEND (angehängte Daten) fällt weg.
            if (type == "IEND") return output.ToArray();
        }
        return null;
    }

    private static byte[]? StripJpeg(ReadOnlySpan<byte> jpeg)
    {
        var output = new MemoryStream(jpeg.Length);
        output.Write(jpeg[..2]);
        var i = 2;
        var inScan = false;
        var hasFrame = false;
        while (i < jpeg.Length)
        {
            if (inScan)
            {
                // Bilddaten: FF 00 und Restart-Marker gehören dazu; ein anderer Marker beendet den Abschnitt.
                var start = i;
                while (i + 1 < jpeg.Length && !(jpeg[i] == 0xFF && jpeg[i + 1] is not (0x00 or (>= 0xD0 and <= 0xD7)) and not 0xFF)) i++;
                if (i + 1 >= jpeg.Length) return null;
                output.Write(jpeg[start..i]);
                inScan = false;
                continue;
            }
            if (jpeg[i] != 0xFF || i + 1 >= jpeg.Length) return null;
            var marker = jpeg[i + 1];
            if (marker == 0xFF) { i++; continue; }
            if (marker == 0xD9)
            {
                // Bildende: alles danach (angehängte Daten) fällt weg.
                if (!hasFrame) return null;
                output.Write(jpeg.Slice(i, 2));
                return output.ToArray();
            }
            // Ein zweiter Bildanfang mitten im Strom wäre ein eingebettetes Bild (samt eigener Metadaten).
            if (marker == 0xD8) return null;
            if (marker is 0x01 or (>= 0xD0 and <= 0xD7))
            {
                output.Write(jpeg.Slice(i, 2));
                i += 2;
                continue;
            }
            if (i + 4 > jpeg.Length) return null;
            var length = BinaryPrimitives.ReadUInt16BigEndian(jpeg[(i + 2)..]);
            if (length < 2 || i + 2 + length > jpeg.Length) return null;
            var segment = jpeg.Slice(i, 2 + length);
            if (marker == 0xE0) WriteJfif(output, segment[4..]);
            else if (KeepJpegSegment(marker, segment[4..])) output.Write(segment);
            if (marker is >= 0xC0 and <= 0xCF and not (0xC4 or 0xC8 or 0xCC)) hasFrame = true;
            i += 2 + length;
            if (marker == 0xDA) inScan = true;
        }
        return null;
    }

    /// <summary>
    /// APP0 nur als JFIF-Kopf ohne Vorschaubild (16 Bytes): Ein Vorschaubild (JFIF oder JFXX) kann den unbeschnittenen
    /// Originalinhalt zeigen, wie bei EXIF. Andere APP0-Abschnitte fallen weg.
    /// </summary>
    private static void WriteJfif(MemoryStream output, ReadOnlySpan<byte> data)
    {
        if (data.Length < 14 || !data.StartsWith("JFIF\0"u8)) return;
        output.Write([0xFF, 0xE0, 0x00, 0x10]);
        output.Write(data[..12]);
        output.Write([0x00, 0x00]);
    }

    /// <summary>
    /// Nur bekannte Bildabschnitte bleiben (Frame, Tabellen, Scan), dazu APP2 nur mit Farbprofil und APP14 nur mit „Adobe“
    /// (nötig für die Farbumrechnung). Alles andere fällt weg: EXIF und XMP (APP1), IPTC (APP13), übrige APP-Abschnitte,
    /// Kommentare und reservierte Marker, in denen sonst beliebige Daten mitreisen könnten.
    /// </summary>
    private static bool KeepJpegSegment(byte marker, ReadOnlySpan<byte> data) => marker switch
    {
        0xEE => data.StartsWith("Adobe"u8),
        0xE2 => data.StartsWith("ICC_PROFILE\0"u8),
        // SOFn, DHT (C4), DAC (CC); C8 ist reserviert.
        >= 0xC0 and <= 0xCF and not 0xC8 => true,
        // SOS, DQT, DNL, DRI, DHP, EXP.
        >= 0xDA and <= 0xDF => true,
        _ => false,
    };
}
