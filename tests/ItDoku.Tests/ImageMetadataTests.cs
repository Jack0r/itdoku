using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

/// <summary>
/// Metadaten aus Logos: PNG-Textabschnitte und EXIF, JPEG-APP-Abschnitte und Kommentare, angehängte Bytes fallen weg; die
/// Bilddaten bleiben bytegleich; kaputte Bilder ergeben null ohne Ausnahme; im fertigen Dokument (Word und HTML) steht nichts davon.
/// Alle Markierungen beginnen mit <see cref="Secret"/>; was bleiben muss, nicht.
/// </summary>
public sealed partial class ImageMetadataTests : IDisposable
{
    private const string Secret = "ZZZQA-GEHEIM";
    private const string Customer = "ZZZ QA Kunde Metadaten";
    private static readonly DateTimeOffset Date = new(2026, 7, 13, 9, 0, 0, TimeSpan.FromHours(2));
    private readonly string _root = Path.Combine(Path.GetTempPath(), "itdoku-metadaten-" + Guid.NewGuid().ToString("N"));

    public ImageMetadataTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    // ---------- Testdaten: PNG ----------

    private static readonly byte[] PngSignature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    private static byte[] Png(params (string Type, byte[] Data)[] chunks)
    {
        using var s = new MemoryStream();
        s.Write(PngSignature);
        foreach (var (type, data) in chunks) TestImages.Chunk(s, type, data);
        return s.ToArray();
    }

    /// <summary>Abschnitte eines PNG; prüft Länge und Prüfsumme jedes Abschnitts (wie ein Betrachter).</summary>
    private static List<(string Type, byte[] Data)> Chunks(byte[] png)
    {
        Assert.Equal(PngSignature, png[..8]);
        var list = new List<(string, byte[])>();
        var i = 8;
        while (i < png.Length)
        {
            var length = BinaryPrimitives.ReadInt32BigEndian(png.AsSpan(i));
            var type = Encoding.ASCII.GetString(png, i + 4, 4);
            var data = png[(i + 8)..(i + 8 + length)];
            var crc = BinaryPrimitives.ReadUInt32BigEndian(png.AsSpan(i + 8 + length));
            Assert.Equal(TestImages.Crc32([.. Ascii(type), .. data]), crc);
            list.Add((type, data));
            i += 12 + length;
        }
        Assert.Equal(png.Length, i);
        return list;
    }

    /// <summary>Echtes kleines PNG (6 × 4), zerlegt; IDAT in zwei Abschnitte geteilt (beide gehören zum Bild).</summary>
    private static ((string, byte[]) Ihdr, (string, byte[]) Idat1, (string, byte[]) Idat2, (string, byte[]) Iend) Parts()
    {
        var c = Chunks(TestImages.Png(6, 4, 200, 40, 10));
        Assert.Equal(["IHDR", "IDAT", "IEND"], c.Select(x => x.Type));
        var idat = c[1].Data;
        return (c[0], ("IDAT", idat[..(idat.Length / 2)]), ("IDAT", idat[(idat.Length / 2)..]), c[2]);
    }

    /// <summary>PNG mit Metadaten (Text, EXIF, Zeit, unbekannter Hilfsabschnitt), mit Darstellungsangaben, ohne Anhang.</summary>
    private static byte[] PngWithMetadata()
    {
        var (ihdr, idat1, idat2, iend) = Parts();
        return Png(ihdr,
            ("tEXt", Ascii("Author\0" + Secret + "-PNG-Autor")),
            ("pHYs", [0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1]),
            ("eXIf", Ascii("MM\0*" + Secret + "-PNG-EXIF GPS 52.5 13.4")),
            ("gAMA", [0, 0, 0xB1, 0x8F]),
            ("iTXt", Ascii("XML:com.adobe.xmp\0\0\0\0\0<x>" + Secret + "-PNG-XMP</x>")),
            ("tIME", [0x07, 0xEA, 7, 13, 9, 0, 0]),
            ("zTXt", Ascii("Comment\0\0" + Secret)),
            idat1,
            ("zzQA", Ascii(Secret + "-PNG-unbekannt")),
            idat2,
            iend);
    }

    /// <summary>Was vom PNG mit Metadaten bleiben muss: unabhängig zusammengesetzt, nicht aus Strip abgeleitet.</summary>
    private static byte[] PngExpected()
    {
        var (ihdr, idat1, idat2, iend) = Parts();
        return Png(ihdr, ("pHYs", [0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1]), ("gAMA", [0, 0, 0xB1, 0x8F]), idat1, idat2, iend);
    }

    private static byte[] Trailing => Ascii(Secret + "-ANHANG nach dem Bildende");

    // ---------- Testdaten: JPEG ----------

    private static byte[] Seg(byte marker, byte[] data) =>
        [0xFF, marker, (byte)((data.Length + 2) >> 8), (byte)(data.Length + 2), .. data];

    private static readonly byte[] Soi = [0xFF, 0xD8];
    private static readonly byte[] Eoi = [0xFF, 0xD9];
    private static byte[] App0 => TestImages.Jpeg[2..20];
    private static byte[] Sof0 => Seg(0xC0, [0x08, 0x00, 0x14, 0x00, 0x28, 0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
    private static byte[] Dqt => Seg(0xDB, [0, .. Enumerable.Repeat((byte)1, 64)]);
    private static byte[] Dht => Seg(0xC4, [0, 1, .. new byte[15], 0]);
    private static byte[] Sos => Seg(0xDA, [3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 0x3F, 0]);
    private static byte[] IccApp2 => Seg(0xE2, [.. Ascii("ICC_PROFILE\0"), 1, 1, .. Ascii("ZZZQA-Farbprofil-bleibt")]);
    private static byte[] AdobeApp14 => Seg(0xEE, [.. Ascii("Adobe"), 0, 100, 0, 0, 0, 0, 1]);

    /// <summary>Bilddaten nach SOS: Stopfbyte FF 00, Restart-Marker FF D3 und ein Füllbyte FF vor dem Bildende.</summary>
    private static readonly byte[] Scan = [0x12, 0x34, 0xFF, 0x00, 0x56, 0xFF, 0xD3, 0x78, 0x9A, 0xFF, 0x00, 0xBC, 0xFF];

    /// <summary>JPEG mit EXIF, XMP, Fremd-APP2, APP3, IPTC (APP13), APP15 und zwei Kommentaren; ohne Anhang.</summary>
    private static byte[] JpegWithMetadata() =>
    [
        .. Soi, .. App0,
        .. Seg(0xE1, [.. Ascii("Exif\0\0MM\0*"), .. Ascii(Secret + "-EXIF Autor zzzqa GPS 52.5 13.4")]),
        .. Seg(0xE1, Ascii("http://ns.adobe.com/xap/1.0/\0<x:xmpmeta>" + Secret + "-XMP</x:xmpmeta>")),
        .. IccApp2,
        .. Seg(0xE2, Ascii("FPXR\0" + Secret + "-FPXR")),
        .. Seg(0xE3, Ascii(Secret + "-APP3")),
        .. Seg(0xED, Ascii("Photoshop 3.0\08BIM" + Secret + "-IPTC")),
        .. AdobeApp14,
        .. Seg(0xEF, Ascii(Secret + "-APP15")),
        .. Seg(0xFE, Ascii(Secret + "-Kommentar 1")),
        .. Dqt, .. Sof0, .. Dht,
        .. Seg(0xFE, Ascii(Secret + "-Kommentar 2")),
        .. Sos, .. Scan, .. Eoi,
    ];

    /// <summary>Was vom JPEG bleiben muss (unabhängig zusammengesetzt).</summary>
    private static byte[] JpegExpected() =>
        [.. Soi, .. App0, .. IccApp2, .. AdobeApp14, .. Dqt, .. Sof0, .. Dht, .. Sos, .. Scan, .. Eoi];

    private static bool Contains(byte[] haystack, string text) => haystack.AsSpan().IndexOf(Ascii(text)) >= 0;

    // ---------- PNG ----------

    [Fact]
    public void Png_metadata_and_appended_bytes_are_removed_and_the_image_stays()
    {
        byte[] input = [.. PngWithMetadata(), .. Trailing];
        // Gegenprobe zur Eingabe: Die Markierungen stehen wirklich drin.
        Assert.True(Contains(input, Secret + "-PNG-Autor"));
        Assert.True(Contains(input, Secret + "-PNG-EXIF"));
        Assert.True(Contains(input, Secret + "-ANHANG"));

        var stripped = ImageMetadata.Strip(input);
        Assert.NotNull(stripped);
        Assert.Equal(PngExpected(), stripped);
        Assert.False(Contains(stripped, Secret));

        // Gültiger Aufbau: Prüfsummen stimmen, IHDR zuerst, IEND zuletzt, die Bilddaten entpacken zur vollen Größe.
        var chunks = Chunks(stripped);
        Assert.Equal(["IHDR", "pHYs", "gAMA", "IDAT", "IDAT", "IEND"], chunks.Select(c => c.Type));
        using (var packed = new MemoryStream(chunks.Where(c => c.Type == "IDAT").SelectMany(c => c.Data).ToArray()))
        using (var z = new ZLibStream(packed, CompressionMode.Decompress))
        using (var raw = new MemoryStream())
        {
            z.CopyTo(raw);
            Assert.Equal(4 * (1 + 3 * 6), raw.Length);
        }
        Assert.Equal((6, 4), ImageSize.Of(stripped));
        Assert.Equal(ImageSize.Of(input), ImageSize.Of(stripped));
    }

    [Fact]
    public void Png_without_metadata_stays_byte_identical()
    {
        foreach (var png in new[] { TestImages.Png(6, 4, 200, 40, 10), TestImages.Png(60, 24, 227, 0, 122), PngExpected() })
            Assert.Equal(png, ImageMetadata.Strip(png));
        // Alle erlaubten Hilfsabschnitte bleiben, in ihrer Reihenfolge.
        var (ihdr, idat1, idat2, iend) = Parts();
        var all = Png(ihdr, ("iCCP", Ascii("ZZZQA\0\0x")), ("sBIT", [8, 8, 8]), ("sRGB", [0]), ("cHRM", new byte[32]), ("gAMA", [0, 0, 0xB1, 0x8F]),
            ("cICP", [1, 13, 0, 1]), ("bKGD", [0, 0, 0, 0, 0, 0]), ("pHYs", new byte[9]), ("tRNS", [0, 0, 0, 0, 0, 0]), idat1, idat2, iend);
        Assert.Equal(all, ImageMetadata.Strip(all));
        // Idempotent.
        var once = ImageMetadata.Strip(PngWithMetadata())!;
        Assert.Equal(once, ImageMetadata.Strip(once));
    }

    [Fact]
    public void Png_with_palette_keeps_plte()
    {
        var (ihdr, idat1, idat2, iend) = Parts();
        var png = Png(ihdr, ("PLTE", [0, 0, 0, 255, 255, 255]), ("tEXt", Ascii("k\0" + Secret)), idat1, idat2, iend);
        Assert.Equal(Png(ihdr, ("PLTE", [0, 0, 0, 255, 255, 255]), idat1, idat2, iend), ImageMetadata.Strip(png));
    }

    [Fact]
    public void Unknown_critical_png_chunk_gives_null_unknown_ancillary_is_dropped()
    {
        var (ihdr, idat1, idat2, iend) = Parts();
        Assert.Null(ImageMetadata.Strip(Png(ihdr, ("ZZQA", [1, 2, 3]), idat1, idat2, iend)));
        // Gegenprobe: derselbe Abschnitt als Hilfsabschnitt (Kleinbuchstabe vorn) fällt still weg.
        Assert.Equal(Png(ihdr, idat1, idat2, iend), ImageMetadata.Strip(Png(ihdr, ("zZQA", [1, 2, 3]), idat1, idat2, iend)));
    }

    [Fact]
    public void Broken_png_gives_null_without_exception()
    {
        var (ihdr, idat1, idat2, iend) = Parts();
        var ok = Png(ihdr, idat1, idat2, iend);
        Assert.NotNull(ImageMetadata.Strip(ok)); // Positivkontrolle

        Assert.Null(ImageMetadata.Strip([]));
        Assert.Null(ImageMetadata.Strip(PngSignature));
        Assert.Null(ImageMetadata.Strip("GIF89a"u8));
        // Ohne IEND.
        Assert.Null(ImageMetadata.Strip(Png(ihdr, idat1, idat2)));
        // IHDR nicht zuerst (auch ein erlaubter Abschnitt davor zählt nicht).
        Assert.Null(ImageMetadata.Strip(Png(("tEXt", Ascii("a\0b")), ihdr, idat1, idat2, iend)));
        Assert.Null(ImageMetadata.Strip(Png(("gAMA", [0, 0, 0xB1, 0x8F]), ihdr, idat1, idat2, iend)));
        Assert.Null(ImageMetadata.Strip(Png(idat1, iend)));

        // Länge 0xFFFFFFFF und eine Länge hinter das Ende, im IHDR und in einem späteren Abschnitt.
        foreach (var at in new[] { 8, 8 + 12 + ihdr.Item2.Length })
        {
            foreach (var length in new uint[] { 0xFFFFFFFF, 0x80000000, 0x7FFFFFFF, (uint)ok.Length })
            {
                var bad = (byte[])ok.Clone();
                BinaryPrimitives.WriteUInt32BigEndian(bad.AsSpan(at), length);
                Assert.Null(ImageMetadata.Strip(bad));
            }
        }
    }

    [Fact]
    public void Every_truncated_png_gives_null()
    {
        var full = PngWithMetadata();
        Assert.NotNull(ImageMetadata.Strip(full)); // Positivkontrolle: vollständig wird gelesen
        for (var n = 0; n < full.Length; n++)
            Assert.True(ImageMetadata.Strip(full.AsSpan(0, n)) is null, $"Abgeschnitten nach {n} von {full.Length} Bytes ergab ein Bild.");
    }

    // ---------- JPEG ----------

    [Fact]
    public void Jpeg_metadata_and_appended_bytes_are_removed_and_the_image_stays()
    {
        byte[] input = [.. JpegWithMetadata(), .. Trailing];
        foreach (var m in new[] { "-EXIF", "-XMP", "-FPXR", "-APP3", "-IPTC", "-APP15", "-Kommentar 1", "-Kommentar 2", "-ANHANG" })
            Assert.True(Contains(input, Secret + m), $"Testdaten ohne {m}");

        var stripped = ImageMetadata.Strip(input);
        Assert.NotNull(stripped);
        Assert.Equal(JpegExpected(), stripped);
        Assert.False(Contains(stripped, Secret));
        // Farbprofil und Adobe-Abschnitt bleiben, ebenso die Bilddaten samt FF 00 und Restart-Marker.
        Assert.True(Contains(stripped, "ICC_PROFILE\0"));
        Assert.True(Contains(stripped, "Adobe"));
        Assert.True(stripped.AsSpan().IndexOf(Scan) >= 0);
        Assert.Equal((40, 20), ImageSize.Of(stripped));
        Assert.Equal(ImageSize.Of(input), ImageSize.Of(stripped));
    }

    [Fact]
    public void Jpeg_without_metadata_stays_byte_identical()
    {
        Assert.Equal(TestImages.Jpeg, ImageMetadata.Strip(TestImages.Jpeg));
        var expected = JpegExpected();
        Assert.Equal(expected, ImageMetadata.Strip(expected));
        // Füllbytes zwischen Abschnitten und ein Restart-Marker außerhalb der Bilddaten (TEM ebenso) stören nicht.
        byte[] fill = [.. Soi, .. App0, 0xFF, .. Dqt, 0xFF, 0x01, .. Sof0, .. Sos, .. Scan, .. Eoi];
        Assert.Equal((byte[])[.. Soi, .. App0, .. Dqt, 0xFF, 0x01, .. Sof0, .. Sos, .. Scan, .. Eoi], ImageMetadata.Strip(fill));
    }

    [Fact]
    public void Jfif_thumbnail_jfxx_and_foreign_app14_are_removed()
    {
        // JFIF mit Vorschaubild 2 × 1 (6 Bytes RGB, die Markierung darin): gekürzt auf 16 Bytes, Vorschaugröße 0 × 0.
        byte[] jfifHead = [.. Ascii("JFIF\0"), 1, 2, 1, 0, 72, 0, 72];
        byte[] withThumb = [.. Soi, .. Seg(0xE0, [.. jfifHead, 2, 1, .. Ascii("ZZZQA-")]), .. Sof0, .. Eoi];
        Assert.True(Contains(withThumb, "ZZZQA-"));
        byte[] expected = [.. Soi, 0xFF, 0xE0, 0x00, 0x10, .. jfifHead, 0, 0, .. Sof0, .. Eoi];
        var stripped = ImageMetadata.Strip(withThumb);
        Assert.Equal(expected, stripped);
        Assert.False(Contains(stripped!, "ZZZQA-"));

        // JFXX-Erweiterung (Vorschaubild als JPEG), anderes APP0 und APP14 ohne „Adobe“: weg.
        byte[] other = [.. Soi, .. App0, .. Seg(0xE0, Ascii("JFXX\0\u0010" + Secret)), .. Seg(0xE0, Ascii("AVI1" + Secret)),
            .. Seg(0xEE, Ascii("NotAdobe" + Secret)), .. AdobeApp14, .. Sof0, .. Eoi];
        Assert.Equal((byte[])[.. Soi, .. App0, .. AdobeApp14, .. Sof0, .. Eoi], ImageMetadata.Strip(other));
        // Zu kurzes JFIF (unter 14 Bytes Daten) fällt weg, das Bild bleibt lesbar.
        Assert.Equal((byte[])[.. Soi, .. Sof0, .. Eoi], ImageMetadata.Strip([.. Soi, .. Seg(0xE0, Ascii("JFIF\0")), .. Sof0, .. Eoi]));
        // Gegenprobe: Der JFIF-Kopf ohne Vorschaubild bleibt bytegleich.
        Assert.Equal(TestImages.Jpeg, ImageMetadata.Strip(TestImages.Jpeg));
    }

    [Fact]
    public void Unknown_and_reserved_jpeg_markers_are_removed_known_ones_stay()
    {
        // Reservierte Marker (02–BF, C8, F0–FD) mit Nutzdaten: weg.
        byte[] input = [.. Soi, .. App0, .. Seg(0x02, Ascii(Secret + "-02")), .. Seg(0xBF, Ascii(Secret + "-BF")), .. Seg(0xC8, Ascii(Secret + "-C8")),
            .. Seg(0xF0, Ascii(Secret + "-F0")), .. Seg(0xFD, Ascii(Secret + "-FD")), .. Dqt, .. Sof0, .. Sos, .. Scan, .. Eoi];
        var stripped = ImageMetadata.Strip(input);
        Assert.Equal((byte[])[.. Soi, .. App0, .. Dqt, .. Sof0, .. Sos, .. Scan, .. Eoi], stripped);
        Assert.False(Contains(stripped!, Secret));
        // Gegenprobe: bekannte Abschnitte (DRI, DAC, DNL, EXP, Huffman) bleiben bytegleich.
        byte[] known = [.. Soi, .. App0, .. Dqt, .. Seg(0xDD, [0, 4]), .. Seg(0xCC, [0, 0x10]), .. Sof0, .. Dht, .. Seg(0xDF, [0x11]),
            .. Sos, .. Scan, .. Seg(0xDC, [0, 20]), .. Eoi];
        Assert.Equal(known, ImageMetadata.Strip(known));
    }

    [Fact]
    public void Second_soi_inside_the_jpeg_gives_null()
    {
        // Ein eingebettetes zweites Bild (etwa ein Vorschaubild mit eigenen Metadaten) mitten im Strom.
        byte[] nested = [.. Soi, .. App0, .. Soi, .. Seg(0xE1, Ascii("Exif\0\0" + Secret)), .. Sof0, .. Eoi, .. Sof0, .. Eoi];
        Assert.Null(ImageMetadata.Strip(nested));
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, .. Sof0, .. Soi, .. Eoi]));
        // Gegenprobe: ohne das zweite SOI ist es ein Bild.
        Assert.NotNull(ImageMetadata.Strip([.. Soi, .. App0, .. Sof0, .. Eoi]));
        // FF D8 in den Bilddaten gibt es nicht gestopft; es beendet den Scan und ergibt ebenso null.
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, .. Sof0, .. Sos, 0x12, 0xFF, 0xD8, 0x34, .. Eoi]));
    }

    [Fact]
    public void Png_chunks_with_a_fixed_length_must_have_it()
    {
        var (ihdr, idat1, idat2, iend) = Parts();
        // IEND mit Inhalt (dort reisten sonst beliebige Daten mit), falsche Längen bei behaltenen Abschnitten: null.
        Assert.Null(ImageMetadata.Strip(Png(ihdr, idat1, idat2, ("IEND", Ascii("Z")))));
        Assert.Null(ImageMetadata.Strip(Png(ihdr, idat1, idat2, ("IEND", Ascii(Secret)))));
        Assert.Null(ImageMetadata.Strip(Png(("IHDR", [.. ihdr.Item2, 0]), idat1, idat2, iend)));
        Assert.Null(ImageMetadata.Strip(Png(("IHDR", ihdr.Item2[..12]), idat1, idat2, iend)));
        foreach (var (type, length) in new[] { ("gAMA", 4), ("cHRM", 32), ("sRGB", 1), ("pHYs", 9), ("cICP", 4) })
        {
            Assert.Null(ImageMetadata.Strip(Png(ihdr, (type, new byte[length + 1]), idat1, idat2, iend)));
            Assert.Null(ImageMetadata.Strip(Png(ihdr, (type, new byte[length - 1]), idat1, idat2, iend)));
            // Gegenprobe: mit der richtigen Länge bleibt der Abschnitt.
            var ok = Png(ihdr, (type, new byte[length]), idat1, idat2, iend);
            Assert.Equal(ok, ImageMetadata.Strip(ok));
        }
    }

    [Fact]
    public void Jpeg_with_two_scans_keeps_both()
    {
        // Progressiv: zwischen zwei Scans eine Huffman-Tabelle und ein Kommentar.
        byte[] input = [.. Soi, .. App0, .. Dqt, .. Seg(0xC2, Sof0[4..]), .. Dht, .. Sos, .. Scan, .. Dht, .. Seg(0xFE, Ascii(Secret)), .. Sos, 0x01, 0x02, .. Eoi];
        byte[] expected = [.. Soi, .. App0, .. Dqt, .. Seg(0xC2, Sof0[4..]), .. Dht, .. Sos, .. Scan, .. Dht, .. Sos, 0x01, 0x02, .. Eoi];
        Assert.Equal(expected, ImageMetadata.Strip(input));
    }

    [Fact]
    public void Broken_jpeg_gives_null_without_exception()
    {
        Assert.NotNull(ImageMetadata.Strip(JpegExpected())); // Positivkontrolle

        Assert.Null(ImageMetadata.Strip([0xFF, 0xD8, 0xFF]));
        Assert.Null(ImageMetadata.Strip([.. Soi, .. Eoi]));
        // Ohne SOF (auch mit Bilddaten; eine Huffman-Tabelle C4 ist kein Frame).
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, .. Eoi]));
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, .. Dht, .. Eoi]));
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, .. Dqt, .. Sos, .. Scan, .. Eoi]));
        // Ohne Bildende, auch nach den Bilddaten.
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, .. Sof0]));
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, .. Sof0, .. Sos, .. Scan]));
        // Segmentlänge 0, 1, hinter das Ende.
        Assert.Null(ImageMetadata.Strip([.. Soi, 0xFF, 0xE1, 0x00, 0x00, .. Sof0, .. Eoi]));
        Assert.Null(ImageMetadata.Strip([.. Soi, 0xFF, 0xE1, 0x00, 0x01, .. Sof0, .. Eoi]));
        Assert.Null(ImageMetadata.Strip([.. Soi, 0xFF, 0xE1, 0xFF, 0xFF, .. Sof0, .. Eoi]));
        // Fremdes Byte statt eines Markers zwischen den Abschnitten.
        Assert.Null(ImageMetadata.Strip([.. Soi, .. App0, 0x00, .. Sof0, .. Eoi]));
    }

    [Fact]
    public void Every_truncated_jpeg_gives_null()
    {
        var full = JpegWithMetadata();
        Assert.NotNull(ImageMetadata.Strip(full)); // Positivkontrolle
        for (var n = 0; n < full.Length; n++)
            Assert.True(ImageMetadata.Strip(full.AsSpan(0, n)) is null, $"Abgeschnitten nach {n} von {full.Length} Bytes ergab ein Bild.");
    }

    [Fact]
    public void Random_bytes_after_a_valid_header_never_throw()
    {
        var random = new Random(20261204);
        var (ihdr, _, _, _) = Parts();
        var pngHead = Png(ihdr);
        byte[] jpegHead = [.. Soi, .. App0];
        var images = new[] { PngWithMetadata(), JpegWithMetadata() };
        var found = 0;
        for (var round = 0; round < 2000; round++)
        {
            var tail = new byte[random.Next(0, 400)];
            random.NextBytes(tail);
            // Zufällige Bytes nach gültigem Kopf: nie ein vollständiges Bild.
            Assert.Null(ImageMetadata.Strip([.. pngHead, .. tail]));
            Assert.Null(ImageMetadata.Strip([.. jpegHead, .. tail]));

            // Zufällig veränderte Bytes eines gültigen Bilds: keine Ausnahme; was herauskommt, ist wieder lesbar.
            var flipped = (byte[])images[round % 2].Clone();
            for (var k = random.Next(1, 4); k > 0; k--) flipped[random.Next(2, flipped.Length)] = (byte)random.Next(256);
            if (ImageMetadata.Strip(flipped) is { } result)
            {
                found++;
                Assert.Equal(result, ImageMetadata.Strip(result));
            }
        }
        // Gegenprobe: Ein Teil der veränderten Bilder bleibt lesbar (sonst prüfte die Schleife oben nichts).
        Assert.True(found > 0);
    }

    // ---------- Lesen gespeicherter Logos und Logo wählen ----------

    [Fact]
    public void Stored_logos_are_read_without_metadata_and_unreadable_ones_unchanged()
    {
        var png = PngWithMetadata();
        var dir = Path.Combine(_root, "kunde");
        Directory.CreateDirectory(dir);
        File.WriteAllBytes(Path.Combine(dir, "logo.png"), [.. png, .. Trailing]);
        File.WriteAllBytes(Path.Combine(dir, "firmenlogo.png"), [.. png, .. Trailing]);
        File.WriteAllBytes(Path.Combine(dir, "vorlage-logo.png"), [.. png, .. Trailing]);
        var redaction = new CustomerRedaction { Customer = Customer, Logo = "logo.png" };
        var template = new CompanyTemplate { Logo = "firmenlogo.png" };

        Assert.Equal(PngExpected(), CustomerRedactions.ReadLogo(dir, redaction));
        Assert.Equal(PngExpected(), CompanyTemplates.ReadLogo(dir, template));
        Assert.Equal(PngExpected(), CompanyTemplates.ReadCopyLogo(dir));

        // Aufbau nicht lesbar (abgeschnitten, mit Metadaten): gilt als ungültig, sonst kämen gerade dann die Metadaten mit.
        var cut = png[..^5];
        File.WriteAllBytes(Path.Combine(dir, "logo.png"), cut);
        File.WriteAllBytes(Path.Combine(dir, "firmenlogo.png"), cut);
        File.WriteAllBytes(Path.Combine(dir, "vorlage-logo.png"), cut);
        Assert.Null(CustomerRedactions.ReadLogo(dir, redaction));
        Assert.Null(CompanyTemplates.ReadLogo(dir, template));
        Assert.Null(CompanyTemplates.ReadCopyLogo(dir));
    }

    [Fact]
    public void ImportLogo_stores_only_the_cleaned_image_and_rejects_incomplete_ones()
    {
        byte[] jpeg = [.. JpegWithMetadata(), .. Trailing];
        Assert.Equal("logo.jpg", CustomerRedactions.ImportLogo(_root, Customer, jpeg));
        var customerDir = RunStore.CustomerDirectory(_root, Customer);
        Assert.Equal(JpegExpected(), File.ReadAllBytes(Path.Combine(customerDir, "logo.jpg")));
        Assert.Equal("firmenlogo.png", CompanyTemplates.ImportLogo(_root, [.. PngWithMetadata(), .. Trailing]));
        Assert.Equal(PngExpected(), File.ReadAllBytes(Path.Combine(_root, "firmenlogo.png")));

        // Kopf stimmt, Aufbau nicht: abgelehnt, die gespeicherten Logos bleiben.
        foreach (var broken in new[] { PngWithMetadata()[..^1], JpegWithMetadata()[..^2] })
        {
            var ex = Assert.Throws<InvalidDataException>(() => CustomerRedactions.ImportLogo(_root, Customer, broken));
            Assert.Equal("Das Logo ist kein vollständiges PNG- oder JPEG-Bild.", ex.Message);
            ex = Assert.Throws<InvalidDataException>(() => CompanyTemplates.ImportLogo(_root, broken));
            Assert.Equal("Das Logo ist kein vollständiges PNG- oder JPEG-Bild.", ex.Message);
        }
        Assert.Equal(JpegExpected(), File.ReadAllBytes(Path.Combine(customerDir, "logo.jpg")));
        Assert.Equal(PngExpected(), File.ReadAllBytes(Path.Combine(_root, "firmenlogo.png")));
    }

    [Fact]
    public void LogoFile_strips_metadata_and_rejects_incomplete_images()
    {
        var dir = Path.Combine(_root, "wahl");
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "foto.jpg");
        File.WriteAllBytes(path, [.. JpegWithMetadata(), .. Trailing]);
        var (bytes, message) = LogoFile.Read(path);
        Assert.Equal(JpegExpected(), bytes);
        Assert.Equal("Neues Logo gewählt (foto.jpg); wird beim Speichern übernommen.", message);

        // Kopf stimmt, Rest kaputt: die neue Meldung, kein Logo.
        foreach (var broken in new[] { [.. PngSignature, .. Ascii("ZZZ QA kaputt")], JpegWithMetadata()[..^2], PngWithMetadata()[..^1] })
        {
            File.WriteAllBytes(path, broken);
            (bytes, message) = LogoFile.Read(path);
            Assert.Null(bytes);
            Assert.Equal("Das Logo ist kein vollständiges PNG- oder JPEG-Bild.", message);
        }
        // Gegenprobe: gar kein Bild bleibt bei der alten Meldung.
        File.WriteAllBytes(path, Ascii("ZZZ QA kein Bild"));
        Assert.Equal("Das Logo muss ein PNG- oder JPEG-Bild sein.", LogoFile.Read(path).Message);
    }
}
