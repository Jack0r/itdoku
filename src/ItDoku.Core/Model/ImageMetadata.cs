using System.Buffers.Binary;

namespace ItDoku.Core.Model;

/// <summary>
/// Removes metadata from PNG and JPEG logos without touching the image data: EXIF, XMP, IPTC, comments, text chunks and
/// everything after the end of the image. Otherwise author, software, paths or GPS data of the image (or appended foreign data)
/// would go unchanged into every document at the customer. Only what rendering needs is kept (color profile, transparency,
/// resolution). The EXIF rotation is dropped with it; logos practically never depend on it. Fill bytes (FF FF) between segments
/// are dropped, the image data itself stays byte-identical. Not cleaned: name and description of an embedded color profile.
/// </summary>
public static class ImageMetadata
{
    /// <summary>PNG chunks that stay (all other ancillary chunks such as tEXt, iTXt, zTXt, eXIf, tIME are dropped).</summary>
    private static readonly HashSet<string> PngKeep =
        ["IHDR", "PLTE", "IDAT", "IEND", "tRNS", "gAMA", "cHRM", "sRGB", "iCCP", "cICP", "sBIT", "pHYs", "bKGD"];

    /// <summary>Chunks with a fixed length according to the PNG specification.</summary>
    private static readonly Dictionary<string, uint> PngFixedLength = new()
    {
        ["IHDR"] = 13, ["IEND"] = 0, ["gAMA"] = 4, ["cHRM"] = 32, ["sRGB"] = 1, ["pHYs"] = 9, ["cICP"] = 4,
    };

    /// <summary>Cleaned image; null if it is not a complete PNG or JPEG (structure not readable).</summary>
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
            // Check fixed lengths: otherwise arbitrary data travels along in a kept chunk (such as IEND with content).
            if (PngFixedLength.TryGetValue(type, out var fixedLength) && length != fixedLength) return null;
            if (PngKeep.Contains(type)) output.Write(png.Slice(i, total));
            // An unknown critical chunk (capital letter first) belongs to the image: without it the image would be broken.
            else if (char.IsAsciiLetterUpper(type[0])) return null;
            i += total;
            // Everything after IEND (appended data) is dropped.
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
                // Image data: FF 00 and restart markers are part of it; any other marker ends the segment.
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
                // End of image: everything after it (appended data) is dropped.
                if (!hasFrame) return null;
                output.Write(jpeg.Slice(i, 2));
                return output.ToArray();
            }
            // A second start of image in the middle of the stream would be an embedded image (with its own metadata).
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
    /// APP0 only as a JFIF header without thumbnail (16 bytes): a thumbnail (JFIF or JFXX) can show the uncropped original
    /// content, as with EXIF. Other APP0 segments are dropped.
    /// </summary>
    private static void WriteJfif(MemoryStream output, ReadOnlySpan<byte> data)
    {
        if (data.Length < 14 || !data.StartsWith("JFIF\0"u8)) return;
        output.Write([0xFF, 0xE0, 0x00, 0x10]);
        output.Write(data[..12]);
        output.Write([0x00, 0x00]);
    }

    /// <summary>
    /// Only known image segments stay (frame, tables, scan), plus APP2 only with a color profile and APP14 only with "Adobe"
    /// (needed for color conversion). Everything else is dropped: EXIF and XMP (APP1), IPTC (APP13), other APP segments,
    /// comments and reserved markers in which arbitrary data could otherwise travel along.
    /// </summary>
    private static bool KeepJpegSegment(byte marker, ReadOnlySpan<byte> data) => marker switch
    {
        0xEE => data.StartsWith("Adobe"u8),
        0xE2 => data.StartsWith("ICC_PROFILE\0"u8),
        // SOFn, DHT (C4), DAC (CC); C8 is reserved.
        >= 0xC0 and <= 0xCF and not 0xC8 => true,
        // SOS, DQT, DNL, DRI, DHP, EXP.
        >= 0xDA and <= 0xDF => true,
        _ => false,
    };
}
