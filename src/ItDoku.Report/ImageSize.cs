using System.Buffers.Binary;

namespace ItDoku.Report;

/// <summary>Width and height in pixels from the header of a PNG or JPEG image (for the size of the logo in Word).</summary>
internal static class ImageSize
{
    /// <summary>null: neither PNG nor JPEG, or header unreadable.</summary>
    public static (int Width, int Height)? Of(ReadOnlySpan<byte> image)
    {
        var format = ItDoku.Core.Model.CustomerRedactions.LogoName(image);
        // PNG: IHDR is always the first chunk, width and height from byte 16.
        if (format == "logo.png")
            return image.Length >= 24 && image[12..16].SequenceEqual("IHDR"u8)
                ? Valid(BinaryPrimitives.ReadInt32BigEndian(image[16..]), BinaryPrimitives.ReadInt32BigEndian(image[20..]))
                : null;
        if (format != "logo.jpg") return null;
        // JPEG: skip segments up to the first SOF (Start of Frame); height and width are there.
        var i = 2;
        while (i + 9 < image.Length)
        {
            if (image[i] != 0xFF) return null;
            var marker = image[i + 1];
            if (marker == 0xFF) { i++; continue; }
            // Markers without a length field (TEM, RST0–7) are only two bytes long.
            if (marker is 0x01 or (>= 0xD0 and <= 0xD7)) { i += 2; continue; }
            var length = BinaryPrimitives.ReadUInt16BigEndian(image[(i + 2)..]);
            var isFrame = marker is >= 0xC0 and <= 0xCF and not (0xC4 or 0xC8 or 0xCC);
            if (isFrame)
                return Valid(BinaryPrimitives.ReadUInt16BigEndian(image[(i + 7)..]), BinaryPrimitives.ReadUInt16BigEndian(image[(i + 5)..]));
            if (length < 2) return null;
            i += 2 + length;
        }
        return null;
    }

    private static (int, int)? Valid(int width, int height) => width is > 0 and <= 20_000 && height is > 0 and <= 20_000 ? (width, height) : null;
}
