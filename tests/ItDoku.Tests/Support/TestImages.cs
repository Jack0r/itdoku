using System.Buffers.Binary;
using System.IO.Compression;

namespace ItDoku.Tests;

/// <summary>
/// Echte kleine Bilder für Logo-Tests: ein vollständiges PNG (mit Prüfsummen, von jedem Betrachter lesbar) in einer Farbe mit
/// einem Rahmen, und ein JPEG-Kopf mit Größenangabe.
/// </summary>
internal static class TestImages
{
    /// <summary>PNG in der Größe <paramref name="width"/> × <paramref name="height"/>: Fläche in einer Farbe, 2 Pixel Rahmen dunkler.</summary>
    public static byte[] Png(int width, int height, byte r, byte g, byte b)
    {
        using var raw = new MemoryStream();
        for (var y = 0; y < height; y++)
        {
            raw.WriteByte(0); // Filter: keiner
            for (var x = 0; x < width; x++)
            {
                var border = x < 2 || y < 2 || x >= width - 2 || y >= height - 2;
                raw.WriteByte(border ? (byte)(r / 2) : r);
                raw.WriteByte(border ? (byte)(g / 2) : g);
                raw.WriteByte(border ? (byte)(b / 2) : b);
            }
        }
        using var packed = new MemoryStream();
        using (var z = new ZLibStream(packed, CompressionLevel.Optimal, leaveOpen: true)) raw.WriteTo(z);

        var ihdr = new byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr, width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(4), height);
        ihdr[8] = 8; // Bittiefe
        ihdr[9] = 2; // RGB

        using var png = new MemoryStream();
        png.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
        Chunk(png, "IHDR", ihdr);
        Chunk(png, "IDAT", packed.ToArray());
        Chunk(png, "IEND", []);
        return png.ToArray();
    }

    /// <summary>JPEG-Kopf mit SOF0 (Höhe 20, Breite 40); mehr braucht das Lesen der Größe nicht.</summary>
    public static readonly byte[] Jpeg =
    [
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, (byte)'J', (byte)'F', (byte)'I', (byte)'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0,
        0xFF, 0xC0, 0x00, 0x11, 0x08, 0x00, 0x14, 0x00, 0x28, 0x03, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xFF, 0xD9,
    ];

    /// <summary>Ein PNG-Abschnitt mit Länge, Typ, Daten und richtiger Prüfsumme.</summary>
    internal static void Chunk(Stream s, string type, byte[] data)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(len, data.Length);
        s.Write(len);
        var typeBytes = System.Text.Encoding.ASCII.GetBytes(type);
        s.Write(typeBytes);
        s.Write(data);
        var crc = Crc32([.. typeBytes, .. data]);
        BinaryPrimitives.WriteUInt32BigEndian(len, crc);
        s.Write(len);
    }

    internal static uint Crc32(byte[] data)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var d in data)
        {
            crc ^= d;
            for (var k = 0; k < 8; k++) crc = (crc & 1) != 0 ? 0xEDB88320u ^ (crc >> 1) : crc >> 1;
        }
        return crc ^ 0xFFFFFFFFu;
    }
}
