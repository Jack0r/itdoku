namespace ItDoku.Core.Model;

/// <summary>Schreibt eine Datei als Ganzes über eine Zwischendatei, damit ein Abbruch (Stick abgezogen) nie eine halbe Datei hinterlässt.</summary>
public static class AtomicFile
{
    /// <param name="overwrite">false: Gibt es die Datei schon (auch eben erst von einem anderen Prozess angelegt), IOException statt Ersetzen.</param>
    public static void Write(string path, ReadOnlySpan<byte> content, bool overwrite = true)
    {
        // Eigener Name je Schreibvorgang (wie beim TLS- und SSH-Speicher): Zwei ITDoku auf demselben Stick treffen sich nicht,
        // und ein vorab angelegter Link unter einem festen Namen läuft ins Leere.
        var temp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(content);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temp, path, overwrite);
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }
}
