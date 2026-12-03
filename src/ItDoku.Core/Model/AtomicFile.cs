using System.Text;

namespace ItDoku.Core.Model;

/// <summary>
/// Schreibt eine Datei als Ganzes über eine Zwischendatei, damit ein Abbruch (Stick abgezogen) nie eine halbe Datei hinterlässt.
/// Zugleich die Stelle für alles, was ITDoku in schon vorhandene Ordner schreibt (Dokumente, Berichte): Ersetzt wird der
/// Verzeichniseintrag. Ein vorab angelegter symbolischer Link oder Hardlink unter dem Zielnamen wird dabei selbst ersetzt,
/// nie die Datei, auf die er zeigt.
/// </summary>
public static class AtomicFile
{
    private static readonly UTF8Encoding Utf8 = new(false);

    /// <param name="overwrite">false: Gibt es die Datei schon (auch eben erst von einem anderen Prozess angelegt), IOException statt Ersetzen.</param>
    public static void Write(string path, ReadOnlySpan<byte> content, bool overwrite = true)
    {
        // Eine Kopie bleibt bis zur Speicherbereinigung im Speicher: nur für Chiffretext und Unkritisches, nie Klartext-Geheimnisse.
        var bytes = content.ToArray();
        Write(path, stream => stream.Write(bytes), overwrite);
    }

    /// <summary>Text als UTF-8 ohne BOM.</summary>
    public static void WriteText(string path, string text) => Write(path, Utf8.GetBytes(text));

    /// <param name="write">Schreibt den Inhalt; der Strom ist les- und schreibbar und suchfähig (Word-Pakete brauchen das).</param>
    /// <param name="overwrite">false: Gibt es die Datei schon, IOException statt Ersetzen.</param>
    /// <exception cref="IOException">Ziel geöffnet (Word), schreibgeschützt oder bei <paramref name="overwrite"/> false schon vorhanden.</exception>
    public static void Write(string path, Action<Stream> write, bool overwrite = true)
    {
        // Eigener Name je Schreibvorgang (wie beim TLS- und SSH-Speicher): Zwei ITDoku auf demselben Stick treffen sich nicht,
        // und ein vorab angelegter Link unter einem festen Namen läuft ins Leere.
        var temp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                write(stream);
                stream.Flush(flushToDisk: true);
            }
            try
            {
                File.Move(temp, path, overwrite);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Die Meldung von File.Move nennt die schon gelöschte Zwischendatei; Aufrufer zeigen ex.Message an.
                throw new IOException(!overwrite && File.Exists(path) ? $"{path} gibt es schon; nicht ersetzt."
                    : $"{path} ist geöffnet oder schreibgeschützt; nicht ersetzt.", ex);
            }
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    /// <summary>
    /// Legt einen Unterordner an, in den danach geschrieben wird. Ist er eine Verknüpfung (Junction, symbolischer Link), würde
    /// alles außerhalb landen: dann IOException statt Schreiben. Geprüft wird beim Aufruf; wer den Ordner danach austauscht,
    /// braucht Schreibrechte im Laufordner (bewusst hingenommen).
    /// </summary>
    public static void CreateDirectory(string path)
    {
        var info = Directory.CreateDirectory(path);
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException($"{path} ist eine Verknüpfung auf einen anderen Ort; dort wird nichts geschrieben.");
    }
}
