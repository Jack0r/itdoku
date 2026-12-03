using System.Text;
using System.Text.RegularExpressions;

namespace ItDoku.Core.Model;

/// <summary>
/// Schreibt eine Datei als Ganzes über eine Zwischendatei, damit ein Abbruch (Stick abgezogen) nie eine halbe Datei hinterlässt.
/// Zugleich die Stelle für alles, was ITDoku in schon vorhandene Ordner schreibt (Dokumente, Berichte): Ersetzt wird der
/// Verzeichniseintrag. Ein vorab angelegter symbolischer Link oder Hardlink unter dem Zielnamen wird dabei selbst ersetzt,
/// nie die Datei, auf die er zeigt.
/// </summary>
public static partial class AtomicFile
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
    /// Entfernt Zwischendateien, die ein harter Abbruch (Stick abgezogen, Prozess beendet) liegen ließ: nur Dateien mit dem Namen,
    /// den <see cref="Write(string, Action{Stream}, bool)"/> vergibt, direkt im Ordner, keine Verknüpfungen, und erst nach
    /// <see cref="StaleAfter"/>, damit ein gleichzeitig schreibendes zweites ITDoku seine Datei behält. Fehler bleiben folgenlos.
    /// </summary>
    public static void RemoveStaleTemps(string directory)
    {
        try
        {
            if (!Directory.Exists(directory) || LocalPaths.IsLink(directory)) return;
            var options = new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = true };
            foreach (var file in new DirectoryInfo(directory).EnumerateFiles("*.tmp", options))
            {
                if (!TempName().IsMatch(file.Name) || DateTime.UtcNow - file.LastWriteTimeUtc < StaleAfter) continue;
                try
                {
                    file.Delete();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Gesperrt oder schreibgeschützt: beim nächsten Mal.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Aufräumen ist Nebensache.
        }
    }

    /// <summary>Ab diesem Alter gilt eine Zwischendatei als liegengeblieben (ein Schreibvorgang dauert Sekunden).</summary>
    public static readonly TimeSpan StaleAfter = TimeSpan.FromHours(1);

    [GeneratedRegex(@"\.[0-9a-f]{32}\.tmp$")]
    private static partial Regex TempName();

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
