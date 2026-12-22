using System.Text;
using System.Text.RegularExpressions;

namespace ItDoku.Core.Model;

/// <summary>
/// Writes a file as a whole via a temporary file so that an interruption (USB stick pulled) never leaves half a file behind.
/// At the same time the place for everything ITDoku writes into already existing folders (documents, reports): the directory
/// entry is replaced. A symbolic link or hard link created in advance under the target name is itself replaced, never the file
/// it points to.
/// </summary>
public static partial class AtomicFile
{
    private static readonly UTF8Encoding Utf8 = new(false);

    /// <param name="overwrite">false: if the file already exists (even if just created by another process), IOException instead
    /// of replacing.</param>
    public static void Write(string path, ReadOnlySpan<byte> content, bool overwrite = true)
    {
        // A copy stays in memory until garbage collection: only for ciphertext and non-critical data, never plaintext secrets.
        var bytes = content.ToArray();
        Write(path, stream => stream.Write(bytes), overwrite);
    }

    /// <summary>Text as UTF-8 without BOM.</summary>
    public static void WriteText(string path, string text) => Write(path, Utf8.GetBytes(text));

    /// <param name="write">Writes the content; the stream is readable, writable and seekable (Word packages need that).</param>
    /// <param name="overwrite">false: if the file already exists, IOException instead of replacing.</param>
    /// <exception cref="IOException">Target open (Word), write-protected or, with <paramref name="overwrite"/> false, already
    /// existing.</exception>
    public static void Write(string path, Action<Stream> write, bool overwrite = true)
    {
        // A separate name per write operation (as with the TLS and SSH stores): two ITDoku instances on the same stick do not
        // collide, and a link created in advance under a fixed name leads nowhere.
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
                // The message of File.Move names the already deleted temporary file; callers show ex.Message.
                throw new IOException(!overwrite && File.Exists(path) ? Tr($"{path} already exists; not replaced.")
                    : Tr($"{path} is open or write-protected; not replaced."), ex);
            }
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    /// <summary>
    /// Removes temporary files that a hard interruption (stick pulled, process killed) left behind: only files with the name
    /// that <see cref="Write(string, Action{Stream}, bool)"/> assigns, directly in the folder, no links, and only after <see
    /// cref="StaleAfter"/>, so that a second ITDoku writing at the same time keeps its file. Errors have no consequences.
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
                    // Locked or write-protected: next time.
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Cleaning up is a side matter.
        }
    }

    /// <summary>From this age on a temporary file counts as left over (a write operation takes seconds).</summary>
    public static readonly TimeSpan StaleAfter = TimeSpan.FromHours(1);

    [GeneratedRegex(@"\.[0-9a-f]{32}\.tmp$")]
    private static partial Regex TempName();

    /// <summary>
    /// Creates a subfolder that is then written into. If it is a link (junction, symbolic link), everything would end up
    /// outside: then IOException instead of writing. Checked at the time of the call; whoever swaps the folder afterwards needs
    /// write access to the run folder (deliberately accepted).
    /// </summary>
    public static void CreateDirectory(string path)
    {
        var info = Directory.CreateDirectory(path);
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException(Tr($"{path} is a link to another location; nothing is written there."));
    }
}
