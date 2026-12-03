using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Dokumente und Berichte entstehen in schon vorhandenen Ordnern (Neuschreiben, Laufvergleich, frei gewählter Ordner bei
/// <c>itdoku-cli compare --run</c>). Ein dort vorab angelegter Link unter dem Zielnamen darf das Schreiben nicht nach außen
/// umleiten: Ersetzt wird der Link, nie die Datei, auf die er zeigt.
/// </summary>
public sealed class LinkSafeWriteTests : IDisposable
{
    private const string Outside = "ZZZ QA außerhalb des Laufordners";
    private static readonly DateTimeOffset Date = new(2026, 2, 16, 9, 0, 0, TimeSpan.FromHours(1));
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-links-" + Guid.NewGuid().ToString("N"));
    private readonly string _outside;

    public LinkSafeWriteTests()
    {
        Directory.CreateDirectory(_dir);
        _outside = Path.Combine(_dir, "fremd");
        Directory.CreateDirectory(_outside);
    }

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private string OutsideFile(string name)
    {
        var path = Path.Combine(_outside, name);
        File.WriteAllText(path, Outside);
        return path;
    }

    [Fact]
    public void A_hard_link_under_the_target_name_is_replaced_not_written_through()
    {
        var target = OutsideFile("ziel.txt");
        var path = Path.Combine(_dir, "bericht.html");
        TestJunction.HardLink(path, target);
        AtomicFile.WriteText(path, "neu");
        Assert.Equal(Outside, File.ReadAllText(target));
        Assert.Equal("neu", File.ReadAllText(path));

        // Gegenprobe: Der Hardlink ist echt; gewöhnliches Schreiben ginge durch ihn hindurch.
        var probe = Path.Combine(_dir, "probe.html");
        TestJunction.HardLink(probe, target);
        File.WriteAllText(probe, "durch den Link");
        Assert.Equal("durch den Link", File.ReadAllText(target));
    }

    [Fact]
    public void A_symbolic_link_under_the_target_name_is_replaced_not_followed()
    {
        var target = OutsideFile("ziel.txt");
        var path = Path.Combine(_dir, "bericht.html");
        TestJunction.SymbolicLinkOrSkip(path, target);
        AtomicFile.WriteText(path, "neu");
        Assert.Equal(Outside, File.ReadAllText(target));
        Assert.False(File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint));
        Assert.Equal("neu", File.ReadAllText(path));

        // Gegenprobe: Gewöhnliches Schreiben folgt dem symbolischen Link.
        var probe = Path.Combine(_dir, "probe.html");
        File.CreateSymbolicLink(probe, target);
        File.WriteAllText(probe, "durch den Link");
        Assert.Equal("durch den Link", File.ReadAllText(target));
    }

    [Fact]
    public void A_subfolder_that_is_a_junction_is_refused()
    {
        var link = Path.Combine(_dir, "Konfigurationen");
        TestJunction.Create(link, _outside);
        Assert.Throws<IOException>(() => AtomicFile.CreateDirectory(link));
        Assert.Empty(Directory.GetFileSystemEntries(_outside));
        // Nur die Junction selbst entfernen; das rekursive Aufräumen scheitert sonst an ihr.
        Directory.Delete(link);
        // Positivkontrolle: Ein gewöhnlicher (auch schon vorhandener) Ordner geht.
        var plain = Path.Combine(_dir, "Speicher");
        AtomicFile.CreateDirectory(plain);
        AtomicFile.CreateDirectory(plain);
        Assert.True(Directory.Exists(plain));
    }

    [Fact]
    public void A_run_is_not_stored_in_a_customer_folder_that_is_a_junction()
    {
        var customerDir = RunStore.CustomerDirectory(_dir, "ZZZ QA Kunde");
        TestJunction.Create(customerDir, _outside);
        Assert.Throws<IOException>(() => RunStore.Create(_dir, "ZZZ QA Kunde", Date));
        Assert.Empty(Directory.GetFileSystemEntries(_outside));
        Directory.Delete(customerDir);
        // Positivkontrolle: Ohne Junction entsteht der Laufordner.
        using var store = RunStore.Create(_dir, "ZZZ QA Kunde", Date);
        Assert.True(Directory.Exists(store.RawDirectory));
    }

    [Fact]
    public void Main_documents_do_not_write_through_hard_links()
    {
        string run;
        using (var store = RunStore.Create(_dir, "ZZZ QA Kunde", Date)) run = store.Directory;
        var (word, html) = ReportWriter.MainFiles(run, "ZZZ QA Kunde", Date);
        var wordTarget = OutsideFile("word.docx");
        var htmlTarget = OutsideFile("dokument.html");
        TestJunction.HardLink(word, wordTarget);
        TestJunction.HardLink(html, htmlTarget);

        var files = ReportWriter.WriteAll(run, "ZZZ QA Kunde", Date);

        Assert.Equal(Outside, File.ReadAllText(wordTarget));
        Assert.Equal(Outside, File.ReadAllText(htmlTarget));
        // Positivkontrolle: Die Dokumente sind trotzdem im Laufordner geschrieben.
        Assert.Contains("ZZZ QA Kunde", File.ReadAllText(files.Html), StringComparison.Ordinal);
        Assert.Equal("PK", File.ReadAllText(files.Word)[..2]);
        Assert.Empty(Directory.GetFiles(run, "*.tmp"));
        // Gleiche Schreibzeit, sonst hielte der Laufvergleich ein langsam erzeugtes Word-Dokument für „von Hand bearbeitet“.
        Assert.Equal(File.GetLastWriteTimeUtc(files.Word), File.GetLastWriteTimeUtc(files.Html));
    }

    [Fact]
    public void An_open_target_gives_an_IOException_naming_the_target_and_leaves_no_temp_file()
    {
        var path = Path.Combine(_dir, "bericht.docx");
        File.WriteAllText(path, "alt");
        // Word hält ein geöffnetes Dokument ohne Löschfreigabe.
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var ex = Assert.Throws<IOException>(() => AtomicFile.WriteText(path, "neu"));
            Assert.Contains(path, ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(".tmp", ex.Message, StringComparison.Ordinal);
        }
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
        Assert.Equal("alt", File.ReadAllText(path));
        // Gegenprobe: geschlossen wird ersetzt.
        AtomicFile.WriteText(path, "neu");
        Assert.Equal("neu", File.ReadAllText(path));
    }

    [Fact]
    public void A_failure_while_writing_leaves_the_old_file_and_no_temp_file()
    {
        var path = Path.Combine(_dir, "bericht.docx");
        File.WriteAllText(path, "alt");
        Assert.Throws<InvalidOperationException>(() => AtomicFile.Write(path, stream =>
        {
            stream.WriteByte(1);
            throw new InvalidOperationException("ZZZ QA Abbruch beim Erzeugen");
        }));
        Assert.Equal("alt", File.ReadAllText(path));
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
    }
}
