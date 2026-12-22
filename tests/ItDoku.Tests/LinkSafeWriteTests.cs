using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>
/// Documents and reports are created in already existing folders (rewriting, run comparison, freely chosen folder with
/// <c>itdoku-cli compare --run</c>). A link placed there in advance under the target name must not redirect the write outside:
/// the link is replaced, never the file it points to.
/// </summary>
public sealed class LinkSafeWriteTests : IDisposable
{
    private const string Outside = "ZZZ QA outside the run folder";
    private static readonly DateTimeOffset Date = new(2026, 2, 16, 9, 0, 0, TimeSpan.FromHours(1));
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-links-" + Guid.NewGuid().ToString("N"));
    private readonly string _outside;

    public LinkSafeWriteTests()
    {
        Directory.CreateDirectory(_dir);
        _outside = Path.Combine(_dir, "foreign");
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
        var target = OutsideFile("target.txt");
        var path = Path.Combine(_dir, "report.html");
        TestJunction.HardLink(path, target);
        AtomicFile.WriteText(path, "new");
        Assert.Equal(Outside, File.ReadAllText(target));
        Assert.Equal("new", File.ReadAllText(path));

        // Counter-check: the hard link is real; ordinary writing would go through it.
        var probe = Path.Combine(_dir, "probe.html");
        TestJunction.HardLink(probe, target);
        File.WriteAllText(probe, "through the link");
        Assert.Equal("through the link", File.ReadAllText(target));
    }

    [Fact]
    public void A_symbolic_link_under_the_target_name_is_replaced_not_followed()
    {
        var target = OutsideFile("target.txt");
        var path = Path.Combine(_dir, "report.html");
        TestJunction.SymbolicLinkOrSkip(path, target);
        AtomicFile.WriteText(path, "new");
        Assert.Equal(Outside, File.ReadAllText(target));
        Assert.False(File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint));
        Assert.Equal("new", File.ReadAllText(path));

        // Counter-check: ordinary writing follows the symbolic link.
        var probe = Path.Combine(_dir, "probe.html");
        File.CreateSymbolicLink(probe, target);
        File.WriteAllText(probe, "through the link");
        Assert.Equal("through the link", File.ReadAllText(target));
    }

    [Fact]
    public void A_subfolder_that_is_a_junction_is_refused()
    {
        var link = Path.Combine(_dir, "Configurations");
        TestJunction.Create(link, _outside);
        Assert.Throws<IOException>(() => AtomicFile.CreateDirectory(link));
        Assert.Empty(Directory.GetFileSystemEntries(_outside));
        // Remove only the junction itself; the recursive cleanup would otherwise fail on it.
        Directory.Delete(link);
        // Positive control: an ordinary (also already existing) folder works.
        var plain = Path.Combine(_dir, "Storage");
        AtomicFile.CreateDirectory(plain);
        AtomicFile.CreateDirectory(plain);
        Assert.True(Directory.Exists(plain));
    }

    [Fact]
    public void A_run_is_not_stored_in_a_customer_folder_that_is_a_junction()
    {
        var customerDir = RunStore.CustomerDirectory(_dir, "ZZZ QA Customer");
        TestJunction.Create(customerDir, _outside);
        Assert.Throws<IOException>(() => RunStore.Create(_dir, "ZZZ QA Customer", Date));
        Assert.Empty(Directory.GetFileSystemEntries(_outside));
        Directory.Delete(customerDir);
        // Positive control: without a junction the run folder is created.
        using var store = RunStore.Create(_dir, "ZZZ QA Customer", Date);
        Assert.True(Directory.Exists(store.RawDirectory));
    }

    [Fact]
    public void Main_documents_do_not_write_through_hard_links()
    {
        string run;
        using (var store = RunStore.Create(_dir, "ZZZ QA Customer", Date)) run = store.Directory;
        var (word, html) = ReportWriter.MainFiles(run, "ZZZ QA Customer", Date);
        var wordTarget = OutsideFile("word.docx");
        var htmlTarget = OutsideFile("document.html");
        TestJunction.HardLink(word, wordTarget);
        TestJunction.HardLink(html, htmlTarget);

        var files = ReportWriter.WriteAll(run, "ZZZ QA Customer", Date);

        Assert.Equal(Outside, File.ReadAllText(wordTarget));
        Assert.Equal(Outside, File.ReadAllText(htmlTarget));
        // Positive control: the documents are still written to the run folder.
        Assert.Contains("ZZZ QA Customer", File.ReadAllText(files.Html), StringComparison.Ordinal);
        Assert.Equal("PK", File.ReadAllText(files.Word)[..2]);
        Assert.Empty(Directory.GetFiles(run, "*.tmp"));
        // Same write time, otherwise the run comparison would take a slowly generated Word document for "edited by hand".
        Assert.Equal(File.GetLastWriteTimeUtc(files.Word), File.GetLastWriteTimeUtc(files.Html));
    }

    [Fact]
    public void An_open_target_gives_an_IOException_naming_the_target_and_leaves_no_temp_file()
    {
        var path = Path.Combine(_dir, "report.docx");
        File.WriteAllText(path, "old");
        // Word holds an open document without delete sharing.
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var ex = Assert.Throws<IOException>(() => AtomicFile.WriteText(path, "new"));
            Assert.Contains(path, ex.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(".tmp", ex.Message, StringComparison.Ordinal);
        }
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
        Assert.Equal("old", File.ReadAllText(path));
        // Counter-check: once closed it is replaced.
        AtomicFile.WriteText(path, "new");
        Assert.Equal("new", File.ReadAllText(path));
    }

    [Fact]
    public void A_failure_while_writing_leaves_the_old_file_and_no_temp_file()
    {
        var path = Path.Combine(_dir, "report.docx");
        File.WriteAllText(path, "old");
        Assert.Throws<InvalidOperationException>(() => AtomicFile.Write(path, stream =>
        {
            stream.WriteByte(1);
            throw new InvalidOperationException("ZZZ QA abort while creating");
        }));
        Assert.Equal("old", File.ReadAllText(path));
        Assert.Empty(Directory.GetFiles(_dir, "*.tmp"));
    }
}
