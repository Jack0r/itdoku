using System.Text.RegularExpressions;

namespace ItDoku.Tests;

/// <summary>
/// The CLI rejects unknown options (typos should not be silently ignored). Every option that a command reads
/// must therefore be in its list of allowed options; otherwise it is documented but not usable
/// (that was the case with --uplink-macs). Checked on the source code, because the tests do not reference the CLI project.
/// </summary>
public sealed partial class CliOptionsTests
{
    private static string Source()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir.FullName, "src", "ItDoku.Cli", "CliMain.cs"));
    }

    [Theory]
    [InlineData("run", "Run(Options o, List<CredentialProfile> profiles, CancellationToken ct)")]
    [InlineData("report", "Report(Options o)")]
    [InlineData("preflight", "Preflight(Options o)")]
    public void Every_option_a_command_reads_is_allowed(string command, string method)
    {
        var source = Source();
        var allowed = Regex.Match(source, $"\\[\"{command}\"\\] = \\[(.*?)\\]").Groups[1].Value;
        var start = source.IndexOf(method, StringComparison.Ordinal);
        Assert.True(start >= 0, method);
        var end = source.IndexOf("\n    private static ", start, StringComparison.Ordinal);
        var body = source[start..(end < 0 ? source.Length : end)];
        var used = OptionRead().Matches(body).Select(m => m.Groups[1].Value).Distinct().ToList();
        // Counter-check: the search really finds the options read.
        Assert.NotEmpty(used);
        if (command == "run") Assert.Contains("uplink-macs", used);
        if (command == "run") Assert.Contains("linux-sudo", used);
        if (command == "run") Assert.Contains("ssh-key", used);
        if (command == "run") Assert.Contains("network-device", used);
        if (command == "run") Assert.Contains("storage-device", used);
        if (command == "run") Assert.Contains("enable", used);
        foreach (var key in used)
            Assert.True(allowed.Contains($"\"{key}\"", StringComparison.Ordinal), $"--{key} wird gelesen, steht aber nicht in den erlaubten Optionen von „{command}“");
    }

    [GeneratedRegex("(?:o\\.Single|o\\.Many|Number\\(o,|DeviceOption\\(o,)\\s*\\(?\"([a-z-]+)\"")]
    private static partial Regex OptionRead();
}
