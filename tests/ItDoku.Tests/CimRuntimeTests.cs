using System.Text.RegularExpressions;
using ItDoku.Core;
using ItDoku.Transports.Preflight;
using ItDoku.Transports.Windows;

namespace ItDoku.Tests;

/// <summary>A downloaded package comes without the CIM files of Microsoft; build/test-release.ps1 checks such a package as a whole.</summary>
public sealed class CimRuntimeTests
{
    private static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return dir.FullName;
    }

    [Fact]
    public void Missing_files_are_noticed()
    {
        Assert.False(CimRuntime.Load("ZZZ.QA.Missing").Ok);
        Assert.False(CimRuntime.Load("").Ok); // other kinds of errors do not escape either
        Assert.False(CimRuntime.Load("System.Private.CoreLib").Ok); // loads, but from outside the program folder like the copy of Windows
        Assert.True(CimRuntime.Load("Microsoft.Management.Infrastructure").Ok); // positive control
    }

    [Fact]
    public void Preflight_names_the_script_only_if_files_are_missing()
    {
        var missing = PreflightRunner.CheckCim(CimRuntime.Describe(false, "not found"));
        Assert.Equal(CheckStatus.Warning, missing.Status);
        Assert.Contains("get-microsoft-files.cmd", missing.Message, StringComparison.Ordinal);
        Assert.Equal(CheckStatus.Ok, PreflightRunner.CheckCim(null).Status);
    }

    [Fact]
    public void Blocked_files_are_not_reported_as_missing()
    {
        var blocked = CimRuntime.Describe(true, "ZZZ policy");
        Assert.Contains("ZZZ policy", blocked, StringComparison.Ordinal);
        Assert.DoesNotContain(CimRuntime.Script, blocked, StringComparison.Ordinal);
    }

    [Fact]
    public void Half_a_set_of_files_is_not_complete()
    {
        var folder = Directory.CreateTempSubdirectory("itdoku-cim-").FullName;
        try
        {
            string[] files = ["Microsoft.Management.Infrastructure.dll", "Microsoft.Management.Infrastructure.Native.dll", "Microsoft.Management.Infrastructure.Native.Unmanaged.dll"];
            foreach (var file in files)
            {
                Assert.False(CimRuntime.IsComplete(folder));
                File.WriteAllText(Path.Combine(folder, file), "");
            }
            Assert.True(CimRuntime.IsComplete(folder)); // positive control
        }
        finally { Directory.Delete(folder, true); }
    }

    [Fact]
    public void Only_guarded_code_names_types_of_the_cim_runtime()
    {
        // A type named elsewhere would break that code in a package without the files, e.g. the detection of wrong passwords.
        var files = Directory.EnumerateFiles(Path.Combine(Root(), "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => Regex.IsMatch(File.ReadAllText(f), @"using Microsoft\.Management\.Infrastructure|Microsoft\.Management\.Infrastructure\.(Cim|Options|Generic|Native[A-Z])")).Select(Path.GetFileName).Order();
        Assert.Equal(["AuthErrors.cs", "SafeCim.cs"], files);
    }

    [Fact]
    public void Script_fetches_the_version_of_the_lock_file()
    {
        var script = File.ReadAllText(Path.Combine(Root(), "build", "release", "get-microsoft-files.ps1"));
        var wanted = Regex.Match(script, @"\$version = '([^']+)'").Groups[1].Value;
        var locked = Regex.Match(File.ReadAllText(Path.Combine(Root(), "src", "ItDoku.App", "packages.lock.json")),
            "\"Microsoft\\.Management\\.Infrastructure\\.Runtime\\.Win\": \\{\\s*\"type\": \"Transitive\",\\s*\"resolved\": \"([^\"]+)\"").Groups[1].Value;
        Assert.NotEqual("", locked);
        Assert.Equal(locked, wanted);
    }
}
