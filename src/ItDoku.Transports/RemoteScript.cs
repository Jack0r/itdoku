using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace ItDoku.Transports;

/// <summary>
/// A bundled script that is executed on a target system (PowerShell or sh). It can only be loaded from embedded resources of an
/// assembly, never from arbitrary text: so only what is in the (signed) package and has been checked by the read-only test runs
/// on customer systems.
/// </summary>
public sealed class RemoteScript
{
    public string Name { get; }
    public string Text { get; }
    public string Sha256 { get; }

    private RemoteScript(string name, string text)
    {
        Name = name;
        Text = text;
        Sha256 = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Text as it goes to a Unix shell (line endings LF, independent of checkout on Windows).</summary>
    public string ShellText => Text.Replace("\r\n", "\n", StringComparison.Ordinal);

    /// <summary>SHA256 of <see cref="ShellText"/>: what is actually transmitted.</summary>
    public string ShellSha256 => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(ShellText)));

    /// <summary>Loads "Scripts/&lt;name&gt;" from the embedded resources of the assembly.</summary>
    public static RemoteScript Load(Assembly assembly, string fileName)
    {
        var resource = assembly.GetManifestResourceNames()
            .SingleOrDefault(r => r.EndsWith(".Scripts." + fileName, StringComparison.OrdinalIgnoreCase))
            ?? throw new FileNotFoundException(Tr($"Embedded script {fileName} is missing in {assembly.GetName().Name}"));
        using var stream = assembly.GetManifestResourceStream(resource)!;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return new RemoteScript(fileName, reader.ReadToEnd());
    }

    /// <summary>All embedded scripts of an assembly (for tests and the data sheet).</summary>
    public static IReadOnlyList<RemoteScript> LoadAll(Assembly assembly) =>
        assembly.GetManifestResourceNames()
            .Where(r => r.Contains(".Scripts.", StringComparison.Ordinal))
            .Select(r => Load(assembly, r[(r.IndexOf(".Scripts.", StringComparison.Ordinal) + ".Scripts.".Length)..]))
            .ToArray();
}
