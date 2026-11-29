using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace ItDoku.Transports;

/// <summary>
/// Ein mitgeliefertes Skript, das auf einem Zielsystem ausgeführt wird (PowerShell oder sh).
/// Kann nur aus eingebetteten Ressourcen einer Assembly geladen werden, nie aus beliebigem Text:
/// So läuft auf Kundensystemen ausschließlich, was im (signierten) Paket steht und vom
/// Read-only-Test geprüft wurde.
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

    /// <summary>Text, wie er an eine Unix-Shell geht (Zeilenenden LF, unabhängig vom Auschecken unter Windows).</summary>
    public string ShellText => Text.Replace("\r\n", "\n", StringComparison.Ordinal);

    /// <summary>SHA256 von <see cref="ShellText"/>: das, was tatsächlich übertragen wird.</summary>
    public string ShellSha256 => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(ShellText)));

    /// <summary>Lädt "Scripts/&lt;name&gt;" aus den eingebetteten Ressourcen der Assembly.</summary>
    public static RemoteScript Load(Assembly assembly, string fileName)
    {
        var resource = assembly.GetManifestResourceNames()
            .SingleOrDefault(r => r.EndsWith(".Scripts." + fileName, StringComparison.OrdinalIgnoreCase))
            ?? throw new FileNotFoundException($"Eingebettetes Skript {fileName} fehlt in {assembly.GetName().Name}");
        using var stream = assembly.GetManifestResourceStream(resource)!;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return new RemoteScript(fileName, reader.ReadToEnd());
    }

    /// <summary>Alle eingebetteten Skripte einer Assembly (für Tests und das Datenblatt).</summary>
    public static IReadOnlyList<RemoteScript> LoadAll(Assembly assembly) =>
        assembly.GetManifestResourceNames()
            .Where(r => r.Contains(".Scripts.", StringComparison.Ordinal))
            .Select(r => Load(assembly, r[(r.IndexOf(".Scripts.", StringComparison.Ordinal) + ".Scripts.".Length)..]))
            .ToArray();
}
