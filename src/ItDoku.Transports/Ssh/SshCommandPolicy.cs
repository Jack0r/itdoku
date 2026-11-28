using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Ssh;

/// <summary>
/// Freigabeliste für SSH-Befehle an Netzwerkgeräten und Storage. Ein Befehl muss vollständig
/// zu einem Muster des Geräteprofils passen (z. B. "show running-config"), darf nur aus
/// druckbaren ASCII-Zeichen bestehen und keine Zeichen enthalten, mit denen sich Befehle
/// verketten oder umleiten lassen. Ausgeführt wird genau der geprüfte Text.
/// </summary>
public static class SshCommandPolicy
{
    private static readonly char[] Forbidden = [';', '|', '&', '>', '<', '`', '$'];

    public static IReadOnlyList<Regex> Compile(IEnumerable<string> patterns) =>
        patterns.Select(p =>
        {
            // Profile dürfen keine Freibriefe enthalten (".*" würde beliebige Argumente erlauben).
            if (p.Contains(".*", StringComparison.Ordinal) || p.Contains(".+", StringComparison.Ordinal))
                throw new ArgumentException($"SSH-Muster '{p}' ist zu weit gefasst");
            return new Regex("^(?:" + p + ")$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
        }).ToArray();

    /// <returns>Der geprüfte, zur Ausführung bestimmte Befehl.</returns>
    public static string Validate(string command, IReadOnlyList<Regex> allowed)
    {
        var cmd = command?.Trim() ?? "";
        if (cmd.Length == 0)
            throw new ReadOnlyViolationException("Leerer SSH-Befehl");
        if (cmd.Any(c => c < 0x20 || c > 0x7E))
            throw new ReadOnlyViolationException("SSH-Befehl enthält Steuer- oder Nicht-ASCII-Zeichen");
        if (cmd.IndexOfAny(Forbidden) >= 0)
            throw new ReadOnlyViolationException($"SSH-Befehl enthält unzulässige Zeichen: '{cmd}'");
        if (!allowed.Any(r => r.IsMatch(cmd)))
            throw new ReadOnlyViolationException($"SSH-Befehl ist nicht freigegeben: '{cmd}'");
        return cmd;
    }
}
