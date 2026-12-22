using System.Text.RegularExpressions;
using ItDoku.Core;

namespace ItDoku.Transports.Ssh;

/// <summary>
/// Allow list for SSH commands on network devices and storage. A command must completely match a pattern of the device profile
/// (e.g. "show running-config"), may consist only of printable ASCII characters and may not contain characters that allow
/// chaining or redirecting commands. Exactly the checked text is executed.
/// </summary>
public static class SshCommandPolicy
{
    private static readonly char[] Forbidden = [';', '|', '&', '>', '<', '`', '$'];

    public static IReadOnlyList<Regex> Compile(IEnumerable<string> patterns) =>
        patterns.Select(p =>
        {
            // Profiles must not contain blank cheques (".*" would allow arbitrary arguments).
            if (p.Contains(".*", StringComparison.Ordinal) || p.Contains(".+", StringComparison.Ordinal))
                throw new ArgumentException(Tr($"SSH pattern '{p}' is too broad"));
            return new Regex("^(?:" + p + ")$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
        }).ToArray();

    /// <returns>The checked command, intended for execution.</returns>
    public static string Validate(string command, IReadOnlyList<Regex> allowed)
    {
        var cmd = command?.Trim() ?? "";
        if (cmd.Length == 0)
            throw new ReadOnlyViolationException(Tr("Empty SSH command"));
        if (cmd.Any(c => c < 0x20 || c > 0x7E))
            throw new ReadOnlyViolationException(Tr("SSH command contains control or non-ASCII characters"));
        if (cmd.IndexOfAny(Forbidden) >= 0)
            throw new ReadOnlyViolationException(Tr($"SSH command contains characters that are not permitted: '{cmd}'"));
        if (!allowed.Any(r => r.IsMatch(cmd)))
            throw new ReadOnlyViolationException(Tr($"SSH command is not permitted: '{cmd}'"));
        return cmd;
    }
}
