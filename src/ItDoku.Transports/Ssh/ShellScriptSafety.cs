using System.Text;
using System.Text.RegularExpressions;

namespace ItDoku.Transports.Ssh;

/// <summary>
/// Checks shipped sh scripts (Linux collector) for read-only behavior, as <c>ScriptSafety</c> does for the PowerShell scripts:
/// every command must be allowed, some only with certain subcommands (systemctl list-units, apt list, docker ps …);
/// redirections only to /dev/null, no background processes, no eval/exec/source, no commands from variables except the fixed
/// "$SUDO" (empty or exactly "sudo -n"). Deliberately strict and built only for our own simple style: what the checker does not
/// understand counts as a finding.
/// </summary>
public static class ShellScriptSafety
{
    private sealed record Word(string Raw, string Value);

    private static readonly HashSet<string> Keywords = new(StringComparer.Ordinal)
    {
        "if", "then", "elif", "else", "fi", "do", "done", "while", "until", "!", "{", "}",
    };

    private static readonly Regex Assignment = new(@"^[A-Za-z_][A-Za-z0-9_]*=", RegexOptions.CultureInvariant);

    /// <summary>
    /// Permitted assignments with their only values. Everything else is a finding (PATH pointing to a writable directory would
    /// make the allow list worthless, SUDO with other content would become an arbitrary command).
    /// </summary>
    private static readonly Dictionary<string, string[]> FixedAssignments = new(StringComparer.Ordinal)
    {
        ["LC_ALL"] = ["C"],
        ["PATH"] = ["/usr/sbin:/usr/bin:/sbin:/bin"],
        ["SUDO"] = ["", "sudo -n"],
        ["PRIV"] = ["", "1"],
        ["DOCKER_CONFIG"] = ["/nonexistent/itdoku"],
    };

    /// <summary>Loop variables: short lowercase names, never one of the fixed names above.</summary>
    private static readonly Regex LoopVariable = new("^[a-z]{1,8}$", RegexOptions.CultureInvariant);

    /// <summary>What cat may read; /etc/shadow and the like never (not with sudo either).</summary>
    private static bool CatPath(string path) =>
        path is "/etc/os-release" or "/proc/uptime" or "/proc/mdstat" or "/sys/module/apparmor/parameters/enabled"
        || path.StartsWith("/sys/class/dmi/id/", StringComparison.Ordinal) && !path.Contains("..", StringComparison.Ordinal);

    /// <summary>What may follow "$SUDO": exactly the commands of the sudoers recommendation in the data sheet (arguments as
    /// above).</summary>
    private static readonly HashSet<string> SudoCommands = new(StringComparer.Ordinal)
    {
        "cat", "lvs", "dnf", "yum", "ufw", "firewall-cmd", "ls", "docker", "podman", "lldpctl",
    };

    private static readonly HashSet<string> SystemctlOptions = new(StringComparer.Ordinal)
    {
        "--type=service", "--state=running", "--state=failed", "--state=enabled", "--no-pager", "--no-legend", "--plain", "--all",
    };

    /// <summary>Allowed commands; the value checks the arguments (null = all arguments allowed).</summary>
    private static readonly Dictionary<string, Func<IReadOnlyList<string>, bool>?> Allowed = new(StringComparer.Ordinal)
    {
        // Own functions and shell building blocks
        ["sec"] = null, ["have"] = null, ["export"] = a => a.Count > 0 && a.All(FixedAssignments.ContainsKey), ["["] = null, ["test"] = null,
        ["command"] = a => a.Count > 0 && a[0] == "-v",
        // Pure read tools
        ["printf"] = null, ["cat"] = a => a.Count > 0 && a.All(CatPath), ["uname"] = null, ["readlink"] = null,
        // Without argument or -f; any other argument (name, --file) sets the hostname.
        ["hostname"] = a => a.Count == 0 || a is ["-f"],
        ["grep"] = null, ["nproc"] = null, ["df"] = null, ["lsblk"] = null, ["head"] = null, ["wc"] = null, ["ls"] = null, ["id"] = null,
        ["getenforce"] = null, ["getent"] = null, ["systemd-detect-virt"] = null,
        // ss -K terminates connections, -D writes a file: only the fixed query.
        ["ss"] = a => a is ["-Htuln"],
        ["lldpctl"] = a => a is ["-f", "keyvalue"],
        ["lvs"] = a => a.SequenceEqual(["--noheadings", "--units", "b", "--nosuffix", "--separator", "|", "-o", "vg_name,lv_name,lv_size"]),
        ["dpkg-query"] = a => a.Count > 0 && a[0] == "-W",
        ["rpm"] = a => a.Count == 1 && a[0] == "-qa",
        ["apk"] = a => a.Count == 1 && a[0] == "info",
        // Only -F: and -v name=value as options (gawk -i inplace, -o, -p, -d write files); no system, getline, redirection or
        // pipe in the program.
        ["awk"] = a => AwkOptionsOk(a) && !a.Any(x => x.Contains("system", StringComparison.Ordinal) || x.Contains("getline", StringComparison.Ordinal)
                                                       || x.Contains('>') || x.Contains('|')),
        ["timedatectl"] = a => a.Count > 0 && a[0] == "show" && a.Skip(1).All(x => x is "-p" or "NTPSynchronized" or "NTP" or "Timezone"),
        // Only -o and -4: ip -b reads commands from a file or stdin (where the script is).
        ["ip"] = a => a.All(x => !x.StartsWith('-') || x is "-o" or "-4")
                      && Words(a).All(x => x is "link" or "addr" or "route" or "show") && Words(a).Contains("show"),
        // Only known options: -H/--host or -M would connect onwards from there.
        ["systemctl"] = a => a.All(x => !x.StartsWith('-') || SystemctlOptions.Contains(x))
                             && Words(a).FirstOrDefault() is "list-units" or "list-unit-files" or "list-timers" or "is-active",
        ["apt"] = a => a is ["list", "--upgradable"],
        ["dnf"] = CacheOnlyCheckUpdate, ["yum"] = CacheOnlyCheckUpdate,
        ["ufw"] = a => a.Count == 1 && a[0] == "status",
        ["firewall-cmd"] = a => a.Count > 0 && a.All(x => x is "--list-all" or "--state" or "--get-active-zones"),
        ["docker"] = a => a.Count > 0 && a[0] == "ps",
        ["podman"] = a => a.Count > 0 && a[0] == "ps",
    };

    /// <summary>Package updates only from the existing cache (-C), never load metadata.</summary>
    private static bool CacheOnlyCheckUpdate(IReadOnlyList<string> a) => a.Contains("-C") && Words(a).SequenceEqual(["check-update"]);

    private static IEnumerable<string> Words(IReadOnlyList<string> args) => args.Where(x => !x.StartsWith('-'));

    private static bool AwkOptionsOk(IReadOnlyList<string> a)
    {
        for (var i = 0; i < a.Count; i++)
        {
            if (!a[i].StartsWith('-')) continue;
            if (a[i] == "-F:") continue;
            if (a[i] == "-v" && i + 1 < a.Count && Regex.IsMatch(a[i + 1], "^[a-z]{1,8}=", RegexOptions.CultureInvariant))
            {
                i++;
                continue;
            }
            return false;
        }
        return true;
    }

    /// <returns>Findings; empty if the script contains only allowed read commands.</returns>
    public static IReadOnlyList<string> Analyze(string script)
    {
        var problems = new List<string>();
        AnalyzeText(script.Replace("\r\n", "\n", StringComparison.Ordinal), problems, 0);
        return problems;
    }

    private static void AnalyzeText(string text, List<string> problems, int depth)
    {
        if (depth > 4)
        {
            problems.Add(Tr("Command substitution nested too deeply"));
            return;
        }
        var (flat, substitutions) = Extract(text, problems);
        foreach (var sub in substitutions) AnalyzeText(sub, problems, depth + 1);
        foreach (var command in SplitCommands(flat, problems)) Check(command, problems);
    }

    /// <summary>Removes comments and extracts "$( … )" (a placeholder stays in its place).</summary>
    private static (string Flat, List<string> Substitutions) Extract(string text, List<string> problems)
    {
        var flat = new StringBuilder(text.Length);
        var subs = new List<string>();
        var single = false;
        var dbl = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (single)
            {
                flat.Append(c);
                if (c == '\'') single = false;
                continue;
            }
            if (c == '\\' && i + 1 < text.Length)
            {
                flat.Append(c).Append(text[++i]);
                continue;
            }
            if (c == '\'' && !dbl) single = true;
            else if (c == '"') dbl = !dbl;
            else if (c == '`')
            {
                problems.Add(Tr("Backticks (command substitution) not allowed"));
                continue;
            }
            else if (c == '#' && !dbl && (i == 0 || char.IsWhiteSpace(text[i - 1])))
            {
                while (i + 1 < text.Length && text[i + 1] != '\n') i++;
                continue;
            }
            else if (c == '$' && i + 1 < text.Length && text[i + 1] == '(')
            {
                var end = MatchingParen(text, i + 1);
                if (end < 0)
                {
                    problems.Add(Tr("Command substitution without an end"));
                    return (flat.ToString(), subs);
                }
                subs.Add(text[(i + 2)..end]);
                flat.Append("__SUB__");
                i = end;
                continue;
            }
            flat.Append(c);
        }
        if (single || dbl) problems.Add(Tr("Quotation mark not closed"));
        return (flat.ToString(), subs);
    }

    private static int MatchingParen(string text, int open)
    {
        var depth = 0;
        var single = false;
        var dbl = false;
        for (var i = open; i < text.Length; i++)
        {
            var c = text[i];
            if (single)
            {
                if (c == '\'') single = false;
                continue;
            }
            if (c == '\\')
            {
                i++;
                continue;
            }
            if (c == '\'' && !dbl) single = true;
            else if (c == '"') dbl = !dbl;
            else if (!dbl && c == '(') depth++;
            else if (!dbl && c == ')' && --depth == 0) return i;
            else if (dbl && c == '$' && i + 1 < text.Length && text[i + 1] == '(')
            {
                // Nested substitution inside quotes: skip to its end.
                var inner = MatchingParen(text, i + 1);
                if (inner < 0) return -1;
                i = inner;
            }
        }
        return -1;
    }

    /// <summary>Splits into simple commands (separated by line end, ;, |, ||, &amp;&amp;, parentheses) and checks
    /// redirections.</summary>
    private static List<List<Word>> SplitCommands(string text, List<string> problems)
    {
        var commands = new List<List<Word>>();
        var words = new List<Word>();
        var raw = new StringBuilder();
        var value = new StringBuilder();
        var inWord = false;
        var single = false;
        var dbl = false;

        void EndWord()
        {
            if (inWord) words.Add(new Word(raw.ToString(), value.ToString()));
            raw.Clear();
            value.Clear();
            inWord = false;
        }

        void EndCommand()
        {
            EndWord();
            if (words.Count > 0) commands.Add(words);
            words = [];
        }

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (single)
            {
                raw.Append(c);
                if (c == '\'') single = false;
                else value.Append(c);
                continue;
            }
            if (dbl)
            {
                raw.Append(c);
                if (c == '"') dbl = false;
                else if (c == '\\' && i + 1 < text.Length)
                {
                    raw.Append(text[++i]);
                    value.Append(text[i]);
                }
                else value.Append(c);
                continue;
            }
            switch (c)
            {
                case '\'':
                    single = true;
                    inWord = true;
                    raw.Append(c);
                    continue;
                case '"':
                    dbl = true;
                    inWord = true;
                    raw.Append(c);
                    continue;
                case '\\' when i + 1 < text.Length:
                    if (text[i + 1] == '\n')
                    {
                        i++;
                        continue;
                    }
                    inWord = true;
                    raw.Append(c).Append(text[++i]);
                    value.Append(text[i]);
                    continue;
                case ' ' or '\t':
                    EndWord();
                    continue;
                case '\n' or ';' or '|' or '(' or ')':
                    EndCommand();
                    continue;
                case '&':
                    if (i + 1 < text.Length && text[i + 1] == '&')
                    {
                        i++;
                        EndCommand();
                    }
                    else problems.Add(Tr("Background process (&) not allowed"));
                    continue;
                case '>' or '<':
                    i = Redirection(text, i, raw, ref inWord, problems);
                    raw.Clear();
                    value.Clear();
                    inWord = false;
                    continue;
                default:
                    inWord = true;
                    raw.Append(c);
                    value.Append(c);
                    continue;
            }
        }
        EndCommand();
        return commands;
    }

    /// <summary>Only "&gt;/dev/null", "2&gt;/dev/null" and "2&gt;&amp;1"; returns the last position of the
    /// redirection.</summary>
    private static int Redirection(string text, int i, StringBuilder pending, ref bool inWord, List<string> problems)
    {
        // A digit directly before it is the channel number (2>), not a word.
        var fd = inWord && pending.ToString().All(char.IsAsciiDigit) ? pending.ToString() : null;
        if (inWord && fd is null)
        {
            problems.Add(Tr($"Redirection directly attached to a word: {pending}"));
            return i;
        }
        if (text[i] == '<')
        {
            problems.Add(Tr("Input redirection (<) not allowed"));
            return i;
        }
        var op = ">";
        if (i + 1 < text.Length && text[i + 1] is '>' or '&' or '|')
        {
            op += text[i + 1];
            i++;
        }
        var start = i + 1;
        while (start < text.Length && text[start] is ' ' or '\t') start++;
        var end = start;
        while (end < text.Length && !char.IsWhiteSpace(text[end]) && text[end] is not (';' or '|' or '&' or ')')) end++;
        var target = text[start..end];
        var ok = op == ">" && target == "/dev/null" && fd is null or "1" or "2" || op == ">&" && target is "1" or "2" && fd is "1" or "2";
        if (!ok) problems.Add(Tr($"Redirection not allowed: {fd}{op}{target}"));
        return end - 1;
    }

    private static void Check(List<Word> words, List<string> problems)
    {
        var i = 0;
        var sudo = false;
        // for loops: the header line "for x in …" contains no command (substitutions in it are already checked); the variable
        // must not be one of the fixed ones (for SUDO in rm …).
        if (words[0].Raw == "for")
        {
            if (words.Count < 3 || !LoopVariable.IsMatch(words[1].Raw) || words[2].Raw != "in")
                problems.Add(Tr($"Loop not permitted: {string.Join(" ", words.Select(x => x.Raw))}"));
            return;
        }
        while (i < words.Count)
        {
            var w = words[i].Raw;
            if (Keywords.Contains(w))
            {
                i++;
                continue;
            }
            if (Assignment.IsMatch(w))
            {
                var name = w[..w.IndexOf('=', StringComparison.Ordinal)];
                var assigned = words[i].Value[(name.Length + 1)..];
                if (!FixedAssignments.TryGetValue(name, out var values)) problems.Add(Tr($"{name} must not be set"));
                else if (!values.Contains(assigned)) problems.Add(Tr($"{name} may only be {string.Join(Tr(" or "), values.Select(v => Tr($"\"{v}\"")))}, "
                                                                     + $"not \"{assigned}\""));
                i++;
                continue;
            }
            // The fixed prefix for sudo (empty or "sudo -n", see assignment).
            if (w == "$SUDO")
            {
                sudo = true;
                i++;
                continue;
            }
            break;
        }
        if (i >= words.Count) return;
        var command = words[i];
        if (command.Raw.Contains('$', StringComparison.Ordinal) || command.Raw.Contains("__SUB__", StringComparison.Ordinal))
        {
            problems.Add(Tr($"Command from a variable or substitution: {command.Raw}"));
            return;
        }
        if (!Allowed.TryGetValue(command.Value, out var rule))
        {
            problems.Add(Tr($"Command not permitted: {command.Value}"));
            return;
        }
        if (sudo && !SudoCommands.Contains(command.Value)) problems.Add(Tr($"Not permitted with sudo: {command.Value}"));
        var args = words.Skip(i + 1).Select(x => x.Value).Where(x => !Keywords.Contains(x)).ToList();
        if (rule is not null && !rule(args)) problems.Add(Tr($"Arguments not permitted: {command.Value} {string.Join(" ", args)}"));
    }
}
