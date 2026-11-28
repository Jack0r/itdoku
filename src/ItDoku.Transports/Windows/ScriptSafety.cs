using System.Management.Automation.Language;
using System.Text.RegularExpressions;

namespace ItDoku.Transports.Windows;

/// <summary>
/// Statische Prüfung von Remote-PowerShell-Skripten auf rein lesendes Verhalten (per AST, nicht per Text).
/// Läuft im Test für alle eingebetteten Skripte und zusätzlich vor jeder Ausführung.
/// Regeln:
/// - Befehle nur mit erlaubtem Verb (Get, Select, Where, …) oder aus einer kurzen Liste; keine Aliase.
/// - Kein dynamischer Aufruf (&amp; $x), keine Umleitung in Dateien.
/// - Statische .NET-Aufrufe nur auf harmlosen Typen; Methodennamen wie Set*/Delete*/Start* sind verboten.
/// - "Win32_Product" darf nicht vorkommen (löst MSI-Reparaturen aus).
/// </summary>
public static partial class ScriptSafety
{
    private static readonly HashSet<string> AllowedVerbs = new(StringComparer.OrdinalIgnoreCase)
    {
        "Get", "Select", "Where", "ForEach", "Sort", "Group", "Measure", "Test", "ConvertTo", "ConvertFrom",
        "Format", "Compare", "Join", "Split", "Resolve",
    };

    private static readonly HashSet<string> AllowedCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "Write-Output", "Write-Warning", "Write-Verbose", "Out-String", "Import-Module", "Add-PSSnapin", "Out-Null",
    };

    private static readonly HashSet<string> AllowedStaticTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "math", "System.Math", "string", "System.String", "datetime", "System.DateTime", "datetimeoffset", "System.DateTimeOffset",
        "convert", "System.Convert", "int", "long", "uint32", "uint64", "double", "decimal", "timespan", "System.TimeSpan",
        "guid", "System.Guid", "regex", "System.Text.RegularExpressions.Regex", "System.Text.Encoding", "version", "System.Version",
        "System.BitConverter", "bitconverter", "System.Net.IPAddress", "ipaddress", "Environment", "System.Environment",
    };

    public static IReadOnlyList<string> Analyze(string scriptText)
    {
        var ast = Parser.ParseInput(scriptText, out _, out var errors);
        var problems = new List<string>();
        problems.AddRange(errors.Select(e => $"Syntaxfehler Zeile {e.Extent.StartLineNumber}: {e.Message}"));

        foreach (var cmd in ast.FindAll(a => a is CommandAst, true).Cast<CommandAst>())
        {
            var name = cmd.GetCommandName();
            if (name is null)
            {
                problems.Add($"Zeile {cmd.Extent.StartLineNumber}: dynamischer Befehlsaufruf ist verboten");
                continue;
            }
            if (!IsAllowedCommand(name))
                problems.Add($"Zeile {cmd.Extent.StartLineNumber}: Befehl '{name}' ist nicht erlaubt");
        }

        foreach (var r in ast.FindAll(a => a is FileRedirectionAst, true))
            problems.Add($"Zeile {r.Extent.StartLineNumber}: Umleitung in eine Datei ist verboten");

        foreach (var call in ast.FindAll(a => a is InvokeMemberExpressionAst, true).Cast<InvokeMemberExpressionAst>())
        {
            var method = (call.Member as StringConstantExpressionAst)?.Value;
            if (method is null)
            {
                problems.Add($"Zeile {call.Extent.StartLineNumber}: dynamischer Methodenaufruf ist verboten");
                continue;
            }
            if (ForbiddenMethod().IsMatch(method))
                problems.Add($"Zeile {call.Extent.StartLineNumber}: Methode '{method}' ist nicht erlaubt");
            if (call.Static && call.Expression is TypeExpressionAst type && !AllowedStaticTypes.Contains(type.TypeName.FullName))
                problems.Add($"Zeile {call.Extent.StartLineNumber}: statischer Aufruf auf [{type.TypeName.FullName}] ist nicht erlaubt");
        }

        foreach (var s in ast.FindAll(a => a is StringConstantExpressionAst or ExpandableStringExpressionAst, true))
        {
            var text = s is StringConstantExpressionAst c ? c.Value : ((ExpandableStringExpressionAst)s).Value;
            if (CimClassPolicy.BlockedClassIn(text) is { } blocked)
                problems.Add($"Zeile {s.Extent.StartLineNumber}: {blocked} ist gesperrt (MSI-/CIM-Basisklasse, löst Reparaturen aus)");
        }
        return problems;
    }

    private static bool IsAllowedCommand(string name)
    {
        if (AllowedCommands.Contains(name)) return true;
        var dash = name.IndexOf('-');
        return dash > 0 && AllowedVerbs.Contains(name[..dash]);
    }

    [GeneratedRegex(@"^(Set|Delete|Remove|Kill|Terminate|Stop|Start|Create|Write|Move|Copy|Invoke|Put|Install|Uninstall|Reset|Restart|Shutdown|Rename|Execute|Save|Commit|Change|Enable|Disable)", RegexOptions.IgnoreCase)]
    private static partial Regex ForbiddenMethod();
}
