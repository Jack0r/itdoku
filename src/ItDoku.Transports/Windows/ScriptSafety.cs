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
        "Get", "Select", "Where", "ForEach", "Sort", "Group", "Measure", "ConvertTo", "ConvertFrom", "Format", "Compare",
    };

    private static readonly HashSet<string> AllowedCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "Write-Output", "Write-Warning", "Write-Verbose", "Out-String", "Import-Module", "Add-PSSnapin", "Out-Null",
        // Test-, Join-, Split-, Resolve- nur einzeln: unter diesen Verben gibt es Befehle mit Netzverkehr oder Reparaturen.
        "Test-Path", "Join-Path", "Split-Path", "Resolve-Path",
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
            // Positivliste lesender Methodennamen; die Sperrliste bleibt als zweite Sicherung.
            if (ForbiddenMethod().IsMatch(method) || !AllowedMethod().IsMatch(method))
                problems.Add($"Zeile {call.Extent.StartLineNumber}: Methode '{method}' ist nicht erlaubt");
            // .ForEach('Kill') bzw. .ForEach('Prop', Wert) ruft Methoden auf oder setzt Eigenschaften: nur mit Skriptblock.
            if (method.Equals("ForEach", StringComparison.OrdinalIgnoreCase) || method.Equals("Where", StringComparison.OrdinalIgnoreCase))
                if (call.Arguments is not [ScriptBlockExpressionAst, ..])
                    problems.Add($"Zeile {call.Extent.StartLineNumber}: .{method}() nur mit Skriptblock erlaubt");
            if (call.Static && call.Expression is TypeExpressionAst type && !AllowedStaticTypes.Contains(type.TypeName.FullName))
                problems.Add($"Zeile {call.Extent.StartLineNumber}: statischer Aufruf auf [{type.TypeName.FullName}] ist nicht erlaubt");
        }

        // ForEach-Object Kill / -MemberName Kill ruft eine Methode per Namen auf, an der Methodenprüfung vorbei: nur Skriptblöcke.
        foreach (var cmd in ast.FindAll(a => a is CommandAst c && string.Equals(c.GetCommandName(), "ForEach-Object", StringComparison.OrdinalIgnoreCase), true).Cast<CommandAst>())
        {
            foreach (var element in cmd.CommandElements.Skip(1))
            {
                var ok = element switch
                {
                    ScriptBlockExpressionAst => true,
                    CommandParameterAst p => ForEachScriptParameters.Any(n => n.StartsWith(p.ParameterName, StringComparison.OrdinalIgnoreCase))
                        && (p.Argument is null or ScriptBlockExpressionAst),
                    _ => false,
                };
                if (!ok)
                {
                    problems.Add($"Zeile {cmd.Extent.StartLineNumber}: ForEach-Object nur mit Skriptblock erlaubt");
                    break;
                }
            }
        }

        // Typen nur aus einer Positivliste: [scriptblock] baute Code aus Text, [System.Net.WebClient]@{} erzeugte
        // ein Objekt mit Netzverkehr am Zielbereich vorbei, [ref] bände Variablen an fremde Objekte.
        foreach (var t in ast.FindAll(a => a is TypeExpressionAst or TypeConstraintAst, true))
        {
            var typeName = t is TypeExpressionAst te ? te.TypeName.FullName : ((TypeConstraintAst)t).TypeName.FullName;
            if (!AllowedStaticTypes.Contains(typeName) && !AllowedConversionTypes.Contains(typeName))
                problems.Add($"Zeile {t.Extent.StartLineNumber}: Typ [{typeName}] ist nicht erlaubt");
        }

        foreach (var v in ast.FindAll(a => a is VariableExpressionAst, true).Cast<VariableExpressionAst>())
        {
            var path = v.VariablePath;
            // $ExecutionContext/$Host/$PSCmdlet öffnen Provider- und Skript-Schnittstellen an jeder Prüfung vorbei.
            if (ForbiddenVariables.Contains(Bare(path)))
                problems.Add($"Zeile {v.Extent.StartLineNumber}: Variable ${Bare(path)} ist nicht erlaubt");
            // ${C:\x} = … schreibt eine Datei, ${function:x} = … baut Befehle; lesen nur von $env:.
            if (path.IsDriveQualified && (!path.DriveName.Equals("env", StringComparison.OrdinalIgnoreCase) || IsAssignmentTarget(v)))
                problems.Add($"Zeile {v.Extent.StartLineNumber}: Laufwerksvariable '{v.Extent.Text}' ist nicht erlaubt");
            if (v.Splatted)
                problems.Add($"Zeile {v.Extent.StartLineNumber}: Splatting ist nicht erlaubt (Parameter wären nicht prüfbar)");
        }

        foreach (var cmd in ast.FindAll(a => a is CommandAst, true).Cast<CommandAst>())
        {
            foreach (var p in cmd.CommandElements.OfType<CommandParameterAst>())
            {
                // Netzwerkziele vom Zielsystem aus (am Zielbereich vorbei) und Variablenbindungen an Live-Objekte.
                if (MatchesParameter(p.ParameterName, NetworkParameters) || MatchesParameter(p.ParameterName, BindingParameters))
                    problems.Add($"Zeile {p.Extent.StartLineNumber}: Parameter -{p.ParameterName} ist nicht erlaubt");
            }
            if (cmd.GetCommandName() is { } n && (n.Equals("Import-Module", StringComparison.OrdinalIgnoreCase) || n.Equals("Add-PSSnapin", StringComparison.OrdinalIgnoreCase)))
            {
                // Nur fest benannte Module; ein Pfad lüde beliebigen Code.
                foreach (var arg in cmd.CommandElements.Skip(1).Where(e => e is not CommandParameterAst))
                    if (arg is not StringConstantExpressionAst { Value: var name } || name.IndexOfAny(['\\', '/', ':']) >= 0 || name.Contains(".ps", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                        problems.Add($"Zeile {arg.Extent.StartLineNumber}: {n} nur mit festem Modulnamen erlaubt");
            }
        }

        // $h.x++ schreibt wie eine Zuweisung.
        foreach (var u in ast.FindAll(a => a is UnaryExpressionAst { Child: MemberExpressionAst or IndexExpressionAst } x
                     && x.TokenKind is TokenKind.PlusPlus or TokenKind.MinusMinus or TokenKind.PostfixPlusPlus or TokenKind.PostfixMinusMinus, true))
            problems.Add($"Zeile {u.Extent.StartLineNumber}: Inkrement an '{u.Extent.Text}' ist nicht erlaubt");

        // Zuweisung an Eigenschaften kann bei Live-Objekten (WMI, COM, .NET) schreiben. Erlaubt nur bei eigenen
        // Hashtabellen: Variablen, denen im Skript ausschließlich Hashtabellen-Literale zugewiesen werden.
        // Gruppiert ohne Bereichspräfix ($script:h ist dasselbe h). Variablen, die anders als per Zuweisung gebunden
        // werden (foreach, param, $_), können Live-Objekte sein und zählen nie als eigene Hashtabelle.
        var assignments = ast.FindAll(a => a is AssignmentStatementAst, true).Cast<AssignmentStatementAst>().ToList();
        var otherBindings = ast.FindAll(a => a is ForEachStatementAst or ParameterAst, true)
            .Select(a => a is ForEachStatementAst f ? Bare(f.Variable.VariablePath) : Bare(((ParameterAst)a).Name.VariablePath))
            .Concat(["_", "PSItem", "this", "input", "args", "Matches"])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var ownTables = assignments
            .Where(a => a.Left is VariableExpressionAst)
            .GroupBy(a => Bare(((VariableExpressionAst)a.Left).VariablePath), StringComparer.OrdinalIgnoreCase)
            .Where(g => !otherBindings.Contains(g.Key) && g.All(a => IsHashtableLiteral(a.Right)))
            .Select(g => g.Key)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var a in assignments.Where(a => a.Left is not VariableExpressionAst and not ConvertExpressionAst { Child: VariableExpressionAst }))
        {
            if (a.Left is MemberExpressionAst { Expression: VariableExpressionAst v, Static: false } && ownTables.Contains(Bare(v.VariablePath)))
                continue;
            problems.Add($"Zeile {a.Extent.StartLineNumber}: Zuweisung an '{a.Left.Extent.Text}' ist nicht erlaubt (nur an Variablen und eigene Hashtabellen)");
        }

        foreach (var s in ast.FindAll(a => a is StringConstantExpressionAst or ExpandableStringExpressionAst, true))
        {
            var text = s is StringConstantExpressionAst c ? c.Value : ((ExpandableStringExpressionAst)s).Value;
            if (CimClassPolicy.BlockedClassIn(text) is { } blocked)
                problems.Add($"Zeile {s.Extent.StartLineNumber}: {blocked} ist gesperrt (MSI-/CIM-Basisklasse, löst Reparaturen aus)");
        }
        return problems;
    }

    private static readonly string[] ForEachScriptParameters = ["Process", "Begin", "End"];

    private static readonly HashSet<string> AllowedConversionTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "bool", "boolean", "System.Boolean", "ordered", "pscustomobject", "hashtable", "array", "object", "System.Object",
        "char", "byte", "int32", "int64", "System.Int32", "System.Int64", "single", "float",
        "string[]", "object[]", "int[]", "long[]",
    };

    private static readonly HashSet<string> ForbiddenVariables = new(StringComparer.OrdinalIgnoreCase)
    {
        "ExecutionContext", "Host", "PSCmdlet",
    };

    // Lange Namen (Abkürzung ab 3 Zeichen) und Aliasse der Parameter.
    private static readonly string[] NetworkParameters = ["ComputerName", "cn", "CimSession", "Server", "Session", "PSSession", "Credential", "Uri", "Url"];
    private static readonly string[] BindingParameters =
        ["PipelineVariable", "pv", "OutVariable", "ov", "ErrorVariable", "ev", "WarningVariable", "wv", "InformationVariable", "iv"];

    private static bool MatchesParameter(string name, string[] candidates) =>
        candidates.Any(c => c.Equals(name, StringComparison.OrdinalIgnoreCase)
                            || name.Length >= 3 && c.Length > 3 && c.StartsWith(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Variablenname ohne Bereich ($script:h, $global:h und $h sind dasselbe h).</summary>
    private static string Bare(System.Management.Automation.VariablePath path)
    {
        var name = path.UserPath;
        var colon = name.IndexOf(':');
        return colon >= 0 ? name[(colon + 1)..] : name;
    }

    private static bool IsAssignmentTarget(Ast node)
    {
        for (var child = node; child.Parent is { } parent; child = parent)
        {
            if (parent is AssignmentStatementAst a) return ReferenceEquals(a.Left, child);
            if (parent is not ConvertExpressionAst) return false;
        }
        return false;
    }

    // Erlaubtes Verb, aber schreibend oder mit eigenem Netzverkehr (an der Zielbereich-Prüfung vorbei).
    private static readonly HashSet<string> DeniedCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "Format-Volume", "Test-ComputerSecureChannel", "Test-NetConnection", "Test-Connection", "Test-WSMan",
        "Resolve-DnsName", "Get-Credential",
        // Get-Befehle, die schreiben, testen oder nachladen.
        "Get-WindowsUpdateLog", "Get-GPOReport", "Get-ClusterLog", "Get-PackageProvider", "Get-Help",
    };

    private static bool IsHashtableLiteral(StatementAst statement)
    {
        // Der Parser liefert die rechte Seite je nach Form als Pipeline oder direkt als Ausdruck.
        var expr = statement switch
        {
            PipelineAst p => p.GetPureExpression(),
            CommandExpressionAst c => c.Expression,
            _ => null,
        };
        // Nur [ordered]/[pscustomobject] davor: [System.IO.FileInfo]@{…} wäre ein Live-Objekt.
        while (expr is ConvertExpressionAst convert && (convert.Type.TypeName.FullName.Equals("ordered", StringComparison.OrdinalIgnoreCase)
                                                        || convert.Type.TypeName.FullName.Equals("pscustomobject", StringComparison.OrdinalIgnoreCase)))
            expr = convert.Child;
        return expr is HashtableAst;
    }

    private static bool IsAllowedCommand(string name)
    {
        if (DeniedCommands.Contains(name)) return false;
        if (AllowedCommands.Contains(name)) return true;
        var dash = name.IndexOf('-');
        return dash > 0 && AllowedVerbs.Contains(name[..dash]);
    }

    [GeneratedRegex(@"^(Set|Delete|Remove|Kill|Terminate|Stop|Start|Create|Write|Move|Copy|Invoke|Put|Install|Uninstall|Reset|Restart|Shutdown|Rename|Execute|Save|Commit|Change|Enable|Disable)", RegexOptions.IgnoreCase)]
    private static partial Regex ForbiddenMethod();

    // Lesende Methoden: Get*/Find*/To*, Text- und Rechenfunktionen, .ForEach/.Where (nur mit Skriptblock, siehe oben).
    // Bewusst nicht dabei: Format (Win32_Volume.Format), Add, Clear, Open, Send, Connect, Reboot.
    [GeneratedRegex(@"^(Get\w*|Find\w*|To\w*|Parse|TryParse|Equals|CompareTo|Contains|StartsWith|EndsWith|Substring|Split|Trim|TrimStart|TrimEnd|Replace|IndexOf|LastIndexOf|PadLeft|PadRight|Round|Floor|Ceiling|Max|Min|Abs|Join|Compare|IsMatch|Match|Matches|Escape|ForEach|Where)$", RegexOptions.IgnoreCase)]
    private static partial Regex AllowedMethod();
}
