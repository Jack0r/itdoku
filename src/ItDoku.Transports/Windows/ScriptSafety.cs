using System.Management.Automation.Language;
using System.Text.RegularExpressions;

namespace ItDoku.Transports.Windows;

/// <summary>
/// Static check of remote PowerShell scripts for purely read-only behavior (by AST, not by text).
/// Runs in the test for all embedded scripts and additionally before every execution.
/// Rules:
/// - Commands only with an allowed verb (Get, Select, Where, …) or from a short list; no aliases.
/// - No dynamic invocation (&amp; $x), no redirection into files.
/// - Static .NET calls only on harmless types; method names such as Set*/Delete*/Start* are forbidden.
/// - "Win32_Product" must not occur (triggers MSI repairs).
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
        // Test-, Join-, Split-, Resolve- only individually: under these verbs there are commands with network traffic or
        // repairs.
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
        problems.AddRange(errors.Select(e => Tr($"Syntax error line {e.Extent.StartLineNumber}: {e.Message}")));

        foreach (var cmd in ast.FindAll(a => a is CommandAst, true).Cast<CommandAst>())
        {
            var name = cmd.GetCommandName();
            if (name is null)
            {
                problems.Add(Tr($"Line {cmd.Extent.StartLineNumber}: dynamic command invocation is forbidden"));
                continue;
            }
            if (!IsAllowedCommand(name))
                problems.Add(Tr($"Line {cmd.Extent.StartLineNumber}: command '{name}' is not allowed"));
        }

        foreach (var r in ast.FindAll(a => a is FileRedirectionAst, true))
            problems.Add(Tr($"Line {r.Extent.StartLineNumber}: redirection to a file is forbidden"));

        foreach (var call in ast.FindAll(a => a is InvokeMemberExpressionAst, true).Cast<InvokeMemberExpressionAst>())
        {
            var method = (call.Member as StringConstantExpressionAst)?.Value;
            if (method is null)
            {
                problems.Add(Tr($"Line {call.Extent.StartLineNumber}: dynamic method invocation is forbidden"));
                continue;
            }
            // Allow list of read method names; the block list remains as a second safeguard.
            if (ForbiddenMethod().IsMatch(method) || !AllowedMethod().IsMatch(method))
                problems.Add(Tr($"Line {call.Extent.StartLineNumber}: method '{method}' is not allowed"));
            // .ForEach('Kill') or .ForEach('Prop', value) calls methods or sets properties: only with a script block.
            if (method.Equals("ForEach", StringComparison.OrdinalIgnoreCase) || method.Equals("Where", StringComparison.OrdinalIgnoreCase))
                if (call.Arguments is not [ScriptBlockExpressionAst, ..])
                    problems.Add(Tr($"Line {call.Extent.StartLineNumber}: .{method}() only allowed with a script block"));
            if (call.Static && call.Expression is TypeExpressionAst type && !AllowedStaticTypes.Contains(type.TypeName.FullName))
                problems.Add(Tr($"Line {call.Extent.StartLineNumber}: static call on [{type.TypeName.FullName}] is not allowed"));
        }

        // ForEach-Object Kill / -MemberName Kill calls a method by name, past the method check: only script blocks.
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
                    problems.Add(Tr($"Line {cmd.Extent.StartLineNumber}: ForEach-Object only allowed with a script block"));
                    break;
                }
            }
        }

        // Types only from an allow list: [scriptblock] would build code from text, [System.Net.WebClient]@{} would create an
        // object with network traffic past the target range, [ref] would bind variables to foreign objects.
        foreach (var t in ast.FindAll(a => a is TypeExpressionAst or TypeConstraintAst, true))
        {
            var typeName = t is TypeExpressionAst te ? te.TypeName.FullName : ((TypeConstraintAst)t).TypeName.FullName;
            if (!AllowedStaticTypes.Contains(typeName) && !AllowedConversionTypes.Contains(typeName))
                problems.Add(Tr($"Line {t.Extent.StartLineNumber}: type [{typeName}] is not allowed"));
        }

        foreach (var v in ast.FindAll(a => a is VariableExpressionAst, true).Cast<VariableExpressionAst>())
        {
            var path = v.VariablePath;
            // $ExecutionContext/$Host/$PSCmdlet open provider and script interfaces past every check.
            if (ForbiddenVariables.Contains(Bare(path)))
                problems.Add(Tr($"Line {v.Extent.StartLineNumber}: variable ${Bare(path)} is not allowed"));
            // ${C:\x} = … writes a file, ${function:x} = … builds commands; reading only from $env:.
            if (path.IsDriveQualified && (!path.DriveName.Equals("env", StringComparison.OrdinalIgnoreCase) || IsAssignmentTarget(v)))
                problems.Add(Tr($"Line {v.Extent.StartLineNumber}: drive variable '{v.Extent.Text}' is not allowed"));
            if (v.Splatted)
                problems.Add(Tr($"Line {v.Extent.StartLineNumber}: splatting is not allowed (parameters could not be checked)"));
        }

        foreach (var cmd in ast.FindAll(a => a is CommandAst, true).Cast<CommandAst>())
        {
            foreach (var p in cmd.CommandElements.OfType<CommandParameterAst>())
            {
                // Network destinations from the target system (past the target range) and variable bindings to live objects.
                if (MatchesParameter(p.ParameterName, NetworkParameters) || MatchesParameter(p.ParameterName, BindingParameters))
                    problems.Add(Tr($"Line {p.Extent.StartLineNumber}: parameter -{p.ParameterName} is not allowed"));
            }
            if (cmd.GetCommandName() is { } n && (n.Equals("Import-Module", StringComparison.OrdinalIgnoreCase) || n.Equals("Add-PSSnapin", StringComparison.OrdinalIgnoreCase)))
            {
                // Only fixed named modules; a path would load arbitrary code.
                foreach (var arg in cmd.CommandElements.Skip(1).Where(e => e is not CommandParameterAst))
                    if (arg is not StringConstantExpressionAst { Value: var name } || name.IndexOfAny(['\\', '/', ':']) >= 0 || name.Contains(".ps", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                        problems.Add(Tr($"Line {arg.Extent.StartLineNumber}: {n} only allowed with a fixed module name"));
            }
        }

        // $h.x++ writes like an assignment.
        foreach (var u in ast.FindAll(a => a is UnaryExpressionAst { Child: MemberExpressionAst or IndexExpressionAst } x
                     && x.TokenKind is TokenKind.PlusPlus or TokenKind.MinusMinus or TokenKind.PostfixPlusPlus or TokenKind.PostfixMinusMinus, true))
            problems.Add(Tr($"Line {u.Extent.StartLineNumber}: increment on '{u.Extent.Text}' is not allowed"));

        // Assignment to properties can write to live objects (WMI, COM, .NET). Allowed only for own hashtables: variables that
        // are only ever assigned hashtable literals in the script. Grouped without scope prefix ($script:h is the same h).
        // Variables bound other than by assignment (foreach, param, $_) can be live objects and never count as own hashtables.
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
            problems.Add(Tr($"Line {a.Extent.StartLineNumber}: assignment to '{a.Left.Extent.Text}' is not allowed (only to variables "
                            + $"and own hashtables)"));
        }

        foreach (var s in ast.FindAll(a => a is StringConstantExpressionAst or ExpandableStringExpressionAst, true))
        {
            var text = s is StringConstantExpressionAst c ? c.Value : ((ExpandableStringExpressionAst)s).Value;
            if (CimClassPolicy.BlockedClassIn(text) is { } blocked)
                problems.Add(Tr($"Line {s.Extent.StartLineNumber}: {blocked} is blocked (MSI/CIM base class, triggers repairs)"));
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

    // Long names (abbreviation from 3 characters) and aliases of the parameters.
    private static readonly string[] NetworkParameters = ["ComputerName", "cn", "CimSession", "Server", "Session", "PSSession", "Credential", "Uri", "Url"];
    private static readonly string[] BindingParameters =
        ["PipelineVariable", "pv", "OutVariable", "ov", "ErrorVariable", "ev", "WarningVariable", "wv", "InformationVariable", "iv"];

    private static bool MatchesParameter(string name, string[] candidates) =>
        candidates.Any(c => c.Equals(name, StringComparison.OrdinalIgnoreCase)
                            || name.Length >= 3 && c.Length > 3 && c.StartsWith(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Variable name without scope ($script:h, $global:h and $h are the same h).</summary>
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

    // Allowed verb, but writing or with own network traffic (past the target range check).
    private static readonly HashSet<string> DeniedCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "Format-Volume", "Test-ComputerSecureChannel", "Test-NetConnection", "Test-Connection", "Test-WSMan",
        "Resolve-DnsName", "Get-Credential",
        // Get commands that write, test or download.
        "Get-WindowsUpdateLog", "Get-GPOReport", "Get-ClusterLog", "Get-PackageProvider", "Get-Help",
    };

    private static bool IsHashtableLiteral(StatementAst statement)
    {
        // The parser delivers the right-hand side, depending on its form, as a pipeline or directly as an expression.
        var expr = statement switch
        {
            PipelineAst p => p.GetPureExpression(),
            CommandExpressionAst c => c.Expression,
            _ => null,
        };
        // Only [ordered]/[pscustomobject] before it: [System.IO.FileInfo]@{…} would be a live object.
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

    // Read methods: Get*/Find*/To*, text and math functions, .ForEach/.Where (only with a script block, see above).
    // Deliberately not included: Format (Win32_Volume.Format), Add, Clear, Open, Send, Connect, Reboot.
    [GeneratedRegex(@"^(Get\w*|Find\w*|To\w*|Parse|TryParse|Equals|CompareTo|Contains|StartsWith|EndsWith|Substring|Split|Trim|TrimStart|TrimEnd|Replace|IndexOf|LastIndexOf|PadLeft|PadRight|Round|Floor|Ceiling|Max|Min|Abs|Join|Compare|IsMatch|Match|Matches|Escape|ForEach|Where)$", RegexOptions.IgnoreCase)]
    private static partial Regex AllowedMethod();
}
