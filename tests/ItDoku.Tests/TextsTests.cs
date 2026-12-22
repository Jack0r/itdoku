using System.Text.Json;
using System.Text.RegularExpressions;
using ItDoku.Core;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace ItDoku.Tests;

/// <summary>
/// The English text in the code is the key of the translation. These tests read the source code, so that a new text without
/// a German entry, an entry that nothing uses any more and a text with other placeholders are found here and not by a reader.
/// </summary>
public partial class TextsTests
{
    private static readonly Lazy<IReadOnlyDictionary<string, string>> Used = new(CollectKeys);
    private static readonly Lazy<IReadOnlyList<string>> Frozen = new(() => FindFrozen(SourceTrees()));

    [Fact]
    public void Every_text_has_a_german_entry()
    {
        // Positive control: the scan really reads all three sources.
        Assert.Contains("Yes", Used.Value.Keys, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(Used.Value, x => x.Value.EndsWith(".xaml", StringComparison.Ordinal));
        Assert.Contains(Used.Value, x => x.Value.EndsWith(".json", StringComparison.Ordinal));
        var german = Texts.Entries(Language.German);
        // Profile labels may be the same in both languages (product names, "Model name"); texts in the code are written with Tr on purpose.
        var missing = Used.Value.Where(x => !x.Value.EndsWith(".json", StringComparison.Ordinal) && !german.ContainsKey(x.Key))
            .Select(x => $"{x.Value}: {x.Key}").ToList();
        Assert.True(missing.Count == 0, string.Join("\n", missing));
    }

    [Fact]
    public void Every_german_entry_is_used()
    {
        var orphans = Texts.Entries(Language.German).Keys.Where(k => !Used.Value.ContainsKey(k)).ToList();
        Assert.True(orphans.Count == 0, string.Join("\n", orphans));
    }

    [Fact]
    public void Translations_have_the_same_placeholders()
    {
        var wrong = Texts.Entries(Language.German).Where(x => !SamePlaceholders(x.Key, x.Value)).Select(x => $"{x.Key} | {x.Value}").ToList();
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));
    }

    [Theory]
    [InlineData("{0} of {1}", "{1}: {0}", true)]
    [InlineData("{0} of {1}", "{0}", false)]
    [InlineData("{0}", "{0} {1}", false)]
    [InlineData("a {{0}}", "b", true)]
    public void Placeholder_check_notices_differences(string english, string german, bool same) =>
        Assert.Equal(same, SamePlaceholders(english, german));

    [Fact]
    public void Both_languages_name_the_same_files_and_options()
    {
        var german = Texts.Entries(Language.German);
        Assert.Contains(german.Keys, k => Names().IsMatch(k));
        var wrong = german.Where(x => !SameNames(x.Key, x.Value)).Select(x => $"{x.Key} | {x.Value}").ToList();
        Assert.True(wrong.Count == 0, string.Join("\n", wrong));

        var help = Path.Combine(Root(), "src", "ItDoku.Cli", "Help");
        string english = File.ReadAllText(Path.Combine(help, "en.txt")), translated = File.ReadAllText(Path.Combine(help, "de.txt"));
        Assert.Contains("--customer", english, StringComparison.Ordinal);
        Assert.Equal(NamesOf(english).Distinct(), NamesOf(translated).Distinct());
    }

    [Theory]
    [InlineData("see run.json", "siehe run.json", true)]
    [InlineData("company.json is missing", "firma.json fehlt", false)]
    [InlineData("use --customer", "mit --kunde", false)]
    public void Name_check_notices_differences(string english, string german, bool same) => Assert.Equal(same, SameNames(english, german));

    private static bool SameNames(string a, string b) => NamesOf(a).SequenceEqual(NamesOf(b));

    private static IEnumerable<string> NamesOf(string text) => Names().Matches(text).Select(m => m.Value).Order(StringComparer.Ordinal);

    [GeneratedRegex(@"[\w-]+\.(?:json|jsonl|png|jpg|log|docx|xlsx|html|drawio|svg|ps1|sh)\b|(?<![\w-])--[a-z][\w-]*")]
    private static partial Regex Names();

    [Fact]
    public void No_text_is_looked_up_once_for_the_whole_process() => Assert.True(Frozen.Value.Count == 0, string.Join("\n", Frozen.Value));

    [Fact]
    public void No_static_field_is_filled_from_texts()
    {
        var found = FindFrozenSets(SourceTrees());
        Assert.True(found.Count == 0, string.Join("\n", found));
    }

    [Fact]
    public void Frozen_text_check_notices_a_static_field()
    {
        var tree = CSharpSyntaxTree.ParseText("""
            class C
            {
                static readonly string A = Tr("a");
                static string B => Tr("b");
                static string D { get; } = Tr("d");
                static readonly PerLanguage<string> E = new(() => Tr("e"));
                static string[] F => FByLanguage.Value;
                static readonly HashSet<string> G = [F[0]];
                static HashSet<string> H => [F[0]];
            }
            """, path: "C.cs", cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(["C.cs:3", "C.cs:5"], FindFrozen([tree]));
        Assert.Equal(["C.cs:8"], FindFrozenSets([tree]));
    }

    [Fact]
    public void Text_with_values_uses_the_format_of_the_language()
    {
        using (Texts.Use(Language.English)) Assert.Equal("1,234.5 of 7", Tr($"{1234.5:N1} of {7}"));
        using (Texts.Use(Language.German)) Assert.Equal("1.234,5 of 7", Tr($"{1234.5:N1} of {7}"));
    }

    [Fact]
    public void Constants_in_a_text_do_not_change_the_key()
    {
        const string Vendor = "Sophos";
        using var _ = Texts.Use(Language.German);
        Assert.Equal("Sophos: nur HTTPS", Texts.Tr($"{Vendor}: HTTPS only"));
    }

    [Fact]
    public void Braces_in_text_and_values_stay()
    {
        using var _ = Texts.Use(Language.English);
        Assert.Equal("{x} {0} {y}", Tr($"{{x}} {"{0}"} {"{y}"}"));
    }

    [Fact]
    public async Task Language_of_a_flow_does_not_leak_into_another()
    {
        var outer = Texts.Current;
        var other = outer == Language.English ? Language.German : Language.English;
        await Task.Run(() =>
        {
            using var _ = Texts.Use(other);
            Assert.Equal(other, Texts.Current);
        }, TestContext.Current.CancellationToken);
        Assert.Equal(outer, Texts.Current);
    }

    private static string Tr(string text) => Texts.Tr(text);
    [System.Runtime.CompilerServices.OverloadResolutionPriority(1)]
    private static string Tr(TextHandler text) => Texts.Tr(text);

    [GeneratedRegex(@"\{(\d+)\}")]
    private static partial Regex Placeholder();

    private static bool SamePlaceholders(string a, string b)
    {
        static IEnumerable<string> Of(string s) => Placeholder().Matches(s.Replace("{{", "").Replace("}}", "")).Select(m => m.Value).Distinct().Order();
        return Of(a).SequenceEqual(Of(b));
    }

    private static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        return dir!.FullName;
    }

    private static IEnumerable<string> SourceFiles(string pattern) =>
        Directory.EnumerateFiles(Path.Combine(Root(), "src"), pattern, SearchOption.AllDirectories)
            .Where(f => !f.Contains(@"\obj\", StringComparison.Ordinal) && !f.Contains(@"\bin\", StringComparison.Ordinal));

    private static List<SyntaxTree> SourceTrees() =>
        SourceFiles("*.cs").AsParallel().Select(f => CSharpSyntaxTree.ParseText(File.ReadAllText(f), path: f)).ToList();

    private static bool IsTr(InvocationExpressionSyntax i) => i.Expression switch
    {
        IdentifierNameSyntax n => n.Identifier.Text == "Tr",
        MemberAccessExpressionSyntax { Expression: IdentifierNameSyntax { Identifier.Text: "Texts" } } m => m.Name.Identifier.Text == "Tr",
        _ => false,
    };

    /// <summary>All texts looked up in code, views and device profiles, with the file they come from.</summary>
    private static Dictionary<string, string> CollectKeys()
    {
        var keys = new Dictionary<string, string>(StringComparer.Ordinal);
        var trees = SourceTrees();
        var usings = CSharpSyntaxTree.ParseText("""
            global using System; global using System.Collections.Generic; global using System.IO; global using System.Linq;
            global using System.Threading; global using System.Threading.Tasks; global using ItDoku.Core; global using static ItDoku.Core.Texts;
            """);
        // References only matter for constants inside texts; the runtime's own assemblies are enough.
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
            .Where(p => !Path.GetFileName(p).StartsWith("ItDoku.", StringComparison.Ordinal)).Select(p => MetadataReference.CreateFromFile(p));
        var compilation = CSharpCompilation.Create("texts", [.. trees, usings], references);
        foreach (var tree in trees)
        {
            var model = compilation.GetSemanticModel(tree);
            foreach (var call in tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>().Where(IsTr))
                Collect(call.ArgumentList.Arguments[0].Expression);

            void Collect(ExpressionSyntax e)
            {
                if (Template(e) is { } template) keys.TryAdd(template, tree.FilePath);
                else if (model.GetConstantValue(e) is { HasValue: true, Value: string text }) keys.TryAdd(text, tree.FilePath);
                else if (e is ConditionalExpressionSyntax c) { Collect(c.WhenTrue); Collect(c.WhenFalse); }
                else if (e is ParenthesizedExpressionSyntax p) Collect(p.Expression);
            }
        }
        foreach (var file in SourceFiles("*.xaml"))
            foreach (Match m in XamlText().Matches(File.ReadAllText(file)))
                keys.TryAdd(System.Net.WebUtility.HtmlDecode(m.Groups[1].Value).Replace(@"\'", "'").Replace(@"\\", @"\"), file);
        foreach (var file in SourceFiles("*.json").Where(f => f.Contains(@"\Profiles\", StringComparison.Ordinal)))
        {
            using var json = JsonDocument.Parse(File.ReadAllText(file), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            CollectProfile(json.RootElement, file, keys);
        }
        return keys;
    }

    [GeneratedRegex(@"\{local:Tr '((?:[^'\\]|\\.)*)'\}")]
    private static partial Regex XamlText();

    private static void CollectProfile(JsonElement e, string file, Dictionary<string, string> keys)
    {
        if (e.ValueKind == JsonValueKind.Array) foreach (var x in e.EnumerateArray()) CollectProfile(x, file, keys);
        if (e.ValueKind != JsonValueKind.Object) return;
        foreach (var p in e.EnumerateObject())
        {
            if (p.Name is "label" or "title" or "unit") keys.TryAdd(p.Value.GetString()!, file);
            else if (p.Name == "states") foreach (var s in p.Value.EnumerateObject()) keys.TryAdd(s.Value.GetString()!, file);
            else CollectProfile(p.Value, file, keys);
        }
    }

    /// <summary>What <see cref="TextHandler"/> builds at run time; null for a text that is only known at run time.</summary>
    private static string? Template(ExpressionSyntax e)
    {
        var text = new System.Text.StringBuilder();
        var n = 0;
        return Append(e) ? text.ToString() : null;

        bool Append(ExpressionSyntax x)
        {
            switch (x)
            {
                case BinaryExpressionSyntax b when b.IsKind(SyntaxKind.AddExpression): return Append(b.Left) && Append(b.Right);
                case InterpolatedStringExpressionSyntax s:
                    foreach (var part in s.Contents)
                        if (part is InterpolatedStringTextSyntax t) text.Append(t.TextToken.ValueText.Replace("{", "{{").Replace("}", "}}"));
                        else text.Append('{').Append(n++).Append('}');
                    return true;
                default: return false;
            }
        }
    }

    private static List<string> FindFrozen(IEnumerable<SyntaxTree> trees) =>
        [.. from tree in trees
            from call in tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>().Where(IsTr)
            where IsFrozen(call)
            select $"{Path.GetFileName(tree.FilePath)}:{call.GetLocation().GetLineSpan().StartLinePosition.Line + 1}"];

    /// <summary>Static fields filled from a property that returns texts (e.g. a set of states): they too keep the first language.</summary>
    private static List<string> FindFrozenSets(IEnumerable<SyntaxTree> trees) =>
        [.. from tree in trees
            from type in tree.GetRoot().DescendantNodes().OfType<TypeDeclarationSyntax>()
            let texts = type.Members.OfType<PropertyDeclarationSyntax>()
                .Where(p => p.ExpressionBody is { } body && (body.ToString().Contains("ByLanguage.Value") || body.DescendantNodes().OfType<InvocationExpressionSyntax>().Any(IsTr)))
                .Select(p => p.Identifier.Text).ToHashSet()
            from name in type.Members.OfType<FieldDeclarationSyntax>().SelectMany(f => f.DescendantNodes().OfType<IdentifierNameSyntax>())
            where texts.Contains(name.Identifier.Text) && IsFrozen(name)
            select $"{Path.GetFileName(tree.FilePath)}:{name.GetLocation().GetLineSpan().StartLinePosition.Line + 1}"];

    private static bool IsFrozen(SyntaxNode call)
    {
        foreach (var node in call.Ancestors())
        {
            if (node is AnonymousFunctionExpressionSyntax or ArrowExpressionClauseSyntax or BaseMethodDeclarationSyntax or AccessorDeclarationSyntax) return false;
            if (node is FieldDeclarationSyntax f) return f.Modifiers.Any(SyntaxKind.StaticKeyword);
            if (node is PropertyDeclarationSyntax p) return p.Modifiers.Any(SyntaxKind.StaticKeyword);
        }
        return false;
    }
}
