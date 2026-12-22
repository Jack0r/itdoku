using System.Collections;
using System.Reflection;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Valid test data must never produce a substitute chapter ("could not be generated"): otherwise the chapter protection would
/// hide a program bug. All static test helpers that return raw data (CollectorOutput, lists of them, RunData, DocumentModel)
/// and can be called without special arguments are collected. Helpers that deliberately build broken data (<see
/// cref="RawDataRobustnessTests"/>) are excluded. Not covered: raw data that only a collector generates against a test server
/// (asynchronous helpers with fakes).
/// </summary>
public sealed class FixtureSweepTests
{
    private const string FallbackNote = "This chapter could not be generated";
    private static readonly DateTimeOffset At = new(2026, 11, 2, 10, 0, 0, TimeSpan.FromHours(1));

    private static bool TryArgument(ParameterInfo p, out object? value)
    {
        value = null;
        if (p.HasDefaultValue) { value = p.DefaultValue; return true; }
        if (p.GetCustomAttribute<ParamArrayAttribute>() is not null) { value = Array.CreateInstance(p.ParameterType.GetElementType()!, 0); return true; }
        var t = Nullable.GetUnderlyingType(p.ParameterType) ?? p.ParameterType;
        value = t switch
        {
            _ when t == typeof(string) => p.Name switch
            {
                "target" or "address" => "192.0.2.10",
                "collector" or "source" => null,
                _ => "zzzqa-" + p.Name,
            },
            _ when t == typeof(int) => 1,
            _ when t == typeof(long) => 1L,
            _ when t == typeof(decimal) => 10m,
            _ when t == typeof(bool) => true,
            _ when t == typeof(DateTimeOffset) => At.AddDays(-400),
            _ => null,
        };
        return value is not null;
    }

    private static readonly Type[] OutputTypes = [typeof(CollectorOutput), typeof(RunData), typeof(DocumentModel)];

    private static bool Returns(Type t) =>
        OutputTypes.Contains(t) || t.IsArray && t.GetElementType() == typeof(CollectorOutput)
        || t.IsGenericType && t.GetGenericArguments() is [var a] && a == typeof(CollectorOutput) && typeof(IEnumerable).IsAssignableFrom(t);

    /// <summary>(Name of the helper, result) for all callable helpers.</summary>
    private static List<(string Name, object Result)> Helpers(List<string> skipped)
    {
        var result = new List<(string, object)>();
        var methods = typeof(FixtureSweepTests).Assembly.GetTypes()
            .Where(t => t != typeof(RawDataRobustnessTests) && t != typeof(FixtureSweepTests))
            .SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
            .Where(m => !m.IsGenericMethodDefinition && Returns(m.ReturnType));
        foreach (var m in methods)
        {
            var name = $"{m.DeclaringType!.Name}.{m.Name}({string.Join(", ", m.GetParameters().Select(p => p.ParameterType.Name))})";
            var args = new List<object?>();
            if (!m.GetParameters().All(p => TryArgument(p, out var v) && Add(args, v)))
            {
                skipped.Add(name);
                continue;
            }
            try
            {
                if (m.Invoke(null, args.ToArray()) is { } r) result.Add((name, r));
            }
            catch (TargetInvocationException)
            {
                // The helper itself does not fit the made-up arguments: not a finding about the document.
                skipped.Add(name);
            }
        }
        return result;

        static bool Add(List<object?> args, object? v)
        {
            args.Add(v);
            return true;
        }
    }

    private static IEnumerable<CollectorOutput> OutputsOf(object result) => result switch
    {
        CollectorOutput o => [o],
        RunData d => d.Outputs,
        IEnumerable<CollectorOutput> list => list,
        _ => [],
    };

    private static IEnumerable<string> Texts(Section s) =>
        s.Blocks.OfType<ParagraphBlock>().Select(p => p.Text).Concat(s.Subsections.SelectMany(Texts));

    private static IEnumerable<string> Fallbacks(DocumentModel doc) =>
        doc.Sections.Where(s => Texts(s).Any(t => t.Contains(FallbackNote, StringComparison.Ordinal))).Select(s => s.Id ?? s.Title);

    [Fact]
    public void No_test_data_yields_a_fallback_chapter()
    {
        var skipped = new List<string>();
        var helpers = Helpers(skipped);
        var problems = new List<string>();
        var all = new List<CollectorOutput>();
        foreach (var (name, result) in helpers)
        {
            try
            {
                var doc = result as DocumentModel;
                if (doc is null)
                {
                    var outputs = OutputsOf(result).ToList();
                    all.AddRange(outputs);
                    doc = DocumentBuilder.Build("ZZZ QA Customer", outputs, At);
                }
                foreach (var id in Fallbacks(doc)) problems.Add($"{name}: fallback chapter {id}");
            }
            catch (Exception ex)
            {
                problems.Add($"{name}: {ex.GetType().Name}: {ex.Message}");
            }
        }
        TestContext.Current.TestOutputHelper?.WriteLine($"{helpers.Count} helpers, {all.Count} raw data sets; skipped: {string.Join("; ", skipped)}");
        // Without helpers the test would prove nothing.
        Assert.True(helpers.Count >= 40, $"only {helpers.Count} helpers found");
        Assert.True(all.Select(o => o.Collector).Distinct().Count() >= 8, "too few collector kinds: " + string.Join(", ", all.Select(o => o.Collector).Distinct()));
        Assert.True(problems.Count == 0, string.Join("\n", problems));
    }

    [Fact]
    public void All_test_data_together_yields_no_fallback_chapter()
    {
        // All raw data in one document: network map, device list and comparison then see many sources at once.
        var outputs = Helpers([]).Where(h => h.Result is not DocumentModel).SelectMany(h => OutputsOf(h.Result)).ToList();
        var doc = DocumentBuilder.Build("ZZZ QA Customer", outputs, At, outputs.Select(o => new Target { Address = o.Target }).DistinctBy(t => t.Address).ToList());
        var broken = Fallbacks(doc).ToList();
        Assert.True(broken.Count == 0, "fallback chapters: " + string.Join(", ", broken));
        // Counter-check for the detection: a chapter with broken data is recognized as a substitute chapter.
        var ad = new CollectorOutput
        {
            Collector = "activedirectory", Target = "192.0.2.11",
            Data = new JsonObject { ["dc"] = new JsonObject { ["dnsHostName"] = "zzzqa-dc" }, ["domain"] = new JsonArray(1) },
        };
        Assert.Contains(DocumentBuilder.Chapters.ActiveDirectory, Fallbacks(DocumentBuilder.Build("ZZZ QA Customer", [ad], At)));
    }

    [Fact]
    public void All_test_data_together_yields_a_valid_workbook_with_every_table_value()
    {
        var outputs = Helpers([]).Where(h => h.Result is not DocumentModel).SelectMany(h => OutputsOf(h.Result)).ToList();
        var doc = DocumentBuilder.Build("ZZZ QA Customer", outputs, At, outputs.Select(o => new Target { Address = o.Target }).DistinctBy(t => t.Address).ToList());
        var stream = new MemoryStream();
        ExcelRenderer.Render(ExcelLayout.Build(doc), doc.Style.Colors, stream);
        stream.Position = 0;
        using var xlsx = DocumentFormat.OpenXml.Packaging.SpreadsheetDocument.Open(stream, false);
        var errors = new DocumentFormat.OpenXml.Validation.OpenXmlValidator().Validate(xlsx, TestContext.Current.CancellationToken)
            .Select(e => $"{e.Path?.XPath}: {e.Description}").Take(6).ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        // Every value of every table is somewhere in the file (text as in the document, or converted to a number or date).
        var texts = xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<DocumentFormat.OpenXml.Spreadsheet.Cell>())
            .Select(c => c.DataType?.Value == DocumentFormat.OpenXml.Spreadsheet.CellValues.InlineString ? c.InnerText : null)
            .OfType<string>().ToHashSet(StringComparer.Ordinal);
        var tables = AllTables(doc.Sections).ToList();
        Assert.True(tables.Count >= 40, $"only {tables.Count} tables");
        var missing = tables.SelectMany(t => t.Rows.SelectMany(r => r))
            .Where(v => v.Length > 0 && !texts.Contains(ExcelRenderer.Escape(ExcelLayout.Cell(v))) && ExcelLayout.KindOf(v) == ExcelColumnKind.Text)
            .Distinct().Take(10).ToList();
        Assert.True(missing.Count == 0, "missing in Excel: " + string.Join(" | ", missing));
    }

    private static IEnumerable<TableBlock> AllTables(IEnumerable<Section> sections) =>
        sections.SelectMany(s => s.Blocks.OfType<TableBlock>().Concat(AllTables(s.Subsections)));
}
