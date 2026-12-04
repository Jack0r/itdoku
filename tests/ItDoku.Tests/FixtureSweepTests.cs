using System.Collections;
using System.Reflection;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;

namespace ItDoku.Tests;

/// <summary>
/// Gültige Testdaten dürfen nie ein Ersatzkapitel („konnte nicht erzeugt werden“) ergeben: Sonst verdeckte der Kapitelschutz
/// einen Programmfehler. Gesammelt werden alle statischen Helfer der Tests, die Rohdaten liefern (CollectorOutput, Listen
/// davon, RunData, DocumentModel) und sich ohne besondere Argumente aufrufen lassen. Helfer, die absichtlich kaputte Daten
/// bauen (<see cref="RawDataRobustnessTests"/>), sind ausgenommen. Nicht erfasst: Rohdaten, die erst ein Collector gegen
/// einen Test-Server erzeugt (asynchrone Helfer mit Fakes).
/// </summary>
public sealed class FixtureSweepTests
{
    private const string FallbackNote = "konnte nicht erzeugt werden";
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

    /// <summary>(Name des Helfers, Ergebnis) für alle aufrufbaren Helfer.</summary>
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
                // Der Helfer selbst passt nicht zu den erfundenen Argumenten: kein Befund über das Dokument.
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
                    doc = DocumentBuilder.Build("ZZZ QA Kunde", outputs, At);
                }
                foreach (var id in Fallbacks(doc)) problems.Add($"{name}: Ersatzkapitel {id}");
            }
            catch (Exception ex)
            {
                problems.Add($"{name}: {ex.GetType().Name}: {ex.Message}");
            }
        }
        TestContext.Current.TestOutputHelper?.WriteLine($"{helpers.Count} Helfer, {all.Count} Rohdaten; übersprungen: {string.Join("; ", skipped)}");
        // Ohne Helfer bewiese der Test nichts.
        Assert.True(helpers.Count >= 40, $"nur {helpers.Count} Helfer gefunden");
        Assert.True(all.Select(o => o.Collector).Distinct().Count() >= 8, "zu wenige Collector-Arten: " + string.Join(", ", all.Select(o => o.Collector).Distinct()));
        Assert.True(problems.Count == 0, string.Join("\n", problems));
    }

    [Fact]
    public void All_test_data_together_yields_no_fallback_chapter()
    {
        // Alle Rohdaten in einem Dokument: Netzwerkkarte, Geräteliste und Vergleich sehen dann viele Quellen zugleich.
        var outputs = Helpers([]).Where(h => h.Result is not DocumentModel).SelectMany(h => OutputsOf(h.Result)).ToList();
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", outputs, At, outputs.Select(o => new Target { Address = o.Target }).DistinctBy(t => t.Address).ToList());
        var broken = Fallbacks(doc).ToList();
        Assert.True(broken.Count == 0, "Ersatzkapitel: " + string.Join(", ", broken));
        // Gegenprobe zum Erkennen: Ein Kapitel mit kaputten Daten wird als Ersatzkapitel erkannt.
        var ad = new CollectorOutput
        {
            Collector = "activedirectory", Target = "192.0.2.11",
            Data = new JsonObject { ["dc"] = new JsonObject { ["dnsHostName"] = "zzzqa-dc" }, ["domain"] = new JsonArray(1) },
        };
        Assert.Contains(DocumentBuilder.Chapters.ActiveDirectory, Fallbacks(DocumentBuilder.Build("ZZZ QA Kunde", [ad], At)));
    }

    [Fact]
    public void All_test_data_together_yields_a_valid_workbook_with_every_table_value()
    {
        var outputs = Helpers([]).Where(h => h.Result is not DocumentModel).SelectMany(h => OutputsOf(h.Result)).ToList();
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", outputs, At, outputs.Select(o => new Target { Address = o.Target }).DistinctBy(t => t.Address).ToList());
        var stream = new MemoryStream();
        ExcelRenderer.Render(ExcelLayout.Build(doc), doc.Style.Colors, stream);
        stream.Position = 0;
        using var xlsx = DocumentFormat.OpenXml.Packaging.SpreadsheetDocument.Open(stream, false);
        var errors = new DocumentFormat.OpenXml.Validation.OpenXmlValidator().Validate(xlsx, TestContext.Current.CancellationToken)
            .Select(e => $"{e.Path?.XPath}: {e.Description}").Take(6).ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        // Jeder Wert jeder Tabelle steht irgendwo in der Datei (Text wie im Dokument oder als Zahl bzw. Datum umgerechnet).
        var texts = xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<DocumentFormat.OpenXml.Spreadsheet.Cell>())
            .Select(c => c.DataType?.Value == DocumentFormat.OpenXml.Spreadsheet.CellValues.InlineString ? c.InnerText : null)
            .OfType<string>().ToHashSet(StringComparer.Ordinal);
        var tables = AllTables(doc.Sections).ToList();
        Assert.True(tables.Count >= 40, $"nur {tables.Count} Tabellen");
        var missing = tables.SelectMany(t => t.Rows.SelectMany(r => r))
            .Where(v => v.Length > 0 && !texts.Contains(ExcelRenderer.Escape(ExcelLayout.Cell(v))) && ExcelLayout.KindOf(v) == ExcelColumnKind.Text)
            .Distinct().Take(10).ToList();
        Assert.True(missing.Count == 0, "fehlt in Excel: " + string.Join(" | ", missing));
    }

    private static IEnumerable<TableBlock> AllTables(IEnumerable<Section> sections) =>
        sections.SelectMany(s => s.Blocks.OfType<TableBlock>().Concat(AllTables(s.Subsections)));
}
