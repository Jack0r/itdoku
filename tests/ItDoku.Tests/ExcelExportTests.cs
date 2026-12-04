using System.Text.Json.Nodes;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Core.Model;
using ItDoku.Report;

namespace ItDoku.Tests;

/// <summary>Excel-Export: gültige Datei, zusammengeführte Tabellen, Zahlen nur wo eindeutig, nie Formeln.</summary>
public sealed partial class ExcelExportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "itdoku-excel-" + Guid.NewGuid().ToString("N"));

    public ExcelExportTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true);
    }

    private static CollectorOutput Windows(string address, string host, string software) => new()
    {
        Collector = "windows",
        Target = address,
        HostName = host,
        Data = new JsonObject
        {
            ["os"] = new JsonObject { ["Caption"] = "Microsoft Windows Server 2022 Standard", ["BuildNumber"] = "20348", ["Version"] = "10.0.20348", ["ProductType"] = 3 },
            ["computerSystem"] = new JsonObject { ["DNSHostName"] = host, ["Domain"] = "example.test", ["DomainRole"] = 3, ["Manufacturer"] = "Contoso", ["Model"] = "QA Server", ["NumberOfLogicalProcessors"] = 8, ["TotalPhysicalMemory"] = 34359738368 },
            ["software"] = new JsonArray(new JsonObject { ["name"] = software, ["version"] = "1.0", ["publisher"] = "ZZZ QA" }),
        },
    };

    private static DocumentModel TwoServers() => DocumentBuilder.Build("ZZZ QA Kunde",
        [Windows("192.0.2.10", "SRV-QA-01", "=cmd|' /C calc'!A0"), Windows("192.0.2.11", "SRV-QA-02", "ZZZ QA Werkzeug")],
        new DateTimeOffset(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1)));

    [Fact]
    public void Workbook_is_valid_and_contains_no_formulas()
    {
        var path = Path.Combine(_dir, "test.xlsx");
        var doc = TwoServers();
        ExcelRenderer.Render(ExcelLayout.Build(doc), doc.Style.Colors, path);

        using var xlsx = SpreadsheetDocument.Open(path, false);
        var errors = new OpenXmlValidator().Validate(xlsx, TestContext.Current.CancellationToken).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        var cells = xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<Cell>()).ToList();
        Assert.DoesNotContain(cells, c => c.CellFormula is not null);
        // Gegenprobe: Der Wert steht als Text da.
        Assert.Contains(cells, c => c.InnerText.Contains("=cmd|", StringComparison.Ordinal));
        Assert.Null(xlsx.PackageProperties.Creator);
    }

    [Fact]
    public void Same_tables_of_all_devices_share_a_sheet()
    {
        var book = ExcelLayout.Build(TwoServers());
        var software = book.Sheets.Where(s => s.Rows.Any(r => r.Contains("ZZZ QA Werkzeug"))).ToList();
        var sheet = Assert.Single(software);
        Assert.Equal(ExcelLayout.SectionColumn, sheet.Header[0]);
        Assert.Equal(2, sheet.Rows.Select(r => r[0]).Distinct().Count());
    }
}
