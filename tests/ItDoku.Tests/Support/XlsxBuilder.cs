using System.Globalization;
using System.IO.Compression;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;

namespace ItDoku.Tests.Support;

/// <summary>Ein Blatt für <see cref="XlsxBuilder"/>: Überschriften und Zeilen; ohne Zellbezüge, wenn <paramref name="NoReferences"/>.</summary>
internal sealed record XlsxSheet(string Name, string[] Header, List<object?[]> Rows, bool NoReferences = false);

/// <summary>Text als Inline-Zelle (statt in der gemeinsamen Textliste), wie ihn manche Werkzeuge schreiben.</summary>
internal sealed record Inline(string Text);

/// <summary>Wert an einer bestimmten Spalte (nullbasiert) statt an seiner Position in der Zeile, für dünn besetzte Zeilen.</summary>
internal sealed record At(int Column, object Value);

/// <summary>
/// Schreibt eine kleine xlsx-Datei für Tests. Text kommt in die gemeinsame Textliste (wie bei RVTools und Excel),
/// Zahlen und Datumswerte (als Excel-Zahl) als Zahlenzellen, bool als Wahrheitswert-Zelle.
/// </summary>
internal static class XlsxBuilder
{
    /// <param name="danglingSheet">Name eines zusätzlichen Blatts, dessen Verweis ins Leere zeigt (präparierte Datei).</param>
    public static void Write(string path, DateTime? created, XlsxSheet[] sheets, string? danglingSheet = null)
    {
        using var doc = SpreadsheetDocument.Create(path, SpreadsheetDocumentType.Workbook);
        if (created is { } c) doc.PackageProperties.Created = c;
        var wb = doc.AddWorkbookPart();
        wb.Workbook = new Workbook();
        var sheetList = wb.Workbook.AppendChild(new Sheets());
        var strings = new List<string>();
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        uint id = 1;
        foreach (var sheet in sheets)
        {
            var part = wb.AddNewPart<WorksheetPart>();
            var data = new SheetData();
            var rowNumber = 1u;
            foreach (var values in new[] { sheet.Header.Cast<object?>().ToArray() }.Concat(sheet.Rows))
            {
                var row = new Row { RowIndex = rowNumber };
                for (var col = 0; col < values.Length; col++)
                {
                    if (values[col] is not { } v) continue;
                    var column = col;
                    if (v is At at)
                    {
                        column = at.Column;
                        v = at.Value;
                    }
                    var cell = new Cell();
                    if (!sheet.NoReferences) cell.CellReference = Column(column) + rowNumber.ToString(CultureInfo.InvariantCulture);
                    switch (v)
                    {
                        case bool b:
                            cell.DataType = CellValues.Boolean;
                            cell.CellValue = new CellValue(b ? "1" : "0");
                            break;
                        case DateTime d:
                            cell.CellValue = new CellValue(d.ToOADate().ToString(CultureInfo.InvariantCulture));
                            break;
                        case int or long or double or decimal:
                            cell.CellValue = new CellValue(Convert.ToString(v, CultureInfo.InvariantCulture)!);
                            break;
                        case Inline inline:
                            cell.DataType = CellValues.InlineString;
                            cell.InlineString = new InlineString(new Text(inline.Text));
                            break;
                        default:
                            var text = v.ToString()!;
                            if (!index.TryGetValue(text, out var i))
                            {
                                i = strings.Count;
                                strings.Add(text);
                                index[text] = i;
                            }
                            cell.DataType = CellValues.SharedString;
                            cell.CellValue = new CellValue(i.ToString(CultureInfo.InvariantCulture));
                            break;
                    }
                    row.Append(cell);
                }
                data.Append(row);
                rowNumber++;
            }
            part.Worksheet = new Worksheet(data);
            sheetList.Append(new Sheet { Id = wb.GetIdOfPart(part), SheetId = id++, Name = sheet.Name });
        }
        if (danglingSheet is not null)
            sheetList.Append(new Sheet { Id = "rIdZzzQa99", SheetId = id, Name = danglingSheet });
        var sst = wb.AddNewPart<SharedStringTablePart>();
        sst.SharedStringTable = new SharedStringTable(strings.Select(s => new SharedStringItem(new Text(s) { Space = SpaceProcessingModeValues.Preserve })));
    }

    /// <summary>Ersetzt den Text eines Teils im Archiv (für präparierte Dateien, die das SDK nicht schreiben würde).</summary>
    public static void Patch(string path, string entryName, Func<string, string> change)
    {
        using var zip = ZipFile.Open(path, ZipArchiveMode.Update);
        var entry = zip.GetEntry(entryName) ?? throw new InvalidOperationException(entryName + " fehlt");
        string text;
        using (var reader = new StreamReader(entry.Open())) text = reader.ReadToEnd();
        entry.Delete();
        using var writer = new StreamWriter(zip.CreateEntry(entryName).Open());
        writer.Write(change(text));
    }

    /// <summary>Fügt dem Archiv einen Teil hinzu.</summary>
    public static void Add(string path, string entryName, string content)
    {
        using var zip = ZipFile.Open(path, ZipArchiveMode.Update);
        using var writer = new StreamWriter(zip.CreateEntry(entryName).Open());
        writer.Write(content);
    }

    /// <summary>Pfad des ersten Tabellenblatts mit diesem Namen im Archiv (z. B. xl/worksheets/sheet3.xml).</summary>
    public static string SheetEntry(string path, string sheetName)
    {
        using var doc = SpreadsheetDocument.Open(path, false);
        var wb = doc.WorkbookPart!;
        var id = wb.Workbook!.Sheets!.Elements<Sheet>().Single(s => s.Name == sheetName).Id!.Value!;
        return wb.GetPartById(id).Uri.OriginalString.TrimStart('/');
    }

    private static string Column(int index)
    {
        var name = "";
        for (index++; index > 0; index = (index - 1) / 26) name = (char)('A' + (index - 1) % 26) + name;
        return name;
    }
}
