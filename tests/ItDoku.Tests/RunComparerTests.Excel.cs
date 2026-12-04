using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Validation;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Report.Compare;
using X = DocumentFormat.OpenXml.Spreadsheet;

namespace ItDoku.Tests;

/// <summary>
/// Änderungsbericht als Excel (X2): gültige Datei mit Grundlage, Änderungen und Konfigurationszeilen; Redaktion wie im Word-Bericht;
/// nur auf Wunsch oder wenn schon vorhanden; vor Word geschrieben; eine gesperrte Datei ist nur ein Hinweis.
/// </summary>
public sealed partial class RunComparerTests
{
    private const string Formula = "=cmd|' /C calc'!A0";

    private static ExcelSheet SheetNamed(ExcelWorkbook book, string name) => Assert.Single(book.Sheets, s => s.Name == name);

    private static int Col(ExcelSheet sheet, string header)
    {
        var i = sheet.Header.ToList().IndexOf(header);
        Assert.True(i >= 0, $"Spalte {header} fehlt auf {sheet.Name}");
        return i;
    }

    private static List<string> Column(ExcelSheet sheet, string header)
    {
        var i = Col(sheet, header);
        return sheet.Rows.Select(r => i < r.Count ? r[i] : "").ToList();
    }

    private string RenderBook(ExcelWorkbook book)
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, Guid.NewGuid().ToString("N") + ".xlsx");
        ExcelRenderer.Render(book, DocumentStyle.Default.Colors, path);
        return path;
    }

    private static List<string> ValidateXlsx(string path)
    {
        using var xlsx = SpreadsheetDocument.Open(path, false);
        return new OpenXmlValidator().Validate(xlsx, Ct).Select(e => $"{e.Path?.XPath}: {e.Description}").ToList();
    }

    private static List<X.Cell> SheetCells(SpreadsheetDocument xlsx, string sheet)
    {
        var wb = xlsx.WorkbookPart!;
        var id = wb.Workbook!.Sheets!.Elements<X.Sheet>().Single(s => s.Name == sheet).Id!.Value!;
        return ((WorksheetPart)wb.GetPartById(id)).Worksheet!.Descendants<X.Cell>().ToList();
    }

    private static List<string> SheetNames(string path)
    {
        using var xlsx = SpreadsheetDocument.Open(path, false);
        return xlsx.WorkbookPart!.Workbook!.Sheets!.Elements<X.Sheet>().Select(s => s.Name!.Value!).ToList();
    }

    /// <summary>Alle Teile des Pakets als Text, für Suchen nach Dingen, die nirgends stehen dürfen.</summary>
    private static string XlsxText(string path)
    {
        using var zip = ZipFile.OpenRead(path);
        var sb = new StringBuilder();
        foreach (var e in zip.Entries)
        {
            using var reader = new StreamReader(e.Open(), Encoding.UTF8);
            sb.Append(e.FullName).Append('\n').Append(reader.ReadToEnd()).Append('\n');
        }
        return sb.ToString();
    }

    private static byte[] FileHash(string path) => SHA256.HashData(File.ReadAllBytes(path));

    private static CustomerRedaction HideApp01() => new()
    {
        Customer = "ZZZQA Kunde",
        HiddenDevices = [new HiddenDevice { Label = "ZZZQA-APP01", Serials = ["ZZZQA-SN-0002"] }],
    };

    // ---------- ComparisonExcel ----------

    [Fact]
    public void ComparisonExcel_is_valid_and_lists_changes_and_config_lines()
    {
        var c = RunComparer.Compare(OldRun(), ChangedRun(), Ct);
        var book = ComparisonExcel.Build(c);
        Assert.Equal(["Grundlage", "Änderungen", "Konfigurationen"], book.Sheets.Select(s => s.Name));

        var changes = SheetNamed(book, "Änderungen");
        Assert.Equal(["Bereich", "Gruppe", "Thema", "Eintrag", "Art", "Angabe", "Vorher", "Nachher", "Hinweis"], changes.Header);
        // Eine Zeile je Änderung, in derselben Reihenfolge wie im Vergleich.
        Assert.Equal(c.Changes.Select(x => x.Item), Column(changes, "Eintrag"));
        Assert.Contains(changes.Rows, r => r[Col(changes, "Eintrag")] == "dmz-web" && r[Col(changes, "Angabe")] == "Aktion"
                                           && r[Col(changes, "Vorher")] == "allow" && r[Col(changes, "Nachher")] == "deny");
        Assert.Contains(changes.Rows, r => r[Col(changes, "Eintrag")] == "zzzqa-admin2 in Domain Admins" && r[Col(changes, "Bereich")] == "Active Directory");
        Assert.Contains(changes.Rows, r => r[Col(changes, "Eintrag")] == "ZZZQA-APP01" && r[Col(changes, "Art")] == "nicht mehr gefunden");
        // Andere Bereiche heißen weiter „entfernt“ (Gegenprobe).
        Assert.Contains(changes.Rows, r => r[Col(changes, "Eintrag")] == "alt-vpn" && r[Col(changes, "Art")] == "entfernt");
        Assert.Contains(changes.Rows, r => r[Col(changes, "Hinweis")] == "wiedererkannt über Seriennummer");

        var configs = SheetNamed(book, "Konfigurationen");
        Assert.Equal(["Gerät", "Stand", "Zeile", "Inhalt", "Hinweis"], configs.Header);
        Assert.Equal(2, configs.Rows.Count);
        Assert.Equal(["früher", "neu"], Column(configs, "Stand"));
        Assert.Equal([" switchport access vlan 10", " switchport access vlan 20"], Column(configs, "Inhalt"));
        Assert.Equal(["5", "5"], Column(configs, "Zeile"));
        // Kurzer Unterschied: kein Hinweis auf Kürzen oder fehlende Reihenfolge.
        Assert.All(Column(configs, "Hinweis"), h => Assert.Equal("", h));

        var basis = SheetNamed(book, "Grundlage");
        Assert.Equal(["Angabe", "Wert"], basis.Header);
        Assert.Contains(basis.Rows, r => r[0] == "Änderungen" && r[1] == c.ChangeCount.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Assert.Contains(basis.Rows, r => r[0] == "Früherer Lauf" && r[1].Contains("2026-03-02_090000", StringComparison.Ordinal));
        Assert.Contains(basis.Rows, r => r[0] == "Neuer Lauf" && r[1].Contains("2026-03-09_090000", StringComparison.Ordinal));
        Assert.Contains(basis.Rows, r => r[0] == "Suchbereiche früher" && r[1] == "192.0.2.0/24");
        Assert.Contains(basis.Rows, r => r[0] == "Suchbereiche neu" && r[1] == "192.0.2.0/24");
        Assert.Contains(basis.Rows, r => r[0] == "Hinweis" && r[1].Length > 0);
        // Ohne Redaktion keine Zeile dazu.
        Assert.DoesNotContain(basis.Rows, r => r[0] == "Laut Redaktion ausgeblendet");

        var path = RenderBook(book);
        var errors = ValidateXlsx(path);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        using var xlsx = SpreadsheetDocument.Open(path, false);
        // Zeilennummer als Zahl, der Inhalt als Text (Gegenprobe).
        var cells = SheetCells(xlsx, "Konfigurationen");
        var line = Assert.Single(cells, x => x.CellReference == "C2");
        Assert.Equal(X.CellValues.Number, line.DataType!.Value);
        Assert.Equal("5", line.CellValue!.Text);
        var content = Assert.Single(cells, x => x.CellReference == "D2");
        Assert.Equal(X.CellValues.InlineString, content.DataType!.Value);
        Assert.Equal(" switchport access vlan 10", content.InnerText);
        // Eigener Satz im Inhaltsblatt statt des Satzes der Dokumentation.
        var contents = string.Join("\n", SheetCells(xlsx, ExcelLayout.ContentsSheet).Select(x => x.InnerText));
        Assert.Contains("Änderungen zwischen den Läufen vom ", contents, StringComparison.Ordinal);
        Assert.DoesNotContain("Alle Tabellen der Dokumentation", contents, StringComparison.Ordinal);
        Assert.DoesNotContain(xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<X.Cell>()), x => x.CellFormula is not null);
    }

    [Fact]
    public void ComparisonExcel_leaves_out_an_omitted_area_and_names_it_in_the_basis()
    {
        // Gegenprobe ohne Weglassen: Firewall-Zeilen und Konfigurationen sind da.
        var plain = ComparisonExcel.Build(RunComparer.Compare(OldRun(), ChangedRun(), Ct));
        Assert.Contains("Firewall-Regeln", Column(SheetNamed(plain, "Änderungen"), "Bereich"));
        Assert.Contains(plain.Sheets, s => s.Name == "Konfigurationen");
        Assert.Contains(Column(SheetNamed(plain, "Änderungen"), "Eintrag"), x => x == "neu-rdp");

        var c = RunComparer.Compare(OldRun(), ChangedRun(), Ct);
        c.Omit(CompareArea.Config);
        c.Omit(CompareArea.Firewall);
        var book = ComparisonExcel.Build(c);

        Assert.Equal(["Grundlage", "Änderungen"], book.Sheets.Select(s => s.Name));
        var changes = SheetNamed(book, "Änderungen");
        Assert.DoesNotContain("Firewall-Regeln", Column(changes, "Bereich"));
        Assert.DoesNotContain("Gerätekonfigurationen", Column(changes, "Bereich"));
        foreach (var rule in new[] { "neu-rdp", "alt-vpn", "dmz-web" })
            Assert.DoesNotContain(changes.Rows, r => r.Any(v => v.Contains(rule, StringComparison.Ordinal)));
        Assert.DoesNotContain(book.Sheets.SelectMany(s => s.Rows), r => r.Any(v => v.Contains("switchport", StringComparison.Ordinal)));
        // Die übrigen Bereiche bleiben.
        Assert.Contains("Active Directory", Column(changes, "Bereich"));
        Assert.Contains("Geräte und Versionen", Column(changes, "Bereich"));

        var basis = SheetNamed(book, "Grundlage");
        var omitted = Assert.Single(basis.Rows, r => r[0] == "Laut Redaktion ausgeblendet");
        Assert.Equal("Firewall-Regeln, Gerätekonfigurationen", omitted[1]);
        Assert.Contains(basis.Rows, r => r[0] == "Änderungen" && r[1] == c.ChangeCount.ToString(System.Globalization.CultureInfo.InvariantCulture));

        var errors = ValidateXlsx(RenderBook(book));
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
    }

    [Fact]
    public void ComparisonExcel_without_changes_has_only_the_basis_sheet()
    {
        var same = RunComparer.Compare(OldRun(), OldRun() with { Side = OldRun().Side with { Started = NewStart } }, Ct);
        Assert.Equal(0, same.ChangeCount);
        var book = ComparisonExcel.Build(same);
        Assert.Equal(["Grundlage"], book.Sheets.Select(s => s.Name));
        Assert.Contains(SheetNamed(book, "Grundlage").Rows, r => r[0] == "Änderungen" && r[1] == "0");

        var path = RenderBook(book);
        var errors = ValidateXlsx(path);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        Assert.Equal([ExcelLayout.ContentsSheet, "Grundlage"], SheetNames(path));

        // Gegenprobe: mit Änderungen beide weiteren Blätter auch in der Datei.
        Assert.Equal([ExcelLayout.ContentsSheet, "Grundlage", "Änderungen", "Konfigurationen"],
            SheetNames(RenderBook(ComparisonExcel.Build(RunComparer.Compare(OldRun(), ChangedRun(), Ct)))));
    }

    // ---------- CompareWriter ----------

    [Fact]
    public void Writer_writes_excel_only_on_request_or_when_it_exists_and_keeps_it_redacted()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());

        // Ohne Wunsch keine Datei.
        var files = CompareWriter.Write(oldDir, newDir, Ct);
        Assert.Null(files.Excel);
        Assert.Empty(Directory.GetFiles(newDir, "Aenderungen_*.xlsx"));

        // Mit Wunsch neben Word und HTML, gleicher Name.
        files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        var excel = Assert.Single(Directory.GetFiles(newDir, "Aenderungen_*.xlsx"));
        Assert.Equal(excel, files.Excel);
        Assert.Equal(Path.ChangeExtension(files.Word, ".xlsx"), files.Excel);
        Assert.Null(files.MainNote);
        var errors = ValidateXlsx(excel);
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors));
        Assert.Contains("ZZZQA-APP01", XlsxText(excel), StringComparison.Ordinal);

        // Zweiter Vergleich ohne Wunsch: Die vorhandene wird neu geschrieben, mit der inzwischen gespeicherten Redaktion.
        ReportWriter.WriteAll(newDir, "ZZZQA Kunde", NewStart, redaction: new RedactionInput(HideApp01()));
        File.SetLastWriteTimeUtc(excel, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        files = CompareWriter.Write(oldDir, newDir, Ct);
        Assert.Equal(excel, files.Excel);
        Assert.True(File.GetLastWriteTimeUtc(excel).Year > 2020);
        var text = XlsxText(excel);
        Assert.DoesNotContain("APP01", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ZZZQA-SN-0002", text, StringComparison.Ordinal);
        // Positivkontrolle: andere Geräte und Bereiche bleiben.
        Assert.Contains("zzzqa-neu", text, StringComparison.Ordinal);
        Assert.Contains("zzzqa-admin2 in Domain Admins", text, StringComparison.Ordinal);
        Assert.Single(Directory.GetFiles(newDir, "Aenderungen_*.xlsx"));
    }

    [Fact]
    public void Writer_leaves_a_hidden_device_out_of_the_excel_file()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        // DC01 gibt es in beiden Läufen, APP01 nur im älteren.
        var redaction = new CustomerRedaction
        {
            Customer = "ZZZQA Kunde",
            HiddenDevices =
            [
                new HiddenDevice { Label = "ZZZQA-DC01", Serials = ["ZZZQA-SN-0001"] },
                new HiddenDevice { Label = "ZZZQA-APP01", Serials = ["ZZZQA-SN-0002"] },
            ],
        };
        ReportWriter.WriteAll(newDir, "ZZZQA Kunde", NewStart, redaction: new RedactionInput(redaction));
        var files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);

        var text = XlsxText(files.Excel!);
        Assert.DoesNotContain("APP01", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("ZZZQA-SN-0002", text, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZQA-SN-0001", text, StringComparison.Ordinal);
        // DC01 kann über Active Directory weiter genannt sein, aber nicht unter den Geräten.
        var changes = SheetNamed(ComparisonExcel.Build(files.Comparison), "Änderungen");
        Assert.DoesNotContain(changes.Rows, r => r[Col(changes, "Bereich")] == "Geräte und Versionen"
                                                 && r.Any(v => v.Contains("DC01", StringComparison.OrdinalIgnoreCase)));
        using (var xlsx = SpreadsheetDocument.Open(files.Excel!, false))
        {
            var rows = SheetCells(xlsx, "Änderungen").GroupBy(x => new string(x.CellReference!.Value!.SkipWhile(char.IsLetter).ToArray()))
                .Select(g => g.Select(x => x.InnerText).ToList()).ToList();
            Assert.DoesNotContain(rows, r => r.Contains("Geräte und Versionen") && r.Any(v => v.Contains("DC01", StringComparison.OrdinalIgnoreCase)));
            // Positivkontrolle in der Datei: das neue Gerät steht unter den Geräten, AD und Firewall bleiben.
            Assert.Contains(rows, r => r.Contains("Geräte und Versionen") && r.Contains("zzzqa-neu"));
            Assert.Contains(rows, r => r.Contains("Active Directory"));
            Assert.Contains(rows, r => r.Contains("Firewall-Regeln"));
        }
    }

    [Fact]
    public void A_locked_excel_file_is_only_a_note_and_word_is_still_written()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var first = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        var excel = first.Excel!;
        var before = FileHash(excel);
        // Inhalt ändert sich (APP01 ausgeblendet): ein Neuschreiben wäre also am Hash sichtbar.
        ReportWriter.WriteAll(newDir, "ZZZQA Kunde", NewStart, redaction: new RedactionInput(HideApp01()));
        File.SetLastWriteTimeUtc(first.Word, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        File.SetLastWriteTimeUtc(first.Html, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));

        CompareFiles files;
        using (new FileStream(excel, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        }
        Assert.Contains("Excel-Datei des Änderungsberichts ist nicht neu geschrieben", files.MainNote, StringComparison.Ordinal);
        Assert.Equal(excel, files.Excel);
        Assert.Equal(before, FileHash(excel));
        Assert.Contains("ZZZQA-APP01", XlsxText(excel), StringComparison.Ordinal);
        // Word und HTML trotzdem neu, ohne das ausgeblendete Gerät.
        Assert.True(File.GetLastWriteTimeUtc(files.Word).Year > 2020);
        Assert.True(File.GetLastWriteTimeUtc(files.Html).Year > 2020);
        Assert.DoesNotContain("APP01", WordText(files.Word), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("APP01", Html(files.Html), StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.GetFiles(newDir, "*.tmp"));

        // Gegenprobe: frei, dann neu geschrieben, ohne Hinweis und ohne das Gerät.
        files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Null(files.MainNote);
        Assert.Equal(excel, files.Excel);
        Assert.DoesNotContain("APP01", XlsxText(excel), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void An_unwritable_new_excel_file_is_a_note_without_a_path()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var word = CompareWriter.Write(oldDir, newDir, Ct).Word;
        // Ein Ordner mit dem Namen der Excel-Datei: Sie existiert nicht und lässt sich nicht anlegen.
        var excel = Path.ChangeExtension(word, ".xlsx");
        Directory.CreateDirectory(excel);
        File.SetLastWriteTimeUtc(word, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));

        var files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Null(files.Excel);
        Assert.Contains("Excel-Datei des Änderungsberichts ließ sich nicht schreiben", files.MainNote, StringComparison.Ordinal);
        Assert.True(File.GetLastWriteTimeUtc(files.Word).Year > 2020);
        Assert.Contains("zzzqa-admin2 in Domain Admins", Html(files.Html));

        // Gegenprobe: ohne den Ordner entsteht die Datei.
        Directory.Delete(excel);
        files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Equal(excel, files.Excel);
        Assert.True(File.Exists(excel));
        Assert.Null(files.MainNote);
    }

    [Fact]
    public void Excel_is_written_before_word_so_an_open_report_keeps_no_hidden_device_in_it()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var newDir = WriteRun("2026-03-09_090000", NewStart, ChangedRun());
        var first = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Contains("ZZZQA-APP01", XlsxText(first.Excel!), StringComparison.Ordinal);
        ReportWriter.WriteAll(newDir, "ZZZQA Kunde", NewStart, redaction: new RedactionInput(HideApp01()));

        // Word hält den Änderungsbericht offen: Das Schreiben scheitert, die Excel-Datei ist aber schon ohne das Gerät.
        using (new FileStream(first.Word, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.ThrowsAny<IOException>(() => CompareWriter.Write(oldDir, newDir, Ct));
        }
        var text = XlsxText(first.Excel!);
        Assert.DoesNotContain("APP01", text, StringComparison.OrdinalIgnoreCase);
        // Positivkontrolle: lesbar, mit dem anderen Gerät.
        Assert.Contains("zzzqa-neu", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Formula_like_text_from_a_device_stays_text_in_the_excel_file()
    {
        var oldDir = WriteRun("2026-03-02_090000", OldStart, OldRun());
        var changed = Run("2026-03-09_090000", NewStart,
            [
                Win("192.0.2.10", "ZZZQA-DC01", "20348.2340", "ZZZQA-SN-0001"),
                Firewall(Rule(2, "dmz-web", "deny"), Rule(1, "lan-out"), Rule(5, "deny-all", "deny", hits: 999), Rule(4, "neu-rdp"), Rule(6, Formula)),
                Ad(Domain(["Administrator", "zzzqa-admin2"], gpoVersion: 2)),
                Switch(Config.Replace("vlan 10", "vlan 20")),
            ],
            [T("192.0.2.1", "zzzqa-fw"), T("192.0.2.2", "zzzqa-sw1"), T("192.0.2.10", "zzzqa-dc01.zzzqa.example.invalid"), T("192.0.2.60", "zzzqa-neu")]);
        var newDir = WriteRun("2026-03-09_090000", NewStart, changed);
        var files = CompareWriter.Write(oldDir, newDir, Ct, excel: true);
        Assert.Contains(files.Comparison.Changes, x => x.Item == Formula);

        using var xlsx = SpreadsheetDocument.Open(files.Excel!, false);
        Assert.Empty(new OpenXmlValidator().Validate(xlsx, Ct));
        var cells = xlsx.WorkbookPart!.WorksheetParts.SelectMany(p => p.Worksheet!.Descendants<X.Cell>()).ToList();
        Assert.DoesNotContain(cells, x => x.CellFormula is not null);
        var formats = xlsx.WorkbookPart.WorkbookStylesPart!.Stylesheet!.CellFormats!.Elements<X.CellFormat>().ToList();
        bool Quoted(X.Cell x) => formats[(int)(x.StyleIndex?.Value ?? 0)].QuotePrefix?.Value == true;
        var cell = Assert.Single(cells, x => x.InnerText == Formula);
        Assert.Equal(X.CellValues.InlineString, cell.DataType!.Value);
        Assert.True(Quoted(cell));
        // Gegenprobe: gewöhnlicher Text ohne Präfix.
        Assert.False(Quoted(Assert.Single(cells, x => x.InnerText == "neu-rdp")));
    }

    [Fact]
    public void Comma_values_in_before_and_after_stay_text()
    {
        // Werte wie „2,10“ sind Versionen, keine Dezimalzahlen: Als Zahl zeigte Excel 2,1.
        var old = Run("a", OldStart, [Win("192.0.2.10", "ZZZQA-DC01", "2,10", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var @new = Run("b", NewStart, [Win("192.0.2.10", "ZZZQA-DC01", "2,11", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var c = RunComparer.Compare(old, @new, Ct);
        Assert.Contains(c.Changes, x => x is { Before: "2,10", After: "2,11" });
        var path = RenderBook(ComparisonExcel.Build(c));
        using var xlsx = SpreadsheetDocument.Open(path, false);
        var cells = SheetCells(xlsx, "Änderungen");
        var changes = SheetNamed(ComparisonExcel.Build(c), "Änderungen");
        var before = ExcelRendererColumn(Col(changes, "Vorher"));
        var after = ExcelRendererColumn(Col(changes, "Nachher"));
        var data = cells.Where(x => x.CellReference!.Value!.StartsWith(before, StringComparison.Ordinal) || x.CellReference!.Value!.StartsWith(after, StringComparison.Ordinal))
            .Where(x => x.CellReference!.Value! is not ("G1" or "H1")).ToList();
        Assert.NotEmpty(data);
        Assert.All(data, x => Assert.True(x.DataType?.Value == X.CellValues.InlineString,
            $"{x.CellReference}: als Zahl geschrieben ({x.CellValue?.Text})"));
    }

    [Fact]
    public void A_single_build_change_stays_text_while_the_config_line_is_a_number()
    {
        // Nur Zahlen in Vorher/Nachher (Build 17763 → 20348): bleibt Text, sonst wäre die Spaltenart vom Zufall der Daten abhängig.
        var old = Run("a", OldStart, [Win("192.0.2.10", "ZZZQA-DC01", "17763", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var @new = Run("b", NewStart, [Win("192.0.2.10", "ZZZQA-DC01", "20348", "ZZZQA-SN-0001")], [T("192.0.2.10")]);
        var c = RunComparer.Compare(old, @new, Ct);
        Assert.Single(c.Changes, x => x is { Field: "Build", Before: "17763", After: "20348" });
        var book = ComparisonExcel.Build(c);
        var changes = SheetNamed(book, "Änderungen");
        Assert.All(changes.Kinds, k => Assert.Equal(ExcelColumnKind.Text, k));
        using (var xlsx = SpreadsheetDocument.Open(RenderBook(book), false))
        {
            var cells = SheetCells(xlsx, "Änderungen");
            var before = Assert.Single(cells, x => x.InnerText == "17763" || x.CellValue?.Text == "17763");
            Assert.Equal(X.CellValues.InlineString, before.DataType!.Value);
            Assert.Equal(X.CellValues.InlineString, Assert.Single(cells, x => x.InnerText == "20348" || x.CellValue?.Text == "20348").DataType!.Value);
        }

        // Gegenprobe: „Zeile“ der Konfigurationen ist Zahl, die übrigen Spalten dort Text.
        var configs = SheetNamed(ComparisonExcel.Build(RunComparer.Compare(OldRun(), ChangedRun(), Ct)), "Konfigurationen");
        for (var i = 0; i < configs.Header.Count; i++)
            Assert.Equal(configs.Header[i] == "Zeile" ? ExcelColumnKind.Number : ExcelColumnKind.Text, configs.Kinds[i]);
        Assert.All(book.Sheets.Concat([configs]).Where(s => s.Name != "Konfigurationen").SelectMany(s => s.Kinds), k => Assert.Equal(ExcelColumnKind.Text, k));
    }

    private static string ExcelRendererColumn(int index) => ExcelRenderer.Column(index);
}
