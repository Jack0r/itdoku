using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>
/// Änderungsbericht als Excel: Grundlage, alle Änderungen als eine filterbare Liste und die geänderten Konfigurationszeilen.
/// Aus demselben <see cref="RunComparison"/> wie Word und HTML, also nach dem Weglassen ausgeblendeter Geräte und Kapitel.
/// </summary>
public static class ComparisonExcel
{
    private const string Chapter = "Änderungsbericht";

    public static ExcelWorkbook Build(RunComparison c)
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ExcelLayout.ContentsSheet, "History" };
        var sheets = new List<ExcelSheet>();

        // Feste Spaltenarten statt geraten: Vorher/Nachher und Eintrag mischen Versionen, Builds, Daten und Namen; je nach Vergleich
        // würde sonst „17763“ eine Zahl und „1,10“ als 1,1 gezeigt. Nur die Zeilennummer der Konfigurationen ist sicher eine Zahl.
        void Add(string name, string title, IReadOnlyList<string> header, IEnumerable<IReadOnlyList<string>> rows, int numberColumn = -1)
        {
            var list = rows.Select(r => (IReadOnlyList<string>)r.Select(ExcelLayout.Cell).ToList()).ToList();
            if (list.Count == 0) return;
            var kept = list.Take(ExcelLayout.MaxRows).ToList();
            var kinds = header.Select((_, i) => i == numberColumn ? ExcelColumnKind.Number : ExcelColumnKind.Text).ToList();
            sheets.Add(new ExcelSheet(ExcelLayout.UniqueName(name, used), Chapter, title, header, kept, kinds, list.Count - kept.Count));
        }

        var basis = new List<IReadOnlyList<string>>
        {
            new[] { "Früherer Lauf", ComparisonReport.RunText(c.Old) },
            new[] { "Neuer Lauf", ComparisonReport.RunText(c.New) },
            new[] { "Änderungen", c.ChangeCount.ToString(De) },
            new[] { "Erstmals erfasst", c.FirstReadCount.ToString(De) },
            new[] { "Nicht vergleichbar", c.NotComparableCount.ToString(De) },
        };
        basis.Add(["Suchbereiche früher", c.Old.Ranges is null ? "keine vollständige Suche" : string.Join(", ", c.Old.Ranges)]);
        basis.Add(["Suchbereiche neu", c.New.Ranges is null ? "keine vollständige Suche" : string.Join(", ", c.New.Ranges)]);
        basis.Add(["Ausnahmen früher", string.Join(", ", c.Old.Exclusions ?? [])]);
        basis.Add(["Ausnahmen neu", string.Join(", ", c.New.Exclusions ?? [])]);
        if (c.OmittedAreas.Count > 0)
        {
            basis.Add(["Laut Redaktion ausgeblendet", string.Join(", ", c.OmittedAreas.Order().Select(ComparisonReport.AreaTitle))]);
            basis.Add(["Hinweis", ComparisonReport.OmittedNote(c)]);
        }
        if (c.Old.Ranges is null || c.New.Ranges is null) basis.Add(["Hinweis", ComparisonReport.IncompleteSearchNote]);
        if (c.Changes.Any(x => x.Note == ComparisonReport.ByAddress)) basis.Add(["Hinweis", ComparisonReport.AddressNote]);
        basis.Add(["Hinweis", ComparisonReport.GeneralNote]);
        Add("Grundlage", "Vergleichsgrundlage", ["Angabe", "Wert"], basis);

        Add("Änderungen", "Alle Änderungen", ["Bereich", "Gruppe", "Thema", "Eintrag", "Art", "Angabe", "Vorher", "Nachher", "Hinweis"],
            c.Changes.Select(x => (IReadOnlyList<string>)
            [
                ComparisonReport.AreaTitle(x.Area), x.Group, x.Topic, x.Item, ComparisonReport.KindText(x),
                x.Field ?? "", x.Before ?? "", x.After ?? "", x.Note ?? "",
            ]));

        Add("Konfigurationen", "Geänderte Zeilen der Gerätekonfigurationen", ["Gerät", "Stand", "Zeile", "Inhalt", "Hinweis"],
            c.Configs.OrderBy(x => x.Device, StringComparer.OrdinalIgnoreCase).SelectMany(cfg => cfg.Lines.Select(l => (IReadOnlyList<string>)
            [
                cfg.Device, l.Removed ? "früher" : "neu", l.Number.ToString(De), l.Text,
                cfg.Total > cfg.Lines.Count ? $"gekürzt: {cfg.Lines.Count.ToString(De)} von {cfg.Total.ToString(De)} Zeilen"
                : cfg.Unordered ? "zu viele Unterschiede: ohne Reihenfolge" : "",
            ])), numberColumn: 2);

        return new ExcelWorkbook($"Änderungen {c.New.Customer}", c.New.Customer, c.New.Started, sheets,
            $"Änderungen zwischen den Läufen vom {DateTimeText(c.Old.Started)} und {DateTimeText(c.New.Started)}, als filterbare Liste. "
            + "Ausgeblendete Geräte und Kapitel fehlen wie im Bericht.");
    }
}
