using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>Baut aus einem <see cref="RunComparison"/> das Dokumentmodell des Änderungsberichts (Word und HTML wie die Dokumentation).</summary>
public static class ComparisonReport
{
    /// <summary>
    /// Kapitel des Hauptdokuments, deren Ausblenden in der Redaktion auch den Bereich im Änderungsbericht weglässt. Die Geräte
    /// bleiben: Sie blendet die Redaktion einzeln aus.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, CompareArea> ChapterAreas = new Dictionary<string, CompareArea>(StringComparer.OrdinalIgnoreCase)
    {
        [DocumentBuilder.Chapters.ActiveDirectory] = CompareArea.ActiveDirectory,
        [DocumentBuilder.Chapters.Firewall] = CompareArea.Firewall,
        [DocumentBuilder.Chapters.NetCli] = CompareArea.Config,
    };

    internal static string AreaTitle(CompareArea area) => AreaTitles[area];

    private static readonly IReadOnlyDictionary<CompareArea, string> AreaTitles = new Dictionary<CompareArea, string>
    {
        [CompareArea.Devices] = "Geräte und Versionen",
        [CompareArea.ActiveDirectory] = "Active Directory",
        [CompareArea.Firewall] = "Firewall-Regeln",
        [CompareArea.Config] = "Gerätekonfigurationen",
    };

    public static DocumentModel Build(RunComparison c)
    {
        var doc = new DocumentModel { Title = $"Änderungen {c.New.Customer}", Customer = c.New.Customer, Date = c.New.Started };
        doc.Sections.Add(Basis(c));
        doc.Sections.Add(Devices(c));
        if (!c.OmittedAreas.Contains(CompareArea.ActiveDirectory))
            doc.Sections.Add(Grouped(c, CompareArea.ActiveDirectory, AreaTitles[CompareArea.ActiveDirectory], "In keinem der beiden Läufe wurde Active Directory gelesen."));
        if (!c.OmittedAreas.Contains(CompareArea.Firewall))
            doc.Sections.Add(Grouped(c, CompareArea.Firewall, AreaTitles[CompareArea.Firewall], "In keinem der beiden Läufe wurden Firewall-Regeln gelesen."));
        if (!c.OmittedAreas.Contains(CompareArea.Config)) doc.Sections.Add(Configs(c));
        return doc;
    }

    internal static string RunText(RunSide r) => $"{DateTimeText(r.Started)} (Ordner {r.Folder})";

    private static Section Basis(RunComparison c)
    {
        var s = new Section("Vergleichsgrundlage");
        s.KeyValues(
            ("Früherer Lauf", RunText(c.Old)),
            ("Neuer Lauf", RunText(c.New)),
            ("Änderungen", c.ChangeCount.ToString(De)),
            ("Erstmals erfasst", c.FirstReadCount.ToString(De)),
            ("Nicht vergleichbar", c.NotComparableCount.ToString(De)));
        var oldRanges = c.Old.Ranges is null ? null : string.Join(", ", c.Old.Ranges);
        var newRanges = c.New.Ranges is null ? null : string.Join(", ", c.New.Ranges);
        var oldEx = string.Join(", ", c.Old.Exclusions ?? []);
        var newEx = string.Join(", ", c.New.Exclusions ?? []);
        if (oldRanges != newRanges || oldEx != newEx)
            s.Table(["Lauf", "Suchbereiche", "Ausnahmen"],
                [["früher", oldRanges ?? "keine vollständige Suche", oldEx], ["neu", newRanges ?? "keine vollständige Suche", newEx]],
                "Die Suchbereiche der Läufe unterscheiden sich");
        if (c.Old.Ranges is null || c.New.Ranges is null) s.Note(IncompleteSearchNote);
        // Nur die tatsächlich verglichenen Bereiche nennen (ausgeblendete stehen im Hinweis darunter).
        var compared = new List<string> { "die Geräte mit ihren Versionen (Betriebssystem, Build, BIOS, Firmware, Software)" };
        if (!c.OmittedAreas.Contains(CompareArea.ActiveDirectory))
            compared.Add("Active Directory (privilegierte Gruppen, Gruppenrichtlinien, Organisationseinheiten, Vertrauensstellungen, Kennwortrichtlinie, Konten)");
        if (!c.OmittedAreas.Contains(CompareArea.Firewall)) compared.Add("die Regeln der Firewalls");
        if (!c.OmittedAreas.Contains(CompareArea.Config)) compared.Add("die Konfigurationen der Switches und Router");
        s.Paragraph("Verglichen werden " + (compared.Count == 1 ? compared[0] : string.Join(", ", compared[..^1]) + " und " + compared[^1]) + ".");
        if (c.OmittedAreas.Count > 0) s.Note(OmittedNote(c));
        s.Note(GeneralNote);
        return s;
    }

    // Hinweise der Vergleichsgrundlage, auch für die Excel-Fassung (eine Stelle für den Wortlaut).
    internal const string IncompleteSearchNote =
        "Ohne vollständig beendete Gerätesuche in beiden Läufen erscheint kein Gerät als „neu“ oder „nicht mehr gefunden“, "
        + "das nur von der Suche abhängt: Solche Geräte stehen unter „erstmals erfasst“ bzw. „nicht vergleichbar“.";

    internal const string GeneralNote =
        "Was in einem der Läufe nicht gelesen wurde (keine Verbindung, fehlende Rechte, nicht abgefragt), steht unter „nicht "
        + "vergleichbar“ und nie als „entfernt“. Laufende Werte wie freier Platz, Laufzeit, letzte Anmeldung und Trefferzähler "
        + "zählen nicht als Änderung. Kennwörter und Schlüssel sind schon in den Rohdaten geschwärzt; ihre Änderung ist deshalb nicht erkennbar. "
        + "Der Bericht enthält auch Angaben aus dem früheren Lauf (entfernte Konten, alte Konfigurationszeilen): Wird der frühere Lauf "
        + "gelöscht, bleiben sie hier erhalten.";

    internal const string AddressNote = "Über die Adresse wiedererkannte Geräte sind unsicher zugeordnet (z. B. per DHCP neu vergebene Adresse).";

    internal const string ByAddress = "wiedererkannt über Adresse";

    internal static string OmittedNote(RunComparison c) =>
        "Abweichend davon laut Redaktion ausgeblendet und deshalb nicht verglichen: " + string.Join(", ", c.OmittedAreas.Order().Select(a => AreaTitles[a])) + ".";

    /// <summary>Art einer einzelnen Änderung; ein entferntes Gerät heißt „nicht mehr gefunden“ (es wurde nur nicht mehr gesehen).</summary>
    internal static string KindText(Change x) => x is { Area: CompareArea.Devices, Kind: ChangeKind.Removed } ? "nicht mehr gefunden" : KindText(x.Kind);

    internal static string KindText(ChangeKind k) => k switch
    {
        ChangeKind.Added => "neu",
        ChangeKind.Removed => "entfernt",
        ChangeKind.Changed => "geändert",
        ChangeKind.Moved => "verschoben",
        ChangeKind.FirstRead => "erstmals erfasst",
        _ => "nicht vergleichbar",
    };

    private static Section Devices(RunComparison c)
    {
        var s = new Section(AreaTitles[CompareArea.Devices]);
        var all = c.Changes.Where(x => x.Area == CompareArea.Devices).ToList();
        if (all.Count == 0)
        {
            s.Paragraph(c.AreasRead.Contains(CompareArea.Devices) ? "Keine Änderungen an Geräten und Versionen." : "In keinem der beiden Läufe wurden Geräte gefunden.");
            return s;
        }
        var added = all.Where(x => x.Kind == ChangeKind.Added).ToList();
        var removed = all.Where(x => x.Kind == ChangeKind.Removed).ToList();
        var changed = all.Where(x => x.Kind == ChangeKind.Changed).ToList();
        var other = all.Where(x => x.Kind is ChangeKind.NotComparable or ChangeKind.FirstRead).ToList();
        s.Paragraph($"{added.Count} neu, {removed.Count} nicht mehr gefunden, {changed.Count} geänderte Angaben, {other.Count(x => x.Kind == ChangeKind.NotComparable)} nicht vergleichbar.");
        s.Table(["Gerät", "Angaben"], added.Select(x => (IReadOnlyList<string>)[x.Item, x.Note ?? ""]), "Neue Geräte");
        s.Table(["Gerät", "Angaben im früheren Lauf"], removed.Select(x => (IReadOnlyList<string>)[x.Item, x.Note ?? ""]),
            "Nicht mehr gefunden (im Suchbereich des neuen Laufs gesucht)");
        s.Table(["Gerät", "Angabe", "Vorher", "Nachher", "Wiedererkannt über"],
            changed.Select(x => (IReadOnlyList<string>)[x.Item, x.Field ?? "", x.Before ?? "", x.After ?? "", (x.Note ?? "").Replace("wiedererkannt über ", "")]),
            "Geänderte Angaben");
        s.Table(["Gerät", "Stand"], other.Select(x => (IReadOnlyList<string>)[x.Item, $"{KindText(x.Kind)}: {x.Note}"]),
            "Nicht vergleichbar oder erstmals erfasst");
        if (changed.Any(x => x.Note == ByAddress)) s.Note(AddressNote);
        return s;
    }

    private static Section Grouped(RunComparison c, CompareArea area, string title, string none)
    {
        var s = new Section(title);
        var all = c.Changes.Where(x => x.Area == area).ToList();
        if (all.Count == 0)
        {
            s.Paragraph(c.AreasRead.Contains(area) ? "Keine Änderungen." : none);
            return s;
        }
        foreach (var group in all.GroupBy(x => x.Group).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var sub = s.Sub(group.Key);
            var changes = group.Where(x => x.Kind is not (ChangeKind.NotComparable or ChangeKind.FirstRead)).ToList();
            var other = group.Where(x => x.Kind is ChangeKind.NotComparable or ChangeKind.FirstRead).ToList();
            if (changes.Count == 0) sub.Paragraph("Keine Änderungen in den vergleichbaren Bereichen.");
            sub.Table(["Bereich", "Eintrag", "Änderung", "Angabe", "Vorher", "Nachher"],
                changes.Select(x => (IReadOnlyList<string>)
                [
                    x.Topic, x.Item, KindText(x.Kind), x.Field ?? "",
                    x.Kind == ChangeKind.Removed ? x.Note ?? "" : x.Before ?? "",
                    x.Kind == ChangeKind.Added ? x.Note ?? "" : x.After ?? "",
                ]));
            sub.Table(["Bereich", "Stand"], other.Select(x => (IReadOnlyList<string>)[x.Topic, $"{KindText(x.Kind)}: {x.Note}"]),
                "Nicht vergleichbar oder erstmals erfasst");
        }
        if (area == CompareArea.ActiveDirectory)
            s.Note("Die Kontolisten enthalten Namen von Personen: vor der Weitergabe prüfen. ITDoku speichert keine vollständige Benutzerliste; "
                   + "neue oder gelöschte Konten außerhalb der privilegierten Gruppen und der Listen erscheinen nur als geänderte Anzahl.");
        if (area == CompareArea.Firewall)
            s.Note("„Verschoben“: Die Regel steht gegenüber den übrigen Regeln an anderer Stelle; da Regeln von oben nach unten geprüft "
                   + "werden, kann das die Wirkung ändern. Positionen, die sich nur durch neue oder entfernte Regeln verschieben, zählen nicht. "
                   + "Regeln ohne ID und ohne Namen werden über ihre Nummer zugeordnet; eine neue Regel davor verschiebt diese Zuordnung.");
        return s;
    }

    private static Section Configs(RunComparison c)
    {
        var s = new Section(AreaTitles[CompareArea.Config]);
        var other = c.Changes.Where(x => x.Area == CompareArea.Config).ToList();
        if (c.Configs.Count == 0 && other.Count == 0)
        {
            s.Paragraph(c.AreasRead.Contains(CompareArea.Config)
                ? "Keine Änderungen an den gelesenen Konfigurationen der Switches und Router."
                : "In keinem der beiden Läufe wurde eine Konfiguration von Switches oder Routern gelesen.");
            return s;
        }
        foreach (var cfg in c.Configs.OrderBy(x => x.Device, StringComparer.OrdinalIgnoreCase))
        {
            var sub = s.Sub(cfg.Device);
            sub.Paragraph(cfg.Total == 1 ? "1 geänderte Zeile." : $"{cfg.Total.ToString(De)} geänderte Zeilen.");
            if (cfg.Unordered)
                sub.Note("Zu viele Unterschiede für einen Zeilenvergleich: Aufgeführt ist nur, welche Zeilen weggefallen und hinzugekommen sind, nicht an welcher Stelle.");
            sub.Table(["", "Zeile", "Inhalt"], cfg.Lines.Select(l => (IReadOnlyList<string>)[l.Removed ? "−" : "+", l.Number.ToString(De), l.Text]));
            if (cfg.Total > cfg.Lines.Count)
                sub.Note($"Gekürzt auf die ersten {cfg.Lines.Count.ToString(De)} Zeilen; beide Konfigurationen liegen vollständig in den Laufordnern.");
        }
        s.Table(["Gerät", "Stand"], other.Select(x => (IReadOnlyList<string>)[x.Item, $"{KindText(x.Kind)}: {x.Note}"]),
            "Nicht vergleichbar oder erstmals erfasst");
        s.Note("„−“ steht im früheren Lauf (Zeilennummer dort), „+“ im neuen. Zeitstempel und Größenangaben der Konfiguration zählen nicht.");
        return s;
    }
}
