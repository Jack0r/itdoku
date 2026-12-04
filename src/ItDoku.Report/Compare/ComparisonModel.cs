namespace ItDoku.Report.Compare;

/// <summary>Bereiche des Laufvergleichs, in der Reihenfolge des Berichts.</summary>
public enum CompareArea { Devices, ActiveDirectory, Firewall, Config }

/// <summary>
/// Art einer Änderung. <see cref="NotComparable"/> steht für alles, was in einem der Läufe nicht (vollständig) gelesen wurde:
/// Das darf nie als „entfernt“ erscheinen, sonst meldete der Bericht verschwundene Geräte oder Konten, die nur nicht abgefragt wurden.
/// </summary>
public enum ChangeKind { Added, Removed, Changed, Moved, NotComparable, FirstRead }

/// <summary>
/// Eine Änderung zwischen zwei Läufen.
/// </summary>
/// <param name="Group">Gerät, Domäne oder Firewall, zu der die Änderung gehört (Überschrift im Bericht).</param>
/// <param name="Topic">Unterbereich, z. B. „Gruppenrichtlinien“; leer, wenn der Bereich keine Unterteilung hat.</param>
/// <param name="Item">Betroffener Eintrag (Regel, Konto, Gerät).</param>
/// <param name="Field">Geänderte Angabe; null bei neuen oder entfernten Einträgen.</param>
/// <param name="Note">Zusatz, z. B. woran ein Gerät wiedererkannt wurde oder warum nicht verglichen werden konnte.</param>
public sealed record Change(CompareArea Area, string Group, string Topic, ChangeKind Kind, string Item,
    string? Field = null, string? Before = null, string? After = null, string? Note = null);

/// <summary>Geänderte Zeilen einer geschwärzten Gerätekonfiguration.</summary>
/// <param name="Lines">Nur die geänderten Zeilen, höchstens <see cref="ConfigDiff.MaxLines"/>.</param>
/// <param name="Total">Zahl aller geänderten Zeilen (größer als Lines.Count, wenn gekürzt).</param>
/// <param name="Unordered">Zu viele Unterschiede für den Zeilenvergleich: nur welche Zeilen fehlen oder hinzukamen, nicht wo.</param>
public sealed record ConfigChange(string Device, IReadOnlyList<DiffLine> Lines, int Total, bool Unordered = false);

/// <summary>Eine geänderte Zeile: Removed mit Zeilennummer im alten Text, sonst im neuen.</summary>
public sealed record DiffLine(bool Removed, int Number, string Text);

/// <summary>Eckdaten eines Laufs für den Bericht.</summary>
/// <param name="Ranges">Suchbereiche aus project.json; null, wenn der Lauf keine project.json hat.</param>
public sealed record RunSide(string Folder, string Customer, DateTimeOffset Started, IReadOnlyList<string>? Ranges, IReadOnlyList<string>? Exclusions);

/// <summary>Ergebnis des Vergleichs zweier Läufe (reine Daten, ohne Formatierung).</summary>
public sealed class RunComparison
{
    public required RunSide Old { get; init; }
    public required RunSide New { get; init; }
    public List<Change> Changes { get; } = [];
    public List<ConfigChange> Configs { get; } = [];
    /// <summary>Bereiche, die in mindestens einem der Läufe gelesen wurden (für „keine Änderungen“ statt „nicht gelesen“).</summary>
    public HashSet<CompareArea> AreasRead { get; } = [];
    /// <summary>Bereiche, die der Bericht weglässt, weil ihr Kapitel in der Redaktion ausgeblendet ist (siehe <see cref="Omit"/>).</summary>
    public List<CompareArea> OmittedAreas { get; } = [];

    /// <summary>Einen Bereich ganz weglassen: Änderungen, Konfigurationen und Zähler; nur der Hinweis bleibt.</summary>
    public void Omit(CompareArea area)
    {
        if (OmittedAreas.Contains(area)) return;
        OmittedAreas.Add(area);
        Changes.RemoveAll(c => c.Area == area);
        if (area == CompareArea.Config) Configs.Clear();
        AreasRead.Remove(area);
    }

    /// <summary>Zahl der echten Änderungen (ohne „nicht vergleichbar“ und „erstmals erfasst“).</summary>
    public int ChangeCount => Changes.Count(c => c.Kind is not (ChangeKind.NotComparable or ChangeKind.FirstRead)) + Configs.Count;

    public int FirstReadCount => Changes.Count(c => c.Kind == ChangeKind.FirstRead);

    public int NotComparableCount => Changes.Count(c => c.Kind == ChangeKind.NotComparable);

    /// <summary>Kurzfassung für Oberfläche und CLI, z. B. „1 Änderung, 2 nicht vergleichbar“.</summary>
    public string SummaryText =>
        $"{ChangeCount} {(ChangeCount == 1 ? "Änderung" : "Änderungen")}, "
        + (FirstReadCount > 0 ? $"{FirstReadCount} erstmals erfasst, " : "")
        + $"{NotComparableCount} nicht vergleichbar"
        + (OmittedAreas.Count > 0 ? $", {OmittedAreas.Count} {(OmittedAreas.Count == 1 ? "Bereich" : "Bereiche")} laut Redaktion ausgeblendet" : "");
}
