using ItDoku.Core.Model;
using ItDoku.Report.Compare;

namespace ItDoku.Report;

/// <summary>Redaktion des Kunden für einen Dokumentaufbau; das Logo ist schon gelesen und geprüft.</summary>
public sealed record RedactionInput(CustomerRedaction Redaction, byte[]? Logo = null);

/// <summary>Ein Kapitel zur Auswahl in der Redaktion.</summary>
public sealed record ChapterChoice(string Id, string Title);

/// <summary>
/// Ein Gerät zur Auswahl in der Redaktion; <see cref="Facts"/> wird beim Ausblenden gespeichert (bei einem schon ausgeblendeten
/// Gerät vereinigt mit dem gespeicherten Eintrag, damit eine Seriennummer nicht verloren geht, wenn dieser Lauf sie nicht hat).
/// <see cref="EnvironmentOnly"/>: Das Gerät hat nur Abfragen für die ganze Umgebung (vCenter, Proxmox, AD …); sie bleiben beim
/// Ausblenden im Dokument, es verschwindet kaum etwas.
/// <see cref="Deselected"/>: im Assistenten abgewählt, nur aus der Suche bekannt (steht im Dokument nur in der Liste „Gefunden,
/// aber nicht abgefragt“).
/// </summary>
public sealed record DeviceChoice(string Label, string Addresses, HiddenDevice Facts, bool Hidden, bool EnvironmentOnly = false, bool Deselected = false);

/// <summary>
/// Arbeitet die Redaktion ein (reine Funktionen). Ausgeblendet wird das Gerät selbst: Seine eigenen Abfragen und sein Eintrag in
/// der Geräteliste fallen vor dem Aufbau weg, samt eigenem Kapitel, Zeilen in Übersichten und Knoten auf der Karte. Abfragen
/// für die ganze Umgebung (<see cref="EnvironmentCollectors"/>) bleiben, auch wenn sie über dieses Gerät liefen; Listen anderer
/// Systeme (vCenter-Hosts, Domänencontroller, LLDP-Nachbarn) können es deshalb weiter nennen. Kapitel und Texte danach am Modell.
/// </summary>
public static class DocumentRedaction
{
    internal const string AssessmentTitle = "Bewertung";

    /// <summary>
    /// Abfragen, die für die Umgebung stehen statt für das abgefragte Gerät (Domäne, vCenter, Sicherung, WLAN-Controller,
    /// Proxmox-Cluster): Ein ausgeblendeter DC oder vCenter-Server soll nicht das ganze Kapitel mitnehmen.
    /// </summary>
    internal static readonly IReadOnlySet<string> EnvironmentCollectors =
        new HashSet<string>(["activedirectory", "vcenter", "rvtools", "veeam", "wlan", "proxmox"], StringComparer.OrdinalIgnoreCase);

    /// <summary>Eine Abfrage für die ganze Umgebung: bleibt, auch wenn ihr Gerät ausgeblendet ist.</summary>
    private static bool ForEnvironment(CollectorOutput o) => EnvironmentCollectors.Contains(o.Collector);

    /// <summary>
    /// Nimmt die Abfragen und Geräte heraus, die zu ausgeblendeten Geräten gehören. Wiedererkannt wird wie im Laufvergleich
    /// (Seriennummer, MAC, Name, Adresse), damit eine neue Adresse die Ausblendung nicht aufhebt.
    /// </summary>
    internal static (IReadOnlyList<CollectorOutput> Outputs, IReadOnlyList<Target> Targets, int HiddenQueries) HideDevices(
        CustomerRedaction redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        if (redaction.HiddenDevices.Count == 0) return (outputs, targets, 0);
        var origins = HiddenOrigins(redaction, Selectable(targets, outputs));
        if (origins.Count == 0) return (outputs, targets, 0);
        var keptOutputs = outputs.Where(o => !origins.Contains(o.Target) || ForEnvironment(o)).ToList();
        var keptTargets = targets.Where(t => !origins.Contains(t.Address)).ToList();
        return (keptOutputs, keptTargets, outputs.Count - keptOutputs.Count);
    }

    /// <summary>
    /// Befundvorschläge eines Laufs mit den Schwellen des Kunden; ausgeblendete Geräte liefern keine eigenen (Umgebungs-Abfragen
    /// können sie nennen). Eine Stelle für Dokument
    /// und Oberfläche.
    /// </summary>
    public static IReadOnlyList<FindingSuggestion> SuggestFindings(CustomerRedaction redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var (kept, keptTargets, _) = HideDevices(redaction, targets, outputs);
        return DocumentBuilder.SuggestFindings(kept, redaction.Thresholds, keptTargets);
    }

    /// <summary>Kapitel, Einleitung, Ansprechpartner, Befunde und Logo am fertigen Modell; ein Logo, das kein PNG oder JPEG ist, bleibt weg.</summary>
    /// <param name="suggestions">Vorschläge dieses Laufs (aus den schon gefilterten Rohdaten); übernommen werden nur angenommene.</param>
    internal static void Apply(DocumentModel doc, RedactionInput input, IReadOnlyList<FindingSuggestion> suggestions)
    {
        var r = input.Redaction;
        doc.Sections.RemoveAll(s => s.Id is { } id && r.Chapter(id)?.Hidden == true);
        foreach (var s in doc.Sections)
        {
            if (s.Id is not { } id || r.Chapter(id) is not { } chapter) continue;
            s.Blocks.InsertRange(0, Paragraphs(chapter.Introduction));
            if (Paragraphs(chapter.Assessment) is { Count: > 0 } assessment) s.Sub(AssessmentTitle).Blocks.AddRange(assessment);
        }

        var front = new List<Section>();
        if (Paragraphs(r.Introduction) is { Count: > 0 } introduction)
        {
            var s = new Section("Einleitung") { Id = DocumentBuilder.Chapters.Introduction };
            s.Blocks.AddRange(introduction);
            front.Add(s);
        }
        if (ContactsSection(r.Contacts) is { } contacts) front.Add(contacts);
        if (FindingsSection(r, suggestions) is { } findings) front.Add(findings);
        doc.Sections.InsertRange(0, front);
        doc.Logo = input.Logo is { } logo && CustomerRedactions.LogoName(logo) is not null ? logo : null;
    }

    /// <summary>Kapitel eines Laufs (ohne Redaktion gebaut) für die Auswahl; Einleitung und Ansprechpartner pflegt die Redaktion selbst.</summary>
    public static IReadOnlyList<ChapterChoice> ChapterChoices(DocumentModel unredacted) =>
        unredacted.Sections.Where(s => s.Id is not null).Select(s => new ChapterChoice(s.Id!, s.Title)).ToList();

    /// <summary>Geräte eines Laufs mit eigener Abfrage oder aus der Geräteliste, nach Name; ausgeblendete markiert.</summary>
    public static IReadOnlyList<DeviceChoice> DeviceChoices(CustomerRedaction? redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var devices = Selectable(targets, outputs);
        var hidden = redaction is null ? [] : Matches(redaction, devices).ToDictionary(m => m.Device, m => m.Entry);
        bool EnvironmentOnly(Device d)
        {
            var own = outputs.Where(o => d.Origins.Contains(o.Target, StringComparer.OrdinalIgnoreCase)).ToList();
            return own.Count > 0 && own.All(ForEnvironment);
        }
        var excluded = targets.Where(t => t.Excluded).Select(t => t.Address.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // Abgewählt nur, wenn jede Herkunft ein abgewähltes Ziel ist: Teilt es die MAC mit einem abgefragten Gerät, ist es dasselbe Gerät.
        bool Deselected(Device d) => d.Origins.Count > 0 && d.Origins.All(o => excluded.Contains(o.Trim()));
        // Abgewählte ans Ende: Bei vielen abgewählten Arbeitsplätzen bleiben die abgefragten Geräte oben beisammen.
        return devices
            .Select(d => hidden.TryGetValue(d, out var entry)
                ? new DeviceChoice(d.DisplayName, d.AddressText, Union(entry, Facts(d)), true, EnvironmentOnly(d), Deselected(d))
                : new DeviceChoice(d.DisplayName, d.AddressText, Facts(d), false, EnvironmentOnly(d), Deselected(d)))
            .OrderBy(c => c.Deselected).ThenBy(c => c.Label, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>Gespeicherte Einträge, die in diesem Lauf kein Gerät gefunden haben (zur Anzeige: „nicht in diesem Lauf“).</summary>
    public static IReadOnlyList<HiddenDevice> Unmatched(CustomerRedaction redaction, IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs)
    {
        var matched = Matches(redaction, Selectable(targets, outputs)).Select(m => m.Entry).ToHashSet();
        return redaction.HiddenDevices.Where(e => !matched.Contains(e)).ToList();
    }

    /// <summary>Nur Geräte mit eigenem Ziel (Abfrage oder Geräteliste): Ein Host, den nur eine vCenter-Liste nennt, hat kein eigenes Kapitel.</summary>
    private static List<Device> Selectable(IReadOnlyList<Target> targets, IReadOnlyList<CollectorOutput> outputs) =>
        DeviceFacts.Build(targets, outputs).Where(d => d.Origins.Count > 0).ToList();

    private static HashSet<string> HiddenOrigins(CustomerRedaction redaction, List<Device> devices) =>
        Matches(redaction, devices).SelectMany(m => m.Device.Origins).ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>Wie im Laufvergleich, nur bei der Adresse strenger: Haben beide Seiten Namen und passt keiner, ist es ein anderes Gerät.</summary>
    private static List<(HiddenDevice Entry, Device Device)> Matches(CustomerRedaction redaction, List<Device> devices)
    {
        var entries = redaction.HiddenDevices.ToDictionary(e => ToDevice(e), e => e);
        return RunComparer.Match(entries.Keys.ToList(), devices)
            .Where(p => p.By != RunComparer.ByAddress || !NameConflict(p.Old, p.New))
            .Select(p => (entries[p.Old], p.New)).ToList();
    }

    private static bool NameConflict(Device a, Device b) =>
        a.Names.Count > 0 && b.Names.Count > 0 && !a.Names.Any(x => b.Names.Any(y => DocumentBuilder.SameHostName(x, y)));

    /// <summary>Nur über die Adresse wiederzuerkennen: Unter derselben Adresse kann später ein anderes Gerät stehen.</summary>
    public static bool AddressOnly(HiddenDevice e) => e.Serials.Count + e.Macs.Count + e.Names.Count == 0;

    private static HiddenDevice Union(HiddenDevice saved, HiddenDevice current) => new()
    {
        Label = current.Label.Length > 0 ? current.Label : saved.Label,
        Serials = Merge(saved.Serials, current.Serials), Macs = Merge(saved.Macs, current.Macs),
        // Adressen nicht sammeln: Unter einer alten Adresse kann inzwischen ein anderes Gerät stehen.
        Names = Merge(saved.Names, current.Names), Addresses = current.Addresses.Count > 0 ? current.Addresses : saved.Addresses,
    };

    private static List<string> Merge(List<string> a, List<string> b) => a.Concat(b).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    private static Device ToDevice(HiddenDevice e)
    {
        var d = new Device();
        d.Serials.UnionWith(e.Serials);
        d.Macs.UnionWith(e.Macs);
        d.Names.UnionWith(e.Names);
        d.Addresses.UnionWith(e.Addresses);
        return d;
    }

    private static HiddenDevice Facts(Device d) => new()
    {
        Label = d.DisplayName, Serials = [.. d.Serials], Macs = [.. d.Macs], Names = [.. d.Names], Addresses = [.. d.Addresses],
    };

    /// <summary>Übernommene Vorschläge (mit eigener Priorität und Empfehlung) und eigene Befunde, nach Priorität.</summary>
    private static Section? FindingsSection(CustomerRedaction r, IReadOnlyList<FindingSuggestion> suggestions)
    {
        // Ein ausgeblendetes Kapitel nimmt seine Befunde mit: Sie würden sonst Namen daraus wieder ins Dokument bringen.
        var rows = suggestions
            .Where(s => r.Chapter(s.Chapter)?.Hidden != true)
            .Select(s => (Suggestion: s, Choice: r.Finding(s.Key)))
            .Where(x => x.Choice?.Decision == FindingDecision.Accepted)
            .Select(x => (Priority: x.Choice!.Priority ?? x.Suggestion.Priority, x.Suggestion.Text,
                Recommendation: string.IsNullOrWhiteSpace(x.Choice.Recommendation) ? x.Suggestion.Recommendation : DocumentBuilder.Flatten(x.Choice.Recommendation)))
            // Tabellenzellen kennen keine Zeilenumbrüche: mehrzeilige Eingaben zu einer Zeile.
            .Concat(r.ManualFindings.Select(m => (m.Priority,
                Text: string.IsNullOrWhiteSpace(m.Subject) ? DocumentBuilder.Flatten(m.Text) : $"{DocumentBuilder.Flatten(m.Subject)}: {DocumentBuilder.Flatten(m.Text)}",
                Recommendation: DocumentBuilder.Flatten(m.Recommendation))))
            .OrderBy(x => x.Priority).ToList();
        if (rows.Count == 0) return null;
        var s = new Section("Befunde und Empfehlungen") { Id = DocumentBuilder.Chapters.Findings };
        s.Table(["Priorität", "Befund", "Empfehlung"],
            rows.Select(x => (IReadOnlyList<string>)[DocumentBuilder.PriorityText(x.Priority), x.Text, x.Recommendation]),
            "Stand dieses Laufs. Die Werte (Alter, freier Platz, Ablauf) gelten zum Zeitpunkt der Abfrage.");
        return s;
    }

    private static Section? ContactsSection(IReadOnlyList<RedactionContact> contacts)
    {
        if (contacts.Count == 0) return null;
        var s = new Section("Ansprechpartner") { Id = DocumentBuilder.Chapters.Contacts };
        s.Table(["", "Name", "Funktion", "Telefon", "E-Mail"],
            contacts.OrderBy(c => c.Side).Select(c => (IReadOnlyList<string>)
            [
                c.Side == ContactSide.Customer ? "Kunde" : "Dienstleister", c.Name.Trim(), c.Role?.Trim() ?? "", c.Phone?.Trim() ?? "",
                c.Email?.Trim() ?? "",
            ]));
        return s;
    }

    /// <summary>Jede Zeile ein Absatz: Word und HTML kennen im Absatz keinen Zeilenumbruch aus dem Text.</summary>
    private static List<Block> Paragraphs(string? text) =>
        (text ?? "").Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).Select(l => (Block)new ParagraphBlock(l)).ToList();
}
