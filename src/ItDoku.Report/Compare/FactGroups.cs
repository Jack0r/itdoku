using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>Ein vergleichbarer Eintrag (Regel, Gruppenmitglied, GPO) mit benannten Angaben.</summary>
internal sealed record FactItem(string Key, string Label, IReadOnlyDictionary<string, string> Values);

/// <summary>
/// Einträge eines Unterbereichs (Regeln einer Firewall, GPOs einer Domäne).
/// </summary>
/// <param name="Items">null: in diesem Lauf nicht gelesen (dann steht in <paramref name="Unread"/> warum).</param>
/// <param name="Schema">Datenformat des Collectors; verschiedene Formate werden nicht verglichen.</param>
/// <param name="Ordered">Reihenfolge ist bedeutsam (Firewall-Regeln werden von oben nach unten geprüft).</param>
internal sealed record FactGroup(CompareArea Area, string Key, string Title, string Topic, IReadOnlyList<FactItem>? Items,
    string? Unread = null, int Schema = 1, bool Ordered = false);

/// <summary>
/// Bildet aus den Rohdaten die vergleichbaren Einträge für Active Directory und Firewall-Regeln. Übernommen werden nur benannte,
/// dauerhafte Angaben; Laufzeitwerte (letzte Anmeldung, Trefferzähler, Position) bleiben draußen, damit der Vergleich eines
/// Laufs mit sich selbst und zweier Läufe ohne Änderung leer bleibt.
/// </summary>
internal static class FactGroups
{
    internal const string NotReadText = "nicht gelesen";


    /// <summary>Felder einer Firewall-Regel, die sich ohne Änderung der Regel ändern (Zähler) oder durch andere Regeln verschieben.</summary>
    internal static readonly HashSet<string> IgnoredRuleFields = new(StringComparer.Ordinal) { "position", "hits", "lastHit" };

    private static readonly Dictionary<string, string> RuleLabels = new(StringComparer.Ordinal)
    {
        ["id"] = "ID", ["name"] = "Name", ["enabled"] = "aktiv", ["action"] = "Aktion", ["from"] = "Von", ["to"] = "Nach",
        ["source"] = "Quelle", ["destination"] = "Ziel", ["service"] = "Dienst", ["application"] = "Anwendung", ["users"] = "Benutzer",
        ["log"] = "Protokoll", ["logMode"] = "Protokollart", ["nat"] = "NAT", ["comment"] = "Kommentar", ["schedule"] = "Zeitplan",
    };

    private static readonly Dictionary<string, string> PolicyLabels = new(StringComparer.Ordinal)
    {
        ["minLength"] = "Mindestlänge Kennwort", ["history"] = "Kennwortchronik", ["complexity"] = "Komplexität",
        ["reversibleEncryption"] = "Umkehrbare Verschlüsselung", ["lockoutThreshold"] = "Sperrschwelle",
        ["maxAgeMinutes"] = "Höchstalter Kennwort (Minuten)", ["minAgeMinutes"] = "Mindestalter Kennwort (Minuten)",
        ["lockoutDurationMinutes"] = "Sperrdauer (Minuten)", ["lockoutWindowMinutes"] = "Zurücksetzen nach (Minuten)",
    };

    public static IEnumerable<FactGroup> Firewalls(IReadOnlyList<CollectorOutput> outputs)
    {
        // Schlüssel ist die Adresse: Sie ist auch bekannt, wenn die Firewall nicht gelesen wurde (Seriennummer dann nicht).
        foreach (var o in outputs.Where(o => o.Collector == "firewall" && o.Status != CollectStatus.Covered))
        {
            var rules = Field(o.Data["firewall"], "rules") as JsonArray;
            var title = $"{DocumentBuilder.FirewallName(o)} ({o.Target})";
            // Die Regelliste steht auch dann in den Rohdaten, wenn ihr Abschnitt scheiterte (leer oder halb) oder sie gekürzt
            // wurde: Dann ist sie nicht vergleichbar, sonst erschienen die fehlenden Regeln als „entfernt“.
            var unread = rules is null || o.Status == CollectStatus.Failed ? Reason(o)
                : o.Errors.Concat(o.Warnings).FirstOrDefault(m => m.StartsWith(FirewallSections.Rules + ":", StringComparison.Ordinal) || m.StartsWith(FirewallSections.RulesList + ":", StringComparison.Ordinal))
                    is { } warning ? Shorten(warning) : null;
            yield return new FactGroup(CompareArea.Firewall, o.Target.ToLowerInvariant(), title, "Regeln",
                unread is null ? rules!.OfType<JsonObject>().Select((r, i) => RuleItem(r, i)).ToList() : null,
                unread, o.Schema, Ordered: true);
        }
    }

    private static FactItem RuleItem(JsonObject r, int index)
    {
        // FortiGate hat eine feste ID, PAN-OS und Sophos eindeutige Namen; nur ohne beides bleibt die Position.
        var key = Str(r, "id") is { } id ? "id:" + id : Str(r, "name") is { } name ? "name:" + name : "pos:" + (Str(r, "position") ?? (index + 1).ToString(CultureInfo.InvariantCulture));
        var label = Str(r, "name") ?? (Str(r, "id") is { } i ? $"Regel {i}" : $"Regel Nr. {Str(r, "position") ?? (index + 1).ToString(CultureInfo.InvariantCulture)}");
        var values = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in r)
        {
            if (IgnoredRuleFields.Contains(k) || v is null) continue;
            values[RuleLabels.GetValueOrDefault(k, k)] = Text(v);
        }
        return new FactItem(key, label, values);
    }

    /// <summary>Topics je Domäne, in der Reihenfolge des Berichts.</summary>
    internal static readonly string[] AdTopics =
        ["Domäne", "Privilegierte Gruppen", "Gruppenrichtlinien", "Organisationseinheiten", "Vertrauensstellungen", "Benutzerkonten", "Kennwort läuft nie ab", "Computerkonten"];

    public static IEnumerable<FactGroup> ActiveDirectory(IReadOnlyList<CollectorOutput> outputs)
    {
        var ad = outputs.Where(o => o.Collector == "activedirectory").ToList();
        // Jede Domäne, die ein Domänencontroller nennt; gelesen ist sie, wenn ein Domänencontroller ihre Daten geliefert hat.
        var names = ad.Select(o => Str(o.Data["dc"], "domainDns") ?? Str(o.Data["domain"], "dnsName"))
            .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (var name in names)
        {
            var key = name.ToLowerInvariant();
            var source = ad.Where(o => o.Data["domain"] is JsonObject && string.Equals(Str(o.Data["domain"], "dnsName"), name, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(o => ((JsonObject)o.Data["domain"]!).Count).FirstOrDefault();
            var domain = source?.Data["domain"];
            var schema = source?.Schema ?? ad.First().Schema;
            var unread = domain is null ? "Domänendaten " + NotReadText : null;
            var title = $"Domäne {name}";
            FactGroup G(string topic, Func<JsonNode, IReadOnlyList<FactItem>?> read)
            {
                var items = domain is null ? null : read(domain);
                return new FactGroup(CompareArea.ActiveDirectory, key, title, topic, items, items is null ? unread ?? NotReadText : null, schema);
            }

            yield return G("Domäne", d => [new FactItem("domain", "Domäne", DomainValues(d))]);
            yield return G("Privilegierte Gruppen", d => d["privilegedGroups"] is JsonArray groups
                ? groups.OfType<JsonObject>().SelectMany(g => Rows(g, "members").Select(m => new FactItem(
                    // Mitglieder ohne Namen fielen sonst zusammen; SID und DN liefert der AD-Leser derzeit für Mitglieder nicht mit.
                    $"{Str(g, "sid") ?? Str(g, "name")}\\{Str(m, "name") ?? Str(m, "sid") ?? Str(m, "dn")}", $"{Str(m, "name") ?? Str(m, "sid") ?? Str(m, "dn")} in {Str(g, "name")}",
                    Values(("Art", Str(m, "type")), ("aktiviert", YesNo(Bool(m, "enabled"))))))).ToList()
                : null);
            yield return G("Gruppenrichtlinien", d => d["gpos"] is JsonArray gpos
                ? gpos.OfType<JsonObject>().Select(g => new FactItem(Str(g, "guid") ?? Str(g, "name") ?? "", Str(g, "name") ?? Str(g, "guid") ?? "",
                    Values(("Name", Str(g, "name")), ("Status", DocumentBuilder.GpoStatus(Num(g, "flags"))),
                        ("Version (Benutzer / Computer)", $"{Str(g, "userVersion")} / {Str(g, "computerVersion")}"),
                        ("WMI-Filter", YesNo(Bool(g, "hasWmiFilter")))))).ToList()
                : null);
            yield return G("Organisationseinheiten", d => d["organizationalUnits"] is JsonArray ous && d["gpos"] is not null
                ? [new FactItem("(Domäne)", "(Domäne)", Values(("Verknüpfte GPOs", Links(d, d)), ("Vererbung blockiert", YesNo(Bool(d, "blockInheritance"))))),
                    .. ous.OfType<JsonObject>().Select(ou => new FactItem(Str(ou, "path") ?? Str(ou, "name") ?? "", Str(ou, "path") ?? Str(ou, "name") ?? "",
                        Values(("Verknüpfte GPOs", Links(ou, d)), ("Vererbung blockiert", YesNo(Bool(ou, "blockInheritance"))))))]
                : null);
            yield return G("Vertrauensstellungen", d => d["trusts"] is JsonArray trusts
                ? trusts.OfType<JsonObject>().Select(t => new FactItem(Str(t, "partner") ?? "", Str(t, "partner") ?? "",
                    Values(("NetBIOS", Str(t, "flatName")), ("Richtung", DocumentBuilder.TrustDirection(Num(t, "direction"))),
                        ("Art", DocumentBuilder.TrustType(Num(t, "type"))), ("Eigenschaften", DocumentBuilder.TrustAttributes(Num(t, "attributes")))))).ToList()
                : null);
            yield return G("Benutzerkonten", d => d["users"] is JsonObject u
                ? [new FactItem("users", "Benutzerkonten", Values(("gesamt", Str(u, "total")), ("aktiviert", Str(u, "enabled")), ("deaktiviert", Str(u, "disabled")),
                    // Ohne „inaktiv“ und „noch nie angemeldet“: Sie ändern sich durch Anmelden oder bloßes Warten, nicht durch eine Änderung
                    // an den Konten (wie die letzte Anmeldung, die ebenfalls nicht zählt).
                    ("Kennwort nicht erforderlich", Str(u, "passwordNotRequired")),
                    ("Kennwort läuft nie ab", Rows(u, "passwordNeverExpires").Count().ToString(CultureInfo.InvariantCulture))))]
                : null);
            yield return G("Kennwort läuft nie ab", d => d["users"] is JsonObject u ? Accounts(u, "passwordNeverExpires") : null);
            yield return G("Computerkonten", d => d["computers"] is JsonObject c
                ? [new FactItem("computers", "Computerkonten", Values(("gesamt", Str(c, "total")), ("aktiviert", Str(c, "enabled")), ("deaktiviert", Str(c, "disabled"))))]
                : null);
        }
    }

    /// <summary>Nur der Kontoname: Der Klarname ist für den Vergleich nicht nötig.</summary>
    private static List<FactItem> Accounts(JsonNode users, string list) =>
        Rows(users, list).Select(a => Str(a, "name")).OfType<string>().Select(n => new FactItem(n, n, Values())).ToList();

    private static IReadOnlyDictionary<string, string> DomainValues(JsonNode d)
    {
        var values = new SortedDictionary<string, string>(StringComparer.Ordinal);
        void Set(string label, string? value)
        {
            if (!string.IsNullOrEmpty(value)) values[label] = value;
        }
        Set("Funktionsebene", Str(d, "functionalLevel"));
        Set("NetBIOS-Name", Str(d, "netbios"));
        Set("PDC-Emulator", Str(d, "pdcEmulator"));
        Set("RID-Master", Str(d, "ridMaster"));
        Set("Infrastrukturmaster", Str(d, "infrastructureMaster"));
        Set("Computer je Benutzer (MachineAccountQuota)", Str(d, "machineAccountQuota"));
        if (d["passwordPolicy"] is JsonObject policy)
            foreach (var (k, v) in policy)
                if (v is not null) Set(PolicyLabels.GetValueOrDefault(k, k), Text(v));
        return values;
    }

    /// <summary>Verknüpfte GPOs eines Containers mit Namen statt GUID (wie im Dokument).</summary>
    private static string Links(JsonNode container, JsonNode domain)
    {
        var names = Rows(domain, "gpos").Where(g => Str(g, "guid") is not null)
            .GroupBy(g => Str(g, "guid")!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => Str(g.First(), "name") ?? g.Key, StringComparer.OrdinalIgnoreCase);
        return string.Join("; ", Rows(container, "gpoLinks").Select(l =>
        {
            var guid = Str(l, "gpo") ?? "";
            var flags = new[] { Bool(l, "disabled") == true ? "deaktiviert" : null, Bool(l, "enforced") == true ? "erzwungen" : null }.OfType<string>().ToList();
            var name = names.GetValueOrDefault(guid, guid);
            return flags.Count == 0 ? name : $"{name} ({string.Join(", ", flags)})";
        }));
    }

    internal static IReadOnlyDictionary<string, string> Values(params (string Key, string? Value)[] values)
    {
        var d = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in values)
            if (!string.IsNullOrEmpty(v)) d[k] = v;
        return d;
    }

    /// <summary>JSON-Wert als Text: Listen mit Komma, Wahrheitswerte als ja/nein.</summary>
    internal static string Text(JsonNode node) => node switch
    {
        JsonArray a => string.Join(", ", a.Where(x => x is not null).Select(x => Text(x!))),
        JsonValue v when v.TryGetValue<bool>(out var b) => b ? "ja" : "nein",
        JsonObject o => string.Join(", ", o.Where(p => p.Value is not null).Select(p => $"{p.Key}={Text(p.Value!)}")),
        _ => node.ToString(),
    };

    /// <summary>Warum ein Lauf etwas nicht geliefert hat: erste Fehlermeldung (gekürzt) oder der Status.</summary>
    internal static string Reason(CollectorOutput o) => Shorten(o.Errors.FirstOrDefault() ?? CollectSummary.StatusText(o.Status));

    private static string Shorten(string text) => TextLimit.Shorten(text, 160);
}
