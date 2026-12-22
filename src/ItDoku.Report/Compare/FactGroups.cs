using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report.Compare;

/// <summary>A comparable entry (rule, group member, GPO) with named details.</summary>
internal sealed record FactItem(string Key, string Label, IReadOnlyDictionary<string, string> Values);

/// <summary>
/// Entries of a sub-area (rules of a firewall, GPOs of a domain).
/// </summary>
/// <param name="Items">null: not read in this run (then <paramref name="Unread"/> says why).</param>
/// <param name="Schema">Data format of the collector; different formats are not compared.</param>
/// <param name="Ordered">Order is significant (firewall rules are checked from top to bottom).</param>
internal sealed record FactGroup(CompareArea Area, string Key, string Title, string Topic, IReadOnlyList<FactItem>? Items,
    string? Unread = null, int Schema = 1, bool Ordered = false);

/// <summary>
/// Builds the comparable entries for Active Directory and firewall rules from the raw data. Only named, permanent details are
/// taken; runtime values (last logon, hit counters, position) stay out, so that comparing a run with itself and two runs
/// without changes stays empty.
/// </summary>
internal static class FactGroups
{
    internal static string NotReadText => Tr("not read");


    /// <summary>Fields of a firewall rule that change without the rule changing (counters) or are shifted by other
    /// rules.</summary>
    internal static readonly HashSet<string> IgnoredRuleFields = new(StringComparer.Ordinal) { "position", "hits", "lastHit" };

    private static Dictionary<string, string> RuleLabels => RuleLabelsByLanguage.Value;

    private static readonly PerLanguage<Dictionary<string, string>> RuleLabelsByLanguage = new(() => new(StringComparer.Ordinal)
    {
        ["id"] = "ID", ["name"] = "Name", ["enabled"] = Tr("active"), ["action"] = Tr("Action"), ["from"] = Tr("From"), ["to"] = Tr("To"),
        ["source"] = Tr("Source"), ["destination"] = Tr("Target"), ["service"] = Tr("Service"), ["application"] = Tr("Application"), ["users"] = Tr("User"),
        ["log"] = Tr("Protocol"), ["logMode"] = Tr("Protocol type"), ["nat"] = "NAT", ["comment"] = Tr("Comment"), ["schedule"] = Tr("Schedule"),
    });

    private static Dictionary<string, string> PolicyLabels => PolicyLabelsByLanguage.Value;

    private static readonly PerLanguage<Dictionary<string, string>> PolicyLabelsByLanguage = new(() => new(StringComparer.Ordinal)
    {
        ["minLength"] = Tr("Minimum password length"), ["history"] = Tr("Password history length"), ["complexity"] = Tr("Complexity"),
        ["reversibleEncryption"] = Tr("Reversible encryption"), ["lockoutThreshold"] = Tr("Lockout threshold"),
        ["maxAgeMinutes"] = Tr("Maximum password age (minutes)"), ["minAgeMinutes"] = Tr("Minimum password age (minutes)"),
        ["lockoutDurationMinutes"] = Tr("Lockout duration (minutes)"), ["lockoutWindowMinutes"] = Tr("Reset after (minutes)"),
    });

    public static IEnumerable<FactGroup> Firewalls(IReadOnlyList<CollectorOutput> outputs)
    {
        // The key is the address: it is also known when the firewall was not read (the serial number is not then).
        foreach (var o in outputs.Where(o => o.Collector == "firewall" && o.Status != CollectStatus.Covered))
        {
            var rules = Field(o.Data["firewall"], "rules") as JsonArray;
            var title = $"{DocumentBuilder.FirewallName(o)} ({o.Target})";
            // The rule list is in the raw data even if its section failed (empty or half) or it was truncated: then it is not
            // comparable, otherwise the missing rules would appear as "removed".
            var unread = rules is null || o.Status == CollectStatus.Failed ? Reason(o)
                : o.Errors.Concat(o.Warnings).FirstOrDefault(m => m.StartsWith(FirewallSections.Rules + ":", StringComparison.Ordinal) || m.StartsWith(FirewallSections.RulesList + ":", StringComparison.Ordinal))
                    is { } warning ? Shorten(warning) : null;
            yield return new FactGroup(CompareArea.Firewall, o.Target.ToLowerInvariant(), title, Tr("Rules"),
                unread is null ? rules!.OfType<JsonObject>().Select((r, i) => RuleItem(r, i)).ToList() : null,
                unread, o.Schema, Ordered: true);
        }
    }

    private static FactItem RuleItem(JsonObject r, int index)
    {
        // FortiGate has a fixed ID, PAN-OS and Sophos unique names; only without either does the position remain.
        var key = Str(r, "id") is { } id ? "id:" + id : Str(r, "name") is { } name ? "name:" + name : "pos:" + (Str(r, "position") ?? (index + 1).ToString(CultureInfo.InvariantCulture));
        var label = Str(r, "name") ?? (Str(r, "id") is { } i ? Tr($"Rule {i}") : Tr($"Rule no. {Str(r, "position") ?? (index + 1).ToString(CultureInfo.InvariantCulture)}"));
        var values = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (k, v) in r)
        {
            if (IgnoredRuleFields.Contains(k) || v is null) continue;
            values[RuleLabels.GetValueOrDefault(k, k)] = Text(v);
        }
        return new FactItem(key, label, values);
    }

    /// <summary>Topics per domain, in the order of the report.</summary>
    internal static string[] AdTopics => AdTopicsByLanguage.Value;

    private static readonly PerLanguage<string[]> AdTopicsByLanguage = new(() => [Tr("Domain"), Tr("Privileged groups"), Tr("Group policies"), Tr("Organizational units"), Tr("Trusts"), Tr("User accounts"), Tr("Password never expires"), Tr("Computer accounts")]);

    public static IEnumerable<FactGroup> ActiveDirectory(IReadOnlyList<CollectorOutput> outputs)
    {
        var ad = outputs.Where(o => o.Collector == "activedirectory").ToList();
        // Every domain that a domain controller names; it counts as read if a domain controller has delivered its data.
        var names = ad.Select(o => Str(o.Data["dc"], "domainDns") ?? Str(o.Data["domain"], "dnsName"))
            .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (var name in names)
        {
            var key = name.ToLowerInvariant();
            var source = ad.Where(o => o.Data["domain"] is JsonObject && string.Equals(Str(o.Data["domain"], "dnsName"), name, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(o => ((JsonObject)o.Data["domain"]!).Count).FirstOrDefault();
            var domain = source?.Data["domain"];
            var schema = source?.Schema ?? ad.First().Schema;
            var unread = domain is null ? Tr($"Domain data {NotReadText}") : null;
            var title = Tr($"Domain {name}");
            FactGroup G(string topic, Func<JsonNode, IReadOnlyList<FactItem>?> read)
            {
                var items = domain is null ? null : read(domain);
                return new FactGroup(CompareArea.ActiveDirectory, key, title, topic, items, items is null ? unread ?? NotReadText : null, schema);
            }

            yield return G(Tr("Domain"), d => [new FactItem("domain", Tr("Domain"), DomainValues(d))]);
            yield return G(Tr("Privileged groups"), d => d["privilegedGroups"] is JsonArray groups
                ? groups.OfType<JsonObject>().SelectMany(g => Rows(g, "members").Select(m => new FactItem(
                    // Members without names would otherwise collapse into one; the AD reader currently does not deliver SID
                    // and DN for members.
                    $"{Str(g, "sid") ?? Str(g, "name")}\\{Str(m, "name") ?? Str(m, "sid") ?? Str(m, "dn")}", $"{Str(m, "name") ?? Str(m, "sid") ?? Str(m, "dn")} in {Str(g, "name")}",
                    Values((Tr("Kind"), Str(m, "type")), (Tr("enabled"), YesNo(Bool(m, "enabled"))))))).ToList()
                : null);
            yield return G(Tr("Group policies"), d => d["gpos"] is JsonArray gpos
                ? gpos.OfType<JsonObject>().Select(g => new FactItem(Str(g, "guid") ?? Str(g, "name") ?? "", Str(g, "name") ?? Str(g, "guid") ?? "",
                    Values(("Name", Str(g, "name")), ("Status", DocumentBuilder.GpoStatus(Num(g, "flags"))),
                        (Tr("Version (user / computer)"), $"{Str(g, "userVersion")} / {Str(g, "computerVersion")}"),
                        (Tr("WMI filter"), YesNo(Bool(g, "hasWmiFilter")))))).ToList()
                : null);
            yield return G(Tr("Organizational units"), d => d["organizationalUnits"] is JsonArray ous && d["gpos"] is not null
                ? [new FactItem(Tr("(Domain)"), Tr("(Domain)"), Values((Tr("Linked GPOs"), Links(d, d)), (Tr("Inheritance blocked"), YesNo(Bool(d, "blockInheritance"))))),
                    .. ous.OfType<JsonObject>().Select(ou => new FactItem(Str(ou, "path") ?? Str(ou, "name") ?? "", Str(ou, "path") ?? Str(ou, "name") ?? "",
                        Values((Tr("Linked GPOs"), Links(ou, d)), (Tr("Inheritance blocked"), YesNo(Bool(ou, "blockInheritance"))))))]
                : null);
            yield return G(Tr("Trusts"), d => d["trusts"] is JsonArray trusts
                ? trusts.OfType<JsonObject>().Select(t => new FactItem(Str(t, "partner") ?? "", Str(t, "partner") ?? "",
                    Values(("NetBIOS", Str(t, "flatName")), (Tr("Direction"), DocumentBuilder.TrustDirection(Num(t, "direction"))),
                        (Tr("Kind"), DocumentBuilder.TrustType(Num(t, "type"))), (Tr("Attributes"), DocumentBuilder.TrustAttributes(Num(t, "attributes")))))).ToList()
                : null);
            yield return G(Tr("User accounts"), d => d["users"] is JsonObject u
                ? [new FactItem("users", Tr("User accounts"), Values((Tr("total"), Str(u, "total")), (Tr("enabled"), Str(u, "enabled")), (Tr("disabled"), Str(u, "disabled")),
                    // Without "inactive" and "never logged on": they change through logging on or merely waiting, not through
                    // a change to the accounts (like the last logon, which does not count either).
                    (Tr("Password not required"), Str(u, "passwordNotRequired")),
                    (Tr("Password never expires"), Rows(u, "passwordNeverExpires").Count().ToString(CultureInfo.InvariantCulture))))]
                : null);
            yield return G(Tr("Password never expires"), d => d["users"] is JsonObject u ? Accounts(u, "passwordNeverExpires") : null);
            yield return G(Tr("Computer accounts"), d => d["computers"] is JsonObject c
                ? [new FactItem("computers", Tr("Computer accounts"), Values((Tr("total"), Str(c, "total")), (Tr("enabled"), Str(c, "enabled")), (Tr("disabled"), Str(c, "disabled"))))]
                : null);
        }
    }

    /// <summary>Only the account name: the real name is not needed for the comparison.</summary>
    private static List<FactItem> Accounts(JsonNode users, string list) =>
        Rows(users, list).Select(a => Str(a, "name")).OfType<string>().Select(n => new FactItem(n, n, Values())).ToList();

    private static IReadOnlyDictionary<string, string> DomainValues(JsonNode d)
    {
        var values = new SortedDictionary<string, string>(StringComparer.Ordinal);
        void Set(string label, string? value)
        {
            if (!string.IsNullOrEmpty(value)) values[label] = value;
        }
        Set(Tr("Functional level"), Str(d, "functionalLevel"));
        Set(Tr("NetBIOS name"), Str(d, "netbios"));
        Set(Tr("PDC emulator"), Str(d, "pdcEmulator"));
        Set(Tr("RID master"), Str(d, "ridMaster"));
        Set(Tr("Infrastructure master"), Str(d, "infrastructureMaster"));
        Set(Tr("Computers per user (MachineAccountQuota)"), Str(d, "machineAccountQuota"));
        if (d["passwordPolicy"] is JsonObject policy)
            foreach (var (k, v) in policy)
                if (v is not null) Set(PolicyLabels.GetValueOrDefault(k, k), Text(v));
        return values;
    }

    /// <summary>Linked GPOs of a container with names instead of GUIDs (as in the document).</summary>
    private static string Links(JsonNode container, JsonNode domain)
    {
        var names = Rows(domain, "gpos").Where(g => Str(g, "guid") is not null)
            .GroupBy(g => Str(g, "guid")!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => Str(g.First(), "name") ?? g.Key, StringComparer.OrdinalIgnoreCase);
        return string.Join("; ", Rows(container, "gpoLinks").Select(l =>
        {
            var guid = Str(l, "gpo") ?? "";
            var flags = new[] { Bool(l, "disabled") == true ? Tr("disabled") : null, Bool(l, "enforced") == true ? Tr("enforced") : null }.OfType<string>().ToList();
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

    /// <summary>JSON value as text: lists with commas, booleans as yes/no.</summary>
    internal static string Text(JsonNode node) => node switch
    {
        JsonArray a => string.Join(", ", a.Where(x => x is not null).Select(x => Text(x!))),
        JsonValue v when v.TryGetValue<bool>(out var b) => b ? Tr("yes") : Tr("no"),
        JsonObject o => string.Join(", ", o.Where(p => p.Value is not null).Select(p => $"{p.Key}={Text(p.Value!)}")),
        _ => node.ToString(),
    };

    /// <summary>Why a run did not deliver something: first error message (truncated) or the status.</summary>
    internal static string Reason(CollectorOutput o) => Shorten(o.Errors.FirstOrDefault() ?? CollectSummary.StatusText(o.Status));

    private static string Shorten(string text) => TextLimit.Shorten(text, 160);
}
