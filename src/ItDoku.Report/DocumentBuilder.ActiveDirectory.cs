using System.Globalization;
using System.Text.Json.Nodes;
using ItDoku.Core.Model;
using static ItDoku.Report.Fmt;

namespace ItDoku.Report;

/// <summary>Active Directory chapter: forest, domains, replication, accounts (from the raw data of the AD collector).</summary>
public static partial class DocumentBuilder
{
    private static string NotReadText => Tr("not read (see query notes)");

    private static Section? ActiveDirectorySection(IReadOnlyList<CollectorOutput> outputs, DateTimeOffset date)
    {
        var all = outputs.Where(o => o.Collector == "activedirectory").ToList();
        if (all.Count == 0) return null;
        var section = new Section("Active Directory");
        var dcs = all.Where(o => o.Data["dc"] is not null)
            .OrderBy(o => Str(o.Data["dc"], "dnsHostName") ?? o.Target, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (dcs.Count == 0)
        {
            // Do not leave it out silently: whoever misses the chapter should see why it is missing.
            var reached = all.Where(o => o.Status != CollectStatus.Skipped).ToList();
            section.Paragraph(reached.Count == 0
                ? Tr("No Active Directory domain controller found.")
                : Tr("Active Directory could not be read on any domain controller."));
            section.Table(["System", Tr("Message")], all.Select(o => (IReadOnlyList<string>)
                [o.HostName ?? o.Target, string.Join("; ", o.Errors.Concat(o.Warnings))]));
            return section;
        }

        foreach (var forestGroup in dcs.GroupBy(o => Str(o.Data["dc"], "forestDns") ?? "", StringComparer.OrdinalIgnoreCase))
        {
            var forest = Best(forestGroup, "forest");
            var fs = section.Sub(Tr($"Forest {forestGroup.Key}"));
            if (forest is null)
                fs.Note(Tr("The forest data could not be read from any domain controller (see query notes)."));
            else
                AddForest(fs, forest);
            AddReplication(fs, forestGroup.ToList(), date);

            foreach (var domainGroup in forestGroup.GroupBy(o => Str(o.Data["dc"], "domainDns") ?? "", StringComparer.OrdinalIgnoreCase)
                         .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
            {
                var domain = Best(domainGroup, "domain");
                var ds = fs.Sub(Tr($"Domain {domainGroup.Key}"));
                if (domain is null)
                    ds.Note(Tr("The domain-wide data could not be read from any domain controller (see query notes)."));
                else
                    AddDomain(ds, domain, forest, date);
            }
        }

        var warnings = dcs.SelectMany(o => o.Warnings.Select(w => (Dc: Str(o.Data["dc"], "dnsHostName") ?? o.Target, Text: Recovered(w, o, dcs))))
            .Concat(all.Where(o => o.Data["dc"] is null).Select(o => (Dc: o.HostName ?? o.Target, Text: string.Join("; ", o.Errors.Concat(o.Warnings)))))
            .ToList();
        if (warnings.Count > 0)
            section.Sub(Tr("Query notes")).Table([Tr("Domain controller"), Tr("Note")], warnings.Select(w => (IReadOnlyList<string>)[w.Dc, w.Text]));
        return section;
    }

    /// <summary>
    /// Read from several DCs (e.g. after a failure on the first): take the most complete version,
    /// i.e. that of an error-free job, otherwise the one with the fewest warnings.
    /// </summary>
    private static JsonNode? Best(IEnumerable<CollectorOutput> outputs, string key) =>
        outputs.Where(o => o.Data[key] is not null)
            .OrderBy(o => o.Status == CollectStatus.Ok ? 0 : 1)
            .ThenBy(o => o.Warnings.Count)
            .Select(o => o.Data[key])
            .FirstOrDefault();

    /// <summary>If another DC has made up for what this one could not read, the note should say so.</summary>
    private static string Recovered(string warning, CollectorOutput o, List<CollectorOutput> dcs)
    {
        var key = warning.StartsWith(Tr("Read forest") + ":", StringComparison.Ordinal) ? "forest"
            : warning.StartsWith(Tr("Read domain") + ":", StringComparison.Ordinal) ? "domain" : null;
        if (key is null) return warning;
        var group = key == "forest" ? "forestDns" : "domainDns";
        var other = dcs.Any(d => !ReferenceEquals(d, o) && d.Data[key] is not null
                                 && string.Equals(Str(d.Data["dc"], group), Str(o.Data["dc"], group), StringComparison.OrdinalIgnoreCase));
        return other ? Tr($"{warning} (retrieved from another domain controller)") : warning;
    }

    /// <summary>If the key is missing, the section failed; an empty array, however, means "none".</summary>
    private static bool NotRead(Section s, JsonNode? node, string key)
    {
        if (node?[key] is not null) return false;
        s.Note(NotReadText);
        return true;
    }

    private static void AddForest(Section fs, JsonNode forest)
    {
        var features = forest["optionalFeatures"] is null ? null : Rows(forest, "optionalFeatures").ToList();
        string? Feature(string name) => features is null ? NotReadText
            : features.FirstOrDefault(f => Str(f, "name") == name) is { } f ? (Bool(f, "enabled") == true ? Tr("enabled") : Tr("not enabled")) : Tr("not present");
        var laps = forest["lapsSchema"];
        fs.KeyValues(
            (Tr("Functional level"), FunctionalLevel(Num(forest, "functionalLevel"))),
            (Tr("Schema version"), SchemaVersion(Num(forest, "schemaVersion"))),
            (Tr("Schema master"), Str(forest, "schemaMaster")),
            (Tr("Domain naming master"), Str(forest, "domainNamingMaster")),
            (Tr("AD Recycle Bin"), Feature("Recycle Bin Feature")),
            ("Privileged Access Management", Feature("Privileged Access Management Feature")),
            (Tr("LAPS schema"), laps is null ? NotReadText : string.Join(", ", new[]
            {
                Bool(laps, "windows") == true ? "Windows LAPS" : null,
                Bool(laps, "legacy") == true ? Tr("LAPS (legacy)") : null,
            }.Where(x => x is not null).DefaultIfEmpty(Tr("not present")))));
        DeletedOwnerNote(fs, Str(forest, "schemaMaster"), Str(forest, "domainNamingMaster"));

        fs.Table([Tr("Domain"), Tr("NetBIOS name")],
            Rows(forest, "domains").Select(d => (IReadOnlyList<string>)[Str(d, "dnsRoot") ?? "", Str(d, "netbios") ?? ""]), Tr("Domains"));

        var dcSection = fs.Sub(Tr("Domain controller"));
        if (!NotRead(dcSection, forest, "domainControllers"))
            dcSection.Table([Tr("Domain controller"), Tr("Domain"), Tr("Site"), Tr("Global catalog"), Tr("Read-only (RODC)")],
                Rows(forest, "domainControllers").Select(d => (IReadOnlyList<string>)
                [
                    Str(d, "dnsHostName") ?? Str(d, "name") ?? "", Str(d, "domain") ?? "", Str(d, "site") ?? "",
                    YesNo(Bool(d, "globalCatalog")), YesNo(Bool(d, "readOnly")),
                ]));

        var sites = fs.Sub(Tr("Sites"));
        if (NotRead(sites, forest, "sites")) return;
        var subnets = Rows(forest, "subnets").ToList();
        sites.Table([Tr("Site"), Tr("Description"), Tr("Subnets")],
            Rows(forest, "sites").Select(s => (IReadOnlyList<string>)
            [
                Str(s, "name") ?? "", Flatten(Str(s, "description")),
                string.Join(", ", subnets.Where(n => Str(n, "site") == Str(s, "name")).Select(n => Str(n, "name"))),
            ]));
        var orphaned = subnets.Where(n => Str(n, "site") is null).Select(n => Str(n, "name")).ToList();
        if (orphaned.Count > 0) sites.Note(Tr($"Subnets without a site: {string.Join(", ", orphaned)}"));
        sites.Table([Tr("Site link"), Tr("Sites"), Tr("Cost"), Tr("Interval")],
            Rows(forest, "siteLinks").Select(l => (IReadOnlyList<string>)
            [
                Str(l, "name") ?? "", Join(l, "sites"), Str(l, "cost") ?? "", Num(l, "replIntervalMinutes") is { } m ? $"{m:0} min" : "",
            ]), Tr("Site links"));
    }

    private static void AddReplication(Section fs, List<CollectorOutput> dcs, DateTimeOffset date)
    {
        var rows = dcs.SelectMany(o => Rows(o.Data, "replication").Select(r => (Dc: Str(o.Data["dc"], "dnsHostName") ?? o.Target, R: r)))
            // Errors first, so that they do not get lost in a long list.
            .OrderByDescending(x => Num(x.R, "lastResult") is not (null or 0))
            .ThenBy(x => x.Dc, StringComparer.OrdinalIgnoreCase)
            .ThenBy(x => Str(x.R, "sourceServer"), StringComparer.OrdinalIgnoreCase)
            .ToList();
        var repl = fs.Sub(Tr("Replication"));
        var unread = dcs.Count(o => o.Data["replication"] is null);
        if (unread > 0) repl.Note(Tr($"Replication was {NotReadText} on {unread} domain controller(s)."));
        if (rows.Count == 0)
        {
            if (unread < dcs.Count) repl.Note(Tr("No inbound replication partners (single domain controller)."));
            return;
        }
        var failing = rows.Count(x => Num(x.R, "lastResult") is not (null or 0));
        repl.Paragraph(failing == 0
            ? Tr($"{rows.Count} inbound replication connections, all last successful.")
            : Tr($"{rows.Count} inbound replication connections, {failing} of them with errors."));
        repl.Table([Tr("Domain controller"), "Partner", Tr("Naming context"), Tr("Last successful"), Tr("Consecutive failures"), Tr("Last result")],
            rows.Select(x => (IReadOnlyList<string>)
            [
                x.Dc, Str(x.R, "sourceServer") ?? "", Str(x.R, "namingContext") ?? "",
                Date(x.R, "lastSuccess") is { } t ? $"{DateTimeText(t)} ({Age(t, date)})" : Tr("never"),
                Str(x.R, "consecutiveFailures") ?? "", Num(x.R, "lastResult") is { } code ? (code == 0 ? Tr("successful") : Tr($"Error {code:0}")) : "",
            ]));
        if (rows.Any(x => (Str(x.R, "sourceServer") ?? "").Contains(Tr("(deleted)"), StringComparison.Ordinal)))
            repl.Note(Tr("Partners marked \"(deleted)\" are removed domain controllers whose connections were not cleaned up."));
    }

    private static void DeletedOwnerNote(Section s, params string?[] owners)
    {
        if (owners.Any(o => o?.Contains(Tr("(deleted)"), StringComparison.Ordinal) == true))
            s.Note(Tr("An FSMO role is held by a removed domain controller (\"deleted\"): The role must be transferred to an "
                      + "existing DC."));
    }

    private static void AddDomain(Section ds, JsonNode domain, JsonNode? forest, DateTimeOffset date)
    {
        var krbtgt = Date(domain, "krbtgtPasswordLastSet");
        ds.KeyValues(
            (Tr("NetBIOS name"), Str(domain, "netbios")),
            (Tr("Functional level"), FunctionalLevel(Num(domain, "functionalLevel"))),
            (Tr("Created on"), DateText(Date(domain, "created"))),
            (Tr("PDC emulator"), Str(domain, "pdcEmulator")),
            (Tr("RID master"), Str(domain, "ridMaster")),
            (Tr("Infrastructure master"), Str(domain, "infrastructureMaster")),
            (Tr("krbtgt password changed"), krbtgt is null ? null : $"{DateText(krbtgt)} ({Age(krbtgt.Value, date)})"),
            (Tr("Computers any user may add"), Str(domain, "machineAccountQuota")));
        DeletedOwnerNote(ds, Str(domain, "pdcEmulator"), Str(domain, "ridMaster"), Str(domain, "infrastructureMaster"));

        AddPasswordPolicy(ds, domain);

        var trustSection = ds.Sub(Tr("Trusts"));
        if (!NotRead(trustSection, domain, "trusts"))
        {
            var trusts = Rows(domain, "trusts").ToList();
            if (trusts.Count == 0)
                trustSection.Paragraph(Tr("No trusts."));
            else
            {
                trustSection.Table(["Partner", "NetBIOS", Tr("Direction"), Tr("Kind"), Tr("Attributes")],
                    trusts.Select(t => (IReadOnlyList<string>)
                    [
                        Str(t, "partner") ?? "", Str(t, "flatName") ?? "", TrustDirection(Num(t, "direction")), TrustType(Num(t, "type")), TrustAttributes(Num(t, "attributes")),
                    ]));
                trustSection.Note(Tr("\"SID filtering\" is only shown where the flag is explicitly set (external trusts). For forest "
                                     + "trusts it is the default anyway."));
            }
        }

        AddGroupPolicy(ds, domain, forest);
        AddPrivilegedGroups(ds, domain);
        AddAccounts(ds, domain, forest, date);

        var e = ds.Sub("Entra Connect");
        if (NotRead(e, domain, "entraConnect")) return;
        var entra = Rows(domain, "entraConnect").ToList();
        if (entra.Count == 0)
            e.Paragraph(Tr("No Entra Connect or Cloud Sync service accounts found."));
        else
        {
            e.Paragraph(Tr("Service accounts indicate synchronization with Entra ID (Microsoft 365). The cloud itself was not "
                           + "queried."));
            e.Table([Tr("Account"), Tr("Description"), Tr("Created on")],
                entra.Select(a => (IReadOnlyList<string>)[Str(a, "account") ?? "", Flatten(Str(a, "description")), DateText(Date(a, "created"))]));
            e.Note(UnchangedTextNote(Tr("Descriptions")));
        }
    }

    private static void AddPasswordPolicy(Section ds, JsonNode domain)
    {
        var p = domain["passwordPolicy"];
        var pol = ds.Sub(Tr("Password policy"));
        var noLockout = Num(p, "lockoutThreshold") == 0;
        pol.KeyValues(
            (Tr("Minimum length"), Str(p, "minLength")),
            (Tr("Complexity"), YesNo(Bool(p, "complexity"))),
            (Tr("Password history length"), Str(p, "history")),
            (Tr("Maximum age"), Interval(p, "maxAgeMinutes", Tr("never expires"))),
            (Tr("Minimum age"), Interval(p, "minAgeMinutes", Tr("can be changed immediately"))),
            (Tr("Reversible encryption"), YesNo(Bool(p, "reversibleEncryption"))),
            (Tr("Account lockout after failed attempts"), Num(p, "lockoutThreshold") is { } th ? (th == 0 ? Tr("no lockout") : $"{th:0}") : null),
            // Without a lockout threshold, duration and observation window have no effect: do not show them.
            (Tr("Lockout duration"), noLockout ? null : Interval(p, "lockoutDurationMinutes", Tr("until unlocked by an admin"))),
            (Tr("Counting window for failed attempts"), noLockout ? null : Interval(p, "lockoutWindowMinutes", null)));

        if (NotRead(pol, domain, "fineGrainedPolicies")) return;
        var fgpp = Rows(domain, "fineGrainedPolicies").ToList();
        if (fgpp.Count == 0)
        {
            pol.Note(Tr("No fine-grained password policies visible. Without read permissions on the container, AD returns no "
                        + "entries; the profile usually needs domain admin permissions for this."));
            return;
        }
        pol.Table([Tr("Policy"), Tr("Precedence"), Tr("Minimum length"), Tr("Complexity"), Tr("Password history"), Tr("Max. age"), Tr("Min. age"), Tr("Lockout after"), Tr("Lockout duration"), Tr("Applies to")],
            fgpp.Select(f => (IReadOnlyList<string>)
            [
                Str(f, "name") ?? "", Str(f, "precedence") ?? "", Str(f, "minLength") ?? "", YesNo(Bool(f, "complexity")), Str(f, "history") ?? "",
                Interval(f, "maxAgeMinutes", Tr("never expires")) ?? "", Interval(f, "minAgeMinutes", Tr("can be changed immediately")) ?? "",
                Num(f, "lockoutThreshold") is { } th ? (th == 0 ? Tr("no lockout") : $"{th:0}") : "",
                Num(f, "lockoutThreshold") == 0 ? "" : Interval(f, "lockoutDurationMinutes", Tr("until unlocked by an admin")) ?? "",
                Join(f, "appliesTo"),
            ]), Tr("Fine-grained password policies"));
        pol.Note(Tr("\"Applies to\" may name individual users: check before passing on."));
    }

    private static void AddGroupPolicy(Section ds, JsonNode domain, JsonNode? forest)
    {
        var gpoRead = domain["gpos"] is not null;
        var gpos = Rows(domain, "gpos").ToList();
        var names = gpos.Where(g => Str(g, "guid") is not null).ToDictionary(g => Str(g, "guid")!, g => Str(g, "name") ?? Str(g, "guid")!, StringComparer.OrdinalIgnoreCase);
        string Links(JsonNode? container) => string.Join("; ", Rows(container, "gpoLinks").Select(l =>
        {
            var guid = Str(l, "gpo") ?? "";
            var name = names.GetValueOrDefault(guid, guid);
            var flags = new[] { Bool(l, "disabled") == true ? Tr("disabled") : null, Bool(l, "enforced") == true ? Tr("enforced") : null }.Where(x => x is not null).ToList();
            return flags.Count == 0 ? name : $"{name} ({string.Join(", ", flags)})";
        }));

        var ous = ds.Sub(Tr("Organizational units"));
        if (!NotRead(ous, domain, "organizationalUnits"))
        {
            var containers = new List<(string Name, string Description, string Links, bool Block)>
            {
                (Tr($"(Domain) {Str(domain, "dnsName")}"), "", Links(domain), Bool(domain, "blockInheritance") == true),
            };
            containers.AddRange(Rows(domain, "organizationalUnits").Select(ou => (Str(ou, "path") ?? Str(ou, "name") ?? "", Flatten(Str(ou, "description")), Links(ou), Bool(ou, "blockInheritance") == true)));
            ous.Paragraph(Tr($"{containers.Count - 1} organizational units."));
            ous.Table([Tr("Organizational unit"), Tr("Description"), Tr("Linked group policies"), Tr("Inheritance blocked")],
                containers.Select(c => (IReadOnlyList<string>)[c.Name, c.Description, c.Links, c.Block ? Tr("yes") : ""]));
            if (!gpoRead) ous.Note(Tr("Group policies were not read: links therefore appear with their identifier instead of the "
                                      + "name."));
            ous.Note(UnchangedTextNote(Tr("Descriptions")));
        }

        var gp = ds.Sub(Tr("Group policies"));
        if (NotRead(gp, domain, "gpos")) return;
        // Count links from domain, OUs and sites; sites can link GPOs of any domain.
        var linked = new[] { domain }.Concat(Rows(domain, "organizationalUnits")).Concat(Rows(forest, "sites"))
            .SelectMany(c => Rows(c, "gpoLinks")).Select(l => Str(l, "gpo") ?? "")
            .GroupBy(g => g, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        // Without OUs or sites, "linked nowhere" would be a false statement.
        var linksComplete = domain["organizationalUnits"] is not null && Field(forest, "sites") is not null;
        var unlinked = gpos.Count(g => !linked.ContainsKey(Str(g, "guid") ?? ""));
        gp.Paragraph(linksComplete
            ? Tr($"{gpos.Count} group policy objects, {unlinked} of them not linked anywhere.")
            : Tr($"{gpos.Count} group policy objects. Links only partially read (organizational units or sites are missing)."));
        gp.Table(["Name", "Status", Tr("Version (user/computer)"), Tr("WMI filter"), Tr("Links"), Tr("Changed")],
            gpos.Select(g => (IReadOnlyList<string>)
            [
                Str(g, "name") ?? Str(g, "guid") ?? "", GpoStatus(Num(g, "flags")), $"{Str(g, "userVersion")} / {Str(g, "computerVersion")}",
                YesNo(Bool(g, "hasWmiFilter")),
                linked.GetValueOrDefault(Str(g, "guid") ?? "") is var n and > 0 ? n.ToString(CultureInfo.InvariantCulture) : linksComplete ? Tr("none") : "",
                DateText(Date(g, "changed")),
            ]));
        gp.Note(Tr("Contents of the group policies (settings) were not read, only objects and links."));
    }

    private static void AddPrivilegedGroups(Section ds, JsonNode domain)
    {
        var s = ds.Sub(Tr("Privileged groups"));
        if (NotRead(s, domain, "privilegedGroups")) return;
        var groups = Rows(domain, "privilegedGroups").ToList();
        IEnumerable<IReadOnlyList<string>> MemberRows(IEnumerable<JsonNode> list) => list.SelectMany(g =>
        {
            var members = Rows(g, "members").ToList();
            if (members.Count == 0) return [(IReadOnlyList<string>)[Str(g, "name") ?? "", Tr("(no members)"), "", "", "", ""]];
            return members.Select(m => (IReadOnlyList<string>)
            [
                Str(g, "name") ?? "", Str(m, "name") ?? "", Str(m, "displayName") ?? "", Str(m, "type") ?? "",
                YesNo(Bool(m, "enabled")), DateText(Date(m, "lastLogon")),
            ]);
        });
        string[] header = [Tr("Group"), Tr("Member"), Tr("Display name"), Tr("Kind"), Tr("Enabled"), Tr("Last logon")];
        s.Table(header, MemberRows(groups.Where(g => Bool(g, "protective") != true)));
        s.Note(Tr("Members are resolved effectively: including nested groups and the primary group. The list contains names of "
                  + "people: check before passing on."));
        var protective = groups.Where(g => Bool(g, "protective") == true).ToList();
        if (protective.Count > 0)
            s.Table(header, MemberRows(protective), Tr("Protected Users: grants no permissions, but restricts logon methods"));
    }

    private static void AddAccounts(Section ds, JsonNode domain, JsonNode? forest, DateTimeOffset date)
    {
        var s = ds.Sub(Tr("User accounts"));
        if (!NotRead(s, domain, "users"))
        {
            var u = domain["users"];
            var days = Str(u, "inactiveDays") ?? "";
            var inactive = Rows(u, "inactive").ToList();
            var never = Rows(u, "passwordNeverExpires").ToList();
            s.KeyValues(
                (Tr("User accounts total"), Str(u, "total")),
                (Tr("enabled"), Str(u, "enabled")),
                (Tr("disabled"), Str(u, "disabled")),
                (Tr($"enabled, no logon for {days} days"), inactive.Count.ToString(CultureInfo.InvariantCulture)),
                (Tr("enabled, never logged on"), Str(u, "neverLoggedOn")),
                (Tr("enabled, password never expires"), never.Count.ToString(CultureInfo.InvariantCulture)),
                (Tr("enabled, password not required"), Str(u, "passwordNotRequired")));
            s.Table([Tr("Account"), "Name", Tr("Last logon"), Tr("Created on")],
                inactive.Select(a => (IReadOnlyList<string>)[Str(a, "name") ?? "", Str(a, "displayName") ?? "", Date(a, "lastLogon") is { } t ? DateText(t) : Tr("never"), DateText(Date(a, "created"))]),
                Tr($"Enabled accounts without a logon for {days} days"));
            s.Table([Tr("Account"), "Name", Tr("Password set")],
                never.Select(a => (IReadOnlyList<string>)[Str(a, "name") ?? "", Str(a, "displayName") ?? "", Date(a, "passwordLastSet") is { } t ? $"{DateText(t)} ({Age(t, date)})" : ""]),
                Tr("Enabled accounts whose password never expires"));
            s.Note(Tr("AD only synchronizes the last logon (lastLogonTimestamp) every 9 to 14 days; \"inactive\" is therefore an "
                      + "approximation. The lists contain names of people: check before passing on."));
        }

        var cs = ds.Sub(Tr("Computer accounts"));
        if (NotRead(cs, domain, "computers")) return;
        var c = domain["computers"];
        var eligible = Num(c, "lapsEligible") ?? 0;
        var laps = Num(c, "lapsAny") ?? 0;
        cs.KeyValues(
            (Tr("Computer accounts total"), Str(c, "total")),
            (Tr("enabled"), Str(c, "enabled")),
            (Tr("disabled"), Str(c, "disabled")),
            (Tr("managed with LAPS (excluding DCs)"), eligible == 0 ? null : Tr($"{laps:0} of {eligible:0} ({Percent(laps, eligible)}; "
                                                                        + $"Windows LAPS {Num(c, "lapsWindows"):0}, legacy LAPS "
                                                                        + $"{Num(c, "lapsLegacy"):0})")));
        cs.Table([Tr("Operating system"), Tr("Count")],
            Rows(c, "operatingSystems").Select(o => (IReadOnlyList<string>)[Str(o, "name") ?? "", Str(o, "count") ?? ""]), Tr("Enabled computer accounts by operating system"));
        cs.Table(["Computer", Tr("Operating system"), Tr("Last logon")],
            Rows(c, "inactive").Select(a => (IReadOnlyList<string>)[Str(a, "name") ?? "", Str(a, "operatingSystem") ?? "", Date(a, "lastLogon") is { } t ? DateText(t) : Tr("never")]),
            Tr($"Enabled computer accounts without a logon for {Str(c, "inactiveDays")} days"));
        var schema = Field(forest, "lapsSchema");
        if (laps == 0 && eligible > 0 && (Bool(schema, "windows") == true || Bool(schema, "legacy") == true))
            cs.Note(Tr("The LAPS schema is present, but no computer has a visible expiration time. Either LAPS is not rolled out, or "
                       + "the account used is not allowed to read the expiration time."));
        cs.Note(Tr("LAPS: only whether an expiration time is set for the managed password is counted. The passwords themselves are "
                   + "never read. All enabled computer accounts except DCs are counted, including cluster name objects and non-Windows "
                   + "systems."));
    }

    private static string Age(DateTimeOffset t, DateTimeOffset now)
    {
        var days = (int)Math.Floor((now - t).TotalDays);
        return days switch
        {
            < 1 => Tr("today"),
            1 => Tr("1 day ago"),
            < 730 => Tr($"{days} days ago"),
            _ => Tr($"{days / 365} years ago"),
        };
    }

    /// <summary>
    /// Time span from "&lt;key&gt;" (minutes) or "&lt;key&gt;Unlimited". <paramref name="zeroOrUnlimited"/> is the text
    /// for 0 and for "unlimited" (different per field: "never expires", "changeable immediately" …).
    /// </summary>
    private static string? Interval(JsonNode? node, string key, string? zeroOrUnlimited)
    {
        if (Bool(node, key + "Unlimited") == true) return zeroOrUnlimited ?? Tr("unlimited");
        return Num(node, key) switch
        {
            null => null,
            0 => zeroOrUnlimited ?? Tr("0 minutes"),
            var m when m >= 1440 && m % 1440 == 0 => Tr($"{m / 1440:0} days"),
            var m => Tr($"{m:0} minutes"),
        };
    }

    private static string FunctionalLevel(decimal? level) => level switch
    {
        0 => "Windows 2000",
        1 => Tr("Windows Server 2003 (mixed)"),
        2 => "Windows Server 2003",
        3 => "Windows Server 2008",
        4 => "Windows Server 2008 R2",
        5 => "Windows Server 2012",
        6 => "Windows Server 2012 R2",
        7 => "Windows Server 2016",
        10 => "Windows Server 2025",
        null => "",
        _ => Tr($"Level {level:0}"),
    };

    private static string SchemaVersion(decimal? version) => version switch
    {
        null => "",
        13 => "13 (Windows 2000)",
        30 => "30 (Windows Server 2003)",
        31 => "31 (Windows Server 2003 R2)",
        44 => "44 (Windows Server 2008)",
        47 => "47 (Windows Server 2008 R2)",
        56 => "56 (Windows Server 2012)",
        69 => "69 (Windows Server 2012 R2)",
        87 => "87 (Windows Server 2016)",
        88 => "88 (Windows Server 2019/2022)",
        91 => "91 (Windows Server 2025)",
        _ => $"{version:0}",
    };

    internal static string TrustDirection(decimal? d) => d switch
    {
        1 => Tr("inbound"),
        2 => Tr("outbound"),
        3 => Tr("two-way"),
        0 => Tr("disabled"),
        _ => "",
    };

    // trustType per MS-ADTS: 1 downlevel, 2 uplevel (AD), 3 MIT, 4 DCE (unused), 5 Entra ID
    internal static string TrustType(decimal? t) => t switch
    {
        1 => Tr("Windows NT (external)"),
        2 => "Active Directory",
        3 => Tr("Kerberos realm (MIT)"),
        4 => "DCE",
        5 => "Entra ID",
        null => "",
        _ => Tr($"Type {t:0}"),
    };

    internal static string TrustAttributes(decimal? a)
    {
        if (a is not { } value || value != decimal.Truncate(value) || value is < long.MinValue or > long.MaxValue) return "";
        var v = (long)value;
        var list = new List<string>();
        if ((v & 0x8) != 0) list.Add(Tr("Forest"));
        if ((v & 0x20) != 0) list.Add(Tr("within the forest"));
        if ((v & 0x40) != 0) list.Add(Tr("treated as external"));
        if ((v & 0x1) != 0) list.Add(Tr("non-transitive"));
        if ((v & 0x4) != 0) list.Add(Tr("SID filtering"));
        if ((v & 0x10) != 0) list.Add(Tr("selective authentication"));
        return string.Join(", ", list);
    }

    internal static string GpoStatus(decimal? flags) => flags switch
    {
        0 => Tr("active"),
        1 => Tr("user settings disabled"),
        2 => Tr("computer settings disabled"),
        3 => Tr("completely disabled"),
        _ => "",
    };
}
