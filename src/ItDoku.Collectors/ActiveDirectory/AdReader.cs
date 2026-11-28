using System.Security.Principal;
using System.Text.Json.Nodes;
using ItDoku.Transports.Ldap;
using static ItDoku.Collectors.ActiveDirectory.AdValues;

namespace ItDoku.Collectors.ActiveDirectory;

/// <summary>Grunddaten eines DC aus RootDSE.</summary>
internal sealed record RootDse(string DomainDn, string ForestDn, string ConfigDn, string SchemaDn, IReadOnlyList<string> NamingContexts);

/// <summary>
/// Liest Active Directory über <see cref="ILdapReader"/>. Jede Methode ist eine Abfragegruppe und liefert JSON
/// für die Rohdaten. Es werden nur benannte, harmlose Attribute gelesen (Sperrliste in SafeLdap).
/// </summary>
internal static class AdReader
{
    /// <summary>Konten ohne Anmeldung seit so vielen Tagen gelten als inaktiv (steht mit in den Rohdaten).</summary>
    public const int InactiveDays = 90;

    private const string InChain = "1.2.840.113556.1.4.1941";
    private const string BitAnd = "1.2.840.113556.1.4.803";

    public static (JsonObject Json, RootDse Root) ReadRootDse(ILdapReader ldap)
    {
        var e = ldap.Search("", "(objectClass=*)", LdapScope.Base,
        [
            "defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "rootDomainNamingContext", "namingContexts",
            "dnsHostName", "dsServiceName", "domainFunctionality", "forestFunctionality", "domainControllerFunctionality",
            "isGlobalCatalogReady", "isSynchronized",
        ]).SingleOrDefault() ?? throw new InvalidOperationException($"{ldap.Server}: RootDSE nicht lesbar");
        var domain = e.String("defaultNamingContext");
        var forest = e.String("rootDomainNamingContext");
        var config = e.String("configurationNamingContext");
        var schema = e.String("schemaNamingContext");
        if (domain is null || forest is null || config is null || schema is null)
            throw new InvalidOperationException($"{ldap.Server}: kein Domänencontroller (RootDSE ohne Namenskontexte)");
        var json = new JsonObject
        {
            ["dnsHostName"] = e.String("dnsHostName"),
            ["domain"] = domain,
            ["domainDns"] = DnsName(domain),
            ["forest"] = forest,
            ["forestDns"] = DnsName(forest),
            ["site"] = ServerOfDsa(e.String("dsServiceName")).Site,
            ["domainFunctionality"] = e.Long("domainFunctionality"),
            ["forestFunctionality"] = e.Long("forestFunctionality"),
            ["dcFunctionality"] = e.Long("domainControllerFunctionality"),
            ["globalCatalogReady"] = Bool(e.String("isGlobalCatalogReady")),
            ["synchronized"] = Bool(e.String("isSynchronized")),
        };
        return (json, new RootDse(domain, forest, config, schema, e.Strings("namingContexts")));
    }

    /// <summary>
    /// Eingehende Replikationspartner dieses DC je Namenskontext (wie „repadmin /showrepl“). Ein nicht lesbarer
    /// Namenskontext oder ein unlesbarer Eintrag wird als Hinweis gemeldet, nie still ausgelassen: Sonst sähe eine
    /// gestörte Replikation vollständig aus.
    /// </summary>
    public static JsonArray ReadReplication(ILdapReader ldap, RootDse root, ICollection<string> warnings)
    {
        var result = new JsonArray();
        foreach (var nc in root.NamingContexts)
        {
            IReadOnlyList<LdapEntry> entries;
            try
            {
                entries = ldap.Search(nc, "(objectClass=*)", LdapScope.Base, ["msDS-NCReplInboundNeighbors"]);
            }
            catch (Exception ex) when (!Engine.CollectContext.IsFatal(ex))
            {
                warnings.Add($"Replikation für {nc} nicht lesbar: {ex.Message}");
                continue;
            }
            var invalid = 0;
            foreach (var xml in entries.SelectMany(e => e.Strings("msDS-NCReplInboundNeighbors")))
            {
                if (ReplicationNeighbor(xml) is { } n) result.Add(n);
                else invalid++;
            }
            if (invalid > 0) warnings.Add($"Replikation für {nc}: {invalid} Partnereinträge nicht auswertbar");
        }
        return result;
    }

    public static JsonObject ReadForestCore(ILdapReader ldap, RootDse root, long? forestFunctionality)
    {
        var schema = ldap.Search(root.SchemaDn, "(objectClass=*)", LdapScope.Base, ["objectVersion", "fSMORoleOwner"]).SingleOrDefault();
        var partitions = $"CN=Partitions,{root.ConfigDn}";
        var naming = ldap.Search(partitions, "(objectClass=*)", LdapScope.Base, ["fSMORoleOwner"]).SingleOrDefault();
        var domains = ldap.Search(partitions, $"(&(objectClass=crossRef)(systemFlags:{BitAnd}:=2))", LdapScope.OneLevel, ["nCName", "dnsRoot", "nETBIOSName"]);
        return new JsonObject
        {
            ["name"] = DnsName(root.ForestDn),
            ["functionalLevel"] = forestFunctionality,
            ["schemaVersion"] = schema?.Long("objectVersion"),
            ["schemaMaster"] = ServerOfDsa(schema?.String("fSMORoleOwner")).Server,
            ["domainNamingMaster"] = ServerOfDsa(naming?.String("fSMORoleOwner")).Server,
            ["domains"] = new JsonArray(domains.OrderBy(d => d.String("dnsRoot"), StringComparer.OrdinalIgnoreCase).Select(d => (JsonNode)new JsonObject
            {
                ["dn"] = d.String("nCName"),
                ["dnsRoot"] = d.String("dnsRoot"),
                ["netbios"] = d.String("nETBIOSName"),
            }).ToArray()),
        };
    }

    public static void ReadSites(ILdapReader ldap, RootDse root, JsonObject forest)
    {
        var sites = $"CN=Sites,{root.ConfigDn}";
        forest["sites"] = new JsonArray(ldap.Search(sites, "(objectClass=site)", LdapScope.OneLevel, ["cn", "description", "location", "gPLink"])
            .OrderBy(s => s.String("cn"), StringComparer.OrdinalIgnoreCase)
            .Select(s => (JsonNode)new JsonObject
            {
                ["name"] = s.String("cn"),
                ["description"] = s.String("description"),
                ["location"] = s.String("location"),
                ["gpoLinks"] = LinksJson(s.String("gPLink")),
            }).ToArray());
        forest["subnets"] = new JsonArray(ldap.Search($"CN=Subnets,{sites}", "(objectClass=subnet)", LdapScope.OneLevel, ["cn", "siteObject", "description", "location"])
            .OrderBy(s => s.String("cn"), StringComparer.OrdinalIgnoreCase)
            .Select(s => (JsonNode)new JsonObject
            {
                ["name"] = s.String("cn"),
                ["site"] = s.String("siteObject") is { } site ? FirstValue(site) : null,
                ["description"] = s.String("description"),
                ["location"] = s.String("location"),
            }).ToArray());
        forest["siteLinks"] = new JsonArray(ldap.Search($"CN=Inter-Site Transports,{sites}", "(objectClass=siteLink)", LdapScope.Subtree, ["cn", "cost", "replInterval", "siteList"])
            .OrderBy(s => s.String("cn"), StringComparer.OrdinalIgnoreCase)
            .Select(s => (JsonNode)new JsonObject
            {
                ["name"] = s.String("cn"),
                ["cost"] = s.Long("cost"),
                ["replIntervalMinutes"] = s.Long("replInterval"),
                ["sites"] = new JsonArray(s.Strings("siteList").Select(FirstValue).Order(StringComparer.OrdinalIgnoreCase).Select(x => (JsonNode?)x).ToArray()),
            }).ToArray());
    }

    /// <summary>Alle DCs der Gesamtstruktur aus der Standortkonfiguration (Server + NTDS-Einstellungen).</summary>
    public static JsonArray ReadDomainControllers(ILdapReader ldap, RootDse root)
    {
        var sites = $"CN=Sites,{root.ConfigDn}";
        var servers = ldap.Search(sites, "(objectClass=server)", LdapScope.Subtree, ["cn", "dNSHostName", "serverReference"]);
        var dsas = ldap.Search(sites, "(objectClass=nTDSDSA)", LdapScope.Subtree, ["options", "objectCategory"])
            .ToDictionary(d => d.DistinguishedName, StringComparer.OrdinalIgnoreCase);
        var result = new JsonArray();
        foreach (var s in servers.OrderBy(s => s.String("cn"), StringComparer.OrdinalIgnoreCase))
        {
            // Server ohne NTDS-Einstellungen sind keine DCs (z. B. Reste nach einer Herabstufung).
            if (!dsas.TryGetValue($"CN=NTDS Settings,{s.DistinguishedName}", out var dsa)) continue;
            result.Add(new JsonObject
            {
                ["name"] = s.String("cn"),
                ["dnsHostName"] = s.String("dNSHostName"),
                ["site"] = ServerOfDsa($"CN=NTDS Settings,{s.DistinguishedName}").Site,
                ["domain"] = s.String("serverReference") is { } r ? DnsName(r) : null,
                ["globalCatalog"] = ((dsa.Long("options") ?? 0) & 1) != 0,
                ["readOnly"] = (dsa.String("objectCategory") ?? "").Contains("NTDS-DSA-RO", StringComparison.OrdinalIgnoreCase),
            });
        }
        return result;
    }

    public static JsonArray ReadOptionalFeatures(ILdapReader ldap, RootDse root) =>
        new(ldap.Search($"CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,{root.ConfigDn}", "(objectClass=msDS-OptionalFeature)",
                LdapScope.OneLevel, ["cn", "msDS-EnabledFeatureBL"])
            .OrderBy(f => f.String("cn"), StringComparer.OrdinalIgnoreCase)
            .Select(f => (JsonNode)new JsonObject
            {
                ["name"] = f.String("cn"),
                ["enabled"] = f.Values("msDS-EnabledFeatureBL").Count > 0,
            }).ToArray());

    /// <summary>Ob das LAPS-Schema vorhanden ist (alt und Windows LAPS); gelesen wird nur der Schemaeintrag der Ablaufzeit.</summary>
    public static JsonObject ReadLapsSchema(ILdapReader ldap, RootDse root)
    {
        var names = ldap.Search(root.SchemaDn, "(|(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)(lDAPDisplayName=msLAPS-PasswordExpirationTime))",
                LdapScope.OneLevel, ["lDAPDisplayName"])
            .Select(e => e.String("lDAPDisplayName") ?? "").ToHashSet(StringComparer.OrdinalIgnoreCase);
        return new JsonObject
        {
            ["legacy"] = names.Contains("ms-Mcs-AdmPwdExpirationTime"),
            ["windows"] = names.Contains("msLAPS-PasswordExpirationTime"),
        };
    }

    public static JsonObject ReadDomainCore(ILdapReader ldap, RootDse root)
    {
        var d = ldap.Search(root.DomainDn, "(objectClass=*)", LdapScope.Base,
        [
            "objectSid", "msDS-Behavior-Version", "fSMORoleOwner", "whenCreated", "ms-DS-MachineAccountQuota",
            "minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "pwdProperties",
            "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow", "gPLink", "gPOptions",
        ]).SingleOrDefault() ?? throw new InvalidOperationException($"Domänenobjekt {root.DomainDn} nicht lesbar");
        var rid = ldap.Search($"CN=RID Manager$,CN=System,{root.DomainDn}", "(objectClass=*)", LdapScope.Base, ["fSMORoleOwner"]).SingleOrDefault();
        var infra = ldap.Search($"CN=Infrastructure,{root.DomainDn}", "(objectClass=*)", LdapScope.Base, ["fSMORoleOwner"]).SingleOrDefault();
        var crossRef = ldap.Search($"CN=Partitions,{root.ConfigDn}", $"(&(objectClass=crossRef)(nCName={Escape(root.DomainDn)}))", LdapScope.OneLevel, ["nETBIOSName"]).FirstOrDefault();
        var krbtgt = ldap.Search(root.DomainDn, "(&(objectClass=user)(sAMAccountName=krbtgt))", LdapScope.Subtree, ["pwdLastSet"]).FirstOrDefault();
        var props = d.Long("pwdProperties") ?? 0;
        var policy = new JsonObject
        {
            ["minLength"] = d.Long("minPwdLength"),
            ["history"] = d.Long("pwdHistoryLength"),
            ["complexity"] = (props & 1) != 0,
            ["reversibleEncryption"] = (props & 16) != 0,
            ["lockoutThreshold"] = d.Long("lockoutThreshold"),
        };
        SetInterval(policy, "maxAgeMinutes", d.Long("maxPwdAge"));
        SetInterval(policy, "minAgeMinutes", d.Long("minPwdAge"));
        SetInterval(policy, "lockoutDurationMinutes", d.Long("lockoutDuration"));
        SetInterval(policy, "lockoutWindowMinutes", d.Long("lockOutObservationWindow"));
        return new JsonObject
        {
            ["dn"] = root.DomainDn,
            ["dnsName"] = DnsName(root.DomainDn),
            ["netbios"] = crossRef?.String("nETBIOSName"),
            ["sid"] = Sid(d.Bytes("objectSid")),
            ["functionalLevel"] = d.Long("msDS-Behavior-Version"),
            ["created"] = Time(GeneralizedTime(d.String("whenCreated"))),
            ["pdcEmulator"] = ServerOfDsa(d.String("fSMORoleOwner")).Server,
            ["ridMaster"] = ServerOfDsa(rid?.String("fSMORoleOwner")).Server,
            ["infrastructureMaster"] = ServerOfDsa(infra?.String("fSMORoleOwner")).Server,
            ["machineAccountQuota"] = d.Long("ms-DS-MachineAccountQuota"),
            ["krbtgtPasswordLastSet"] = Time(FileTime(krbtgt?.Long("pwdLastSet"))),
            ["passwordPolicy"] = policy,
            ["gpoLinks"] = LinksJson(d.String("gPLink")),
            ["blockInheritance"] = d.Long("gPOptions") == 1,
        };
    }

    /// <summary>Feingranulare Kennwortrichtlinien. Ohne Rechte auf den Container liefert AD still nichts (Hinweis im Dokument).</summary>
    public static JsonArray ReadFineGrainedPolicies(ILdapReader ldap, RootDse root) =>
        new(ldap.Search($"CN=Password Settings Container,CN=System,{root.DomainDn}", "(objectClass=msDS-PasswordSettings)", LdapScope.OneLevel,
            [
                "cn", "msDS-PasswordSettingsPrecedence", "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength", "msDS-MaximumPasswordAge",
                "msDS-MinimumPasswordAge", "msDS-PasswordComplexityEnabled", "msDS-PasswordReversibleEncryptionEnabled", "msDS-LockoutThreshold",
                "msDS-LockoutDuration", "msDS-LockoutObservationWindow", "msDS-PSOAppliesTo",
            ])
            .OrderBy(p => p.Long("msDS-PasswordSettingsPrecedence"))
            .Select(p =>
            {
                // Spalten wie bei der Domänenrichtlinie, damit beide vergleichbar sind.
                var o = new JsonObject
                {
                    ["name"] = p.String("cn"),
                    ["precedence"] = p.Long("msDS-PasswordSettingsPrecedence"),
                    ["minLength"] = p.Long("msDS-MinimumPasswordLength"),
                    ["history"] = p.Long("msDS-PasswordHistoryLength"),
                    ["complexity"] = Bool(p.String("msDS-PasswordComplexityEnabled")),
                    ["reversibleEncryption"] = Bool(p.String("msDS-PasswordReversibleEncryptionEnabled")),
                    ["lockoutThreshold"] = p.Long("msDS-LockoutThreshold"),
                    // Kann direkt Benutzer nennen (dann Personennamen): Hinweis im Dokument.
                    ["appliesTo"] = new JsonArray(p.Strings("msDS-PSOAppliesTo").Select(FirstValue).Select(x => (JsonNode?)x).ToArray()),
                };
                SetInterval(o, "maxAgeMinutes", p.Long("msDS-MaximumPasswordAge"));
                SetInterval(o, "minAgeMinutes", p.Long("msDS-MinimumPasswordAge"));
                SetInterval(o, "lockoutDurationMinutes", p.Long("msDS-LockoutDuration"));
                SetInterval(o, "lockoutWindowMinutes", p.Long("msDS-LockoutObservationWindow"));
                return (JsonNode)o;
            }).ToArray());

    public static JsonArray ReadTrusts(ILdapReader ldap, RootDse root) =>
        new(ldap.Search($"CN=System,{root.DomainDn}", "(objectClass=trustedDomain)", LdapScope.OneLevel,
                ["trustPartner", "flatName", "trustDirection", "trustType", "trustAttributes", "whenCreated", "whenChanged"])
            .OrderBy(t => t.String("trustPartner"), StringComparer.OrdinalIgnoreCase)
            .Select(t => (JsonNode)new JsonObject
            {
                ["partner"] = t.String("trustPartner"),
                ["flatName"] = t.String("flatName"),
                ["direction"] = t.Long("trustDirection"),
                ["type"] = t.Long("trustType"),
                ["attributes"] = t.Long("trustAttributes"),
                ["created"] = Time(GeneralizedTime(t.String("whenCreated"))),
                ["changed"] = Time(GeneralizedTime(t.String("whenChanged"))),
            }).ToArray());

    public static JsonArray ReadOrganizationalUnits(ILdapReader ldap, RootDse root) =>
        new(ldap.Search(root.DomainDn, "(objectClass=organizationalUnit)", LdapScope.Subtree, ["name", "description", "gPLink", "gPOptions"])
            .OrderBy(o => string.Join(",", DnParts(o.DistinguishedName).Select(p => p.Value).Reverse()), StringComparer.OrdinalIgnoreCase)
            .Select(o => (JsonNode)new JsonObject
            {
                ["dn"] = o.DistinguishedName,
                // "OU=B,OU=A,DC=…" → "A / B", wie in der Verwaltungskonsole von oben nach unten.
                ["path"] = string.Join(" / ", DnParts(o.DistinguishedName).Where(p => p.Type.Equals("OU", StringComparison.OrdinalIgnoreCase)).Select(p => p.Value).Reverse()),
                ["name"] = o.String("name"),
                ["description"] = o.String("description"),
                ["gpoLinks"] = LinksJson(o.String("gPLink")),
                ["blockInheritance"] = o.Long("gPOptions") == 1,
            }).ToArray());

    public static JsonArray ReadGpos(ILdapReader ldap, RootDse root) =>
        new(ldap.Search($"CN=Policies,CN=System,{root.DomainDn}", "(objectClass=groupPolicyContainer)", LdapScope.OneLevel,
                ["cn", "displayName", "flags", "versionNumber", "whenCreated", "whenChanged", "gPCWQLFilter"])
            .OrderBy(g => g.String("displayName"), StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var version = g.Long("versionNumber") ?? 0;
                return (JsonNode)new JsonObject
                {
                    ["guid"] = g.String("cn")?.ToUpperInvariant(),
                    ["name"] = g.String("displayName"),
                    // 0 = aktiv, 1 = Benutzerteil deaktiviert, 2 = Computerteil deaktiviert, 3 = ganz deaktiviert
                    ["flags"] = g.Long("flags"),
                    ["userVersion"] = version >> 16,
                    ["computerVersion"] = version & 0xFFFF,
                    ["hasWmiFilter"] = !string.IsNullOrEmpty(g.String("gPCWQLFilter")),
                    ["created"] = Time(GeneralizedTime(g.String("whenCreated"))),
                    ["changed"] = Time(GeneralizedTime(g.String("whenChanged"))),
                };
            }).ToArray());

    /// <summary>
    /// Privilegierte Gruppen über ihre festen SIDs (sprachunabhängig, auch bei umbenannten Gruppen) und DnsAdmins
    /// (ohne feste RID) über den Namen. Mitglieder: effektiv, also auch über verschachtelte Gruppen.
    /// </summary>
    public static JsonArray ReadPrivilegedGroups(ILdapReader ldap, RootDse root, string? domainSid)
    {
        var sids = new List<string> { "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551" };
        if (domainSid is not null)
        {
            sids.AddRange(new[] { 512, 520, 525, 526 }.Select(rid => $"{domainSid}-{rid}"));
            // Organisations-, Schema- und Organisationsschlüssel-Admins gibt es nur in der Stammdomäne.
            if (root.DomainDn.Equals(root.ForestDn, StringComparison.OrdinalIgnoreCase))
                sids.AddRange(new[] { 518, 519, 527 }.Select(rid => $"{domainSid}-{rid}"));
        }
        var filter = "(&(objectClass=group)(|" + string.Concat(sids.Select(s => $"(objectSid={SidFilterValue(new SecurityIdentifier(s))})")) + "(sAMAccountName=DnsAdmins)))";
        var groups = ldap.Search(root.DomainDn, filter, LdapScope.Subtree, ["sAMAccountName", "objectSid"]);
        var order = sids.Select((s, i) => (s, i)).ToDictionary(x => x.s, x => x.i, StringComparer.OrdinalIgnoreCase);
        var result = new JsonArray();
        string[] memberAttributes = ["sAMAccountName", "displayName", "cn", "objectClass", "userAccountControl", "lastLogonTimestamp"];
        foreach (var g in groups.OrderBy(g => order.GetValueOrDefault(Sid(g.Bytes("objectSid")) ?? "", int.MaxValue)))
        {
            var sid = Sid(g.Bytes("objectSid"));
            var members = ldap.Search(root.DomainDn, $"(memberOf:{InChain}:={Escape(g.DistinguishedName)})", LdapScope.Subtree, memberAttributes).ToList();
            // memberOf kennt die primäre Gruppe nicht: Ein Konto mit primaryGroupID 512 ist Domänen-Admin, ohne in
            // "member" zu stehen (bekannte Verschleierung). Für Domänengruppen deshalb zusätzlich danach suchen.
            if (domainSid is not null && sid is not null && sid.StartsWith(domainSid + "-", StringComparison.OrdinalIgnoreCase)
                && long.TryParse(sid[(domainSid.Length + 1)..], System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var rid))
            {
                var known = members.Select(m => m.DistinguishedName).ToHashSet(StringComparer.OrdinalIgnoreCase);
                members.AddRange(ldap.Search(root.DomainDn, $"(primaryGroupID={rid})", LdapScope.Subtree, memberAttributes)
                    .Where(m => known.Add(m.DistinguishedName)));
            }
            result.Add(new JsonObject
            {
                ["name"] = g.String("sAMAccountName"),
                ["sid"] = sid,
                // Protected Users verleiht keine Rechte, sondern schützt: im Dokument getrennt ausweisen.
                ["protective"] = sid is not null && sid.EndsWith("-525", StringComparison.Ordinal),
                ["members"] = new JsonArray(members
                    .OrderBy(m => m.String("sAMAccountName") ?? m.String("cn"), StringComparer.OrdinalIgnoreCase)
                    .Select(m => (JsonNode)new JsonObject
                    {
                        ["name"] = m.String("sAMAccountName") ?? m.String("cn"),
                        ["displayName"] = m.String("displayName"),
                        ["type"] = MemberType(m.Strings("objectClass")),
                        ["enabled"] = m.Values("userAccountControl").Count == 0 ? null : !Has(m, UacDisabled),
                        ["lastLogon"] = Time(FileTime(m.Long("lastLogonTimestamp"))),
                    }).ToArray()),
            });
        }
        return result;
    }

    private static string MemberType(IReadOnlyList<string> classes) =>
        classes.Contains("computer", StringComparer.OrdinalIgnoreCase) ? "Computer"
        : classes.Contains("group", StringComparer.OrdinalIgnoreCase) ? "Gruppe"
        : classes.Contains("foreignSecurityPrincipal", StringComparer.OrdinalIgnoreCase) ? "fremde Domäne"
        : classes.Contains("msDS-GroupManagedServiceAccount", StringComparer.OrdinalIgnoreCase) || classes.Contains("msDS-ManagedServiceAccount", StringComparer.OrdinalIgnoreCase) ? "Dienstkonto"
        : "Benutzer";

    public static IReadOnlyList<LdapEntry> SearchUsers(ILdapReader ldap, RootDse root) =>
        ldap.Search(root.DomainDn, "(&(objectCategory=person)(objectClass=user))", LdapScope.Subtree,
            ["sAMAccountName", "displayName", "userAccountControl", "lastLogonTimestamp", "pwdLastSet", "whenCreated"]);

    public static IReadOnlyList<LdapEntry> SearchComputers(ILdapReader ldap, RootDse root) =>
        ldap.Search(root.DomainDn, "(objectCategory=computer)", LdapScope.Subtree,
        [
            "name", "operatingSystem", "operatingSystemVersion", "userAccountControl", "lastLogonTimestamp", "whenCreated",
            "primaryGroupID", "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
        ]);

    /// <summary>
    /// Inaktiv: aktiviert und seit <see cref="InactiveDays"/> Tagen keine Anmeldung; nie angemeldete Konten nur, wenn sie
    /// älter sind (ein gestern angelegtes Konto ist nicht inaktiv). lastLogonTimestamp hinkt bis zu 14 Tage nach.
    /// </summary>
    private static bool IsInactive(LdapEntry e, DateTimeOffset cutoff)
    {
        if (Has(e, UacDisabled)) return false;
        var last = FileTime(e.Long("lastLogonTimestamp"));
        if (last is not null) return last < cutoff;
        return GeneralizedTime(e.String("whenCreated")) is { } created && created < cutoff;
    }

    /// <summary>Benutzerstatistik und die Namenslisten (inaktiv, Kennwort läuft nie ab), nur aktivierte Konten.</summary>
    public static JsonObject UserStatistics(IReadOnlyList<LdapEntry> users, DateTimeOffset now)
    {
        var cutoff = now.AddDays(-InactiveDays);
        var enabled = users.Where(u => !Has(u, UacDisabled)).ToList();
        return new JsonObject
        {
            ["total"] = users.Count,
            ["enabled"] = enabled.Count,
            ["disabled"] = users.Count - enabled.Count,
            ["inactiveDays"] = InactiveDays,
            ["neverLoggedOn"] = enabled.Count(u => FileTime(u.Long("lastLogonTimestamp")) is null),
            ["passwordNotRequired"] = enabled.Count(u => Has(u, UacPasswordNotRequired)),
            ["inactive"] = new JsonArray(enabled.Where(u => IsInactive(u, cutoff))
                .OrderBy(u => u.String("sAMAccountName"), StringComparer.OrdinalIgnoreCase)
                .Select(u => (JsonNode)new JsonObject
                {
                    ["name"] = u.String("sAMAccountName"),
                    ["displayName"] = u.String("displayName"),
                    ["lastLogon"] = Time(FileTime(u.Long("lastLogonTimestamp"))),
                    ["created"] = Time(GeneralizedTime(u.String("whenCreated"))),
                }).ToArray()),
            ["passwordNeverExpires"] = new JsonArray(enabled.Where(u => Has(u, UacPasswordNeverExpires))
                .OrderBy(u => u.String("sAMAccountName"), StringComparer.OrdinalIgnoreCase)
                .Select(u => (JsonNode)new JsonObject
                {
                    ["name"] = u.String("sAMAccountName"),
                    ["displayName"] = u.String("displayName"),
                    ["passwordLastSet"] = Time(FileTime(u.Long("pwdLastSet"))),
                }).ToArray()),
        };
    }

    /// <summary>Computerstatistik: Betriebssysteme, inaktive Konten, LAPS-Abdeckung (nur Ablaufzeit vorhanden ja/nein).</summary>
    public static JsonObject ComputerStatistics(IReadOnlyList<LdapEntry> computers, DateTimeOffset now)
    {
        var cutoff = now.AddDays(-InactiveDays);
        var enabled = computers.Where(c => !Has(c, UacDisabled)).ToList();
        // DCs (primäre Gruppe 516, RODC 521) haben kein LAPS-Konto: aus der Abdeckung herausrechnen.
        var members = enabled.Where(c => c.Long("primaryGroupID") is not (516 or 521)).ToList();
        return new JsonObject
        {
            ["total"] = computers.Count,
            ["enabled"] = enabled.Count,
            ["disabled"] = computers.Count - enabled.Count,
            ["inactiveDays"] = InactiveDays,
            ["lapsEligible"] = members.Count,
            ["lapsLegacy"] = members.Count(c => c.Values("ms-Mcs-AdmPwdExpirationTime").Count > 0),
            ["lapsWindows"] = members.Count(c => c.Values("msLAPS-PasswordExpirationTime").Count > 0),
            // Während einer Umstellung können beide gesetzt sein: jeden Computer nur einmal zählen.
            ["lapsAny"] = members.Count(c => c.Values("ms-Mcs-AdmPwdExpirationTime").Count > 0 || c.Values("msLAPS-PasswordExpirationTime").Count > 0),
            ["operatingSystems"] = new JsonArray(enabled
                .GroupBy(c => c.String("operatingSystem") ?? "(unbekannt)", StringComparer.OrdinalIgnoreCase)
                .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                .Select(g => (JsonNode)new JsonObject { ["name"] = g.Key, ["count"] = g.Count() }).ToArray()),
            ["inactive"] = new JsonArray(enabled.Where(c => IsInactive(c, cutoff))
                .OrderBy(c => c.String("name"), StringComparer.OrdinalIgnoreCase)
                .Select(c => (JsonNode)new JsonObject
                {
                    ["name"] = c.String("name"),
                    ["operatingSystem"] = c.String("operatingSystem"),
                    ["lastLogon"] = Time(FileTime(c.Long("lastLogonTimestamp"))),
                }).ToArray()),
        };
    }

    /// <summary>
    /// Hinweise auf Entra Connect / Cloud Sync: deren Dienstkonten im lokalen AD (keine Cloudabfrage).
    /// Nicht "Sync_*": Diese Konten legt Entra Connect in Entra ID an, lokal träfe das Muster fremde Konten.
    /// </summary>
    public static JsonArray ReadEntraConnect(ILdapReader ldap, RootDse root) =>
        new(ldap.Search(root.DomainDn, "(|(sAMAccountName=MSOL_*)(sAMAccountName=AAD_*)(sAMAccountName=provAgentgMSA*))",
                LdapScope.Subtree, ["sAMAccountName", "description", "whenCreated"])
            .OrderBy(a => a.String("sAMAccountName"), StringComparer.OrdinalIgnoreCase)
            .Select(a => (JsonNode)new JsonObject
            {
                ["account"] = a.String("sAMAccountName"),
                ["description"] = a.String("description"),
                ["created"] = Time(GeneralizedTime(a.String("whenCreated"))),
            }).ToArray());

    private static JsonArray LinksJson(string? gPLink) =>
        new(GpoLinks(gPLink).Select(l => (JsonNode)new JsonObject
        {
            ["gpo"] = l.Guid,
            ["disabled"] = l.Disabled,
            ["enforced"] = l.Enforced,
        }).ToArray());

    private static bool? Bool(string? v) =>
        v is null ? null : v.Equals("TRUE", StringComparison.OrdinalIgnoreCase);
}
