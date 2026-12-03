using System.Globalization;
using System.Text.Json.Nodes;
using System.Xml.Linq;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Firewall.FirewallData;
using P = ItDoku.Transports.Http.FirewallApiPolicy;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// Palo Alto PAN-OS über die XML-API: laufende Konfiguration der freigegebenen Zweige (nur vsys1) und drei Anzeigebefehle.
/// Die Konfiguration enthält Geheimnisse (phash, PSK, Community, Schlüssel von GlobalProtect und manuellen Tunneln); übernommen
/// werden nur einzelne, benannte Felder, nie ein ganzer Zweig.
/// </summary>
internal static class PanOsReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeFirewallApi api, FirewallData data, CancellationToken ct)
    {
        // Erste Anfrage außerhalb eines Abschnitts: Eine Ablehnung des Schlüssels soll den Auftrag beenden, nicht als Hinweis enden.
        ctx.Step("Systeminformationen lesen");
        var info = (await api.PanOpAsync(P.PanSystemInfo, ct).ConfigureAwait(false)).Element("system")
                   ?? throw new InvalidOperationException("Gerät antwortet nicht wie eine PAN-OS-Firewall (show system info ohne <system>).");
        SetText(data.System, "hostname", T(info, "hostname"));
        SetText(data.System, "model", T(info, "model") is { } model ? "Palo Alto " + model : null);
        SetText(data.System, "serial", T(info, "serial"));
        SetText(data.System, "version", T(info, "sw-version") is { } sw ? "PAN-OS " + sw : null);
        ctx.MarkLoginAccepted();
        if (T(info, "multi-vsys") == "on")
            ctx.Output.Warnings.Add("PAN-OS mit mehreren virtuellen Systemen: gelesen wurde nur vsys1; Regeln und Objekte anderer vsys fehlen im Dokument.");

        string? haState = null;
        await ctx.SectionAsync("Hochverfügbarkeit lesen", async () =>
        {
            var ha = await api.PanOpAsync(P.PanHaState, ct).ConfigureAwait(false);
            if (T(ha, "enabled") == "no") SetText(data.System, "ha", "kein Cluster");
            else if (ha.Element("group") is { } group)
            {
                haState = T(group.Element("local-info"), "state");
                SetText(data.System, "ha", $"{T(group, "mode") ?? "Cluster"} (dieses Gerät: {haState ?? "?"})");
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Routen lesen", async () =>
        {
            var routers = Entries(await Branch(api, P.PanDevice + "/network/virtual-router", ct).ConfigureAwait(false)).ToList();
            foreach (var vr in routers)
                foreach (var r in Entries(vr.Element("routing-table")?.Element("ip")?.Element("static-route")))
                {
                    var row = new JsonObject();
                    SetText(row, "destination", T(r, "destination"));
                    var hop = r.Element("nexthop");
                    SetText(row, "gateway", hop?.Element("discard") is not null ? "verwerfen (discard)"
                        : T(hop, "ip-address") ?? T(hop, "fqdn") ?? (T(hop, "next-vr") is { } next ? "virtueller Router " + next : null));
                    SetText(row, "interface", T(r, "interface"));
                    if (Long(T(r, "admin-dist")) is { } dist) row["distance"] = dist;
                    SetText(row, "comment", routers.Count > 1 ? "Virtueller Router " + Name(vr) : null);
                    Add(data.Routes, row);
                }
            // Ab PAN-OS 10.2 mit „Advanced Routing“ stehen Routen unter logical-router: Eine leere Tabelle hieße sonst „keine Routen“.
            if (routers.Count == 0)
                ctx.Output.Warnings.Add("Routen nicht gelesen: kein virtueller Router konfiguriert (bei „Advanced Routing“ liest ITDoku die logischen Router nicht).");
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Schnittstellen lesen", async () =>
        {
            var root = await Branch(api, P.PanDevice + "/network/interface", ct).ConfigureAwait(false);
            foreach (var kind in new[] { "ethernet", "aggregate-ethernet" })
                foreach (var e in Entries(root?.Element(kind)))
                {
                    var mode = e.Elements().FirstOrDefault(x => x.Name.LocalName is "layer3" or "layer2" or "virtual-wire" or "tap" or "ha" or "decrypt-mirror" or "aggregate-group");
                    Add(data.Interfaces, Interface(Name(e), mode?.Name.LocalName == "aggregate-group" ? "Teil von " + T(e, "aggregate-group") : mode?.Name.LocalName,
                        mode, null, null, T(e, "comment")));
                    foreach (var unit in Entries(mode?.Element("units")))
                        Add(data.Interfaces, Interface(Name(unit), "Subinterface", unit, Name(e), Long(T(unit, "tag")), T(unit, "comment")));
                }
            foreach (var kind in new[] { "vlan", "loopback", "tunnel" })
                foreach (var unit in Entries(root?.Element(kind)?.Element("units")))
                    Add(data.Interfaces, Interface(Name(unit), kind, unit, null, null, T(unit, "comment")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Zonen lesen", async () =>
        {
            foreach (var z in Entries(await Branch(api, P.PanVsys + "/zone", ct).ConfigureAwait(false)))
                Add(data.Zones, new JsonObject
                {
                    ["name"] = NetCli.NetCliParser.Text(Name(z)),
                    ["interfaces"] = List(z.Element("network")?.Elements().SelectMany(n => n.Elements("member")).Select(m => Text(m)) ?? [], normalizeAny: false),
                });
        }).ConfigureAwait(false);

        await ctx.SectionAsync(ItDoku.Core.Model.FirewallSections.Rules, async () =>
        {
            var hits = new Dictionary<string, (long Hits, long LastHit)>(StringComparer.Ordinal);
            await ctx.SectionAsync("Trefferzähler lesen", async () =>
            {
                var result = await api.PanOpAsync(P.PanRuleHits, ct).ConfigureAwait(false);
                // Nur die Einträge der Regeln selbst tragen „hit-count“; vsys und Regelbasis sind ebenfalls „entry“.
                foreach (var e in result.Descendants("entry").Where(e => e.Element("hit-count") is not null))
                    if (Name(e) is { } name && Long(T(e, "hit-count")) is { } count)
                        hits[name] = (count, Long(T(e, "last-hit-timestamp")) ?? 0);
                data.HitCounts = hits.Count > 0;
                // Eine passive (oder ausgesetzte) HA-Einheit leitet keinen Verkehr: Ihre Zähler sagen nichts über die Regeln.
                if (haState is not null && !haState.StartsWith("active", StringComparison.Ordinal) && hits.Count > 0)
                {
                    data.HitCounts = false;
                    ctx.Output.Warnings.Add($"Trefferzähler nicht ausgewertet: Dieses Gerät ist im HA-Zustand „{haState}“ und leitet keinen Verkehr; Treffer zeigt die aktive Einheit.");
                }
            }).ConfigureAwait(false);

            var position = 0;
            foreach (var r in Entries(await Branch(api, P.PanVsys + "/rulebase/security/rules", ct).ConfigureAwait(false)))
            {
                var row = new JsonObject { ["position"] = ++position };
                var name = Name(r);
                SetText(row, "name", name);
                row["enabled"] = T(r, "disabled") != "yes";
                // Ohne Angabe keine Annahme: eine unbekannte Aktion löst keinen Hinweis aus.
                SetText(row, "action", T(r, "action") switch
                {
                    "allow" => "allow",
                    "deny" => "deny",
                    "drop" => "drop",
                    "reset-client" or "reset-server" or "reset-both" => "reject",
                    var other => other,
                });
                row["from"] = List(Members(r, "from"));
                row["to"] = List(Members(r, "to"));
                row["source"] = Negated(r, "negate-source", Members(r, "source"));
                row["destination"] = Negated(r, "negate-destination", Members(r, "destination"));
                // „application-default“ (Standardports der Anwendung) ist kein „any“ und bleibt wörtlich stehen.
                row["service"] = List(Members(r, "service"));
                // URL-Kategorien schränken wie Anwendungen ein: Eine Regel nur für eine Kategorie erlaubt nicht jeden Verkehr.
                var apps = Members(r, "application").ToList();
                var categories = Members(r, "category").OfType<string>().Where(c => AnyName(c) != "any").Select(c => "Kategorie " + c).ToList();
                row["application"] = List(categories.Count > 0 ? apps.Where(a => a is null || AnyName(a) != "any").Concat(categories) : apps);
                // „any“ heißt: auch ohne Anmeldung; „known-user“, „unknown“ und echte Benutzer oder Gruppen schränken ein.
                var users = Members(r, "source-user").OfType<string>().Where(u => AnyName(u) != "any").ToList();
                if (users.Count > 0) row["users"] = List(users, normalizeAny: false);
                // PAN-OS protokolliert das Sitzungsende ohne Angabe; nur ein ausdrückliches „no“ schaltet es ab.
                var logEnd = T(r, "log-end") != "no";
                var logStart = T(r, "log-start") == "yes";
                row["log"] = logEnd || logStart;
                if (!logEnd && logStart) row["logMode"] = "nur Sitzungsbeginn";
                SetText(row, "comment", Free(T(r, "description")));
                if (name is not null && hits.TryGetValue(name, out var h))
                {
                    row["hits"] = h.Hits;
                    if (h.LastHit > 0)
                        row["lastHit"] = DateTimeOffset.FromUnixTimeSeconds(h.LastHit).ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
                }
                Add(data.Rules, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Adressobjekte lesen", async () =>
        {
            foreach (var (xpath, shared) in new[] { (P.PanVsys + "/address", false), ("/config/shared/address", true) })
                foreach (var a in Entries(await Branch(api, xpath, ct).ConfigureAwait(false)))
                {
                    var type = a.Elements().FirstOrDefault(x => x.Name.LocalName is "ip-netmask" or "ip-range" or "ip-wildcard" or "fqdn");
                    Add(data.Addresses, Object(Name(a), Shared(type?.Name.LocalName, shared), type is null ? null : Text(type), T(a, "description")));
                }
            foreach (var (xpath, shared) in new[] { (P.PanVsys + "/address-group", false), ("/config/shared/address-group", true) })
                foreach (var g in Entries(await Branch(api, xpath, ct).ConfigureAwait(false)))
                    Add(data.Addresses, Object(Name(g), Shared("Gruppe", shared),
                        g.Element("dynamic") is { } dyn ? "dynamisch: " + T(dyn, "filter") : string.Join(", ", Members(g, "static").OfType<string>()),
                        T(g, "description")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Dienstobjekte lesen", async () =>
        {
            foreach (var (xpath, shared) in new[] { (P.PanVsys + "/service", false), ("/config/shared/service", true) })
                foreach (var s in Entries(await Branch(api, xpath, ct).ConfigureAwait(false)))
                {
                    var protocol = s.Element("protocol")?.Elements().FirstOrDefault();
                    Add(data.Services, Object(Name(s), Shared(protocol?.Name.LocalName.ToUpperInvariant(), shared),
                        protocol is null ? null : $"{protocol.Name.LocalName.ToUpperInvariant()} {T(protocol, "port")}".Trim(), T(s, "description")));
                }
            foreach (var (xpath, shared) in new[] { (P.PanVsys + "/service-group", false), ("/config/shared/service-group", true) })
                foreach (var g in Entries(await Branch(api, xpath, ct).ConfigureAwait(false)))
                    Add(data.Services, Object(Name(g), Shared("Gruppe", shared), string.Join(", ", Members(g, "members").OfType<string>()), null));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("NAT lesen", async () =>
        {
            foreach (var r in Entries(await Branch(api, P.PanVsys + "/rulebase/nat/rules", ct).ConfigureAwait(false)))
            {
                var row = new JsonObject();
                SetText(row, "name", Name(r));
                var source = r.Element("source-translation")?.Elements().FirstOrDefault();
                var destination = r.Element("destination-translation") ?? r.Element("dynamic-destination-translation");
                var type = (source, destination) switch
                {
                    (not null, not null) => "Quell- und Ziel-NAT",
                    (not null, null) => "Quell-NAT",
                    (null, not null) => "Ziel-NAT",
                    _ => "ohne Umsetzung",
                };
                // Bidirektionales statisches NAT macht den inneren Host auch von außen erreichbar.
                if (source?.Name.LocalName == "static-ip" && T(source, "bi-directional") == "yes") type += " (bidirektional, auch eingehend)";
                SetText(row, "type", type + (T(r, "disabled") == "yes" ? " (deaktiviert)" : ""));
                SetText(row, "interface", T(r, "to-interface") is { } itf and not "any" ? itf
                    : Join(Members(r, "to")) is { } zones ? "Zone " + zones : null);
                // In NAT-Regeln ist der Dienst ein einzelner Wert, keine Liste.
                var service = T(r, "service") ?? string.Join(", ", Members(r, "service").OfType<string>());
                SetText(row, "original", $"{Join(Members(r, "source")) ?? "?"} → {Join(Members(r, "destination")) ?? "?"}" + (service is "" or "any" ? "" : $" ({service})"));
                var translated = new List<string>();
                if (source is not null)
                    translated.Add("Quelle " + (source.Element("interface-address") is { } ia ? "Adresse von " + T(ia, "interface")
                        : source.Element("translated-address") is { } ta ? Join(ta.Elements("member").Select(m => Text(m))) ?? Text(ta) ?? "?"
                        : "?"));
                if (destination is not null)
                    translated.Add("Ziel " + (T(destination, "translated-address") ?? "?") + (T(destination, "translated-port") is { } port ? ":" + port : ""));
                SetText(row, "translated", translated.Count > 0 ? string.Join("; ", translated) : null);
                SetText(row, "comment", Free(T(r, "description")));
                Add(data.Nat, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("VPN lesen", async () =>
        {
            // Gateways nur nach Name, Gegenstelle, Version und Art der Anmeldung; der PSK steht im selben Zweig und bleibt dort.
            // Fehlen sie (z. B. Rechte), stehen die Tunnel trotzdem im Dokument.
            var gateways = new Dictionary<string, (string? Remote, string? Ike, string? Auth)>(StringComparer.Ordinal);
            await ctx.SectionAsync("IKE-Gateways lesen", async () =>
            {
                foreach (var g in Entries(await Branch(api, P.PanDevice + "/network/ike/gateway", ct).ConfigureAwait(false)))
                {
                    var peer = g.Element("peer-address");
                    var remote = peer?.Element("dynamic") is not null ? "dynamisch (Einwahl)" : T(peer, "ip") ?? T(peer, "fqdn");
                    var version = T(g.Element("protocol"), "version") switch { "ikev1" => "IKEv1", "ikev2" => "IKEv2", "ikev2-preferred" => "IKEv2 (bevorzugt)", var v => v };
                    var auth = g.Element("authentication")?.Elements().FirstOrDefault()?.Name.LocalName switch
                    {
                        "pre-shared-key" => "PSK",
                        "certificate" => "Zertifikat",
                        var other => other,
                    };
                    if (Name(g) is { } name) gateways[name] = (remote, version, auth);
                }
            }).ConfigureAwait(false);
            foreach (var t in Entries(await Branch(api, P.PanDevice + "/network/tunnel/ipsec", ct).ConfigureAwait(false)))
            {
                var row = new JsonObject();
                SetText(row, "name", Name(t));
                row["type"] = "IPsec";
                var auto = t.Element("auto-key");
                var gw = Entries(auto?.Element("ike-gateway")).Select(Name).FirstOrDefault();
                if (gw is not null && gateways.TryGetValue(gw, out var g))
                {
                    SetText(row, "remote", g.Remote);
                    SetText(row, "ike", g.Ike);
                    SetText(row, "auth", g.Auth);
                }
                else if (t.Element("manual-key") is not null) SetText(row, "auth", "manuelle Schlüssel");
                SetText(row, "interface", T(t, "tunnel-interface"));
                SetText(row, "proposal", T(auto, "ipsec-crypto-profile"));
                var nets = Entries(auto?.Element("proxy-id")).Select(p => $"{T(p, "local") ?? "?"} ↔ {T(p, "remote") ?? "?"}").ToList();
                if (nets.Count > 0) row["networks"] = List(nets, normalizeAny: false);
                SetText(row, "comment", Free(T(t, "comment")));
                Add(data.Vpn, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("GlobalProtect lesen", async () =>
        {
            var gp = await Branch(api, P.PanVsys + "/global-protect", ct).ConfigureAwait(false);
            var portals = Entries(gp?.Element("global-protect-portal"))
                .Select(p => $"Portal {Name(p)} ({T(p.Element("portal-config")?.Element("local-address"), "interface") ?? "?"})");
            var gpGateways = Entries(gp?.Element("global-protect-gateway")).Select(g => $"Gateway {Name(g)} ({T(g.Element("local-address"), "interface") ?? "?"})");
            var parts = portals.Concat(gpGateways).ToList();
            SetText(data.Settings, "remoteAccess", parts.Count == 0 ? "GlobalProtect: nicht eingerichtet" : "GlobalProtect: " + string.Join(", ", parts));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Dienste lesen (DNS, NTP, Syslog, SNMP)", async () =>
        {
            var system = await Branch(api, P.PanDevice + "/deviceconfig/system", ct).ConfigureAwait(false);
            if (system is null) return;
            var dns = system.Element("dns-setting")?.Element("servers");
            data.Settings["dns"] = List([T(dns, "primary"), T(dns, "secondary")], normalizeAny: false);
            var ntp = system.Element("ntp-servers");
            // Nur die Adresse: Der NTP-Schlüssel (authentication-type) steht im selben Zweig.
            data.Settings["ntp"] = List([T(ntp?.Element("primary-ntp-server"), "ntp-server-address"), T(ntp?.Element("secondary-ntp-server"), "ntp-server-address")], normalizeAny: false);
            // Die Community ist das Geheimnis: nur ob es eine gibt.
            data.Settings["snmpV2c"] = system.Element("snmp-setting")?.Element("access-setting")?.Element("version")?.Element("v2c") is not null;
            // Panorama empfängt die Protokolle verwalteter Firewalls; zählt wie ein Syslog-Server.
            var panorama = new[] { T(system, "panorama-server"), T(system, "panorama-server-2"), T(system.Element("panorama")?.Element("local-panorama"), "panorama-server"),
                                   T(system.Element("panorama")?.Element("local-panorama"), "panorama-server-2") }.OfType<string>().Distinct(StringComparer.Ordinal).ToList();
            if (panorama.Count > 0)
                ctx.Output.Warnings.Add("Von Panorama verwaltet: Pre- und Post-Regeln aus Panorama fehlen im Dokument, die Hinweise gelten nur für die lokalen Regeln; "
                                        + "ob per Template verteilte Einstellungen (z. B. NTP, DNS) vollständig gelesen werden, ist nicht geprüft.");
            var targets = panorama.Select(p => "Panorama " + p).ToList();
            // Ein Serverprofil heißt noch nicht, dass Protokolle dorthin gehen (dafür braucht es ein Weiterleitungsprofil).
            foreach (var profile in Entries(await Branch(api, "/config/shared/log-settings/syslog", ct).ConfigureAwait(false)))
                foreach (var server in Entries(profile.Element("server")))
                    if (T(server, "server") is { } address) targets.Add(address);
            data.Settings["syslog"] = List(targets, normalizeAny: false);
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Administratoren lesen", async () =>
        {
            // Nur Name und Rolle: Der Zweig enthält auch den Kennwort-Hash (phash) und SSH-Schlüssel.
            foreach (var a in Entries(await Branch(api, "/config/mgt-config/users", ct).ConfigureAwait(false)))
            {
                var row = new JsonObject();
                SetText(row, "name", Name(a));
                var role = a.Element("permissions")?.Element("role-based")?.Elements().FirstOrDefault();
                SetText(row, "profile", role?.Name.LocalName switch
                {
                    null => null,
                    "custom" => "eigene Rolle " + (T(role, "profile") ?? "?"),
                    var r => r,
                });
                Add(data.Admins, row);
            }
        }).ConfigureAwait(false);
    }

    /// <summary>Inhalt eines Konfigurationszweigs: das eine Element in &lt;result&gt;; null, wenn der Zweig nicht konfiguriert ist.</summary>
    private static async Task<XElement?> Branch(SafeFirewallApi api, string xpath, CancellationToken ct) =>
        (await api.PanConfigAsync(xpath, ct).ConfigureAwait(false)).Elements().FirstOrDefault();

    private static IEnumerable<XElement> Entries(XElement? e) => e?.Elements("entry") ?? [];

    private static string? Name(XElement e) => Clean(e.Attribute("name")?.Value);

    private static string? Text(XElement e) => e.HasElements ? null : Clean(e.Value);

    private static string? T(XElement? e, string child) => e?.Element(child) is { } c ? Text(c) : null;

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    /// <summary>Werte einer Liste wie &lt;source&gt;&lt;member&gt;…&lt;/member&gt;&lt;/source&gt;.</summary>
    private static IEnumerable<string?> Members(XElement e, string child) => e.Element(child)?.Elements("member").Select(Text) ?? [];

    private static string? Join(IEnumerable<string?> values) =>
        values.OfType<string>().ToList() is { Count: > 0 } list ? string.Join(", ", list.Select(AnyName)) : null;

    private static long? Long(string? s) => long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static JsonArray Negated(XElement rule, string negateKey, IEnumerable<string?> names) =>
        T(rule, negateKey) == "yes" ? List(names.OfType<string>().Select(n => "nicht " + AnyName(n)), normalizeAny: false) : List(names);

    private static string? Shared(string? type, bool shared) => shared ? (type is null ? "gemeinsam" : type + ", gemeinsam") : type;

    private static JsonObject Interface(string? name, string? type, XElement? config, string? parent, long? vlan, string? comment)
    {
        var row = new JsonObject();
        SetText(row, "name", name);
        SetText(row, "type", type);
        var ips = Entries(config?.Element("ip")).Select(Name).OfType<string>().ToList();
        if (config?.Element("dhcp-client") is { } dhcp && T(dhcp, "enable") != "no") ips.Add("DHCP");
        if (config?.Element("pppoe") is { } pppoe && T(pppoe, "enable") != "no") ips.Add("PPPoE");
        SetText(row, "address", ips.Count > 0 ? string.Join(", ", ips) : null);
        SetText(row, "parent", parent);
        if (vlan is > 0) row["vlan"] = vlan;
        SetText(row, "description", Free(comment));
        // Nur der Name des Verwaltungsprofils: Welche Dienste es erlaubt, steht in einem Zweig, den ITDoku nicht liest.
        if (T(config, "interface-management-profile") is { } profile) row["access"] = List(["Profil " + profile], normalizeAny: false);
        return row;
    }

    private static JsonObject Object(string? name, string? type, string? value, string? comment)
    {
        var row = new JsonObject();
        SetText(row, "name", name);
        SetText(row, "type", type);
        SetText(row, "value", value);
        SetText(row, "comment", Free(comment));
        return row;
    }
}
