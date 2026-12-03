using System.Text.Json.Nodes;
using System.Xml.Linq;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Firewall.FirewallData;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// Sophos Firewall (SFOS) über die XML-API: je Entity ein &lt;Get&gt; ohne Filter. Die Antworten enthalten Geheimnisse
/// (Kennwort-Hashes der Benutzer, PSK und Kennwörter von VPN und PPPoE; bei SNMP ist der Name der Community das Geheimnis)
/// und personenbezogene Daten (alle Benutzer mit Namen und E-Mail); übernommen werden nur einzelne, benannte Felder.
/// Modell, Seriennummer, Firmware und HA-Zustand liefert keine freigegebene Entity.
/// </summary>
internal static class SophosReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeFirewallApi api, FirewallData data, CancellationToken ct)
    {
        // Erste Anfrage außerhalb eines Abschnitts: Eine abgelehnte Anmeldung (oder ein Gerät, das keine Sophos ist) beendet
        // den Auftrag. Fehlt dem Profil nur das Recht auf diese Entity, ist die Anmeldung trotzdem bestätigt: dann ein Hinweis.
        ctx.Step("Grundeinstellungen lesen");
        try
        {
            foreach (var s in await api.SophosGetAsync("AdminSettings", ct).ConfigureAwait(false))
                SetText(data.System, "hostname", T(s.Element("HostnameSettings"), "HostName"));
        }
        catch (IOException ex) when (api.SophosLoginAccepted)
        {
            ctx.Output.Warnings.Add("Grundeinstellungen lesen: " + ex.Message);
            ctx.Output.Status = CollectStatus.Partial;
        }
        ctx.MarkLoginAccepted();

        // Zonen zuerst: Welche Verwaltungsdienste eine Schnittstelle erreichbar macht, steht bei Sophos an ihrer Zone.
        var zones = new Dictionary<string, (bool Wan, List<string> Admin, List<string> Other)>(StringComparer.OrdinalIgnoreCase);
        var zoneMembers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        await ctx.SectionAsync("Zonen lesen", async () =>
        {
            foreach (var z in await api.SophosGetAsync("Zone", ct).ConfigureAwait(false))
            {
                if (T(z, "Name") is not { } name) continue;
                var access = z.Element("ApplianceAccess");
                var admin = Enabled(access?.Element("AdminServices"), ("HTTPS", "HTTPS"), ("SSH", "SSH"), ("Telnet", "Telnet"))
                    .Concat(Enabled(access?.Element("OtherServices"), ("SNMP", "SNMP"))).ToList();
                var other = Enabled(access?.Element("NetworkServices"), ("Ping", "Ping"), ("DNS", "DNS"))
                    .Concat(Enabled(access?.Element("OtherServices"), ("UserPortal", "Benutzerportal")))
                    .Concat(Enabled(access?.Element("VPNServices"), ("SSLVPN", "SSL-VPN"), ("IPsec", "IPsec"), ("VPNPortal", "VPN-Portal"))).ToList();
                // Die eingebaute WAN-Zone hat den Typ „WAN“ (eigene Zonen nur LAN oder DMZ); fehlt der Typ, zählt der Name.
                var wan = string.Equals(T(z, "Type") ?? name, "WAN", StringComparison.OrdinalIgnoreCase);
                // Ohne Gerätedienste ließe sich die Verwaltung über WAN nicht prüfen: sagen statt schweigen.
                if (wan && access is null)
                    Unrecognized(ctx, $"Zone {name}: keine Gerätedienste geliefert, Verwaltung über WAN nicht geprüft");
                zones[name] = (wan, admin, other);
                zoneMembers.TryAdd(name, []);
            }
        }).ConfigureAwait(false);

        void AddInterface(JsonObject row, string? zone)
        {
            if (zone is not null)
            {
                SetText(row, "role", "Zone " + zone);
                if (zones.TryGetValue(zone, out var z))
                {
                    if (z.Admin.Count + z.Other.Count > 0) row["access"] = List(z.Admin.Concat(z.Other), normalizeAny: false);
                    if (z.Wan && z.Admin.Count > 0) row["wanAccess"] = List(z.Admin, normalizeAny: false);
                }
                if (row["name"]?.ToString() is { } name)
                    (zoneMembers.TryGetValue(zone, out var list) ? list : zoneMembers[zone] = []).Add(name);
            }
            Add(data.Interfaces, row);
        }

        await ctx.SectionAsync("Schnittstellen lesen", async () =>
        {
            foreach (var i in await api.SophosGetAsync("Interface", ct).ConfigureAwait(false))
            {
                var row = new JsonObject();
                SetText(row, "name", T(i, "Hardware") ?? T(i, "Name"));
                SetText(row, "type", "physisch");
                SetText(row, "address", Address(i));
                SetText(row, "status", T(i, "Status") ?? T(i, "InterfaceStatus"));
                SetText(row, "description", T(i, "Name") is { } n && n != T(i, "Hardware") ? Free(n) : null);
                AddInterface(row, Zone(i));
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("LAGs lesen", async () =>
        {
            foreach (var l in await api.SophosGetAsync("LAG", ct).ConfigureAwait(false))
            {
                var row = new JsonObject();
                SetText(row, "name", T(l, "Hardware") ?? T(l, "Name"));
                var members = Items(l, "MemberInterface", "Interface").ToList();
                SetText(row, "type", $"LAG ({T(l, "Mode") ?? "?"}{(members.Count > 0 ? "; " + string.Join(", ", members) : "")})");
                SetText(row, "address", Address(l));
                SetText(row, "status", T(l, "InterfaceStatus"));
                AddInterface(row, Zone(l));
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("VLANs lesen", async () =>
        {
            foreach (var v in await api.SophosGetAsync("VLAN", ct).ConfigureAwait(false))
            {
                var row = new JsonObject();
                SetText(row, "name", T(v, "Hardware") ?? T(v, "Name"));
                SetText(row, "type", "VLAN");
                SetText(row, "address", Address(v));
                SetText(row, "parent", T(v, "Interface"));
                if (Long(T(v, "VLANID")) is { } id and > 0) row["vlan"] = id;
                SetText(row, "status", T(v, "Status") ?? T(v, "InterfaceStatus"));
                AddInterface(row, Zone(v));
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Aliase lesen", async () =>
        {
            foreach (var a in await api.SophosGetAsync("Alias", ct).ConfigureAwait(false))
            {
                var row = new JsonObject();
                SetText(row, "name", T(a, "Name"));
                SetText(row, "type", "Alias");
                SetText(row, "address", T(a, "IPFamily") == "IPv6" ? Join([T(a, "IPv6"), T(a, "Prefix")], "/") : FortiGateReader.Address(Join([T(a, "IPAddress"), T(a, "Netmask")], " ")));
                SetText(row, "parent", T(a, "Interface"));
                Add(data.Interfaces, row);
            }
        }).ConfigureAwait(false);

        foreach (var (name, members) in zoneMembers)
            Add(data.Zones, new JsonObject { ["name"] = name, ["interfaces"] = List(members, normalizeAny: false) });

        await ctx.SectionAsync(ItDoku.Core.Model.FirewallSections.Rules, async () =>
        {
            var position = 0;
            foreach (var r in await api.SophosGetAsync("FirewallRule", ct).ConfigureAwait(false))
            {
                // Reihenfolge wie geliefert; Regelgruppen liest ITDoku nicht.
                var row = new JsonObject { ["position"] = ++position };
                SetText(row, "name", T(r, "Name"));
                SetBool(row, "enabled", OnOff(T(r, "Status")));
                SetText(row, "comment", Free(T(r, "Description")));
                var policy = r.Element("NetworkPolicy") ?? r.Element("UserPolicy");
                if (policy is null)
                {
                    // Webserver-Schutz (HTTPBased) hat einen eigenen Aufbau; ohne Aktion löst die Regel keinen Hinweis aus.
                    SetText(row, "comment", Join(["Webserver-Schutz (WAF)", row["comment"]?.ToString()], "; "));
                    Add(data.Rules, row);
                    continue;
                }
                // Ohne Angabe keine Annahme: eine unbekannte Aktion löst keinen Hinweis aus.
                SetText(row, "action", T(policy, "Action") switch
                {
                    "Accept" => "allow",
                    "Drop" => "drop",
                    "Reject" => "reject",
                    var other => other,
                });
                var except = policy.Element("Exclusions");
                // Eine leere Liste heißt in der Oberfläche „Any“; Ausnahmen schränken ein wie bei PAN-OS die Negation.
                row["from"] = Matches(Items(policy, "SourceZones", "Zone"), Items(except, "SourceZones", "Zone"));
                row["to"] = Matches(Items(policy, "DestinationZones", "Zone"), Items(except, "DestinationZones", "Zone"));
                row["source"] = Matches(Items(policy, "SourceNetworks", "Network"), Items(except, "SourceNetworks", "Network"));
                row["destination"] = Matches(Items(policy, "DestinationNetworks", "Network"), Items(except, "DestinationNetworks", "Network"));
                row["service"] = Matches(Items(policy, "Services", "Service"), Items(except, "Services", "Service"));
                // Benutzer und Gruppen gelten nur, wenn die Regel die Identität prüft.
                if (T(policy, "MatchIdentity") == "Enable" || r.Element("UserPolicy") is not null)
                {
                    var users = Items(policy, "Identity", "Member").Where(u => AnyName(u) != "any").ToList();
                    if (users.Count > 0) row["users"] = List(users, normalizeAny: false);
                }
                SetBool(row, "log", OnOff(T(policy, "LogTraffic")));
                Add(data.Rules, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Adressobjekte lesen", async () =>
        {
            foreach (var h in await api.SophosGetAsync("IPHost", ct).ConfigureAwait(false))
            {
                var (type, value) = T(h, "HostType") switch
                {
                    "IP" => ("Host", T(h, "IPAddress")),
                    "Network" => ("Netz", FortiGateReader.Address(Join([T(h, "IPAddress"), T(h, "Subnet")], " "))),
                    "IPRange" => ("Bereich", Join([T(h, "StartIPAddress"), T(h, "EndIPAddress")], " – ")),
                    "IPList" => ("Liste", T(h, "ListOfIPAddresses")),
                    var other => (other, T(h, "IPAddress")),
                };
                Add(data.Addresses, Object(T(h, "Name"), type, value, T(h, "Description")));
            }
            foreach (var g in await api.SophosGetAsync("IPHostGroup", ct).ConfigureAwait(false))
                Add(data.Addresses, Object(T(g, "Name"), "Gruppe", Join(Items(g, "HostList", "Host"), ", "), T(g, "Description")));
            foreach (var f in await api.SophosGetAsync("FQDNHost", ct).ConfigureAwait(false))
                Add(data.Addresses, Object(T(f, "Name"), "FQDN", T(f, "FQDN"), T(f, "Description")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Dienstobjekte lesen", async () =>
        {
            foreach (var s in await api.SophosGetAsync("Services", ct).ConfigureAwait(false))
            {
                var details = s.Element("ServiceDetails")?.Elements("ServiceDetail").Select(d => T(s, "Type") switch
                {
                    "IP" => T(d, "ProtocolName"),
                    "ICMP" or "ICMPv6" => Join([T(s, "Type"), T(d, "ICMPType") ?? T(d, "ICMPv6Type")], " "),
                    _ => Join([T(d, "Protocol"), T(d, "DestinationPort"),
                               T(d, "SourcePort") is { } sp and not "1:65535" ? $"(Quellport {sp})" : null], " "),
                }) ?? [];
                Add(data.Services, Object(T(s, "Name"), T(s, "Type") == "TCPorUDP" ? "TCP/UDP" : T(s, "Type"), Join(details, ", "), T(s, "Description")));
            }
            foreach (var g in await api.SophosGetAsync("ServiceGroup", ct).ConfigureAwait(false))
                Add(data.Services, Object(T(g, "Name"), "Gruppe", Join(Items(g, "ServiceList", "Service"), ", "), T(g, "Description")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("NAT lesen", async () =>
        {
            foreach (var r in await api.SophosGetAsync("NATRule", ct).ConfigureAwait(false))
            {
                var row = new JsonObject();
                SetText(row, "name", T(r, "Name"));
                var source = Translated(T(r, "TranslatedSource"));
                var destination = Translated(T(r, "TranslatedDestination"));
                var service = Translated(T(r, "TranslatedService"));
                var type = (source, destination ?? service) switch
                {
                    (not null, not null) => "Quell- und Ziel-NAT",
                    (not null, null) => "Quell-NAT",
                    (null, not null) => "Ziel-NAT",
                    _ => "ohne Umsetzung",
                };
                SetText(row, "type", type + (OnOff(T(r, "Status")) == false ? " (deaktiviert)" : ""));
                var inbound = Join(Items(r, "InboundInterfaces", "Interface"), ", ");
                // „Any“ der Oberfläche einheitlich als „any“ (wie bei den Regeln).
                var outbound = Join(Items(r, "OutboundInterfaces", "Interface"), ", ");
                SetText(row, "interface", Join([inbound is null ? null : "ein: " + inbound, outbound is null ? null : "aus: " + outbound], "; "));
                // Leere Listen heißen auch hier „Any“.
                var services = Join(Items(r, "OriginalServices", "Service").Select(AnyName), ", ");
                SetText(row, "original", $"{Join(Items(r, "OriginalSourceNetworks", "Network").Select(AnyName), ", ") ?? "any"} → {Join(Items(r, "OriginalDestinationNetworks", "Network").Select(AnyName), ", ") ?? "any"}"
                                         + (services is null or "any" ? "" : $" ({services})"));
                SetText(row, "translated", Join([source is null ? null : "Quelle " + (source == "MASQ" ? "Adresse der Ausgangsschnittstelle (MASQ)" : source),
                                                 destination is null && service is null ? null : "Ziel " + (destination ?? "unverändert") + (service is null ? "" : $" ({service})")], "; "));
                SetText(row, "comment", Join([T(r, "LinkedFirewallrule") is { } linked and not "None" ? "zu Regel " + linked : null, Free(T(r, "Description"))], "; "));
                Add(data.Nat, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("VPN lesen", async () =>
        {
            foreach (var record in await api.SophosGetAsync("VPNIPSecConnection", ct).ConfigureAwait(false))
                // Nur benannte Felder: PSK, Kennwort und RSA-Schlüssel der Gegenstelle stehen im selben Eintrag.
                foreach (var c in record.Elements("Configuration").DefaultIfEmpty(record))
                {
                    var row = new JsonObject();
                    SetText(row, "name", T(c, "Name"));
                    SetText(row, "type", T(c, "ConnectionType") switch
                    {
                        "SiteToSite" => "IPsec (Standort)",
                        "RemoteAccess" => "IPsec (Fernzugriff)",
                        "HostToHost" => "IPsec (Host zu Host)",
                        var other => Join(["IPsec", other], " "),
                    });
                    SetText(row, "remote", T(c, "RemoteHost"));
                    SetText(row, "interface", T(c, "LocalWANPort"));
                    SetText(row, "auth", T(c, "AuthenticationType") switch
                    {
                        "PresharedKey" => "PSK",
                        "DigitalCertificate" => "Zertifikat",
                        "RSAKey" => "RSA-Schlüssel",
                        var other => other,
                    });
                    SetText(row, "proposal", T(c, "Policy"));
                    var local = Join(Leaves(c.Element("LocalSubnet")), ", ");
                    var remote = Join(Items(c, "RemoteNetwork", "Network"), ", ");
                    if (local is not null || remote is not null) row["networks"] = List([$"{local ?? "?"} ↔ {remote ?? "?"}"], normalizeAny: false);
                    SetText(row, "status", T(c, "Status") switch { "Active" => "aktiv", "Deactive" => "deaktiviert", var other => other });
                    SetText(row, "comment", Free(T(c, "Description")));
                    Add(data.Vpn, row);
                }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("SSL-VPN lesen", async () =>
        {
            // Eine Richtlinie heißt noch nicht, dass jemand sie nutzt; ob SSL-VPN von außen erreichbar ist, steht an der Zone.
            // Name direkt am Eintrag oder in Tunnel- bzw. Clientless-Richtlinie (je nach Version).
            var policies = await api.SophosGetAsync("SSLVPNPolicy", ct).ConfigureAwait(false);
            var names = policies.Select(p => T(p, "Name") ?? p.Elements().Select(c => T(c, "Name")).FirstOrDefault(n => n is not null))
                .OfType<string>().Distinct(StringComparer.Ordinal).ToList();
            SetText(data.Settings, "remoteAccess", policies.Count == 0 ? "SSL-VPN: keine Richtlinie"
                : names.Count == 0 ? $"SSL-VPN-Richtlinien: {policies.Count} (Namen nicht erkannt)"
                : "SSL-VPN-Richtlinien: " + string.Join(", ", names));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Routen lesen", async () =>
        {
            foreach (var r in await api.SophosGetAsync("UnicastRoute", ct).ConfigureAwait(false))
            {
                var row = new JsonObject();
                SetText(row, "destination", T(r, "IPFamily") == "IPv6"
                    ? Join([T(r, "DestinationIP"), T(r, "Netmask")], "/")
                    : FortiGateReader.Address(Join([T(r, "DestinationIP"), T(r, "Netmask")], " ")));
                SetText(row, "gateway", T(r, "Gateway"));
                SetText(row, "interface", T(r, "Interface"));
                if (Long(T(r, "AdministrativeDistance") ?? T(r, "Distance")) is { } dist) row["distance"] = dist;
                Add(data.Routes, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("DNS lesen", async () =>
        {
            var servers = new List<string?>();
            foreach (var d in await api.SophosGetAsync("DNS", ct).ConfigureAwait(false))
            {
                // Nur bei IPv4: IPv6 steht oft auf DHCP, auch wenn es gar nicht genutzt wird.
                var v4 = d.Element("IPv4Settings");
                if (T(v4, "ObtainDNSFrom") is "DHCP" or "PPPoE" && !Leaves(v4!.Element("DNSIPList")).Any(x => x is not null))
                    servers.Add($"vom Anbieter ({T(v4, "ObtainDNSFrom")})");
                servers.AddRange(Leaves(v4?.Element("DNSIPList")));
                servers.AddRange(Leaves(d.Element("IPv6Settings")?.Element("DNSIPList")));
            }
            data.Settings["dns"] = List(servers, normalizeAny: false);
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Zeit lesen (NTP)", async () =>
        {
            var servers = new List<string?>();
            var times = await api.SophosGetAsync("Time", ct).ConfigureAwait(false);
            // Ein Format, das der Leser nicht kennt, ist kein „kein NTP-Server“.
            if (times.Count > 0 && !times.Any(t => t.Element("PredefinedNTPServer") is not null || t.Element("CustomNTPServer") is not null))
            {
                Unrecognized(ctx, "Zeit: Format nicht erkannt, NTP nicht bewertet");
                return;
            }
            foreach (var t in times)
            {
                // Die vordefinierten Server von Sophos sind auch NTP: kein Hinweis „kein NTP-Server“.
                if (T(t, "PredefinedNTPServer") == "Enable") servers.Add("vordefinierte Sophos-NTP-Server");
                servers.AddRange(Items(t, "CustomNTPServer", "NTPServer"));
            }
            data.Settings["ntp"] = List(servers, normalizeAny: false);
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Syslog lesen", async () =>
        {
            var servers = await api.SophosGetAsync("SyslogServers", ct).ConfigureAwait(false);
            if (servers.Count > 0 && !servers.Any(s => T(s, "ServerAddress") is not null))
            {
                Unrecognized(ctx, "Syslog: Format nicht erkannt, Protokollserver nicht bewertet");
                return;
            }
            data.Settings["syslog"] = List(servers.Select(s => Join([T(s, "ServerAddress"), T(s, "Port")], ":")), normalizeAny: false);
        }).ConfigureAwait(false);

        await ctx.SectionAsync("SNMP lesen", async () =>
        {
            // Bei Sophos ist der Name der Community die Community selbst: nur ob eine v1/v2c erlaubt.
            var communities = await api.SophosGetAsync("SNMPCommunity", ct).ConfigureAwait(false);
            if (communities.Count > 0 && !communities.Any(c => c.Element("Supportv1ProtocolVersion") is not null || c.Element("Supportv2cProtocolVersion") is not null))
            {
                Unrecognized(ctx, "SNMP: Format nicht erkannt, Versionen der Communities nicht bewertet");
                return;
            }
            data.Settings["snmpV2c"] = communities.Any(c => T(c, "Supportv1ProtocolVersion") == "Enable" || T(c, "Supportv2cProtocolVersion") == "Enable");
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Administratoren lesen", async () =>
        {
            // Die Entity liefert alle Benutzer mit Kennwort-Hash, Namen und E-Mail: übernommen werden nur Anmeldename, Profil,
            // Zustand und Adressbeschränkung der Administratoren.
            foreach (var u in (await api.SophosGetAsync("User", ct).ConfigureAwait(false)).Where(u => T(u, "UserType") == "Administrator"))
            {
                var row = new JsonObject();
                SetText(row, "name", T(u, "Username"));
                SetText(row, "profile", Join([T(u, "Profile"), T(u, "Status") is { } st && st.StartsWith("de", StringComparison.OrdinalIgnoreCase) ? "(deaktiviert)" : null], " "));
                SetBool(row, "restricted", T(u, "LoginRestrictionForAppliance") is { } lr ? lr != "AnyNode" : null);
                Add(data.Admins, row);
            }
        }).ConfigureAwait(false);
    }

    private static string? T(XElement? e, string child) => e?.Element(child) is { } c ? Text(c) : null;

    private static string? Text(XElement e) => e.HasElements || string.IsNullOrWhiteSpace(e.Value) ? null : e.Value.Trim();

    /// <summary>Werte einer Liste wie &lt;SourceNetworks&gt;&lt;Network&gt;…&lt;/Network&gt;&lt;/SourceNetworks&gt;.</summary>
    private static IEnumerable<string> Items(XElement? e, string list, string item) =>
        e?.Element(list)?.Elements(item).Select(Text).OfType<string>() ?? [];

    /// <summary>Alle Blattwerte unterhalb (ein Wert direkt oder eine Liste beliebiger Kinder).</summary>
    private static IEnumerable<string?> Leaves(XElement? e) =>
        e is null ? [] : e.HasElements ? e.Elements().Select(Text) : [Text(e)];

    private static string? Join(IEnumerable<string?> values, string separator) =>
        values.OfType<string>().ToList() is { Count: > 0 } list ? string.Join(separator, list) : null;

    private static long? Long(string? s) => long.TryParse(s, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : null;

    private static bool? OnOff(string? value) => value switch { "Enable" => true, "Disable" => false, _ => null };

    /// <summary>Umsetzung einer NAT-Regel; „Original“ (oder leer) heißt unverändert.</summary>
    private static string? Translated(string? value) => value is null or "Original" ? null : value;

    /// <summary>
    /// Liste einer Regel: leer heißt „any“; Ausnahmen werden „außer …“, damit eine Regel mit Ausnahmen nicht als „erlaubt
    /// jeden Verkehr“ gilt.
    /// </summary>
    private static JsonArray Matches(IEnumerable<string> values, IEnumerable<string> excluded)
    {
        var list = values.Select(AnyName).DefaultIfEmpty("any").ToList();
        var except = excluded.ToList();
        if (except.Count == 0) return List(list);
        var text = "außer " + string.Join(", ", except);
        return List(list.Contains("any") ? list.Select(v => v == "any" ? "any " + text : v) : list.Append(text), normalizeAny: false);
    }

    private static IEnumerable<string> Enabled(XElement? group, params (string Element, string Label)[] services) =>
        services.Where(s => T(group, s.Element) == "Enable").Select(s => s.Label);

    /// <summary>
    /// Adresse einer Schnittstelle: statisch als Adresse/Präfix, sonst die Art der Zuweisung (DHCP, PPPoE). LAG nennt die
    /// Felder anders als Interface und VLAN; beide Schreibweisen gelten.
    /// </summary>
    private static string? Address(XElement i) => (T(i, "IPv4Assignment") ?? T(i, "IPAssignment"))?.ToUpperInvariant() switch
    {
        "DHCP" => "DHCP",
        "PPPOE" => "PPPoE",
        _ => FortiGateReader.Address(Join([T(i, "IPAddress") ?? T(i, "IPv4Address"), T(i, "Netmask")], " ")),
    };

    /// <summary>Zone einer Schnittstelle; Interface und LAG nennen sie „NetworkZone“, VLAN „Zone“.</summary>
    private static string? Zone(XElement i) => T(i, "NetworkZone") ?? T(i, "Zone");

    /// <summary>Ein Bereich in unbekanntem Format: Hinweis und Teilergebnis statt einer falschen Aussage.</summary>
    private static void Unrecognized(CollectContext ctx, string message)
    {
        ctx.Output.Warnings.Add(message);
        ctx.Output.Status = CollectStatus.Partial;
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
