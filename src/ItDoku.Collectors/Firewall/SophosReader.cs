using System.Text.Json.Nodes;
using System.Xml.Linq;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Firewall.FirewallData;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// Sophos Firewall (SFOS) via the XML API: one &lt;Get&gt; without filter per entity. The responses contain secrets (user
/// password hashes, PSK and passwords of VPN and PPPoE; for SNMP the name of the community is the secret) and personal data
/// (all users with name and email); only individual, named fields are taken over.
/// No approved entity returns model, serial number, firmware or HA state.
/// </summary>
internal static class SophosReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeFirewallApi api, FirewallData data, CancellationToken ct)
    {
        // First request outside a section: a rejected logon (or a device that is not a Sophos) ends the job. If the profile
        // only lacks the permission for this entity, the logon is still confirmed: then a hint.
        ctx.Step(Tr("Read basic settings"));
        try
        {
            foreach (var s in await api.SophosGetAsync("AdminSettings", ct).ConfigureAwait(false))
                SetText(data.System, "hostname", T(s.Element("HostnameSettings"), "HostName"));
        }
        catch (IOException ex) when (api.SophosLoginAccepted)
        {
            ctx.Output.Warnings.Add(Tr($"Read basic settings: {ex.Message}"));
            ctx.Output.Status = CollectStatus.Partial;
        }
        ctx.MarkLoginAccepted();

        // Zones first: on Sophos, which management services make an interface reachable is defined on its zone.
        var zones = new Dictionary<string, (bool Wan, List<string> Admin, List<string> Other)>(StringComparer.OrdinalIgnoreCase);
        var zoneMembers = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        await ctx.SectionAsync(Tr("Read zones"), async () =>
        {
            foreach (var z in await api.SophosGetAsync("Zone", ct).ConfigureAwait(false))
            {
                if (T(z, "Name") is not { } name) continue;
                var access = z.Element("ApplianceAccess");
                var admin = Enabled(access?.Element("AdminServices"), ("HTTPS", "HTTPS"), ("SSH", "SSH"), ("Telnet", "Telnet"))
                    .Concat(Enabled(access?.Element("OtherServices"), ("SNMP", "SNMP"))).ToList();
                var other = Enabled(access?.Element("NetworkServices"), ("Ping", "Ping"), ("DNS", "DNS"))
                    .Concat(Enabled(access?.Element("OtherServices"), ("UserPortal", Tr("User portal"))))
                    .Concat(Enabled(access?.Element("VPNServices"), ("SSLVPN", "SSL-VPN"), ("IPsec", "IPsec"), ("VPNPortal", Tr("VPN portal")))).ToList();
                // The built-in WAN zone has the type "WAN" (custom zones only LAN or DMZ); if the type is missing, the name
                // counts.
                var wan = string.Equals(T(z, "Type") ?? name, "WAN", StringComparison.OrdinalIgnoreCase);
                // Without device access services, management over WAN could not be checked: say so instead of staying silent.
                if (wan && access is null)
                    Unrecognized(ctx, Tr($"Zone {name}: no device services returned, management over WAN not checked"));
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

        await ctx.SectionAsync(Tr("Read interfaces"), async () =>
        {
            foreach (var i in await api.SophosGetAsync("Interface", ct).ConfigureAwait(false))
            {
                var row = new JsonObject();
                SetText(row, "name", T(i, "Hardware") ?? T(i, "Name"));
                SetText(row, "type", Tr("physical"));
                SetText(row, "address", Address(i));
                SetText(row, "status", T(i, "Status") ?? T(i, "InterfaceStatus"));
                SetText(row, "description", T(i, "Name") is { } n && n != T(i, "Hardware") ? Free(n) : null);
                AddInterface(row, Zone(i));
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read LAGs"), async () =>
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

        await ctx.SectionAsync(Tr("Read VLANs"), async () =>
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

        await ctx.SectionAsync(Tr("Read aliases"), async () =>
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
                // Order as delivered; ITDoku does not read rule groups.
                var row = new JsonObject { ["position"] = ++position };
                SetText(row, "name", T(r, "Name"));
                SetBool(row, "enabled", OnOff(T(r, "Status")));
                SetText(row, "comment", Free(T(r, "Description")));
                var policy = r.Element("NetworkPolicy") ?? r.Element("UserPolicy");
                if (policy is null)
                {
                    // Web server protection (HTTPBased) has its own structure; without an action the rule does not trigger a
                    // hint.
                    SetText(row, "comment", Join([Tr("Web server protection (WAF)"), row["comment"]?.ToString()], "; "));
                    Add(data.Rules, row);
                    continue;
                }
                // No assumption without a value: an unknown action does not trigger a hint.
                SetText(row, "action", T(policy, "Action") switch
                {
                    "Accept" => "allow",
                    "Drop" => "drop",
                    "Reject" => "reject",
                    var other => other,
                });
                var except = policy.Element("Exclusions");
                // An empty list means "Any" in the UI; exceptions restrict like negation in PAN-OS.
                row["from"] = Matches(Items(policy, "SourceZones", "Zone"), Items(except, "SourceZones", "Zone"));
                row["to"] = Matches(Items(policy, "DestinationZones", "Zone"), Items(except, "DestinationZones", "Zone"));
                row["source"] = Matches(Items(policy, "SourceNetworks", "Network"), Items(except, "SourceNetworks", "Network"));
                row["destination"] = Matches(Items(policy, "DestinationNetworks", "Network"), Items(except, "DestinationNetworks", "Network"));
                row["service"] = Matches(Items(policy, "Services", "Service"), Items(except, "Services", "Service"));
                // Users and groups apply only if the rule checks identity.
                if (T(policy, "MatchIdentity") == "Enable" || r.Element("UserPolicy") is not null)
                {
                    var users = Items(policy, "Identity", "Member").Where(u => AnyName(u) != "any").ToList();
                    if (users.Count > 0) row["users"] = List(users, normalizeAny: false);
                }
                SetBool(row, "log", OnOff(T(policy, "LogTraffic")));
                Add(data.Rules, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read address objects"), async () =>
        {
            foreach (var h in await api.SophosGetAsync("IPHost", ct).ConfigureAwait(false))
            {
                var (type, value) = T(h, "HostType") switch
                {
                    "IP" => ("Host", T(h, "IPAddress")),
                    "Network" => (Tr("Network object"), FortiGateReader.Address(Join([T(h, "IPAddress"), T(h, "Subnet")], " "))),
                    "IPRange" => (Tr("IP range"), Join([T(h, "StartIPAddress"), T(h, "EndIPAddress")], " – ")),
                    "IPList" => (Tr("List"), T(h, "ListOfIPAddresses")),
                    var other => (other, T(h, "IPAddress")),
                };
                Add(data.Addresses, Object(T(h, "Name"), type, value, T(h, "Description")));
            }
            foreach (var g in await api.SophosGetAsync("IPHostGroup", ct).ConfigureAwait(false))
                Add(data.Addresses, Object(T(g, "Name"), Tr("Group"), Join(Items(g, "HostList", "Host"), ", "), T(g, "Description")));
            foreach (var f in await api.SophosGetAsync("FQDNHost", ct).ConfigureAwait(false))
                Add(data.Addresses, Object(T(f, "Name"), "FQDN", T(f, "FQDN"), T(f, "Description")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read service objects"), async () =>
        {
            foreach (var s in await api.SophosGetAsync("Services", ct).ConfigureAwait(false))
            {
                var details = s.Element("ServiceDetails")?.Elements("ServiceDetail").Select(d => T(s, "Type") switch
                {
                    "IP" => T(d, "ProtocolName"),
                    "ICMP" or "ICMPv6" => Join([T(s, "Type"), T(d, "ICMPType") ?? T(d, "ICMPv6Type")], " "),
                    _ => Join([T(d, "Protocol"), T(d, "DestinationPort"),
                               T(d, "SourcePort") is { } sp and not "1:65535" ? Tr($"(source port {sp})") : null], " "),
                }) ?? [];
                Add(data.Services, Object(T(s, "Name"), T(s, "Type") == "TCPorUDP" ? "TCP/UDP" : T(s, "Type"), Join(details, ", "), T(s, "Description")));
            }
            foreach (var g in await api.SophosGetAsync("ServiceGroup", ct).ConfigureAwait(false))
                Add(data.Services, Object(T(g, "Name"), Tr("Group"), Join(Items(g, "ServiceList", "Service"), ", "), T(g, "Description")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read NAT"), async () =>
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
                    (not null, not null) => Tr("Source and destination NAT"),
                    (not null, null) => Tr("Source NAT"),
                    (null, not null) => Tr("Destination NAT"),
                    _ => Tr("no translation"),
                };
                SetText(row, "type", type + (OnOff(T(r, "Status")) == false ? Tr(" (disabled)") : ""));
                var inbound = Join(Items(r, "InboundInterfaces", "Interface"), ", ");
                // "Any" of the UI uniformly as "any" (as for the rules).
                var outbound = Join(Items(r, "OutboundInterfaces", "Interface"), ", ");
                SetText(row, "interface", Join([inbound is null ? null : Tr($"in: {inbound}"), outbound is null ? null : Tr($"out: {outbound}")], "; "));
                // Here too, empty lists mean "Any".
                var services = Join(Items(r, "OriginalServices", "Service").Select(AnyName), ", ");
                SetText(row, "original", $"{Join(Items(r, "OriginalSourceNetworks", "Network").Select(AnyName), ", ") ?? "any"} → {Join(Items(r, "OriginalDestinationNetworks", "Network").Select(AnyName), ", ") ?? "any"}"
                                         + (services is null or "any" ? "" : $" ({services})"));
                SetText(row, "translated", Join([source is null ? null : Tr($"Source {(source == "MASQ" ? Tr("address of the outgoing interface (MASQ)") : source)}"),
                                                 destination is null && service is null ? null : Tr($"Destination {(destination ?? Tr("unchanged"))}{(service is null ? "" : $" ({service})")}")], "; "));
                SetText(row, "comment", Join([T(r, "LinkedFirewallrule") is { } linked and not "None" ? Tr($"for rule {linked}") : null, Free(T(r, "Description"))], "; "));
                Add(data.Nat, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read VPN"), async () =>
        {
            foreach (var record in await api.SophosGetAsync("VPNIPSecConnection", ct).ConfigureAwait(false))
                // Named fields only: the PSK, password and RSA key of the peer are in the same entry.
                foreach (var c in record.Elements("Configuration").DefaultIfEmpty(record))
                {
                    var row = new JsonObject();
                    SetText(row, "name", T(c, "Name"));
                    SetText(row, "type", T(c, "ConnectionType") switch
                    {
                        "SiteToSite" => Tr("IPsec (site-to-site)"),
                        "RemoteAccess" => Tr("IPsec (remote access)"),
                        "HostToHost" => Tr("IPsec (host to host)"),
                        var other => Join(["IPsec", other], " "),
                    });
                    SetText(row, "remote", T(c, "RemoteHost"));
                    SetText(row, "interface", T(c, "LocalWANPort"));
                    SetText(row, "auth", T(c, "AuthenticationType") switch
                    {
                        "PresharedKey" => "PSK",
                        "DigitalCertificate" => Tr("Certificate"),
                        "RSAKey" => Tr("RSA key"),
                        var other => other,
                    });
                    SetText(row, "proposal", T(c, "Policy"));
                    var local = Join(Leaves(c.Element("LocalSubnet")), ", ");
                    var remote = Join(Items(c, "RemoteNetwork", "Network"), ", ");
                    if (local is not null || remote is not null) row["networks"] = List([$"{local ?? "?"} ↔ {remote ?? "?"}"], normalizeAny: false);
                    SetText(row, "status", T(c, "Status") switch { "Active" => Tr("active"), "Deactive" => Tr("disabled"), var other => other });
                    SetText(row, "comment", Free(T(c, "Description")));
                    Add(data.Vpn, row);
                }
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read SSL VPN"), async () =>
        {
            // A policy does not yet mean that anyone uses it; whether SSL VPN is reachable from outside is defined on the zone.
            // Name directly on the entry or in the tunnel or clientless policy (depending on the version).
            var policies = await api.SophosGetAsync("SSLVPNPolicy", ct).ConfigureAwait(false);
            var names = policies.Select(p => T(p, "Name") ?? p.Elements().Select(c => T(c, "Name")).FirstOrDefault(n => n is not null))
                .OfType<string>().Distinct(StringComparer.Ordinal).ToList();
            SetText(data.Settings, "remoteAccess", policies.Count == 0 ? Tr("SSL VPN: no policy")
                : names.Count == 0 ? Tr($"SSL VPN policies: {policies.Count} (names not recognized)")
                : Tr($"SSL VPN policies: {string.Join(", ", names)}"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read routes"), async () =>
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

        await ctx.SectionAsync(Tr("Read DNS"), async () =>
        {
            var servers = new List<string?>();
            foreach (var d in await api.SophosGetAsync("DNS", ct).ConfigureAwait(false))
            {
                // IPv4 only: IPv6 is often set to DHCP even when it is not used at all.
                var v4 = d.Element("IPv4Settings");
                if (T(v4, "ObtainDNSFrom") is "DHCP" or "PPPoE" && !Leaves(v4!.Element("DNSIPList")).Any(x => x is not null))
                    servers.Add(Tr($"from the provider ({T(v4, "ObtainDNSFrom")})"));
                servers.AddRange(Leaves(v4?.Element("DNSIPList")));
                servers.AddRange(Leaves(d.Element("IPv6Settings")?.Element("DNSIPList")));
            }
            data.Settings["dns"] = List(servers, normalizeAny: false);
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read time (NTP)"), async () =>
        {
            var servers = new List<string?>();
            var times = await api.SophosGetAsync("Time", ct).ConfigureAwait(false);
            // A format the reader does not know is not "no NTP server".
            if (times.Count > 0 && !times.Any(t => t.Element("PredefinedNTPServer") is not null || t.Element("CustomNTPServer") is not null))
            {
                Unrecognized(ctx, Tr("Time: format not recognized, NTP not assessed"));
                return;
            }
            foreach (var t in times)
            {
                // Sophos's predefined servers are NTP too: no "no NTP server" hint.
                if (T(t, "PredefinedNTPServer") == "Enable") servers.Add(Tr("predefined Sophos NTP servers"));
                servers.AddRange(Items(t, "CustomNTPServer", "NTPServer"));
            }
            data.Settings["ntp"] = List(servers, normalizeAny: false);
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read syslog"), async () =>
        {
            var servers = await api.SophosGetAsync("SyslogServers", ct).ConfigureAwait(false);
            if (servers.Count > 0 && !servers.Any(s => T(s, "ServerAddress") is not null))
            {
                Unrecognized(ctx, Tr("Syslog: format not recognized, log servers not assessed"));
                return;
            }
            data.Settings["syslog"] = List(servers.Select(s => Join([T(s, "ServerAddress"), T(s, "Port")], ":")), normalizeAny: false);
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read SNMP"), async () =>
        {
            // On Sophos the name of the community is the community itself: only whether a v1/v2c one is allowed.
            var communities = await api.SophosGetAsync("SNMPCommunity", ct).ConfigureAwait(false);
            if (communities.Count > 0 && !communities.Any(c => c.Element("Supportv1ProtocolVersion") is not null || c.Element("Supportv2cProtocolVersion") is not null))
            {
                Unrecognized(ctx, Tr("SNMP: format not recognized, community versions not assessed"));
                return;
            }
            data.Settings["snmpV2c"] = communities.Any(c => T(c, "Supportv1ProtocolVersion") == "Enable" || T(c, "Supportv2cProtocolVersion") == "Enable");
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read administrators"), async () =>
        {
            // The entity returns all users with password hash, name and email: only logon name, profile, state and address
            // restriction of the administrators are taken over.
            foreach (var u in (await api.SophosGetAsync("User", ct).ConfigureAwait(false)).Where(u => T(u, "UserType") == "Administrator"))
            {
                var row = new JsonObject();
                SetText(row, "name", T(u, "Username"));
                SetText(row, "profile", Join([T(u, "Profile"), T(u, "Status") is { } st && st.StartsWith("de", StringComparison.OrdinalIgnoreCase) ? Tr("(disabled)") : null], " "));
                SetBool(row, "restricted", T(u, "LoginRestrictionForAppliance") is { } lr ? lr != "AnyNode" : null);
                Add(data.Admins, row);
            }
        }).ConfigureAwait(false);
    }

    private static string? T(XElement? e, string child) => e?.Element(child) is { } c ? Text(c) : null;

    private static string? Text(XElement e) => e.HasElements || string.IsNullOrWhiteSpace(e.Value) ? null : e.Value.Trim();

    /// <summary>Values of a list such as
    /// &lt;SourceNetworks&gt;&lt;Network&gt;…&lt;/Network&gt;&lt;/SourceNetworks&gt;.</summary>
    private static IEnumerable<string> Items(XElement? e, string list, string item) =>
        e?.Element(list)?.Elements(item).Select(Text).OfType<string>() ?? [];

    /// <summary>All leaf values below (a direct value or a list of arbitrary children).</summary>
    private static IEnumerable<string?> Leaves(XElement? e) =>
        e is null ? [] : e.HasElements ? e.Elements().Select(Text) : [Text(e)];

    private static string? Join(IEnumerable<string?> values, string separator) =>
        values.OfType<string>().ToList() is { Count: > 0 } list ? string.Join(separator, list) : null;

    private static long? Long(string? s) => long.TryParse(s, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n : null;

    private static bool? OnOff(string? value) => value switch { "Enable" => true, "Disable" => false, _ => null };

    /// <summary>Translation of a NAT rule; "Original" (or empty) means unchanged.</summary>
    private static string? Translated(string? value) => value is null or "Original" ? null : value;

    /// <summary>
    /// List of a rule: empty means "any"; exceptions become "except …", so that a rule with exceptions does not count as
    /// "allows all traffic".
    /// </summary>
    private static JsonArray Matches(IEnumerable<string> values, IEnumerable<string> excluded)
    {
        var list = values.Select(AnyName).DefaultIfEmpty("any").ToList();
        var except = excluded.ToList();
        if (except.Count == 0) return List(list);
        var text = Tr($"except {string.Join(", ", except)}");
        return List(list.Contains("any") ? list.Select(v => v == "any" ? "any " + text : v) : list.Append(text), normalizeAny: false);
    }

    private static IEnumerable<string> Enabled(XElement? group, params (string Element, string Label)[] services) =>
        services.Where(s => T(group, s.Element) == "Enable").Select(s => s.Label);

    /// <summary>
    /// Address of an interface: static as address/prefix, otherwise the assignment type (DHCP, PPPoE). LAG names the fields
    /// differently from Interface and VLAN; both spellings are accepted.
    /// </summary>
    private static string? Address(XElement i) => (T(i, "IPv4Assignment") ?? T(i, "IPAssignment"))?.ToUpperInvariant() switch
    {
        "DHCP" => "DHCP",
        "PPPOE" => "PPPoE",
        _ => FortiGateReader.Address(Join([T(i, "IPAddress") ?? T(i, "IPv4Address"), T(i, "Netmask")], " ")),
    };

    /// <summary>Zone of an interface; Interface and LAG call it "NetworkZone", VLAN "Zone".</summary>
    private static string? Zone(XElement i) => T(i, "NetworkZone") ?? T(i, "Zone");

    /// <summary>An area in an unknown format: hint and partial result instead of a false statement.</summary>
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
