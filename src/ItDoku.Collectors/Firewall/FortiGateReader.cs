using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.Firewall.FirewallData;

namespace ItDoku.Collectors.Firewall;

/// <summary>
/// FortiGate über die REST-API (FortiOS 7.x): nur GET auf freigegebene Pfade, ohne VDOM-Angabe (also die Verwaltungs-VDOM).
/// Geheimnisse (psksecret, Kennwörter, Communities) liefert die API als „ENC …“; sie werden nie übernommen.
/// </summary>
internal static class FortiGateReader
{
    public static async Task ReadAsync(CollectContext ctx, SafeFirewallApi api, FirewallData data, CancellationToken ct)
    {
        // Erste Anfrage außerhalb eines Abschnitts: Eine Ablehnung des Schlüssels soll den Auftrag beenden, nicht als Hinweis enden.
        ctx.Step("Systemstatus lesen");
        using (var status = await Get(api, "monitor/system/status", ct).ConfigureAwait(false)
                            ?? throw new InvalidOperationException("Gerät antwortet nicht wie eine FortiGate (monitor/system/status fehlt)."))
        {
            var root = status.RootElement;
            var r = Prop(root, "results");
            SetText(data.System, "hostname", S(r, "hostname"));
            SetText(data.System, "model", string.Join(" ", new[] { S(r, "model_name"), S(r, "model_number") }.Where(x => x is not null)));
            SetText(data.System, "serial", S(root, "serial"));
            SetText(data.System, "version", S(root, "version") is { } v ? v + (S(root, "build") is { } b ? $" (Build {b})" : "") : null);
        }
        // Selbstsigniertes Zertifikat: angenommen, aber nicht bestätigt (wie bei Proxmox).
        ctx.MarkLoginAccepted();

        await ctx.SectionAsync("Grundeinstellungen lesen", async () =>
        {
            using var global = await Get(api, "cmdb/system/global", ct).ConfigureAwait(false);
            if (global is not null) Set(data.System, "hostname", S(Prop(global.RootElement, "results"), "hostname"));
            if (global is not null && S(Prop(global.RootElement, "results"), "vdom-mode") is { } vdomMode and not "no-vdom")
                ctx.Output.Warnings.Add($"FortiGate mit mehreren VDOMs ({vdomMode}): gelesen wurde nur die Verwaltungs-VDOM {S(global.RootElement, "vdom") ?? ""}".TrimEnd()
                                        + "; Regeln und Objekte anderer VDOMs fehlen im Dokument.");
            using var ha = await Get(api, "cmdb/system/ha", ct).ConfigureAwait(false);
            if (ha is not null && S(Prop(ha.RootElement, "results"), "mode") is { } mode)
                SetText(data.System, "ha", mode == "standalone" ? "kein Cluster" : $"{mode} ({S(Prop(ha.RootElement, "results"), "group-name") ?? "ohne Gruppenname"})");
            using var license = await Get(api, "monitor/license/status", ct).ConfigureAwait(false);
            if (license is not null && S(Prop(Prop(license.RootElement, "results"), "forticare"), "status") is { } care)
                SetText(data.System, "license", "FortiCare: " + care);
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Schnittstellen lesen", async () =>
        {
            using var doc = await Get(api, "cmdb/system/interface", ct).ConfigureAwait(false);
            foreach (var i in Results(doc))
            {
                var row = new JsonObject();
                SetText(row, "name", S(i, "name"));
                SetText(row, "type", S(i, "type"));
                SetText(row, "address", Address(S(i, "ip")) is { } ip and not "0.0.0.0/0" ? ip : null);
                SetText(row, "parent", S(i, "interface"));
                if (N(i, "vlanid") is { } vlan and > 0) row["vlan"] = vlan;
                SetText(row, "status", S(i, "status"));
                SetText(row, "role", S(i, "role"));
                SetText(row, "description", Free(S(i, "alias") ?? S(i, "description")));
                var access = (S(i, "allowaccess") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (access.Length > 0) row["access"] = List(access, normalizeAny: false);
                // Verwaltungszugang auf einer WAN-Schnittstelle (ping zählt nicht).
                var wan = access.Where(a => a is "http" or "https" or "ssh" or "telnet" or "snmp" or "fgfm").ToArray();
                if (S(i, "role") == "wan" && wan.Length > 0) row["wanAccess"] = List(wan, normalizeAny: false);
                Add(data.Interfaces, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Zonen lesen", async () =>
        {
            using var doc = await Get(api, "cmdb/system/zone", ct).ConfigureAwait(false);
            foreach (var z in Results(doc))
                Add(data.Zones, new JsonObject { ["name"] = NetCli.NetCliParser.Text(S(z, "name")), ["interfaces"] = List(Names(z, "interface", "interface-name"), normalizeAny: false) });
        }).ConfigureAwait(false);

        await ctx.SectionAsync(ItDoku.Core.Model.FirewallSections.Rules, async () =>
        {
            var hits = new Dictionary<long, (long Hits, long? LastUsed)>();
            await ctx.SectionAsync("Trefferzähler lesen", async () =>
            {
                using var monitor = await Get(api, "monitor/firewall/policy", ct).ConfigureAwait(false);
                foreach (var p in Results(monitor))
                    if (N(p, "policyid") is { } id && N(p, "hit_count") is { } count)
                        hits[id] = (count, N(p, "last_used"));
                data.HitCounts = monitor is not null && hits.Count > 0;
            }).ConfigureAwait(false);

            using var doc = await Get(api, "cmdb/firewall/policy", ct).ConfigureAwait(false);
            var position = 0;
            foreach (var p in Results(doc))
            {
                var row = new JsonObject { ["position"] = ++position };
                var id = N(p, "policyid");
                if (id is { } policyId) row["id"] = FirewallData.Num(policyId);
                SetText(row, "name", S(p, "name"));
                row["enabled"] = S(p, "status") != "disable";
                // Ohne Angabe keine Annahme: eine unbekannte Aktion löst keinen Hinweis aus.
                SetText(row, "action", S(p, "action") switch { "accept" => "allow", "deny" => "deny", var other => other });
                row["from"] = List(Names(p, "srcintf"));
                row["to"] = List(Names(p, "dstintf"));
                // Internet-Services ersetzen Adressen; „negate“ kehrt die Auswahl um (ein negiertes „all“ ist nicht „any“).
                row["source"] = Negated(p, "srcaddr-negate", S(p, "internet-service-src") == "enable"
                    ? Names(p, "internet-service-src-name").Select(n => "Internet-Service " + n)
                    : Names(p, "srcaddr").Concat(Names(p, "srcaddr6")));
                row["destination"] = Negated(p, "dstaddr-negate", S(p, "internet-service") == "enable"
                    ? Names(p, "internet-service-name").Select(n => "Internet-Service " + n)
                    : Names(p, "dstaddr").Concat(Names(p, "dstaddr6")));
                row["service"] = Negated(p, "service-negate", Names(p, "service"));
                var users = Names(p, "users").Concat(Names(p, "groups")).ToList();
                if (users.Count > 0) row["users"] = List(users, normalizeAny: false);
                // „utm“ protokolliert nur Sicherheitsereignisse, keinen normalen Verkehr.
                switch (S(p, "logtraffic"))
                {
                    case "all": row["log"] = true; break;
                    case "disable": row["log"] = false; break;
                    case "utm": row["log"] = false; row["logMode"] = "nur Sicherheitsereignisse"; break;
                }
                SetBool(row, "nat", S(p, "nat") is { } nat ? nat == "enable" : null);
                SetText(row, "comment", Free(S(p, "comments")));
                if (id is { } key && hits.TryGetValue(key, out var h))
                {
                    row["hits"] = h.Hits;
                    if (h.LastUsed is { } last and > 0)
                        row["lastHit"] = DateTimeOffset.FromUnixTimeSeconds(last).ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
                }
                Add(data.Rules, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Adressobjekte lesen", async () =>
        {
            using var addresses = await Get(api, "cmdb/firewall/address", ct).ConfigureAwait(false);
            foreach (var a in Results(addresses))
                Add(data.Addresses, Object(S(a, "name"), S(a, "type"), S(a, "type") switch
                {
                    null or "ipmask" => Address(S(a, "subnet")),
                    "iprange" => Range(S(a, "start-ip"), S(a, "end-ip")),
                    "fqdn" => S(a, "fqdn"),
                    "geography" => S(a, "country"),
                    "wildcard-fqdn" => S(a, "wildcard-fqdn"),
                    "wildcard" => S(a, "wildcard"),
                    "interface-subnet" => Address(S(a, "subnet")) + (S(a, "interface") is { } itf ? $" ({itf})" : ""),
                    "mac" => string.Join(", ", Names(a, "macaddr", "macaddr")),
                    "dynamic" => "dynamisch" + (S(a, "sdn") is { } sdn ? $" ({sdn})" : ""),
                    // Andere Typen: lieber kein Wert als ein falscher.
                    _ => null,
                }, S(a, "comment")));
            using var groups = await Get(api, "cmdb/firewall/addrgrp", ct).ConfigureAwait(false);
            foreach (var g in Results(groups))
                Add(data.Addresses, Object(S(g, "name"), "Gruppe", string.Join(", ", Names(g, "member")), S(g, "comment")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Dienstobjekte lesen", async () =>
        {
            using var custom = await Get(api, "cmdb/firewall.service/custom", ct).ConfigureAwait(false);
            foreach (var s in Results(custom))
            {
                var ports = new[] { ("TCP", S(s, "tcp-portrange")), ("UDP", S(s, "udp-portrange")), ("SCTP", S(s, "sctp-portrange")) }
                    .Where(x => !string.IsNullOrWhiteSpace(x.Item2)).Select(x => $"{x.Item1} {x.Item2}").ToList();
                Add(data.Services, Object(S(s, "name"), S(s, "protocol"), ports.Count > 0 ? string.Join("; ", ports) : S(s, "protocol-number"), S(s, "comment")));
            }
            using var groups = await Get(api, "cmdb/firewall.service/group", ct).ConfigureAwait(false);
            foreach (var g in Results(groups))
                Add(data.Services, Object(S(g, "name"), "Gruppe", string.Join(", ", Names(g, "member")), S(g, "comment")));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("NAT lesen", async () =>
        {
            using var vips = await Get(api, "cmdb/firewall/vip", ct).ConfigureAwait(false);
            foreach (var v in Results(vips))
            {
                var row = new JsonObject();
                SetText(row, "name", S(v, "name"));
                row["type"] = "Ziel-NAT (VIP)";
                SetText(row, "interface", S(v, "extintf"));
                var forward = S(v, "portforward") == "enable";
                SetText(row, "original", S(v, "extip") is { } ext
                    ? ext + (forward && S(v, "extport") is { } extPort ? $":{extPort}" + (S(v, "protocol") is { } proto ? "/" + proto : "") : "")
                    : null);
                var mapped = string.Join(", ", Names(v, "mappedip", "range").OfType<string>());
                SetText(row, "translated", mapped.Length > 0 ? mapped + (forward && S(v, "mappedport") is { } mappedPort ? $":{mappedPort}" : "") : null);
                SetText(row, "comment", Free(S(v, "comment")));
                Add(data.Nat, row);
            }
            using var pools = await Get(api, "cmdb/firewall/ippool", ct).ConfigureAwait(false);
            foreach (var p in Results(pools))
            {
                var row = new JsonObject();
                SetText(row, "name", S(p, "name"));
                row["type"] = "Quell-NAT (IP-Pool)";
                SetText(row, "translated", Range(S(p, "startip"), S(p, "endip")));
                SetText(row, "comment", Free(S(p, "comments")));
                Add(data.Nat, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("VPN lesen", async () =>
        {
            var state = new Dictionary<string, string>(StringComparer.Ordinal);
            await ctx.SectionAsync("VPN-Status lesen", async () =>
            {
                using var monitor = await Get(api, "monitor/vpn/ipsec", ct).ConfigureAwait(false);
                foreach (var t in Results(monitor))
                    if (S(t, "name") is { } name)
                    {
                        var ids = Array(t, "proxyid").ToList();
                        state[name] = ids.Count == 0 ? "unbekannt" : ids.All(x => S(x, "status") == "up") ? "verbunden" : ids.Any(x => S(x, "status") == "up") ? "teilweise verbunden" : "getrennt";
                    }
            }).ConfigureAwait(false);
            using var phase2 = await Get(api, "cmdb/vpn.ipsec/phase2-interface", ct).ConfigureAwait(false);
            var selectors = Results(phase2).GroupBy(p => S(p, "phase1name") ?? "")
                .ToDictionary(g => g.Key, g => g.Select(p => $"{Selector(p, "src") ?? "?"} ↔ {Selector(p, "dst") ?? "?"}").ToList(), StringComparer.Ordinal);
            using var phase1 = await Get(api, "cmdb/vpn.ipsec/phase1-interface", ct).ConfigureAwait(false);
            foreach (var t in Results(phase1))
            {
                var name = S(t, "name");
                var row = new JsonObject();
                SetText(row, "name", name);
                row["type"] = "IPsec";
                SetText(row, "remote", S(t, "type") switch
                {
                    "dynamic" => "dynamisch (Einwahl)",
                    "ddns" => S(t, "remotegw-ddns"),
                    _ => S(t, "remote-gw") is { } gw and not "0.0.0.0" ? gw : S(t, "remote-gw6"),
                });
                SetText(row, "interface", S(t, "interface"));
                SetText(row, "ike", S(t, "ike-version") is { } ike ? "IKEv" + ike : null);
                SetText(row, "proposal", S(t, "proposal"));
                SetText(row, "auth", S(t, "authmethod") switch { "signature" => "Zertifikat", "psk" => "PSK", var other => other });
                if (name is not null && selectors.TryGetValue(name, out var nets)) row["networks"] = List(nets, normalizeAny: false);
                SetText(row, "status", name is not null && state.TryGetValue(name, out var s) ? s : null);
                SetText(row, "comment", Free(S(t, "comments")));
                Add(data.Vpn, row);
            }
            using var ssl = await Get(api, "cmdb/vpn.ssl/settings", ct).ConfigureAwait(false);
            if (ssl is not null && Prop(ssl.RootElement, "results") is { ValueKind: JsonValueKind.Object } s1)
            {
                var interfaces = Names(s1, "source-interface").ToList();
                SetText(data.Settings, "remoteAccess", interfaces.Count == 0
                    ? "SSL-VPN: keine Schnittstelle zugewiesen"
                    : $"SSL-VPN auf {string.Join(", ", interfaces)}, Port {S(s1, "port") ?? "?"}");
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Routen lesen", async () =>
        {
            using var doc = await Get(api, "cmdb/router/static", ct).ConfigureAwait(false);
            foreach (var r in Results(doc))
            {
                var row = new JsonObject();
                // Ein Adressobjekt oder Internet-Service als Ziel lässt „dst“ auf 0.0.0.0/0 stehen: sonst sähe es aus wie die Standardroute.
                SetText(row, "destination", S(r, "dstaddr") ?? (N(r, "internet-service") is { } isdb and > 0 ? $"Internet-Service {isdb}" : Address(S(r, "dst"))));
                SetText(row, "gateway", S(r, "blackhole") == "enable" ? "verwerfen (Blackhole)" : S(r, "gateway") is "0.0.0.0" ? null : S(r, "gateway"));
                var sdwan = Names(r, "sdwan-zone").OfType<string>().ToList();
                SetText(row, "interface", sdwan.Count == 0 && S(r, "sdwan") != "enable" ? S(r, "device") : ("SD-WAN " + string.Join(", ", sdwan)).Trim());
                if (N(r, "distance") is { } d) row["distance"] = d;
                row["enabled"] = S(r, "status") != "disable";
                SetText(row, "comment", Free(S(r, "comment")));
                Add(data.Routes, row);
            }
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Dienste lesen (DNS, NTP, Syslog, SNMP)", async () =>
        {
            using var dns = await Get(api, "cmdb/system/dns", ct).ConfigureAwait(false);
            if (dns is not null)
                data.Settings["dns"] = List(new[] { S(Prop(dns.RootElement, "results"), "primary"), S(Prop(dns.RootElement, "results"), "secondary") }
                    .Where(x => x is not null and not "0.0.0.0"), normalizeAny: false);
            using var ntp = await Get(api, "cmdb/system/ntp", ct).ConfigureAwait(false);
            if (ntp is not null && Prop(ntp.RootElement, "results") is { ValueKind: JsonValueKind.Object } n)
                data.Settings["ntp"] = S(n, "ntpsync") == "disable"
                    ? new JsonArray()
                    : S(n, "type") == "custom" ? List(Names(n, "ntpserver", "server"), normalizeAny: false) : List(["FortiGuard"], normalizeAny: false);
            // Bis zu vier Syslog-Ziele und FortiAnalyzer; die Liste gilt nur als „leer“, wenn mindestens eine Einstellung lesbar war.
            var logTargets = new List<string>();
            var anyLogSetting = false;
            foreach (var (path, label) in new[]
                     {
                         ("cmdb/log.syslogd/setting", ""), ("cmdb/log.syslogd2/setting", ""), ("cmdb/log.syslogd3/setting", ""), ("cmdb/log.syslogd4/setting", ""),
                         ("cmdb/log.fortianalyzer/setting", "FortiAnalyzer "),
                     })
            {
                using var setting = await Get(api, path, ct).ConfigureAwait(false);
                if (setting is null || Prop(setting.RootElement, "results") is not { ValueKind: JsonValueKind.Object } l) continue;
                anyLogSetting = true;
                if (S(l, "status") == "enable" && S(l, "server") is { } server) logTargets.Add(label + server);
            }
            if (anyLogSetting) data.Settings["syslog"] = List(logTargets, normalizeAny: false);
            using var snmp = await Get(api, "cmdb/system.snmp/community", ct).ConfigureAwait(false);
            // Der Name einer Community ist ihr Geheimnis: nur ob es eine gibt.
            if (snmp is not null) data.Settings["snmpV2c"] = Results(snmp).Any(c => S(c, "status") != "disable");
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Administratoren lesen", async () =>
        {
            using var doc = await Get(api, "cmdb/system/admin", ct).ConfigureAwait(false);
            foreach (var a in Results(doc))
            {
                var row = new JsonObject();
                SetText(row, "name", S(a, "name"));
                SetText(row, "profile", S(a, "accprofile"));
                SetBool(row, "twoFactor", S(a, "two-factor") is { } tf ? tf != "disable" : null);
                // Ein Admin ohne Trusted Hosts darf sich von überall anmelden.
                SetBool(row, "restricted", Enumerable.Range(1, 10).Any(k => Address(S(a, $"trusthost{k}")) is { } h && h != "0.0.0.0/0"));
                Add(data.Admins, row);
            }
        }).ConfigureAwait(false);
    }

    private static Task<JsonDocument?> Get(SafeFirewallApi api, string path, CancellationToken ct) => api.FortiGetAsync(path, null, ct);

    private static IEnumerable<JsonElement> Results(JsonDocument? doc) =>
        doc is not null && doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("results", out var r) && r.ValueKind == JsonValueKind.Array
            ? r.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object)
            : [];

    private static IEnumerable<JsonElement> Array(JsonElement e, string key) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var a) && a.ValueKind == JsonValueKind.Array
            ? a.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.Object)
            : [];

    /// <summary>Namen aus einer Liste wie „srcaddr“: [{"name": "…"}].</summary>
    private static IEnumerable<string?> Names(JsonElement e, string key, string field = "name") => Array(e, key).Select(x => S(x, field));

    private static JsonElement Prop(JsonElement e, string key) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) ? v : default;

    /// <summary>Text oder Zahl; leere Felder (FortiOS liefert "" statt null) gelten als fehlend, damit „??“ auf das nächste Feld fällt.</summary>
    private static string? S(JsonElement e, string key) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v)
            ? v.ValueKind switch { JsonValueKind.String => v.GetString() is { } s && !string.IsNullOrWhiteSpace(s) ? s : null, JsonValueKind.Number => v.GetRawText(), _ => null }
            : null;

    private static long? N(JsonElement e, string key) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;

    private static void Set(JsonObject o, string key, string? value)
    {
        if (o[key] is null) SetText(o, key, value);
    }

    private static JsonArray Negated(JsonElement rule, string negateKey, IEnumerable<string?> names) =>
        S(rule, negateKey) == "enable" ? List(names.OfType<string>().Select(n => "nicht " + AnyName(n)), normalizeAny: false) : List(names);

    private static string? Range(string? start, string? end) => start is not null && end is not null ? $"{start} - {end}" : start ?? end;

    /// <summary>Phase-2-Selektor nach seinem Typ (Subnetz, Adresse, Bereich, Adressobjekt; IPv4 oder IPv6).</summary>
    private static string? Selector(JsonElement p, string side) => S(p, $"{side}-addr-type") switch
    {
        null or "subnet" => Address(S(p, $"{side}-subnet")),
        "ip" => S(p, $"{side}-start-ip"),
        "range" => Range(S(p, $"{side}-start-ip"), S(p, $"{side}-end-ip")),
        "name" => S(p, $"{side}-name"),
        "subnet6" => S(p, $"{side}-subnet6"),
        "ip6" => S(p, $"{side}-start-ip6"),
        "range6" => Range(S(p, $"{side}-start-ip6"), S(p, $"{side}-end-ip6")),
        "name6" => S(p, $"{side}-name6"),
        _ => null,
    };

    /// <summary>„10.0.0.0 255.255.255.0“ als „10.0.0.0/24“; Einzeladressen, nicht zusammenhängende Masken und anderes unverändert.</summary>
    internal static string? Address(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var parts = value.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 2 && System.Net.IPAddress.TryParse(parts[1], out var mask) && mask.GetAddressBytes() is { Length: 4 } maskBytes)
        {
            var mask32 = (uint)maskBytes[0] << 24 | (uint)maskBytes[1] << 16 | (uint)maskBytes[2] << 8 | maskBytes[3];
            // Zusammenhängend heißt: nach den Einsen nur Nullen (~mask ist dann 2^n - 1).
            if ((~mask32 & (~mask32 + 1)) != 0) return value.Trim();
            return $"{parts[0]}/{System.Numerics.BitOperations.PopCount(mask32)}";
        }
        return value.Trim();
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
