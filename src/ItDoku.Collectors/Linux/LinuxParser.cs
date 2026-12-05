using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Linux;

/// <summary>
/// Wertet die Ausgabe von Scripts/Linux.sh aus (Abschnitte „@@itdoku &lt;name&gt;“). Rein, ohne Netzwerk: Text und Zeitpunkt
/// hinein, JSON heraus. Übernommen werden nur bekannte Felder, jeder Text ohne Steuerzeichen und gekürzt, damit ein
/// fremder Server nichts Unerwartetes ins Dokument bringt. Cron: nur Zeitplan und Programm, nie die Argumente
/// (dort stehen gelegentlich Kennwörter).
/// </summary>
internal static partial class LinuxParser
{
    private const string Marker = "@@itdoku ";
    private const int MaxText = 300;

    /// <summary>
    /// Höchstens so viele Zeilen je Abschnitt (das Skript begrenzt mit head -n höchstens auf 1000): Ein fremder Server, der das
    /// Skript nicht ausführt, bringt so keine Millionen Einträge ins Dokument.
    /// </summary>
    internal const int MaxLinesPerSection = 1000;

    public static bool IsComplete(string output) => Sections(output).ContainsKey("end");

    public static JsonObject Parse(string output, DateTimeOffset now)
    {
        var s = Sections(output);
        var kv = (string name) => KeyValues(s.GetValueOrDefault(name));
        var meta = kv("meta");
        var os = kv("os-release");
        var dmi = kv("dmi");
        var pkg = kv("packages");
        var sec = kv("security");

        var result = new JsonObject
        {
            ["sudo"] = meta.GetValueOrDefault("sudo") == "an",
            ["root"] = meta.GetValueOrDefault("uid") == "0",
            ["os"] = OsInfo(os, s.GetValueOrDefault("uname")),
            ["host"] = HostInfo(s, dmi, now),
            ["hardware"] = Hardware(dmi, s),
            ["filesystems"] = Filesystems(s.GetValueOrDefault("filesystems")),
            ["disks"] = Disks(s.GetValueOrDefault("disks")),
            ["raid"] = Raid(s.GetValueOrDefault("mdstat")),
            ["lvm"] = Lvm(s.GetValueOrDefault("lvm")),
            ["interfaces"] = Interfaces(s.GetValueOrDefault("links"), s.GetValueOrDefault("addresses")),
            ["routes"] = Routes(s.GetValueOrDefault("routes")),
            ["dns"] = Dns(s.GetValueOrDefault("dns")),
            ["listening"] = Listening(s.GetValueOrDefault("listening")),
            ["services"] = Services(s),
            ["packages"] = new JsonObject
            {
                ["manager"] = pkg.ContainsKey("dpkg") ? "dpkg" : pkg.ContainsKey("rpm") ? "rpm" : pkg.ContainsKey("apk") ? "apk" : null,
                ["count"] = Int(pkg.GetValueOrDefault("dpkg") ?? pkg.GetValueOrDefault("rpm") ?? pkg.GetValueOrDefault("apk")),
                ["rebootRequired"] = pkg.GetValueOrDefault("reboot-required") == "ja" ? true : null,
                ["updates"] = Updates(s),
            },
            ["firewall"] = Firewall(kv("firewall"), s.GetValueOrDefault("firewall-rules")),
            ["security"] = new JsonObject
            {
                ["selinux"] = Clean(sec.GetValueOrDefault("selinux")),
                // Ohne Leserecht (RHEL: 0600) sind die sshd-Werte unbekannt, nicht „Standard“.
                ["sshdConfigReadable"] = sec.GetValueOrDefault("sshd_config") != "unlesbar",
                ["apparmor"] = sec.GetValueOrDefault("apparmor") switch { "Y" => true, "N" => false, _ => null },
                ["permitRootLogin"] = SshdOption(s.GetValueOrDefault("security"), "PermitRootLogin"),
                ["passwordAuthentication"] = SshdOption(s.GetValueOrDefault("security"), "PasswordAuthentication"),
            },
            ["cron"] = Cron(s.GetValueOrDefault("cron"), s.GetValueOrDefault("cron-periodic"), s.GetValueOrDefault("cron-users")),
            ["timers"] = Timers(s.GetValueOrDefault("timers")),
            ["users"] = Users(s.GetValueOrDefault("users")),
            ["admins"] = Admins(s.GetValueOrDefault("admin-groups")),
            ["containers"] = Containers(s.GetValueOrDefault("containers")),
            ["lldp"] = Lldp(s.GetValueOrDefault("lldp")),
        };
        return result;
    }

    // ---------- Abschnitte ----------

    internal static Dictionary<string, List<string>> Sections(string output)
    {
        var sections = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        List<string>? current = null;
        foreach (var line in output.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (line.StartsWith(Marker, StringComparison.Ordinal))
            {
                var name = line[Marker.Length..].Trim();
                // Ein Abschnitt zählt nur einmal: Die Ausgabe eines Befehls kann keinen zweiten „meta“ nachschieben.
                current = sections.TryAdd(name, []) ? sections[name] : null;
                continue;
            }
            if (line.Length > 0 && current is { Count: < MaxLinesPerSection }) current.Add(line);
        }
        return sections;
    }

    private static Dictionary<string, string> KeyValues(List<string>? lines)
    {
        var d = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in lines ?? [])
        {
            var eq = line.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0) continue;
            var value = line[(eq + 1)..].Trim();
            if (value.Length >= 2 && value[0] == '"' && value[^1] == '"') value = value[1..^1];
            d.TryAdd(line[..eq].Trim(), value);
        }
        return d;
    }

    private static JsonObject OsInfo(Dictionary<string, string> os, List<string>? uname)
    {
        var u = (uname?.FirstOrDefault() ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new JsonObject
        {
            ["name"] = Clean(os.GetValueOrDefault("PRETTY_NAME") ?? os.GetValueOrDefault("NAME")),
            ["id"] = Clean(os.GetValueOrDefault("ID")),
            ["version"] = Clean(os.GetValueOrDefault("VERSION_ID")),
            ["kernel"] = u.Length >= 2 ? Clean(u[1]) : null,
            ["arch"] = u.Length >= 3 ? Clean(u[^1]) : null,
        };
    }

    private static JsonObject HostInfo(Dictionary<string, List<string>> s, Dictionary<string, string> dmi, DateTimeOffset now)
    {
        var names = s.GetValueOrDefault("hostname") ?? [];
        var uptime = s.GetValueOrDefault("uptime")?.FirstOrDefault()?.Split(' ')[0];
        DateTimeOffset? boot = decimal.TryParse(uptime, NumberStyles.Float, CultureInfo.InvariantCulture, out var seconds) && seconds is >= 0 and < 3_000_000_000m
            ? now.AddSeconds(-(double)seconds) : null;
        var sync = KeyValues(s.GetValueOrDefault("time-sync"));
        var tz = s.GetValueOrDefault("timezone")?.FirstOrDefault();
        var zoneinfo = tz?.IndexOf("zoneinfo/", StringComparison.Ordinal) ?? -1;
        var virt = s.GetValueOrDefault("virt")?.FirstOrDefault()?.Trim();
        if (virt is "") virt = null;
        // Ohne systemd-detect-virt (kein systemd) nach Hersteller und Modell wie bei Windows; sonst bleibt es unbekannt.
        if (virt is null && VirtualHardware.IsVirtual(dmi.GetValueOrDefault("sys_vendor"), dmi.GetValueOrDefault("product_name")))
            virt = dmi.GetValueOrDefault("product_name") ?? "virtuell";
        return new JsonObject
        {
            ["hostname"] = Clean(names.ElementAtOrDefault(0)),
            ["fqdn"] = names.ElementAtOrDefault(1) is { } fqdn && fqdn.Contains('.', StringComparison.Ordinal) ? Clean(fqdn) : null,
            ["bootTime"] = boot?.ToString("o", CultureInfo.InvariantCulture),
            ["timezone"] = zoneinfo >= 0 ? Clean(tz![(zoneinfo + "zoneinfo/".Length)..]) : Clean(sync.GetValueOrDefault("Timezone")),
            ["ntpSynchronized"] = sync.GetValueOrDefault("NTPSynchronized") switch { "yes" => true, "no" => false, _ => null },
            // physical: true nur bei ausdrücklichem „none“, null wenn unbekannt (dann weder „physisch“ noch „virtuell“).
            ["virtualization"] = virt is null or "none" ? null : Clean(virt),
            ["physical"] = virt switch { "none" => true, null => null, _ => false },
        };
    }

    private static JsonObject Hardware(Dictionary<string, string> dmi, Dictionary<string, List<string>> s)
    {
        var cpu = s.GetValueOrDefault("cpu") ?? [];
        var model = cpu.FirstOrDefault(l => l.StartsWith("model name", StringComparison.Ordinal)) is { } m && m.IndexOf(':', StringComparison.Ordinal) is var c and > 0
            ? m[(c + 1)..].Trim() : null;
        var mem = s.GetValueOrDefault("memory") ?? [];
        return new JsonObject
        {
            ["vendor"] = Clean(dmi.GetValueOrDefault("sys_vendor")),
            ["model"] = Clean(dmi.GetValueOrDefault("product_name")),
            ["serial"] = Clean(dmi.GetValueOrDefault("product_serial")),
            ["biosVendor"] = Clean(dmi.GetValueOrDefault("bios_vendor")),
            ["biosVersion"] = Clean(dmi.GetValueOrDefault("bios_version")),
            ["biosDate"] = Clean(dmi.GetValueOrDefault("bios_date")),
            ["cpuModel"] = Clean(model),
            ["cpus"] = Int(KeyValues(cpu).GetValueOrDefault("cpus")),
            ["memoryBytes"] = MemInfo(mem, "MemTotal"),
            ["swapBytes"] = MemInfo(mem, "SwapTotal"),
        };
    }

    private static long? MemInfo(List<string> lines, string key) =>
        lines.FirstOrDefault(l => l.StartsWith(key + ":", StringComparison.Ordinal)) is { } line
        && long.TryParse(line[(key.Length + 1)..].Replace("kB", "", StringComparison.Ordinal).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var kb)
            ? kb * 1024 : null;

    private static JsonArray Filesystems(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            if (line.StartsWith("Filesystem", StringComparison.Ordinal)) continue;
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 7 || !long.TryParse(f[2], CultureInfo.InvariantCulture, out var size) || !long.TryParse(f[4], CultureInfo.InvariantCulture, out var avail)) continue;
            list.Add(new JsonObject
            {
                ["mount"] = Clean(string.Join(' ', f[6..])),
                ["type"] = Clean(f[1]),
                ["source"] = Clean(f[0]),
                ["sizeBytes"] = size * 1024,
                ["freeBytes"] = avail * 1024,
            });
        }
        return list;
    }

    [GeneratedRegex("""(?<k>[A-Z]+)="(?<v>[^"]*)" ?""", RegexOptions.CultureInvariant)]
    private static partial Regex LsblkPair();

    private static JsonArray Disks(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var p = LsblkPair().Matches(line).ToDictionary(m => m.Groups["k"].Value, m => m.Groups["v"].Value, StringComparer.Ordinal);
            if (p.GetValueOrDefault("TYPE") != "disk") continue;
            list.Add(new JsonObject
            {
                ["name"] = Clean(p.GetValueOrDefault("NAME")),
                ["sizeBytes"] = long.TryParse(p.GetValueOrDefault("SIZE"), CultureInfo.InvariantCulture, out var size) ? size : null,
                ["model"] = Clean(p.GetValueOrDefault("MODEL")?.Trim()),
                ["rotational"] = p.GetValueOrDefault("ROTA") switch { "1" => true, "0" => false, _ => null },
            });
        }
        return list;
    }

    [GeneratedRegex(@"^(?<name>md\d+)\s*:\s*(?<state>\S+)\s+(?:\((?:auto-)?read-only\)\s+)?(?<level>raid\d+|linear)?\s*(?<members>.*)$", RegexOptions.CultureInvariant)]
    private static partial Regex MdLine();

    [GeneratedRegex(@"\[(?<flags>[U_]+)\]", RegexOptions.CultureInvariant)]
    private static partial Regex MdFlags();

    private static JsonArray Raid(List<string>? lines)
    {
        var list = new JsonArray();
        JsonObject? current = null;
        foreach (var line in lines ?? [])
        {
            if (MdLine().Match(line) is { Success: true } m)
            {
                current = new JsonObject
                {
                    ["name"] = m.Groups["name"].Value,
                    ["state"] = Clean(m.Groups["state"].Value),
                    ["level"] = m.Groups["level"].Success ? m.Groups["level"].Value : null,
                    ["members"] = Clean(Regex.Replace(m.Groups["members"].Value, @"\[\d+\]", "")),
                };
                list.Add(current);
            }
            else if (current is not null && current["degraded"] is null && MdFlags().Match(line) is { Success: true } f)
                current["degraded"] = f.Groups["flags"].Value.Contains('_', StringComparison.Ordinal);
        }
        return list;
    }

    private static JsonArray Lvm(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var f = line.Trim().Split('|');
            if (f.Length < 3) continue;
            list.Add(new JsonObject
            {
                ["vg"] = Clean(f[0]), ["lv"] = Clean(f[1]),
                ["sizeBytes"] = long.TryParse(f[2].Trim(), CultureInfo.InvariantCulture, out var size) ? size : null,
            });
        }
        return list;
    }

    [GeneratedRegex(@"^\d+:\s+(?<name>[^:@\s]+)(?:@\S+)?:\s+<", RegexOptions.CultureInvariant)]
    private static partial Regex LinkLine();

    [GeneratedRegex(@"^\d+:\s+(?<name>\S+)\s+(?<family>inet6?)\s+(?<cidr>\S+)(?:.*?scope (?<scope>\S+))?", RegexOptions.CultureInvariant)]
    private static partial Regex AddressLine();

    private static JsonArray Interfaces(List<string>? links, List<string>? addresses)
    {
        var list = new JsonArray();
        var byName = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var line in links ?? [])
        {
            if (LinkLine().Match(line) is not { Success: true } m || m.Groups["name"].Value == "lo") continue;
            var mtu = line.IndexOf(" mtu ", StringComparison.Ordinal) is var i and >= 0 ? line[(i + 5)..].Split(' ')[0] : null;
            var state = line.IndexOf(" state ", StringComparison.Ordinal) is var j and >= 0 ? line[(j + 7)..].Split(' ')[0] : null;
            var mac = line.IndexOf("link/ether ", StringComparison.Ordinal) is var k and >= 0 ? line[(k + 11)..].Split(' ')[0] : null;
            var o = new JsonObject
            {
                ["name"] = Clean(m.Groups["name"].Value),
                ["state"] = Clean(state),
                ["mtu"] = Int(mtu),
                ["mac"] = mac is { Length: 17 } ? mac.ToLowerInvariant() : null,
                ["addresses"] = new JsonArray(),
            };
            byName.TryAdd(m.Groups["name"].Value, o);
            list.Add(o);
        }
        foreach (var line in addresses ?? [])
        {
            if (AddressLine().Match(line) is not { Success: true } m) continue;
            var scope = m.Groups["scope"].Value;
            // Loopback und Link-lokales IPv6 (fe80::) tragen nichts zur Dokumentation bei.
            if (scope is "host" || m.Groups["family"].Value == "inet6" && scope == "link") continue;
            if (!byName.TryGetValue(m.Groups["name"].Value.TrimEnd('\\'), out var o)) continue;
            ((JsonArray)o["addresses"]!).Add((JsonNode?)Clean(m.Groups["cidr"].Value));
        }
        return list;
    }

    private static JsonArray Routes(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length == 0) continue;
            string? After(string key) => Array.IndexOf(f, key) is var i and >= 0 && i + 1 < f.Length ? f[i + 1] : null;
            list.Add(new JsonObject { ["destination"] = Clean(f[0]), ["gateway"] = Clean(After("via")), ["device"] = Clean(After("dev")) });
        }
        return list;
    }

    private static JsonObject Dns(List<string>? lines)
    {
        var servers = new JsonArray();
        var search = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var f = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 2) continue;
            if (f[0] == "nameserver") servers.Add((JsonNode?)Clean(f[1]));
            else if (f[0] is "search" or "domain") foreach (var d in f[1..]) search.Add((JsonNode?)Clean(d));
        }
        return new JsonObject { ["servers"] = servers, ["search"] = search };
    }

    private static JsonArray Listening(List<string>? lines)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (f.Length < 5 || f[0] is not ("tcp" or "udp")) continue;
            var local = f[4];
            var colon = local.LastIndexOf(':');
            if (colon <= 0 || !int.TryParse(local[(colon + 1)..], CultureInfo.InvariantCulture, out var port)) continue;
            var address = local[..colon].Trim('[', ']');
            var pct = address.IndexOf('%', StringComparison.Ordinal);
            if (pct >= 0) address = address[..pct];
            if (!seen.Add($"{f[0]}|{address}|{port}")) continue;
            list.Add(new JsonObject { ["protocol"] = f[0], ["address"] = Clean(address), ["port"] = port });
        }
        return list;
    }

    private static JsonObject Services(Dictionary<string, List<string>> s)
    {
        JsonArray Units(string section, bool withDescription)
        {
            var arr = new JsonArray();
            foreach (var line in s.GetValueOrDefault(section) ?? [])
            {
                // Manche systemd-Versionen setzen ein Zeichen (●, unter LC_ALL=C „*“) vor fehlgeschlagene Units.
                var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).SkipWhile(x => !x.Contains('.', StringComparison.Ordinal)).ToArray();
                if (f.Length == 0) continue;
                arr.Add(withDescription && f.Length > 4
                    ? new JsonObject { ["unit"] = Clean(f[0]), ["description"] = Clean(string.Join(' ', f[4..])) }
                    : new JsonObject { ["unit"] = Clean(f[0]) });
            }
            return arr;
        }
        return new JsonObject
        {
            ["running"] = Units("services-running", true),
            ["failed"] = Units("services-failed", true),
            ["enabled"] = Units("services-enabled", false),
        };
    }

    [GeneratedRegex(@"^(?<name>[^/\s]+)/(?<source>\S+)\s+(?<version>\S+)", RegexOptions.CultureInvariant)]
    private static partial Regex AptLine();

    private static JsonArray Updates(Dictionary<string, List<string>> s)
    {
        var list = new JsonArray();
        foreach (var line in s.GetValueOrDefault("updates-apt") ?? [])
            if (AptLine().Match(line) is { Success: true } m)
                list.Add(new JsonObject
                {
                    ["name"] = Clean(m.Groups["name"].Value), ["version"] = Clean(m.Groups["version"].Value),
                    ["source"] = Clean(m.Groups["source"].Value),
                    ["security"] = m.Groups["source"].Value.Contains("security", StringComparison.OrdinalIgnoreCase),
                });
        string[] carry = [];
        foreach (var line in s.GetValueOrDefault("updates-dnf") ?? [])
        {
            // Bis zur Liste veralteter Pakete; Zeilen „name.arch version repo“. Lange Namen bricht dnf um: Der Rest steht
            // dann auf der nächsten Zeile.
            if (line.StartsWith("Obsoleting", StringComparison.Ordinal)) break;
            var f = carry.Concat(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)).ToArray();
            carry = f.Length < 3 ? f : [];
            if (carry.Length > 0) continue;
            if (f.Length != 3 || !f[0].Contains('.', StringComparison.Ordinal)) continue;
            list.Add(new JsonObject
            {
                ["name"] = Clean(f[0][..f[0].LastIndexOf('.')]), ["version"] = Clean(f[1]), ["source"] = Clean(f[2]),
                ["security"] = f[2].Contains("security", StringComparison.OrdinalIgnoreCase),
            });
        }
        return list;
    }

    private static JsonObject Firewall(Dictionary<string, string> units, List<string>? rules) => new()
    {
        ["active"] = new JsonArray(units.Where(u => u.Value == "active").Select(u => (JsonNode?)Clean(u.Key)).ToArray()),
        ["rules"] = new JsonArray((rules ?? []).Take(200).Select(r => (JsonNode?)Clean(r)).ToArray()),
    };

    /// <summary>Erste Angabe gilt (wie bei sshd); Match-Blöcke sind nicht berücksichtigt.</summary>
    private static string? SshdOption(List<string>? lines, string option) =>
        (lines ?? []).Select(l => l.Trim().Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries))
            .FirstOrDefault(f => f.Length >= 2 && f[0].Equals(option, StringComparison.OrdinalIgnoreCase)) is { } hit ? Clean(hit[1]) : null;

    private static JsonArray Cron(List<string>? lines, List<string>? periodic, List<string>? users)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var tab = line.IndexOf('\t', StringComparison.Ordinal);
            if (tab <= 0) continue;
            var file = line[..tab];
            var f = line[(tab + 1)..].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            // Systemweite Crontabs: fünf Zeitfelder (oder @daily …), dann Benutzer, dann Befehl.
            var (schedule, rest) = f.Length > 0 && f[0].StartsWith('@') ? (f[0], f[1..]) : f.Length >= 5 ? (string.Join(' ', f[..5]), f[5..]) : ("", Array.Empty<string>());
            if (rest.Length < 2) continue;
            list.Add(new JsonObject
            {
                ["source"] = Clean(file), ["schedule"] = Clean(schedule), ["user"] = Clean(rest[0]),
                // Nur das Programm: Argumente können Kennwörter enthalten (mysqldump -p…); siehe CronProgram.
                ["program"] = CronProgram(rest[1]),
            });
        }
        foreach (var line in periodic ?? [])
        {
            var tab = line.IndexOf('\t', StringComparison.Ordinal);
            if (tab <= 0) continue;
            var dir = line[..tab];
            list.Add(new JsonObject
            {
                ["source"] = Clean(dir), ["schedule"] = dir[(dir.LastIndexOf('.') + 1)..] switch
                {
                    "hourly" => "stündlich", "daily" => "täglich", "weekly" => "wöchentlich", "monthly" => "monatlich", var x => Clean(x),
                },
                ["user"] = "root", ["program"] = Clean(line[(tab + 1)..]),
            });
        }
        foreach (var name in users ?? [])
            if (!name.EndsWith(':') && !name.Contains('/', StringComparison.Ordinal) && name.Trim().Length > 0)
                list.Add(new JsonObject { ["source"] = "Crontab des Benutzers", ["schedule"] = "", ["user"] = Clean(name.Trim()), ["program"] = "" });
        return list;
    }

    [GeneratedRegex(@"^[\w./+-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex ProgramName();

    /// <summary>
    /// Das erste Wort des Befehls, nur wenn es wie ein Programm aussieht. „PGPASSWORD=…“ (Umgebung vor dem Befehl), „-p…“
    /// (Zeile ohne Benutzerfeld, das Programm stand dann im Benutzerfeld) und alles nach „%“ (stdin des Befehls) werden nie
    /// übernommen.
    /// </summary>
    internal static string CronProgram(string word)
    {
        var percent = word.IndexOf('%', StringComparison.Ordinal);
        if (percent >= 0) word = word[..percent];
        return word.Length > 0 && !word.StartsWith('-') && ProgramName().IsMatch(word) ? Clean(word)! : "(nicht übernommen)";
    }

    private static JsonArray Timers(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var timer = f.FirstOrDefault(x => x.EndsWith(".timer", StringComparison.Ordinal));
            if (timer is null) continue;
            list.Add(new JsonObject { ["timer"] = Clean(timer), ["activates"] = Clean(f.LastOrDefault(x => !x.EndsWith(".timer", StringComparison.Ordinal) && x.Contains('.', StringComparison.Ordinal))) });
        }
        return list;
    }

    private static readonly HashSet<string> NoLoginShells = new(StringComparer.Ordinal) { "nologin", "false", "sync", "halt", "shutdown", "true" };

    private static JsonArray Users(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var f = line.Split(':');
            if (f.Length != 4 || !int.TryParse(f[1], CultureInfo.InvariantCulture, out var uid)) continue;
            var shell = f[3].Trim();
            // Nur Konten, mit denen man sich anmelden kann.
            if (shell.Length == 0 || NoLoginShells.Contains(shell[(shell.LastIndexOf('/') + 1)..])) continue;
            list.Add(new JsonObject { ["name"] = Clean(f[0]), ["uid"] = uid, ["home"] = Clean(f[2]), ["shell"] = Clean(shell) });
        }
        return list;
    }

    private static JsonArray Admins(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var f = line.Split(':');
            if (f.Length != 4 || f[0] is not ("sudo" or "wheel" or "admin")) continue;
            list.Add(new JsonObject
            {
                ["group"] = f[0],
                ["members"] = new JsonArray(f[3].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(x => (JsonNode?)Clean(x)).ToArray()),
            });
        }
        return list;
    }

    private static JsonArray Containers(List<string>? lines)
    {
        var list = new JsonArray();
        foreach (var line in lines ?? [])
        {
            var tab = line.IndexOf('\t', StringComparison.Ordinal);
            if (tab <= 0) continue;
            var f = line[(tab + 1)..].Split('|');
            if (f.Length < 3) continue;
            list.Add(new JsonObject { ["runtime"] = Clean(line[..tab]), ["name"] = Clean(f[0]), ["image"] = Clean(f[1]), ["status"] = Clean(string.Join('|', f[2..])) });
        }
        return list;
    }

    [GeneratedRegex(@"^lldp\.(?<if>.+?)\.(?<key>chassis\.name|chassis\.mac|chassis\.mgmt-ip|chassis\.descr|port\.ifname|port\.local|port\.mac|port\.descr)=(?<value>.*)$", RegexOptions.CultureInvariant)]
    private static partial Regex LldpLine();

    private static JsonArray Lldp(List<string>? lines)
    {
        var byIf = new Dictionary<string, JsonObject>(StringComparer.Ordinal);
        foreach (var line in lines ?? [])
        {
            if (LldpLine().Match(line) is not { Success: true } m) continue;
            if (!byIf.TryGetValue(m.Groups["if"].Value, out var o)) byIf[m.Groups["if"].Value] = o = new JsonObject { ["interface"] = Clean(m.Groups["if"].Value) };
            var key = m.Groups["key"].Value switch
            {
                "chassis.name" => "name", "chassis.mac" => "chassisMac", "chassis.mgmt-ip" => "managementIp", "chassis.descr" => "description",
                "port.ifname" or "port.local" or "port.mac" => "port", _ => "portDescription",
            };
            // Erste Angabe je Feld (lldpd nennt port.ifname vor port.local).
            if (o[key] is null) o[key] = Clean(m.Groups["value"].Value);
        }
        return new JsonArray(byIf.Values.Cast<JsonNode?>().ToArray());
    }

    // ---------- Hilfen ----------

    private static int? Int(string? s) => int.TryParse(s?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;

    /// <summary>Ohne Steuerzeichen, gekürzt; leer wird null.</summary>
    internal static string? Clean(string? s)
    {
        if (s is null) return null;
        // Auch Formatzeichen (Richtungswechsel U+202E, Null-Breite): Sie könnten Namen im Dokument optisch verfälschen.
        var t = new string(s.Where(c => !char.IsControl(c) && CharUnicodeInfo.GetUnicodeCategory(c) != UnicodeCategory.Format).ToArray()).Trim();
        t = TextLimit.Shorten(t, MaxText);
        return t.Length == 0 ? null : t;
    }
}
