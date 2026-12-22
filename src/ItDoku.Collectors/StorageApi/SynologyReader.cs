using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Transports.Http;
using static ItDoku.Collectors.StorageApi.StorageJson;

namespace ItDoku.Collectors.StorageApi;

/// <summary>
/// Synology DSM from 7 via the Web API into the storage system model: system (model, serial number, DSM version, memory, NTP,
/// time zone), storage pools, volumes and drives with status, shared folders, local users and groups, packages, network, Hyper
/// Backup jobs, services (SMB, NFS, SSH, Telnet) and security (firewall, 2FA enforcement, Auto Block, Security Advisor). Only
/// named fields are taken over. Synology does not document the SYNO.Core APIs: field names according to common clients, each
/// field with fallback names; nothing has been verified on a real system. Fans, power supplies and temperatures come from SNMP:
/// therefore there is no "OK" here.
/// </summary>
internal static partial class SynologyReader
{
    private static readonly string[] ListKeys =
        ["pools", "volumes", "disks", "shares", "accounts", "groups", "packages", "interfaces", "backups"];

    public static async Task ReadAsync(CollectContext ctx, SafeSynologyApi api, StorageApiPlatform platform, int port, CancellationToken ct)
    {
        var data = new JsonObject { ["system"] = new JsonObject() };
        foreach (var list in ListKeys) data[list] = new JsonArray();
        var system = data["system"]!.AsObject();
        var problems = new List<string>();

        // Detection and logon outside a section: a foreign service or a rejection ends the job.
        ctx.Step(Tr("Detect (without password)"));
        await api.IdentifyAsync(ct).ConfigureAwait(false);
        ctx.Step(Tr("Log on"));
        await api.LoginAsync(ct).ConfigureAwait(false);
        ctx.MarkLoginAccepted();

        async Task Read(string what, SynologyCall call, Action<JsonElement> map)
        {
            await ctx.SectionAsync(Tr($"Read {what}"), async () =>
            {
                if (api.Stopped) return;
                var reply = await api.GetAsync(call, ct).ConfigureAwait(false);
                if (reply.Problem is { } problem)
                {
                    ctx.Output.Warnings.Add($"{what}: {problem}");
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                    return;
                }
                if (reply.Body!.Value.ValueKind != JsonValueKind.Object)
                {
                    ctx.Output.Warnings.Add(Tr($"{what}: response is not an object"));
                    ctx.Output.Status = Core.Model.CollectStatus.Partial;
                    return;
                }
                map(reply.Body!.Value);
            }).ConfigureAwait(false);
        }

        // Lists that DSM reports with "total": more than delivered means truncated.
        void Truncated(string what, JsonElement body, string list)
        {
            if (Long(body, "total") is { } total && At(body, list) is { ValueKind: JsonValueKind.Array } a && total > a.GetArrayLength())
            {
                ctx.Output.Warnings.Add(Tr($"{what}: fewer entries returned than reported; only those returned were used"));
                ctx.Output.Status = Core.Model.CollectStatus.Partial;
            }
        }

        await Read("DSM", StorageApiPolicy.SynologyDsmInfo, i =>
        {
            SetText(system, "model", Text(i, "model"));
            SetText(system, "serial", Text(i, "serial"));
            SetText(system, "firmware", Text(i, "version_string"));
            SetText(system, "memory", Long(i, "ram") is > 0 and var ram ? $"{ram.ToString(Inv)} MB" : null);
            SetText(system, "uptime", Uptime(Long(i, "uptime")));
        }).ConfigureAwait(false);
        await Read("System", StorageApiPolicy.SynologySystem, s =>
        {
            SetText(system, "serial", Str(system, "serial") ?? Text(s, "serial"));
            SetText(system, "firmware", Str(system, "firmware") ?? Text(s, "firmware_ver"));
            SetText(system, "model", Str(system, "model") ?? Text(s, "model"));
            SetText(system, "timezone", Text(s, "time_zone_desc") ?? Text(s, "time_zone"));
            SetText(system, "ntpServers", Bool(s, "enabled_ntp") == false ? Tr("off") : Text(s, "ntp_server"));
        }).ConfigureAwait(false);

        await Read(Tr("Storage"), StorageApiPolicy.SynologyStorage, s => Storage(data, s, problems)).ConfigureAwait(false);

        await Read(Tr("Shared folders"), StorageApiPolicy.SynologyShares, b =>
        {
            foreach (var x in Items(b, "shares"))
                Add(data, "shares", Row(("name", Text(x, "name")), ("path", Text(x, "vol_path")), ("comment", Redacted(x, "desc")),
                    ("hidden", YesNo(x, "hidden")), ("encryption", Encryption(x)), ("recycleBin", YesNo(x, "enable_recycle_bin")),
                    ("quota", Long(x, "share_quota") is > 0 and <= long.MaxValue / (1024 * 1024) and var q ? Size(q * 1024 * 1024) : null),
                    ("snapshots", YesNo(x, "support_snapshot"))));
            Truncated(Tr("Shared folders"), b, "shares");
        }).ConfigureAwait(false);

        await Read(Tr("Users"), StorageApiPolicy.SynologyUsers, b =>
        {
            foreach (var u in Items(b, "users"))
                Add(data, "accounts", Row(("name", Text(u, "name")), ("comment", Redacted(u, "description")),
                    ("state", Raw(u, "expired") switch { "normal" => Tr("active"), "now" => Tr("disabled"), null => null, var x => Translate(x) })));
            Truncated(Tr("Users"), b, "users");
        }).ConfigureAwait(false);
        await Read(Tr("Groups"), StorageApiPolicy.SynologyGroups, b =>
        {
            foreach (var g in Items(b, "groups"))
                Add(data, "groups", Row(("name", Text(g, "name")), ("comment", Redacted(g, "description"))));
            Truncated(Tr("Groups"), b, "groups");
        }).ConfigureAwait(false);

        await Read(Tr("Packages"), StorageApiPolicy.SynologyPackages, b =>
        {
            foreach (var p in Items(b, "packages"))
                Add(data, "packages", Row(("name", Text(p, "name") ?? Text(p, "id")), ("version", Text(p, "version"))));
        }).ConfigureAwait(false);

        await Read(Tr("Network"), StorageApiPolicy.SynologyNetwork, n =>
        {
            SetText(system, "name", Text(n, "hostname") ?? Text(n, "server_name"));
            SetText(system, "dnsServers", Strings(n, "dns") ?? Text(n, "dns"));
            SetText(system, "gateway", Text(n, "gateway"));
            SetText(system, "workgroup", Text(n, "workgroup"));
            foreach (var i in Items(n, "interfaces"))
                Add(data, "interfaces", Row(("name", Text(i, "id")), ("type", Text(i, "type")),
                    ("ip", Join(", ", Addresses(i, "ip"), Addresses(i, "ipv6"))), ("mac", Text(i, "mac"))));
        }).ConfigureAwait(false);

        await Read("Hyper Backup", StorageApiPolicy.SynologyBackupTasks, b =>
        {
            foreach (var t in At(b, "task_list") is { ValueKind: JsonValueKind.Array } ? Items(b, "task_list") : Items(b, "tasks"))
                Add(data, "backups", Row(("name", Redacted(t, "name")), ("type", Text(t, "data_type") ?? Text(t, "type")),
                    ("target", Text(t, "target_type") ?? Text(t, "transfer_type")), ("status", State(t, "state") ?? State(t, "status"))));
        }).ConfigureAwait(false);

        var services = new List<string?>();
        await Read("SMB", StorageApiPolicy.SynologySmb, s => services.Add(OnOff("SMB", Bool(s, "enable_samba") ?? Bool(s, "enable_smb")))).ConfigureAwait(false);
        await Read("NFS", StorageApiPolicy.SynologyNfs, s => services.Add(OnOff("NFS", Bool(s, "enable_nfs")))).ConfigureAwait(false);
        await Read(Tr("SSH and Telnet"), StorageApiPolicy.SynologyTerminal, s =>
        {
            var ssh = Bool(s, "enable_ssh");
            var text = OnOff("SSH", ssh);
            services.Add(ssh == true && Long(s, "ssh_port") is { } p ? $"{text} (port {p.ToString(Inv)})" : text);
            services.Add(OnOff("Telnet", Bool(s, "enable_telnet")));
        }).ConfigureAwait(false);
        SetText(system, "services", JoinDistinct(services));

        await Read("Firewall", StorageApiPolicy.SynologyFirewall, f =>
            SetText(system, "firewall", (Bool(f, "enable_firewall") ?? Bool(f, "enable")) switch
            {
                true => Join(", ", Tr("on"), Redacted(f, "profile_name") is { } p ? Tr($"Profile {p}") : null),
                false => Tr("off"),
                _ => null,
            })).ConfigureAwait(false);
        await Read(Tr("2FA enforcement"), StorageApiPolicy.SynologyOtpPolicy, o => SetText(system, "twoFactor", Raw(o, "otp_enforce_option") switch
        {
            "none" => Tr("none"),
            "admin" => Tr("for administrators"),
            "user" => Tr("for all users"),
            "custom" => Tr("for selected users and groups"),
            var x => x,
        })).ConfigureAwait(false);
        await Read("Auto Block", StorageApiPolicy.SynologyAutoBlock, a => SetText(system, "autoBlock", Bool(a, "enable") switch
        {
            true => Join(", ", Tr("on"), Long(a, "attempts") is { } n && Long(a, "within_mins") is { } m ? Tr($"{n.ToString(Inv)} attempts in {m.ToString(Inv)} minutes") : null),
            false => Tr("off"),
            _ => null,
        })).ConfigureAwait(false);
        await Read(Tr("Security Advisor"), StorageApiPolicy.SynologySecurityScan, s =>
        {
            if (Raw(s, "sysStatus") is not { } status) return;
            SetText(system, "securityAdvisor", Translate(status));
            if (BadAdvisor.Contains(status)) problems.Add(Tr($"Security Advisor: {Translate(status)}"));
        }).ConfigureAwait(false);

        data["problems"] = new JsonArray(problems.Select(p => (JsonNode)JsonValue.Create(p)).ToArray());
        // ITDoku does not read fans, power supplies and temperatures here: never "OK", only whether the system reports
        // problems.
        SetText(system, "health", problems.Count > 0 ? Tr("Problems reported") : null);
        data["platform"] = platform.Id;
        data["vendor"] = platform.Vendor;
        data["family"] = platform.Family;
        data["port"] = port;
        data["detectedBy"] = Tr("Project list");
        data["api"] = Tr("DSM Web API (user and password, session, read calls only)");
        if (api.Stopped)
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Output.Status = Core.Model.CollectStatus.Partial;
            return;
        }
        // Several addresses of the same NAS (e.g. two network cards): one key per system (serial number).
        var key = "storageapi:synology:" + (Str(system, "serial") ?? ctx.Target.Address.Trim().ToLowerInvariant());
        var first = await ctx.OnceAsync(key, () =>
        {
            ctx.Output.Data["storageapi"] = data;
            ctx.Publish(StorageApiCollector.ReadByKey, key, replace: true);
            return Task.FromResult(true);
        }).ConfigureAwait(false);
        if (!first)
        {
            var reader = ctx.Published(StorageApiCollector.ReadByKey).GetValueOrDefault(key) ?? Tr("another address");
            ctx.Output.Data.Clear();
            ctx.Output.Status = Core.Model.CollectStatus.Covered;
            ctx.Output.Warnings.Add(Tr($"Documented via {reader} (same system)"));
        }
    }

    /// <summary>Storage pools, volumes and drives from SYNO.Storage.CGI.Storage (sizes partly as a text of digits).</summary>
    private static void Storage(JsonObject data, JsonElement s, List<string> problems)
    {
        var disks = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var d in Items(s, "disks"))
        {
            var name = Text(d, "longName") ?? Text(d, "name") ?? Text(d, "id");
            if (Text(d, "id") is { } id && name is not null) disks[id] = name;
            Add(data, "disks", Row(("location", name), ("type", Text(d, "diskType")), ("size", Size(Bytes(d, "size_total"))),
                ("model", Join(" ", Text(d, "vendor"), Text(d, "model"))), ("serial", Text(d, "serial")), ("firmware", Text(d, "firm")),
                ("temperature", Long(d, "temp") is > 0 and var t ? $"{t.ToString(Inv)} °C" : null),
                ("status", Join(", ", State(d, "status"), Raw(d, "smart_status") is { } smart ? "S.M.A.R.T. " + Translate(smart) : null))));
            var where = name is null ? Tr("Drive ?") : IsDriveName(name) ? name : Tr($"Drive {name}");
            if (Raw(d, "status") is { } st && BadDisk.Contains(st)) problems.Add($"{where}: {Translate(st)}");
            if (Raw(d, "smart_status") is { } sm && BadSmart.Contains(sm)) problems.Add($"{where}: S.M.A.R.T. {Translate(sm)}");
            if (Bool(d, "exceed_bad_sector_thr") == true) problems.Add(Tr($"{where}: bad sector threshold exceeded"));
            if (Bool(d, "below_remain_life_thr") == true) problems.Add(Tr($"{where}: remaining life below threshold"));
        }
        foreach (var p in Items(s, "storagePools"))
        {
            var name = Text(p, "display_name") ?? Text(p, "id");
            var size = Bytes(p, "size.total");
            var used = Bytes(p, "size.used");
            Add(data, "pools", Row(("name", name), ("raid", Raid(Raw(p, "device_type") ?? Raw(p, "raidType"))), ("size", Size(size)), ("used", Size(used)),
                ("usedPercent", Percent(used, size)), ("disks", JoinDistinct(Strings(p, "disks")?.Split(", ").Select(id => disks.GetValueOrDefault(id, id)) ?? [])),
                ("status", State(p, "status"))));
            if (Raw(p, "status") is { } st && BadVolume.Contains(st)) problems.Add(Tr($"Storage pool {name ?? "?"}: {Translate(st)}"));
        }
        foreach (var v in Items(s, "volumes"))
        {
            var name = Text(v, "display_name") ?? Text(v, "vol_path") ?? Text(v, "id");
            var size = Bytes(v, "size.total");
            var used = Bytes(v, "size.used");
            Add(data, "volumes", Row(("name", name), ("path", Text(v, "vol_path")), ("pool", Text(v, "pool_path")), ("type", Text(v, "fs_type")),
                ("size", Size(size)), ("used", Size(used)), ("usedPercent", Percent(used, size)), ("status", State(v, "status"))));
            if (Raw(v, "status") is { } st && BadVolume.Contains(st)) problems.Add($"Volume {name ?? "?"}: {Translate(st)}");
        }
    }

    private static string? YesNo(JsonElement e, string path) => Bool(e, path) switch { true => Tr("yes"), false => Tr("no"), _ => null };

    private static string? OnOff(string service, bool? on) => on switch { true => Tr($"{service} on"), false => Tr($"{service} off"), _ => null };

    /// <summary>Encryption of a folder: DSM reports a number (0 = none) or a boolean.</summary>
    private static string? Encryption(JsonElement x) => At(x, "encryption") switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetInt32(out var v) => v == 0 ? Tr("no") : Tr("yes"),
        { ValueKind: JsonValueKind.True } => Tr("yes"),
        { ValueKind: JsonValueKind.False } => Tr("no"),
        _ => null,
    };

    /// <summary>Addresses as text, as a list of texts or as a list of objects with "address".</summary>
    private static string? Addresses(JsonElement e, string path) => At(e, path) switch
    {
        { ValueKind: JsonValueKind.String } s => Clean(s.GetString()),
        { ValueKind: JsonValueKind.Array } a => JoinDistinct(a.EnumerateArray().Select(x => x.ValueKind switch
        {
            JsonValueKind.String => Clean(x.GetString()),
            JsonValueKind.Object => Text(x, "address"),
            _ => null,
        })),
        _ => null,
    };

    /// <summary>Size in bytes as a number or as a text of digits (DSM delivers "size": {"total":"…"}).</summary>
    internal static long? Bytes(JsonElement e, string path) => At(e, path) switch
    {
        { ValueKind: JsonValueKind.Number } n when n.TryGetInt64(out var v) && v >= 0 => v,
        { ValueKind: JsonValueKind.String } s when s.GetString() is { Length: > 0 and <= 19 } t && t.All(char.IsAsciiDigit)
            && long.TryParse(t, System.Globalization.NumberStyles.None, Inv, out var v) => v,
        _ => null,
    };

    /// <summary>Enumeration value of the device as an identifier (only letters, digits, "_"); anything else counts as
    /// missing.</summary>
    private static string? Raw(JsonElement e, string path) =>
        At(e, path) is { ValueKind: JsonValueKind.String } v && v.GetString() is { } s && Identifier().IsMatch(s) ? s : null;

    [GeneratedRegex(@"^[A-Za-z0-9_]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();

    private static string? State(JsonElement e, string path) => Raw(e, path) is { } s ? Translate(s) : null;

    // DSM names its drives itself ("Drive 1", on a German system "Laufwerk 1"); do not put the word in front twice.
    private static bool IsDriveName(string name) =>
        name.StartsWith("Drive", StringComparison.OrdinalIgnoreCase) || name.StartsWith("Laufwerk", StringComparison.OrdinalIgnoreCase);

    internal static string Translate(string value) => Names.GetValueOrDefault(value, value);

    private static string? Raid(string? type) => type switch
    {
        null => null,
        "shr_without_disk_protect" => Tr("SHR (no redundancy)"),
        "shr_with_1_disk_protect" or "shr" => "SHR",
        "shr_with_2_disk_protect" or "shr2" => "SHR-2",
        "basic" => "Basic",
        "jbod" => "JBOD",
        "raid_linear" => "Linear",
        "raid_f1" => "RAID F1",
        _ when type.StartsWith("raid_", StringComparison.Ordinal) => "RAID " + type[5..],
        _ => type,
    };

    private static Dictionary<string, string> Names => NamesByLanguage.Value;

    private static readonly PerLanguage<Dictionary<string, string>> NamesByLanguage = new(() => new(StringComparer.Ordinal)
    {
        ["normal"] = "normal", ["attention"] = Tr("attention"), ["degraded"] = Tr("degraded"), ["crashed"] = Tr("down"), ["warning"] = Tr("Warning"),
        ["failing"] = Tr("failure imminent"), ["abnormal"] = Tr("abnormal"), ["danger"] = Tr("danger"), ["safe"] = Tr("safe"), ["risk"] = Tr("risk"),
        ["outOfDate"] = Tr("outdated"), ["info"] = Tr("Notes"), ["system_partition_failed"] = Tr("system partition faulty"),
        ["not_initialized"] = Tr("not initialized"), ["initialized"] = Tr("initialized"), ["background_get_info"] = Tr("being determined"),
        ["repairing"] = Tr("being repaired"), ["expanding"] = Tr("being expanded"), ["read_only"] = Tr("read-only"),
    });

    // ---------- States reported by the system that are a problem (no thresholds of our own) ----------

    private static readonly HashSet<string> BadVolume = ["attention", "degraded", "crashed", "read_only"];
    private static readonly HashSet<string> BadDisk = ["crashed", "failing", "warning", "system_partition_failed"];
    private static readonly HashSet<string> BadSmart = ["failing", "abnormal", "danger"];
    private static readonly HashSet<string> BadAdvisor = ["danger", "risk"];
}
