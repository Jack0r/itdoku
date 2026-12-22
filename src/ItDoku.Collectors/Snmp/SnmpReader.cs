using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Reads a network device via standard MIBs. Result under "snmp": system data, modules (ENTITY-MIB), ports (IF-MIB) with VLANs
/// (Q-BRIDGE), LAG, PoE, neighbors (LLDP, CDP) and number of learned MAC addresses, plus IP addresses, ARP, MAC and routing
/// table (limited; for the network map) and Spanning Tree (root bridge, non-forwarding ports). Each table is its own step: what
/// a device does not know or does not release is missing, the rest is kept.
/// </summary>
internal static class SnmpReader
{
    /// <summary>
    /// Timeout per request (with a second attempt). Short, because many discovered systems have no SNMP at all and UDP knows no
    /// rejection: each such target costs 2 × this limit per profile.
    /// </summary>
    internal static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Key under which the job that read a device names itself to further addresses of the same device.</summary>
    internal const string ReadByKey = "snmp.readBy";

    // Upper limits against very large or faulty agents; a stack with 8 × 52 ports is far below.
    internal const int MaxPorts = 4096;
    internal const int MaxEntities = 500;
    internal const int MaxVlans = 4094;
    internal const int MaxMacs = 20_000;
    internal const int MaxArp = 20_000;
    internal const int MaxRoutes = 5000;
    internal const int MaxNeighbors = 2000;
    internal const int MaxAddresses = 2000;
    /// <summary>Values per walk of a table column that occurs only once per device (ENTITY classes).</summary>
    private const int MaxEntityRows = 20_000;

    private const string SysDescr = "1.3.6.1.2.1.1.1.0";
    private const string SysObjectId = "1.3.6.1.2.1.1.2.0";
    private const string SysUpTime = "1.3.6.1.2.1.1.3.0";
    private const string SysContact = "1.3.6.1.2.1.1.4.0";
    private const string SysName = "1.3.6.1.2.1.1.5.0";
    private const string SysLocation = "1.3.6.1.2.1.1.6.0";
    private const string BridgeAddress = "1.3.6.1.2.1.17.1.1.0";

    private const string IfTable = "1.3.6.1.2.1.2.2.1";
    private const string IfXTable = "1.3.6.1.2.1.31.1.1.1";
    private const string EntPhysical = "1.3.6.1.2.1.47.1.1.1.1";
    private const string BasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2";
    private const string Stp = "1.3.6.1.2.1.17.2";
    private const string VlanStatic = "1.3.6.1.2.1.17.7.1.4.3.1";
    private const string VlanCurrent = "1.3.6.1.2.1.17.7.1.4.2.1";
    private const string Pvid = "1.3.6.1.2.1.17.7.1.4.5.1.1";
    private const string QFdbPort = "1.3.6.1.2.1.17.7.1.2.2.1.2";
    private const string FdbPort = "1.3.6.1.2.1.17.4.3.1.2";
    private const string LagAttachedAgg = "1.2.840.10006.300.43.1.2.1.1.13";
    private const string LldpRem = "1.0.8802.1.1.2.1.4.1.1";
    private const string LldpLocPort = "1.0.8802.1.1.2.1.3.7.1";
    private const string LldpRemManAddrIfSubtype = "1.0.8802.1.1.2.1.4.2.1.3";
    private const string Cdp = "1.3.6.1.4.1.9.9.23.1.2.1.1";
    private const string IpAddrIfIndex = "1.3.6.1.2.1.4.20.1.2";
    private const string IpAddrMask = "1.3.6.1.2.1.4.20.1.3";
    /// <summary>ipForwarding.0: 1 = device routes, 2 = does not (logical view: router or just several management
    /// addresses).</summary>
    private const string IpForwarding = "1.3.6.1.2.1.4.1.0";
    private const string ArpPhys = "1.3.6.1.2.1.4.22.1.2";
    private const string ArpType = "1.3.6.1.2.1.4.22.1.4";
    private const string CidrRouteIfIndex = "1.3.6.1.2.1.4.24.4.1.5";
    private const string CidrRouteProto = "1.3.6.1.2.1.4.24.4.1.7";
    private const string RouteTable = "1.3.6.1.2.1.4.21.1";
    private const string PoePort = "1.3.6.1.2.1.105.1.1.1";
    private const string PoeMain = "1.3.6.1.2.1.105.1.3.1.1"; // pethMainPseEntry

    public static async Task ReadAsync(CollectContext ctx, CredentialProfile credential, int port, TimeSpan timeout, CancellationToken ct)
    {
        var v3 = credential.Kind == CredentialKind.SnmpV3;
        // Capture: everything this connection reads; taken over only if this job has read the device.
        var recorded = ctx.SnmpCapture is null ? null : new List<SnmpValue>();
        var snmp = await SafeSnmp.CreateAsync(ctx.Transport.WithTimeout(timeout), ctx.Target.Address, credential, ct, port,
            recorded is null ? null : v => { lock (recorded) recorded.Add(v); }).ConfigureAwait(false);

        ctx.Step(v3 ? Tr("Log on (SNMPv3)") : Tr("Request (SNMPv2c)"));
        IReadOnlyList<SnmpValue> sys;
        try
        {
            sys = await snmp.GetAsync([SysDescr, SysObjectId, SysUpTime, SysContact, SysName, SysLocation, BridgeAddress], ct).ConfigureAwait(false);
        }
        catch (SnmpNoResponseException ex)
        {
            // UDP knows no rejection: no response means no SNMP, port filtered or (v2c) wrong community. Applies only to this
            // device; the runner tries the next profile without disabling it for the run.
            throw new AuthenticationFailedException(
                Tr($"{ctx.Target.Address}: {SnmpTexts.NoAnswer} with profile \"{credential.Name}\" "
                   + $"{(v3 ? Tr("(no SNMP or port filtered)") : Tr("(no SNMP, port filtered or wrong community)"))}"), ex, targetOnly: true);
        }
        // No MarkAuthenticated: with v2c a response proves nothing about the device.
        ctx.MarkLoginAccepted();

        var byOid = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var v in sys.Where(v => !v.IsMissing)) byOid.TryAdd(v.Oid, v);
        var bridgeMac = Mac(byOid.GetValueOrDefault(BridgeAddress)?.Raw);
        // Several addresses of the same device (router, layer 3 switch) only once: identified by the bridge MAC, which is
        // unique per device. Without it (routers, access points) per address, so that two devices with factory names are not
        // merged.
        var key = bridgeMac is not null ? $"snmp:mac:{bridgeMac}" : $"snmp:addr:{ctx.Target.Address}";

        // For the SSH CLI: which platform answers here (per address, even if another address reads the device).
        if (NetCli.NetPlatforms.FromSnmp(Text(byOid.GetValueOrDefault(SysObjectId)), Text(byOid.GetValueOrDefault(SysDescr))) is { } platform)
            ctx.Publish(NetCli.NetPlatforms.SnmpPublishedKey, $"{ctx.Target.Address.Trim()}|{platform}");
        else if (StorageCli.StoragePlatforms.FromSnmp(Text(byOid.GetValueOrDefault(SysObjectId)), Text(byOid.GetValueOrDefault(SysDescr))) is { } storage)
            ctx.Publish(StorageCli.StoragePlatforms.SnmpPublishedKey, $"{ctx.Target.Address.Trim()}|{storage}");
        // Firewalls only as a hint: their API key never goes to a device that only SNMP takes for a firewall.
        if (Firewall.FirewallPlatforms.FromSnmp(Text(byOid.GetValueOrDefault(SysObjectId)), Text(byOid.GetValueOrDefault(SysDescr))) is { } firewall)
        {
            // For Linux: a detected firewall device gets no Linux profile (like network devices and storage systems).
            ctx.Publish(Firewall.FirewallPlatforms.SnmpPublishedKey, $"{ctx.Target.Address.Trim()}|{firewall.Id}");
            if (Firewall.FirewallPlatforms.Listed(ctx.Target) is null && Firewall.FirewallCollector.Reads(firewall))
                ctx.Output.Warnings.Add(Firewall.FirewallPlatforms.ListHint(firewall, ctx.Target.Address.Trim()));
        }

        var raw = new JsonObject();
        var read = await ctx.OnceAsync(key, async () =>
        {
            ctx.Output.Data["snmp"] = raw;
            // Replace: if an attempt is discarded and another address reads afterwards, that one should be named.
            ctx.Publish(ReadByKey, key, replace: true);
            var objectId = Text(byOid.GetValueOrDefault(SysObjectId));
            raw["version"] = v3 ? "v3" : "v2c";
            raw["system"] = new JsonObject
            {
                ["name"] = Text(byOid.GetValueOrDefault(SysName)),
                ["description"] = Text(byOid.GetValueOrDefault(SysDescr)),
                ["location"] = Text(byOid.GetValueOrDefault(SysLocation)),
                ["contact"] = Text(byOid.GetValueOrDefault(SysContact)),
                ["uptimeSeconds"] = Long(byOid.GetValueOrDefault(SysUpTime)) is { } ticks ? ticks / 100 : null,
                ["objectId"] = objectId,
                ["vendor"] = SnmpVendors.FromObjectId(objectId),
                ["bridgeMac"] = bridgeMac,
            };
            if (byOid.Count == 0) Warn(ctx, Tr("System data not readable (check the read permissions of the SNMP access)"));
            IReadOnlyList<string> upsMibs = [];
            await ctx.SectionAsync(Tr("Detect UPS"), async () => upsMibs = await UpsReader.ProbeAsync(snmp, objectId, ct).ConfigureAwait(false))
                .ConfigureAwait(false);
            string? vendorTree = null;
            try
            {
                if (upsMibs.Count > 0)
                {
                    // UPS: a UPS network card has no bridge, VLAN, MAC and routing tables, or only meaningless ones.
                    raw["class"] = "ups";
                    await UpsReader.ReadAsync(ctx, snmp, raw, upsMibs, ct).ConfigureAwait(false);
                }
                else
                    await ReadAllAsync(ctx, snmp, raw, ct).ConfigureAwait(false);
                // Last, when everything else has been read: whatever fails here costs only the capture.
                if (ctx.SnmpCapture?.Mode == SnmpCaptureMode.VendorTree)
                    vendorTree = await WalkVendorTreeAsync(ctx, snmp, objectId, Text(byOid.GetValueOrDefault(SysDescr)), ct).ConfigureAwait(false);
                return true;
            }
            finally
            {
                // Also on timeout or error: what has been read belongs in the capture.
                if (recorded is not null)
                {
                    SnmpValue[] values;
                    lock (recorded) values = [.. recorded];
                    ctx.SnmpCapture!.Commit(new CapturedDevice(key, ctx.Target.Address, ctx.Target.HostName, values,
                        ctx.SnmpCapture.Mode == SnmpCaptureMode.VendorTree ? vendorTree ?? Tr("not completed (cancellation or time limit of the job)") : null));
                }
            }
        }).ConfigureAwait(false);

        if (!read)
        {
            var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? Tr("another address");
            ctx.Output.Data.Clear();
            ctx.Output.Status = CollectStatus.Covered;
            ctx.Output.Warnings.Add(Tr($"Documented via {reader} (same device, bridge MAC {bridgeMac})"));
        }
    }

    /// <summary>
    /// Maximum duration of the walk through the vendor subtree. It runs last and must end before the job's timeout, otherwise
    /// the whole query would count as failed.
    /// </summary>
    internal static readonly TimeSpan VendorWalkBudget = TimeSpan.FromMinutes(3);

    /// <summary>Vendor subtree for the capture; returns what appears in the capture's overview; cancellations and device errors
    /// do not throw.</summary>
    private static async Task<string> WalkVendorTreeAsync(CollectContext ctx, SafeSnmp snmp, string? objectId, string? description, CancellationToken ct)
    {
        var root = VendorRoot(objectId);
        if (root is null) return Tr("not read: no vendor identifier (sysObjectID)");
        if (SafeSnmp.VendorWalkRefusal(root) is { } reason) return Tr($"not read ({root}): {reason}");
        // Cisco WLAN controllers (AireOS, Catalyst 9800) serve many CISCO-LWAPP MIBs under 1.3.6.1.4.1.9 (AAA, clients, mesh,
        // local auth) whose key columns have not been researched and are therefore not blocked.
        if (Wlan.AireOsReader.IsController(objectId) || NetCli.NetPlatforms.FromSnmp(objectId, description) == NetCli.NetPlatforms.Cisco9800Cli)
            return Tr($"not read ({root}): Cisco WLAN controller (keys and clients in further CISCO-LWAPP MIBs not blocked)");
        ctx.Step(Tr("Capture vendor tree"));
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(VendorWalkBudget);
        try
        {
            var walk = await snmp.WalkVendorTreeAsync(root, budget.Token).ConfigureAwait(false);
            return Tr($"read ({root}): {walk.Values.Count} values{(walk.Truncated ? Tr($", truncated after {SafeSnmp.VendorWalkMaxValues} values") : "")}{(walk.SkippedDenied > 0 ? Tr($", {walk.SkippedDenied} blocked areas skipped") : "")}");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return Tr($"canceled ({root}): after {VendorWalkBudget.TotalMinutes:0} minutes, data read so far included");
        }
        catch (OperationCanceledException)
        {
            // Job timeout or cancellation of the run: everything else has been read, the job should not fail because of this.
            return Tr($"canceled ({root}): time limit of the job or run canceled, data read so far included");
        }
        catch (AuthenticationFailedException)
        {
            return Tr($"canceled ({root}): logon rejected, data read so far included");
        }
        catch (SnmpNoResponseException)
        {
            return Tr($"canceled ({root}): device no longer responds, data read so far included");
        }
        catch (SnmpErrorException)
        {
            return Tr($"canceled ({root}): device reports an error, data read so far included");
        }
        catch (ReadOnlyViolationException ex)
        {
            // The transport layer refused before anything was sent (capture not approved for the run).
            return Tr($"not read ({root}): {ex.Message}");
        }
    }

    /// <summary>1.3.6.1.4.1.&lt;number&gt; from sysObjectID, otherwise null.</summary>
    internal static string? VendorRoot(string? objectId)
    {
        const string prefix = "1.3.6.1.4.1.";
        if (objectId is null || !objectId.StartsWith(prefix, StringComparison.Ordinal)) return null;
        var number = objectId[prefix.Length..].Split('.')[0];
        return number.Length > 0 && number.All(char.IsAsciiDigit) ? prefix + number : null;
    }

    private static async Task ReadAllAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, CancellationToken ct)
    {
        var ports = new SortedDictionary<int, JsonObject>();
        var bridge = new Dictionary<int, int>();

        // If the device goes silent in the middle of reading, every further table would cost two timeouts: then skip the rest.
        var silent = false;
        async Task Part(string step, Func<Task> action)
        {
            if (silent) return;
            await ctx.SectionAsync(step, async () =>
            {
                try
                {
                    await action().ConfigureAwait(false);
                }
                catch (SnmpNoResponseException)
                {
                    silent = true;
                    throw;
                }
            }).ConfigureAwait(false);
        }

        await Part(Tr("Read modules"), () => ReadEntitiesAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        await Part(Tr("Read ports"), () => ReadPortsAsync(ctx, snmp, ports, ct)).ConfigureAwait(false);
        await Part(Tr("Read bridge ports"), async () =>
        {
            foreach (var (idx, v) in await ColumnAsync(ctx, snmp, BasePortIfIndex, MaxPorts, Tr("Bridge ports"), ct).ConfigureAwait(false))
                if (int.TryParse(idx, NumberStyles.None, CultureInfo.InvariantCulture, out var bp) && Int(v) is { } ifIndex)
                    bridge[bp] = ifIndex;
        }).ConfigureAwait(false);
        await Part(Tr("Read VLANs"), () => ReadVlansAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        await Part(Tr("Read link aggregation"), () => ReadLagsAsync(ctx, snmp, ports, ct)).ConfigureAwait(false);
        await Part(Tr("Read spanning tree"), () => ReadStpAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        await Part(Tr("Read MAC table"), () => ReadFdbAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        var neighbors = new JsonArray();
        await Part(Tr("Read LLDP neighbors"), () => ReadLldpAsync(ctx, snmp, neighbors, ports, bridge, ct)).ConfigureAwait(false);
        await Part(Tr("Read CDP neighbors"), () => ReadCdpAsync(ctx, snmp, neighbors, ports, ct)).ConfigureAwait(false);
        raw["neighbors"] = neighbors;
        await Part(Tr("Read PoE"), () => ReadPoeAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        await Part(Tr("Read IP addresses"), () => ReadAddressesAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        await Part(Tr("Read ARP table"), () => ReadArpAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        await Part(Tr("Read routes"), () => ReadRoutesAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        // Last: an agent that does not know the object and stays silent costs only this one value this way.
        await Part(Tr("Read routing status"), () => ReadForwardingAsync(snmp, raw, ct)).ConfigureAwait(false);
        raw["ports"] = new JsonArray(ports.Values.Select(p => (JsonNode)p).ToArray());
        // Project threshold for the network map (see NetworkMapSettings); the document calculates with it.
        raw["uplinkMacs"] = ctx.Map.UplinkMacs;

        // Last: vendor profile (needs the ENTITY and port indexes from above). Without a profile only the standard MIBs are
        // used; the document says so.
        await Part(Tr("Read device profile"), async () =>
        {
            var objectId = raw["system"]?["objectId"]?.GetValue<string>();
            if (await ProfileReader.SelectAsync(snmp, objectId, ct).ConfigureAwait(false) is { } profile)
            {
                // Class right after selection: if the device goes silent while reading, the NAS still appears in the storage
                // chapter (with what has been read and the hints on the query).
                if (profile.Class == "storage") raw["class"] = "storage";
                await ProfileReader.ReadAsync(ctx, snmp, profile, raw, ct).ConfigureAwait(false);
                if (profile.Class == "storage") await HostStorageReader.ReadAsync(snmp, raw, ctx.Output.Warnings, ct).ConfigureAwait(false);
            }
            else
                raw["profileMissing"] = true;
        }).ConfigureAwait(false);
        // Cisco AireOS controller: additionally in the WLAN chapter (common WLAN model).
        if (Wlan.AireOsReader.IsController(raw["system"]?["objectId"]?.GetValue<string>()) && raw["system"] is JsonObject system)
            await Part(Tr("Read WLAN controller"), async () =>
                {
                    if (await Wlan.AireOsReader.ReadAsync(snmp, system, ctx.Output.Warnings, ct).ConfigureAwait(false) is { } wlan)
                        ctx.Output.Data["wlan"] = wlan;
                }).ConfigureAwait(false);
        // Only an intermediate value for the profile; even if the device went silent before, not into the raw data.
        raw.Remove("entityIndexes");
        // If the profile delivered nothing, it is not a confirmed storage system.
        if (raw["profile"] is null && (string?)raw["class"] == "storage") raw.Remove("class");

        if (silent) Warn(ctx, Tr("Device no longer responds: remaining parts not read"));
    }

    // ---------- ENTITY-MIB ----------

    private static readonly Dictionary<int, string> EntityClasses = new()
    {
        [3] = "chassis", [6] = "powerSupply", [7] = "fan", [9] = "module", [11] = "stack",
    };

    /// <summary>entPhysicalClass values whose indexes vendor profiles query in entity mode (3 chassis … 12 cpu).</summary>
    private static readonly int[] ProfileEntityClasses = [3, 6, 7, 8, 9, 11, 12];

    private static async Task ReadEntitiesAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, CancellationToken ct)
    {
        var classes = await ColumnAsync(ctx, snmp, EntPhysical + ".5", MaxEntityRows, "Module", ct).ConfigureAwait(false);
        // Not ports and sensors: the ports come from the IF-MIB, sensors are not inventory.
        var wanted = classes
            .Select(kv => (Index: kv.Key, Class: Int(kv.Value)))
            .Where(e => e.Class is { } c && EntityClasses.ContainsKey(c))
            .ToList();
        if (wanted.Count > MaxEntities) Warn(ctx, Tr($"More than {MaxEntities} modules: only the first {MaxEntities} included"));
        // Indexes of chassis, power supplies, fans, sensors, modules, stacks and CPUs: vendor profiles read their sensor and
        // power supply tables by GET at exactly these indexes instead of walking the vendor tree. Not ports and slots
        // (hundreds on large stacks, without values in the profile tables). Intermediate value only: removed again after the
        // profile.
        raw["entityIndexes"] = new JsonArray(classes
            .Where(kv => Int(kv.Value) is { } c && ProfileEntityClasses.Contains(c)
                         && int.TryParse(kv.Key, NumberStyles.None, CultureInfo.InvariantCulture, out _))
            .Select(kv => (JsonNode)new JsonObject { ["index"] = int.Parse(kv.Key, CultureInfo.InvariantCulture), ["class"] = Int(kv.Value) })
            .ToArray());
        var list = new JsonArray();
        foreach (var (index, cls) in wanted.Take(MaxEntities))
        {
            ct.ThrowIfCancellationRequested();
            // One GET request per entry with all fields: fewer requests than whole columns across all sensors.
            string Col(int c) => $"{EntPhysical}.{c}.{index}";
            var values = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
            foreach (var v in await snmp.GetAsync([Col(2), Col(7), Col(8), Col(9), Col(10), Col(11), Col(13)], ct).ConfigureAwait(false))
                if (!v.IsMissing) values.TryAdd(v.Oid, v);
            string? Field(int c) => Text(values.GetValueOrDefault(Col(c)));
            list.Add(new JsonObject
            {
                ["index"] = index,
                ["class"] = EntityClasses[cls!.Value],
                ["name"] = Field(7),
                ["description"] = Field(2),
                ["model"] = Field(13),
                ["serial"] = Field(11),
                ["hardware"] = Field(8),
                ["firmware"] = Field(9),
                ["software"] = Field(10),
            });
        }
        raw["entities"] = list;
    }

    // ---------- IF-MIB ----------

    private static readonly string[] AdminStates = ["", "up", "down", "testing"];
    private static readonly string[] OperStates = ["", "up", "down", "testing", "unknown", "dormant", "notPresent", "lowerLayerDown"];

    private static async Task ReadPortsAsync(CollectContext ctx, SafeSnmp snmp, SortedDictionary<int, JsonObject> ports, CancellationToken ct)
    {
        var descr = await ColumnAsync(ctx, snmp, IfTable + ".2", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var type = await ColumnAsync(ctx, snmp, IfTable + ".3", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var speed = await ColumnAsync(ctx, snmp, IfTable + ".5", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var phys = await ColumnAsync(ctx, snmp, IfTable + ".6", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var admin = await ColumnAsync(ctx, snmp, IfTable + ".7", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var oper = await ColumnAsync(ctx, snmp, IfTable + ".8", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var name = await ColumnAsync(ctx, snmp, IfXTable + ".1", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var highSpeed = await ColumnAsync(ctx, snmp, IfXTable + ".15", MaxPorts, "Ports", ct).ConfigureAwait(false);
        var alias = await ColumnAsync(ctx, snmp, IfXTable + ".18", MaxPorts, "Ports", ct).ConfigureAwait(false);

        foreach (var idx in descr.Keys.Concat(name.Keys).Distinct())
        {
            if (!int.TryParse(idx, NumberStyles.None, CultureInfo.InvariantCulture, out var ifIndex)) continue;
            if (ports.Count >= MaxPorts) break;
            long? mbps = Long(highSpeed.GetValueOrDefault(idx)) is { } hs and > 0 ? hs
                : Long(speed.GetValueOrDefault(idx)) is { } bps and > 0 ? bps / 1_000_000 : null;
            ports[ifIndex] = new JsonObject
            {
                ["ifIndex"] = ifIndex,
                ["name"] = Text(name.GetValueOrDefault(idx)) ?? Text(descr.GetValueOrDefault(idx)),
                ["description"] = Text(descr.GetValueOrDefault(idx)),
                ["alias"] = Text(alias.GetValueOrDefault(idx)),
                ["type"] = Int(type.GetValueOrDefault(idx)),
                ["speedMbps"] = mbps,
                ["admin"] = State(AdminStates, admin.GetValueOrDefault(idx)),
                ["oper"] = State(OperStates, oper.GetValueOrDefault(idx)),
                ["mac"] = Mac(phys.GetValueOrDefault(idx)?.Raw),
            };
        }
    }

    // ---------- Q-BRIDGE-MIB ----------

    private static async Task ReadVlansAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, SortedDictionary<int, JsonObject> ports,
        Dictionary<int, int> bridge, CancellationToken ct)
    {
        // Static table (configured, index = VLAN ID); some devices only fill the current one (index time mark.VLAN ID).
        var names = await ColumnAsync(ctx, snmp, VlanStatic + ".1", MaxVlans, "VLANs", ct).ConfigureAwait(false);
        var egress = await ColumnAsync(ctx, snmp, VlanStatic + ".2", MaxVlans, "VLANs", ct).ConfigureAwait(false);
        var untagged = await ColumnAsync(ctx, snmp, VlanStatic + ".4", MaxVlans, "VLANs", ct).ConfigureAwait(false);
        if (egress.Count == 0)
        {
            egress = LastIndex(await ColumnAsync(ctx, snmp, VlanCurrent + ".4", MaxVlans, "VLANs", ct).ConfigureAwait(false));
            untagged = LastIndex(await ColumnAsync(ctx, snmp, VlanCurrent + ".5", MaxVlans, "VLANs", ct).ConfigureAwait(false));
        }

        var vlans = new SortedDictionary<int, JsonObject>();
        foreach (var idx in names.Keys.Concat(egress.Keys).Distinct())
        {
            ct.ThrowIfCancellationRequested();
            if (!int.TryParse(idx, NumberStyles.None, CultureInfo.InvariantCulture, out var id) || id is < 1 or > 4094) continue;
            var untaggedPorts = BridgePorts(untagged.GetValueOrDefault(idx)?.Raw).ToHashSet();
            var memberPorts = BridgePorts(egress.GetValueOrDefault(idx)?.Raw).ToHashSet();
            var untaggedCount = 0;
            var taggedCount = 0;
            foreach (var bp in memberPorts.Union(untaggedPorts))
            {
                if (!bridge.TryGetValue(bp, out var ifIndex) || !ports.TryGetValue(ifIndex, out var port)) continue;
                var isUntagged = untaggedPorts.Contains(bp);
                var list = (port[isUntagged ? "untaggedVlans" : "taggedVlans"] ??= new JsonArray()).AsArray();
                list.Add(id);
                if (isUntagged) untaggedCount++;
                else taggedCount++;
            }
            vlans[id] = new JsonObject
            {
                ["id"] = id,
                ["name"] = Text(names.GetValueOrDefault(idx)),
                ["untaggedPorts"] = untaggedCount,
                ["taggedPorts"] = taggedCount,
            };
        }
        raw["vlans"] = new JsonArray(vlans.Values.Select(v => (JsonNode)v).ToArray());

        foreach (var (idx, v) in await ColumnAsync(ctx, snmp, Pvid, MaxPorts, Tr("Port VLANs"), ct).ConfigureAwait(false))
            if (int.TryParse(idx, NumberStyles.None, CultureInfo.InvariantCulture, out var bp) && bridge.TryGetValue(bp, out var ifIndex)
                && ports.TryGetValue(ifIndex, out var port) && Int(v) is { } pvid)
                port["pvid"] = pvid;
    }

    /// <summary>Q-BRIDGE port list: byte 0, highest bit = bridge port 1. The MIB does not provide for more than 512 bytes (4096
    /// ports).</summary>
    internal static IEnumerable<int> BridgePorts(byte[]? bitmap)
    {
        if (bitmap is null || bitmap.Length > 512) yield break;
        for (var i = 0; i < bitmap.Length; i++)
            for (var bit = 0; bit < 8; bit++)
                if ((bitmap[i] & (0x80 >> bit)) != 0)
                    yield return i * 8 + bit + 1;
    }

    // ---------- IEEE8023-LAG-MIB ----------

    private static async Task ReadLagsAsync(CollectContext ctx, SafeSnmp snmp, SortedDictionary<int, JsonObject> ports, CancellationToken ct)
    {
        foreach (var (idx, v) in await ColumnAsync(ctx, snmp, LagAttachedAgg, MaxPorts, Tr("Link aggregation"), ct).ConfigureAwait(false))
        {
            // Value = ifIndex of the aggregation; 0 or the port's own index means "in no aggregation".
            if (!int.TryParse(idx, NumberStyles.None, CultureInfo.InvariantCulture, out var member) || Int(v) is not { } agg
                || agg == 0 || agg == member || !ports.TryGetValue(member, out var port))
                continue;
            port["lag"] = agg;
            if (ports.TryGetValue(agg, out var lagPort)) ((lagPort["lagMembers"] ??= new JsonArray()).AsArray()).Add(member);
        }
    }

    // ---------- BRIDGE-MIB: Spanning Tree ----------

    private static readonly string[] StpStates = ["", "disabled", "blocking", "listening", "learning", "forwarding", "broken"];

    private static async Task ReadStpAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, SortedDictionary<int, JsonObject> ports,
        Dictionary<int, int> bridge, CancellationToken ct)
    {
        // dot1dStpPriority, dot1dStpDesignatedRoot, dot1dStpRootCost, dot1dStpRootPort. Only the BRIDGE-MIB instance: this
        // does not read per-VLAN instances (Cisco PVST+, via community index) or MSTP instances.
        var values = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var v in await snmp.GetAsync([$"{Stp}.2.0", $"{Stp}.5.0", $"{Stp}.6.0", $"{Stp}.7.0"], ct).ConfigureAwait(false))
            if (!v.IsMissing) values.TryAdd(v.Oid, v);
        // BridgeId: 2 bytes priority, 6 bytes MAC. Without it no STP is running (or the agent does not know it).
        if (values.GetValueOrDefault($"{Stp}.5.0")?.Raw is not { Length: 8 } root) return;
        var rootMac = Mac(root[2..]);
        var rootPort = Int(values.GetValueOrDefault($"{Stp}.7.0"));
        var states = await ColumnAsync(ctx, snmp, $"{Stp}.15.1.3", MaxPorts, Tr("STP ports"), ct).ConfigureAwait(false);
        // STP disabled globally: many switches still report a root bridge (themselves) and root port 0, but every port as
        // "disabled". Then the device is not a root bridge and there is nothing to report.
        if (states.Count > 0 && states.Values.All(v => State(StpStates, v) == "disabled")) return;
        var blocked = 0;
        foreach (var (idx, v) in states)
        {
            // Forwarding and disabled are the normal case; only the others say something for the map.
            if (State(StpStates, v) is not ("blocking" or "listening" or "learning" or "broken") || !int.TryParse(idx, NumberStyles.None,
                    CultureInfo.InvariantCulture, out var bp) || !bridge.TryGetValue(bp, out var ifIndex) || !ports.TryGetValue(ifIndex, out var port))
                continue;
            port["stp"] = State(StpStates, v);
            blocked++;
        }
        raw["stp"] = new JsonObject
        {
            ["priority"] = Int(values.GetValueOrDefault($"{Stp}.2.0")),
            ["rootBridge"] = rootMac,
            ["rootPriority"] = (root[0] << 8) | root[1],
            ["rootCost"] = Int(values.GetValueOrDefault($"{Stp}.6.0")),
            // Root port 0: this device is itself the root bridge.
            ["isRoot"] = rootPort == 0 || rootMac is not null && rootMac == (string?)raw["system"]?["bridgeMac"],
            ["rootPortIfIndex"] = rootPort is > 0 && bridge.TryGetValue(rootPort.Value, out var rp) ? rp : null,
            ["blockedPorts"] = blocked,
        };
    }

    // ---------- BRIDGE-MIB / Q-BRIDGE-MIB: MAC table ----------

    private static async Task ReadFdbAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, SortedDictionary<int, JsonObject> ports,
        Dictionary<int, int> bridge, CancellationToken ct)
    {
        // Q-BRIDGE: index FDB ID.MAC (with separate tables per VLAN usually the VLAN ID, with a shared one 0 or 1; hence
        // "fdbId", not "vlan"); otherwise the old BRIDGE-MIB: index MAC.
        var entries = await ColumnAsync(ctx, snmp, QFdbPort, MaxMacs, Tr("MAC table"), ct).ConfigureAwait(false);
        var withFdbId = true;
        if (entries.Count == 0)
        {
            entries = await ColumnAsync(ctx, snmp, FdbPort, MaxMacs, Tr("MAC table"), ct).ConfigureAwait(false);
            withFdbId = false;
        }
        var list = new JsonArray();
        var counts = new Dictionary<int, int>();
        foreach (var (idx, v) in entries)
        {
            var parts = Numbers(idx);
            if (parts is null || parts.Length != (withFdbId ? 7 : 6) || Int(v) is not { } bp || bp == 0) continue;
            var mac = Mac(parts.Skip(withFdbId ? 1 : 0).Select(n => (byte)n).ToArray());
            int? ifIndex = bridge.TryGetValue(bp, out var i) ? i : null;
            if (ifIndex is { } known) counts[known] = counts.GetValueOrDefault(known) + 1;
            list.Add(new JsonObject { ["mac"] = mac, ["fdbId"] = withFdbId ? parts[0] : null, ["ifIndex"] = ifIndex });
        }
        foreach (var (ifIndex, n) in counts)
            if (ports.TryGetValue(ifIndex, out var port)) port["macCount"] = n;
        raw["macTable"] = list;
    }

    // ---------- LLDP-MIB ----------

    private static async Task ReadLldpAsync(CollectContext ctx, SafeSnmp snmp, JsonArray neighbors, SortedDictionary<int, JsonObject> ports,
        Dictionary<int, int> bridge, CancellationToken ct)
    {
        var chassisType = await ColumnAsync(ctx, snmp, LldpRem + ".4", MaxNeighbors, Tr("LLDP neighbors"), ct).ConfigureAwait(false);
        if (chassisType.Count == 0) return;
        var chassis = await ColumnAsync(ctx, snmp, LldpRem + ".5", MaxNeighbors, Tr("LLDP neighbors"), ct).ConfigureAwait(false);
        var portType = await ColumnAsync(ctx, snmp, LldpRem + ".6", MaxNeighbors, Tr("LLDP neighbors"), ct).ConfigureAwait(false);
        var portId = await ColumnAsync(ctx, snmp, LldpRem + ".7", MaxNeighbors, Tr("LLDP neighbors"), ct).ConfigureAwait(false);
        var portDesc = await ColumnAsync(ctx, snmp, LldpRem + ".8", MaxNeighbors, Tr("LLDP neighbors"), ct).ConfigureAwait(false);
        var sysName = await ColumnAsync(ctx, snmp, LldpRem + ".9", MaxNeighbors, Tr("LLDP neighbors"), ct).ConfigureAwait(false);
        var sysDesc = await ColumnAsync(ctx, snmp, LldpRem + ".10", MaxNeighbors, Tr("LLDP neighbors"), ct).ConfigureAwait(false);
        var locPortId = await ColumnAsync(ctx, snmp, LldpLocPort + ".3", MaxPorts, Tr("LLDP ports"), ct).ConfigureAwait(false);
        var locPortDesc = await ColumnAsync(ctx, snmp, LldpLocPort + ".4", MaxPorts, Tr("LLDP ports"), ct).ConfigureAwait(false);
        // Management addresses are in the index: time mark.local port.neighbor.address type.length.address bytes.
        var addresses = new Dictionary<string, string>();
        foreach (var idx in (await ColumnAsync(ctx, snmp, LldpRemManAddrIfSubtype, MaxNeighbors, Tr("LLDP addresses"), ct).ConfigureAwait(false)).Keys)
        {
            // With a length byte before the address (MIB) or, with some agents, without.
            if (Numbers(idx) is { Length: 9 } p && p[3] == 1 && p[4] == 4)
                addresses.TryAdd($"{p[1]}.{p[2]}", $"{p[5]}.{p[6]}.{p[7]}.{p[8]}");
            else if (Numbers(idx) is { Length: 8 } q && q[3] == 1)
                addresses.TryAdd($"{q[1]}.{q[2]}", $"{q[4]}.{q[5]}.{q[6]}.{q[7]}");
        }

        foreach (var idx in chassisType.Keys)
        {
            // Index time mark.local port.neighbor
            if (Numbers(idx) is not { Length: 3 } p) continue;
            var local = p[1].ToString(CultureInfo.InvariantCulture);
            var ifIndex = LldpLocalIfIndex(p[1], Text(locPortId.GetValueOrDefault(local)), Text(locPortDesc.GetValueOrDefault(local)), ports, bridge);
            var chassisValue = chassis.GetValueOrDefault(idx);
            var portValue = portId.GetValueOrDefault(idx);
            AddNeighbor(neighbors, ports, ifIndex, new JsonObject
            {
                ["protocol"] = "LLDP",
                ["ifIndex"] = ifIndex,
                ["localPort"] = ifIndex is { } i && ports.TryGetValue(i, out var lp) ? lp["name"]?.GetValue<string>() : Text(locPortDesc.GetValueOrDefault(local)),
                ["name"] = Text(sysName.GetValueOrDefault(idx)),
                // Subtype 4 (chassis) or 3 (port): MAC address as bytes.
                ["chassisId"] = Int(chassisType[idx]) == 4 ? Mac(chassisValue?.Raw) : Text(chassisValue),
                // If the port ID is a MAC, the description says more; otherwise the ID is usually the port name.
                ["port"] = Int(portType.GetValueOrDefault(idx)) == 3
                    ? Text(portDesc.GetValueOrDefault(idx)) ?? Mac(portValue?.Raw)
                    : Text(portValue) ?? Text(portDesc.GetValueOrDefault(idx)),
                ["description"] = Text(sysDesc.GetValueOrDefault(idx)),
                ["address"] = addresses.GetValueOrDefault($"{p[1]}.{p[2]}"),
            });
        }
    }

    /// <summary>
    /// Local LLDP port to ifIndex: first by name (port ID or description equals ifName/ifDescr), otherwise by the bridge port
    /// number that the LLDP-MIB provides for this.
    /// </summary>
    private static int? LldpLocalIfIndex(int localPort, string? id, string? desc, SortedDictionary<int, JsonObject> ports, Dictionary<int, int> bridge)
    {
        foreach (var text in new[] { id, desc })
        {
            if (text is null) continue;
            foreach (var (ifIndex, port) in ports)
                if (string.Equals(port["name"]?.GetValue<string>(), text, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(port["description"]?.GetValue<string>(), text, StringComparison.OrdinalIgnoreCase))
                    return ifIndex;
        }
        return bridge.TryGetValue(localPort, out var i) ? i : null;
    }

    // ---------- CISCO-CDP-MIB ----------

    private static async Task ReadCdpAsync(CollectContext ctx, SafeSnmp snmp, JsonArray neighbors, SortedDictionary<int, JsonObject> ports, CancellationToken ct)
    {
        var deviceId = await ColumnAsync(ctx, snmp, Cdp + ".6", MaxNeighbors, Tr("CDP neighbors"), ct).ConfigureAwait(false);
        if (deviceId.Count == 0) return;
        var addressType = await ColumnAsync(ctx, snmp, Cdp + ".3", MaxNeighbors, Tr("CDP neighbors"), ct).ConfigureAwait(false);
        var address = await ColumnAsync(ctx, snmp, Cdp + ".4", MaxNeighbors, Tr("CDP neighbors"), ct).ConfigureAwait(false);
        var devicePort = await ColumnAsync(ctx, snmp, Cdp + ".7", MaxNeighbors, Tr("CDP neighbors"), ct).ConfigureAwait(false);
        var platform = await ColumnAsync(ctx, snmp, Cdp + ".8", MaxNeighbors, Tr("CDP neighbors"), ct).ConfigureAwait(false);
        foreach (var (idx, v) in deviceId)
        {
            // Index ifIndex.neighbor
            if (Numbers(idx) is not { Length: 2 } p) continue;
            int? ifIndex = ports.ContainsKey(p[0]) ? p[0] : null;
            var addr = Int(addressType.GetValueOrDefault(idx)) == 1 && address.GetValueOrDefault(idx)?.Raw is { Length: 4 } b
                ? $"{b[0]}.{b[1]}.{b[2]}.{b[3]}"
                : null;
            AddNeighbor(neighbors, ports, ifIndex, new JsonObject
            {
                ["protocol"] = "CDP",
                ["ifIndex"] = ifIndex,
                ["localPort"] = ifIndex is { } i ? ports[i]["name"]?.GetValue<string>() : null,
                ["name"] = Text(v),
                ["port"] = Text(devicePort.GetValueOrDefault(idx)),
                ["description"] = Text(platform.GetValueOrDefault(idx)),
                ["address"] = addr,
            });
        }
    }

    private static void AddNeighbor(JsonArray neighbors, SortedDictionary<int, JsonObject> ports, int? ifIndex, JsonObject neighbor)
    {
        if (neighbors.Count >= MaxNeighbors) return;
        neighbors.Add(neighbor);
        if (ifIndex is { } i && ports.TryGetValue(i, out var port))
            (port["neighbors"] ??= new JsonArray()).AsArray().Add(
                $"{neighbor["name"]?.GetValue<string>() ?? neighbor["chassisId"]?.GetValue<string>() ?? "?"}"
                + (neighbor["port"]?.GetValue<string>() is { } np ? $" ({np})" : ""));
    }

    // ---------- POWER-ETHERNET-MIB ----------

    private static readonly string[] PoeStates = ["", "disabled", "searching", "deliveringPower", "fault", "test", "otherFault"];

    private static async Task ReadPoeAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, SortedDictionary<int, JsonObject> ports,
        Dictionary<int, int> bridge, CancellationToken ct)
    {
        var status = await ColumnAsync(ctx, snmp, PoePort + ".6", MaxPorts, "PoE", ct).ConfigureAwait(false);
        if (status.Count == 0) return;
        var cls = await ColumnAsync(ctx, snmp, PoePort + ".10", MaxPorts, "PoE", ct).ConfigureAwait(false);
        // Index group.port. The MIB provides no mapping to ifIndex; with one group, port = bridge port is usual.
        var groups = status.Keys.Select(k => Numbers(k)?.FirstOrDefault()).Distinct().Count();
        var list = new JsonArray();
        foreach (var (idx, v) in status)
        {
            if (Numbers(idx) is not { Length: 2 } p) continue;
            int? ifIndex = groups == 1 && bridge.TryGetValue(p[1], out var i) && ports.ContainsKey(i) ? i : null;
            var state = State(PoeStates, v);
            // pethPsePortPowerClassifications: 1–5 = class 0–4.
            var poeClass = Int(cls.GetValueOrDefault(idx)) is { } c and >= 1 and <= 5 ? c - 1 : (int?)null;
            list.Add(new JsonObject { ["group"] = p[0], ["port"] = p[1], ["ifIndex"] = ifIndex, ["status"] = state, ["class"] = poeClass });
            if (ifIndex is { } known)
            {
                ports[known]["poe"] = state;
                if (poeClass is not null) ports[known]["poeClass"] = poeClass;
            }
        }
        raw["poePorts"] = list;

        // In single steps: there is hardly anything left after this in mib-2, an overshoot of 19 objects reached into the
        // vendor tree (Net-SNMP 2021 …). This way it is exactly one object, usually the next column of the same table.
        var power = await ColumnAsync(ctx, snmp, PoeMain + ".2", 64, "PoE", ct, singleSteps: true).ConfigureAwait(false);
        var used = await ColumnAsync(ctx, snmp, PoeMain + ".4", 64, "PoE", ct, singleSteps: true).ConfigureAwait(false);
        raw["poeBudget"] = new JsonArray(power.Select(kv => (JsonNode)new JsonObject
        {
            ["group"] = int.TryParse(kv.Key, NumberStyles.None, CultureInfo.InvariantCulture, out var g) ? g : null,
            ["powerW"] = Int(kv.Value),
            ["consumptionW"] = Int(used.GetValueOrDefault(kv.Key)),
        }).ToArray());
    }

    // ---------- IP-MIB / IP-FORWARD-MIB ----------

    private static async Task ReadAddressesAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, CancellationToken ct)
    {
        var ifIndex = await ColumnAsync(ctx, snmp, IpAddrIfIndex, MaxAddresses, Tr("IP addresses"), ct).ConfigureAwait(false);
        var mask = await ColumnAsync(ctx, snmp, IpAddrMask, MaxAddresses, Tr("IP addresses"), ct).ConfigureAwait(false);
        raw["addresses"] = new JsonArray(ifIndex.Where(kv => Numbers(kv.Key) is { Length: 4 }).Select(kv => (JsonNode)new JsonObject
        {
            ["address"] = kv.Key,
            ["mask"] = Text(mask.GetValueOrDefault(kv.Key)),
            ["ifIndex"] = Int(kv.Value),
        }).ToArray());
    }

    /// <summary>ipForwarding.0; old agents answer unknown objects with an error: then it stays unknown.</summary>
    private static async Task ReadForwardingAsync(SafeSnmp snmp, JsonObject raw, CancellationToken ct)
    {
        try
        {
            foreach (var v in await snmp.GetAsync([IpForwarding], ct).ConfigureAwait(false))
                if (!v.IsMissing && Int(v) is (1 or 2) and var forwarding) raw["ipForwarding"] = forwarding;
        }
        catch (SnmpErrorException)
        {
        }
    }

    private static async Task ReadArpAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, CancellationToken ct)
    {
        var list = new JsonArray();
        var types = await ColumnAsync(ctx, snmp, ArpType, MaxArp, Tr("ARP table"), ct).ConfigureAwait(false);
        foreach (var (idx, v) in await ColumnAsync(ctx, snmp, ArpPhys, MaxArp, Tr("ARP table"), ct).ConfigureAwait(false))
        {
            // Index ifIndex.IPv4; type 2 = invalid (deleted, not yet cleaned up).
            if (Numbers(idx) is not { Length: 5 } p || Mac(v.Raw) is not { } mac || Int(types.GetValueOrDefault(idx)) == 2) continue;
            list.Add(new JsonObject { ["ip"] = $"{p[1]}.{p[2]}.{p[3]}.{p[4]}", ["mac"] = mac, ["ifIndex"] = p[0] });
        }
        raw["arp"] = list;
    }

    private static readonly Dictionary<int, string> RouteProtocols = new()
    {
        [1] = "other", [2] = "local", [3] = "static", [8] = "rip", [9] = "isis", [13] = "ospf", [14] = "bgp",
    };

    private static async Task ReadRoutesAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, CancellationToken ct)
    {
        var list = new JsonArray();
        var cidr = await ColumnAsync(ctx, snmp, CidrRouteIfIndex, MaxRoutes, Tr("Routes"), ct).ConfigureAwait(false);
        if (cidr.Count > 0)
        {
            var proto = await ColumnAsync(ctx, snmp, CidrRouteProto, MaxRoutes, Tr("Routes"), ct).ConfigureAwait(false);
            foreach (var (idx, v) in cidr)
            {
                // Index destination(4).mask(4).TOS.next hop(4)
                if (Numbers(idx) is not { Length: 13 } p) continue;
                list.Add(Route($"{p[0]}.{p[1]}.{p[2]}.{p[3]}", $"{p[4]}.{p[5]}.{p[6]}.{p[7]}", $"{p[9]}.{p[10]}.{p[11]}.{p[12]}", Int(v),
                    Int(proto.GetValueOrDefault(idx))));
            }
        }
        else
        {
            // Old table (RFC 1213): index = destination, one route per destination.
            var ifIndex = await ColumnAsync(ctx, snmp, RouteTable + ".2", MaxRoutes, Tr("Routes"), ct).ConfigureAwait(false);
            var nextHop = await ColumnAsync(ctx, snmp, RouteTable + ".7", MaxRoutes, Tr("Routes"), ct).ConfigureAwait(false);
            var proto = await ColumnAsync(ctx, snmp, RouteTable + ".9", MaxRoutes, Tr("Routes"), ct).ConfigureAwait(false);
            var mask = await ColumnAsync(ctx, snmp, RouteTable + ".11", MaxRoutes, Tr("Routes"), ct).ConfigureAwait(false);
            foreach (var (idx, v) in ifIndex)
                if (Numbers(idx) is { Length: 4 })
                    list.Add(Route(idx, Text(mask.GetValueOrDefault(idx)), Text(nextHop.GetValueOrDefault(idx)), Int(v), Int(proto.GetValueOrDefault(idx))));
        }
        raw["routes"] = list;
    }

    private static JsonObject Route(string destination, string? mask, string? nextHop, int? ifIndex, int? proto) => new()
    {
        ["destination"] = destination,
        ["mask"] = mask,
        ["nextHop"] = nextHop,
        ["ifIndex"] = ifIndex,
        ["protocol"] = proto is { } n ? RouteProtocols.GetValueOrDefault(n, n.ToString(CultureInfo.InvariantCulture)) : null,
    };

    // ---------- Helpers ----------

    /// <summary>Reads a table column; the key is the index after the column OID. Truncated with a hint.</summary>
    private static async Task<Dictionary<string, SnmpValue>> ColumnAsync(CollectContext ctx, SafeSnmp snmp, string column, int max, string what,
        CancellationToken ct, bool singleSteps = false)
    {
        var walk = await snmp.WalkAsync(column, ct, max, singleSteps).ConfigureAwait(false);
        if (walk.Truncated) Warn(ctx, Tr($"{what}: more than {max} entries, truncated"));
        var result = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var v in walk.Values)
            if (!v.IsMissing && v.Oid.StartsWith(column + ".", StringComparison.Ordinal))
                result.TryAdd(v.Oid[(column.Length + 1)..], v);
        return result;
    }

    /// <summary>Current VLAN table: shorten the index time mark.VLAN ID to the VLAN ID.</summary>
    private static Dictionary<string, SnmpValue> LastIndex(Dictionary<string, SnmpValue> values)
    {
        var result = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var (idx, v) in values)
            result[idx[(idx.LastIndexOf('.') + 1)..]] = v;
        return result;
    }

    private static int[]? Numbers(string index)
    {
        var parts = index.Split('.');
        var result = new int[parts.Length];
        for (var i = 0; i < parts.Length; i++)
            if (!int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out result[i]))
                return null;
        return result;
    }

    private static int? Int(SnmpValue? v) =>
        v is not null && int.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static long? Long(SnmpValue? v) =>
        v is not null && long.TryParse(v.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static string? State(string[] names, SnmpValue? v) =>
        Int(v) is { } n ? (n > 0 && n < names.Length ? names[n] : n.ToString(CultureInfo.InvariantCulture)) : null;

    /// <summary>Text from the device: control characters removed, one line, truncated; empty = null.</summary>
    internal static string? Text(SnmpValue? v)
    {
        if (v is null || v.IsMissing) return null;
        var sb = new StringBuilder(v.Value.Length);
        foreach (var ch in v.Value)
            // Invisible format characters too (bidi control, zero width): they could show names in the document in a falsified
            // way.
            sb.Append(char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format ? ' ' : ch);
        var text = string.Join(' ', sb.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return text.Length == 0 ? null : CollectorText.Shorten(text);
    }

    /// <summary>MAC as "AA:BB:CC:DD:EE:FF"; only with exactly six bytes and not all zero.</summary>
    internal static string? Mac(byte[]? raw) =>
        raw is { Length: 6 } && raw.Any(b => b != 0) ? string.Join(':', raw.Select(b => b.ToString("X2", CultureInfo.InvariantCulture))) : null;

    private static void Warn(CollectContext ctx, string message)
    {
        lock (ctx.Output)
        {
            if (!ctx.Output.Warnings.Contains(message)) ctx.Output.Warnings.Add(message);
            if (ctx.Output.Status == CollectStatus.Ok) ctx.Output.Status = CollectStatus.Partial;
        }
    }
}
