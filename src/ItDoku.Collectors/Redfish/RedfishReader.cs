using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Redfish;

/// <summary>
/// Reads selected Redfish resources (no free traversal of all links). Each part is its own section: if a BMC lacks it or
/// refuses it, the other parts are kept.
/// </summary>
internal static partial class RedfishReader
{
    // Protection against runaway or endless lists (e.g. an event log with tens of thousands of entries).
    internal const int MaxMembers = 1000;
    internal const int MaxPages = 20;
    /// <summary>Maximum number of requests per device; a BMC with many chassis and drives needs a few hundred.</summary>
    internal const int MaxRequests = 2000;
    /// <summary>This many of the most recent warnings and errors from the event logs go into the document.</summary>
    internal const int MaxEvents = 50;

    /// <summary>Longer texts from the device are truncated (protection against oversized responses in raw data and
    /// document).</summary>
    internal const int MaxTextLength = 4000;

    private const string Root = "/redfish/v1";

    public static Uri BaseUri(string host) => new UriBuilder(Uri.UriSchemeHttps, host).Uri;

    /// <summary>One read operation on a BMC: connection, request counter, hints.</summary>
    private sealed class Session(SafeHttp http, Uri baseUri, CollectContext ctx, CancellationToken ct)
    {
        private int _requests;
        public Uri BaseUri => baseUri;
        /// <summary>The logon probe has passed: a later 401 concerns a single resource, not the password.</summary>
        public bool LoggedIn { get; set; }
        /// <summary>Log services of systems and BMCs, read at the end in a section of their own.</summary>
        public List<(string Source, JsonNode Link)> LogServices { get; } = [];
        public CancellationToken Ct => ct;
        /// <summary>A log was not read completely because of a limit (the count and "most recent" are then uncertain).</summary>
        public bool Truncated { get; set; }
        private bool _stopped;
        public bool Stopped => _stopped;

        public async Task<JsonNode> GetAsync(Uri uri) =>
            await GetAsync(uri, notFoundAsNull: false).ConfigureAwait(false) ?? throw new InvalidOperationException(Tr("unreachable"));

        public async Task<JsonNode?> GetAsync(Uri uri, bool notFoundAsNull)
        {
            // No further requests after a 401: every rejected Basic request counts as a failed attempt on the BMC.
            if (_stopped) throw new IOException(Tr("skipped (reading ended after a rejection or at the request limit)"));
            if (Interlocked.Increment(ref _requests) > MaxRequests)
            {
                _stopped = true;
                Warn(Tr($"More than {MaxRequests} requests to this device, reading stopped"));
                throw new IOException(Tr("Request limit reached"));
            }
            try
            {
                using var doc = notFoundAsNull
                    ? await http.GetJsonOrNullAsync(uri, ct).ConfigureAwait(false)
                    : await http.GetJsonAsync(uri, ct).ConfigureAwait(false);
                if (doc is null) return null;
                return JsonNode.Parse(doc.RootElement.GetRawText()) ?? new JsonObject();
            }
            catch (AuthenticationFailedException) when (LoggedIn)
            {
                _stopped = true;
                // Otherwise the runner would discard everything read and try the next profile (another failed attempt).
                // Without inner exception, otherwise it would count as fatal.
                throw new IOException(Tr($"{uri.AbsolutePath}: rejected (HTTP 401)"));
            }
        }

        /// <summary>Follows a link; null if there is none or it does not belong to this service.</summary>
        public async Task<JsonNode?> FollowAsync(JsonNode? link)
        {
            var id = Text(link, "@odata.id");
            if (id is null) return null;
            var uri = Resolve(baseUri, id);
            if (uri is null)
            {
                Warn(Tr($"Link outside the Redfish service not followed: {Shorten(id)}"));
                return null;
            }
            return await GetAsync(uri).ConfigureAwait(false);
        }

        public void Warn(string message)
        {
            lock (ctx.Output)
            {
                if (!ctx.Output.Warnings.Contains(message)) ctx.Output.Warnings.Add(message);
                ctx.Output.Status = CollectStatus.Partial;
            }
        }
    }

    /// <summary>Attaches the result under "redfish" to the output right at the start (kept on timeout).</summary>
    public static async Task<JsonObject> ReadAsync(CollectContext ctx, CredentialProfile credential, Uri baseUri, CancellationToken ct)
    {
        // Device accounts: a 401 disables the profile only for this BMC (the runner tries the next one there).
        using var http = new SafeHttp(ctx.Transport, HttpWritePolicy.ReadOnly, credential, ctx.Target.ConnectName, deviceAccounts: true);
        http.SetSessionHeader("Accept", "application/json");
        http.SetSessionHeader("OData-Version", "4.0");
        var s = new Session(http, baseUri, ctx, ct);

        // First request with logon, on its own and before everything else: if the BMC rejects it, the job ends here with
        // exactly one failed attempt (BMCs often lock accounts after just a few).
        ctx.Step(Tr("Check logon to the BMC"));
        // null: Redfish device without a server (e.g. enclosure management).
        var systems = await s.GetAsync(new Uri(baseUri, Root + "/Systems"), notFoundAsNull: true).ConfigureAwait(false);
        s.LoggedIn = true;
        // Deliberately no MarkAuthenticated: the certificate is unverified on first contact, a foreign service could "accept"
        // any password.

        // Attach right away: on timeout or cancellation, what has already been read is kept.
        var raw = new JsonObject();
        ctx.Output.Data["redfish"] = raw;
        JsonNode? root = null;
        await ctx.SectionAsync(Tr("Read Redfish service"), async () =>
        {
            root = await s.GetAsync(new Uri(baseUri, Root + "/")).ConfigureAwait(false);
            raw["service"] = new JsonObject
            {
                ["vendor"] = Value(root, "Vendor"),
                ["product"] = Value(root, "Product"),
                ["redfishVersion"] = Value(root, "RedfishVersion"),
                ["uuid"] = Value(root, "UUID"),
            };
        }).ConfigureAwait(false);

        var systemList = new JsonArray();
        raw["systems"] = systemList;
        var members = new List<JsonNode>();
        if (systems is not null)
            await ctx.SectionAsync(Tr("Read systems"), async () => members = await MembersAsync(s, systems, Tr("Systems")).ConfigureAwait(false)).ConfigureAwait(false);
        foreach (var member in members)
            await ctx.SectionAsync(Tr($"Read system ({Text(member, "Id") ?? "?"})"), async () =>
                systemList.Add(await ReadSystemAsync(ctx, s, member).ConfigureAwait(false))).ConfigureAwait(false);
        if (systemList.Count == 0 && ctx.Output.Warnings.Count == 0)
            s.Warn(Tr("The device reports no server systems (e.g. enclosure management without its own server)."));

        // Assign only after reading the collection: if the key is missing, the part failed; empty means "none".
        await ctx.SectionAsync(Tr("Read enclosures"), async () =>
        {
            var collection = await s.GetAsync(new Uri(baseUri, Root + "/Chassis")).ConfigureAwait(false);
            var list = new JsonArray();
            foreach (var member in await MembersAsync(s, collection, Tr("Enclosure")).ConfigureAwait(false))
                list.Add(await ReadChassisAsync(ctx, s, member).ConfigureAwait(false));
            raw["chassis"] = list;
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read BMC"), async () =>
        {
            var collection = await s.GetAsync(new Uri(baseUri, Root + "/Managers")).ConfigureAwait(false);
            var list = new JsonArray();
            foreach (var member in await MembersAsync(s, collection, "BMC").ConfigureAwait(false))
                list.Add(await ReadManagerAsync(ctx, s, member).ConfigureAwait(false));
            raw["managers"] = list;
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read firmware inventory"), async () =>
        {
            root ??= await s.GetAsync(new Uri(baseUri, Root + "/")).ConfigureAwait(false);
            var update = await s.FollowAsync(Child(root, "UpdateService")).ConfigureAwait(false);
            if (await s.FollowAsync(Child(update, "FirmwareInventory")).ConfigureAwait(false) is not { } inventory) return;
            // Besides "Installed-…", Dell also lists "Previous-…" (previous version) and "Available-…" (staged, not active).
            raw["firmware"] = new JsonArray((await MembersAsync(s, inventory, Tr("Firmware inventory")).ConfigureAwait(false))
                .Where(f => Text(f, "Id") is not { } id || !(id.StartsWith("Previous-", StringComparison.OrdinalIgnoreCase) || id.StartsWith("Available-", StringComparison.OrdinalIgnoreCase)))
                .Select(f => (JsonNode?)MapFirmware(f)).ToArray());
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read event logs"), async () =>
            raw["events"] = await ReadEventsAsync(s).ConfigureAwait(false)).ConfigureAwait(false);

        return raw;
    }

    // ---------- Links and lists ----------

    /// <summary>
    /// Only relative paths below /redfish/v1 on the same service. Otherwise the Basic header would go to every machine that a
    /// (tampered) device links to, even one inside the target range.
    /// </summary>
    internal static Uri? Resolve(Uri baseUri, string odataId)
    {
        var id = odataId.Split('#', 2)[0];
        if (!id.StartsWith(Root, StringComparison.Ordinal) || id.Length > Root.Length && id[Root.Length] is not ('/' or '?')) return null;
        // Some web servers interpret encoded dots and backslashes differently from .NET: better not to follow.
        if (id.Contains('\\', StringComparison.Ordinal) || id.Contains("%2e", StringComparison.OrdinalIgnoreCase)
            || id.Contains("%2f", StringComparison.OrdinalIgnoreCase) || id.Contains("%5c", StringComparison.OrdinalIgnoreCase)) return null;
        if (!Uri.TryCreate(baseUri, id, out var uri)) return null;
        // Check again after resolving: "..", encoded characters and backslashes are only normalized here.
        if (uri.Scheme != baseUri.Scheme || !string.Equals(uri.Authority, baseUri.Authority, StringComparison.OrdinalIgnoreCase)) return null;
        var path = uri.AbsolutePath;
        return path == Root || path.StartsWith(Root + "/", StringComparison.Ordinal) ? uri : null;
    }

    /// <summary>
    /// Members of a collection, page by page via nextLink. Embedded members (e.g. log entries) are taken over, pure links are
    /// read individually.
    /// </summary>
    private static async Task<List<JsonNode>> MembersAsync(Session s, JsonNode collection, string what, bool inlineOnly = false)
    {
        var result = new List<JsonNode>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var references = 0;
        var page = collection;
        if (Text(collection, "@odata.id") is { } self && Resolve(s.BaseUri, self) is { } selfUri) seen.Add(selfUri.PathAndQuery);
        for (var pages = 1; ; pages++)
        {
            foreach (var member in Child(page, "Members") as JsonArray ?? [])
            {
                if (member is not JsonObject obj) continue;
                if (result.Count >= MaxMembers)
                {
                    s.Warn(Tr($"{what}: more than {MaxMembers} entries, only the first ones read"));
                    s.Truncated = true;
                    return result;
                }
                // Some BMCs also send @odata.type along with the link: that is not embedded content.
                var embedded = obj.Any(p => !p.Key.StartsWith("@odata.", StringComparison.Ordinal));
                if (embedded) result.Add(obj);
                else if (inlineOnly) references++;
                else
                {
                    try
                    {
                        if (await s.FollowAsync(obj).ConfigureAwait(false) is { } read) result.Add(read);
                    }
                    catch (Exception ex) when (!CollectContext.IsFatal(ex) && !s.Stopped)
                    {
                        // A broken member (404, 500) should not cost the whole list.
                        s.Warn(Tr($"{what}: {Shorten(Text(obj, "@odata.id") ?? "?")} not readable ({ex.Message})"));
                    }
                }
            }
            if (references > 0)
            {
                // Loading entries individually would mean up to MaxMembers requests per log.
                s.Warn(Tr($"{what}: entries delivered only as links, not read"));
                return result;
            }
            var next = Text(page, "Members@odata.nextLink") ?? Text(page, "@odata.nextLink");
            if (next is null) return result;
            var uri = Resolve(s.BaseUri, next);
            if (uri is null || !seen.Add(uri.PathAndQuery)) return result;
            if (pages >= MaxPages)
            {
                s.Warn(Tr($"{what}: more than {MaxPages} pages, only the first ones read"));
                s.Truncated = true;
                return result;
            }
            page = await s.GetAsync(uri).ConfigureAwait(false);
        }
    }

    private static async Task<List<JsonNode>> FollowMembersAsync(Session s, JsonNode? link, string what) =>
        await s.FollowAsync(link).ConfigureAwait(false) is { } collection ? await MembersAsync(s, collection, what).ConfigureAwait(false) : [];

    // ---------- System ----------

    private static async Task<JsonObject> ReadSystemAsync(CollectContext ctx, Session s, JsonNode sys)
    {
        var name = Text(sys, "Id") ?? "?";
        var oemDell = Child(Child(Child(sys, "Oem"), "Dell"), "DellSystem");
        var result = new JsonObject
        {
            ["id"] = Value(sys, "Id"),
            ["name"] = Value(sys, "Name"),
            ["manufacturer"] = Value(sys, "Manufacturer"),
            ["model"] = Value(sys, "Model"),
            ["sku"] = Value(sys, "SKU"),
            ["serialNumber"] = Value(sys, "SerialNumber"),
            ["partNumber"] = Value(sys, "PartNumber"),
            ["assetTag"] = Value(sys, "AssetTag"),
            ["hostName"] = Value(sys, "HostName"),
            ["uuid"] = Value(sys, "UUID"),
            ["biosVersion"] = Value(sys, "BiosVersion"),
            ["powerState"] = Value(sys, "PowerState"),
            ["health"] = Health(sys),
            ["healthRollup"] = Value(Child(sys, "Status"), "HealthRollup"),
            ["state"] = Value(Child(sys, "Status"), "State"),
            ["processorCount"] = Value(Child(sys, "ProcessorSummary"), "Count"),
            ["processorModel"] = Value(Child(sys, "ProcessorSummary"), "Model"),
            ["memoryGiB"] = Value(Child(sys, "MemorySummary"), "TotalSystemMemoryGiB"),
            // Dell: service tag and Express Service Code (for support); otherwise the service tag is in SKU.
            ["serviceTag"] = Value(oemDell, "ChassisServiceTag"),
            ["expressServiceCode"] = Value(oemDell, "ExpressServiceCode"),
            // Assignment in the document for blade and multi-node enclosures (otherwise every server would get all enclosures).
            ["chassisIds"] = new JsonArray(LinkIds(Child(Child(sys, "Links"), "Chassis")).Select(id => (JsonNode?)id).ToArray()),
        };

        await ctx.SectionAsync(Tr($"Read processors ({name})"), async () =>
            result["processors"] = new JsonArray((await FollowMembersAsync(s, Child(sys, "Processors"), Tr("Processors")).ConfigureAwait(false))
                .Where(p => Present(p) && Text(p, "ProcessorType") is null or "CPU").Select(p => (JsonNode?)new JsonObject
                {
                    ["socket"] = Value(p, "Socket") ?? Value(p, "Id"),
                    ["type"] = Value(p, "ProcessorType"),
                    ["manufacturer"] = Value(p, "Manufacturer"),
                    ["model"] = Value(p, "Model"),
                    ["cores"] = Value(p, "TotalCores"),
                    ["threads"] = Value(p, "TotalThreads"),
                    ["maxSpeedMHz"] = Value(p, "MaxSpeedMHz"),
                    ["health"] = Health(p),
                }).ToArray())).ConfigureAwait(false);

        await ctx.SectionAsync(Tr($"Read memory ({name})"), async () =>
            result["memory"] = new JsonArray((await FollowMembersAsync(s, Child(sys, "Memory"), Tr("Memory")).ConfigureAwait(false))
                .Where(Present).Select(m => (JsonNode?)new JsonObject
                {
                    ["slot"] = Value(m, "DeviceLocator") ?? Value(m, "Name") ?? Value(m, "Id"),
                    ["capacityMiB"] = Value(m, "CapacityMiB"),
                    ["type"] = Value(m, "MemoryDeviceType"),
                    ["moduleType"] = Value(m, "BaseModuleType"),
                    ["speedMHz"] = Value(m, "OperatingSpeedMhz"),
                    ["manufacturer"] = Value(m, "Manufacturer"),
                    ["partNumber"] = Value(m, "PartNumber"),
                    ["serialNumber"] = Value(m, "SerialNumber"),
                    ["health"] = Health(m),
                }).ToArray())).ConfigureAwait(false);

        await ctx.SectionAsync(Tr($"Read network cards ({name})"), async () =>
            result["ethernet"] = new JsonArray((await FollowMembersAsync(s, Child(sys, "EthernetInterfaces"), Tr("Network cards")).ConfigureAwait(false))
                .Select(n => (JsonNode?)MapEthernet(n)).ToArray())).ConfigureAwait(false);

        await ctx.SectionAsync(Tr($"Read storage controllers ({name})"), async () =>
        {
            var list = new JsonArray();
            result["storage"] = list;
            foreach (var st in await FollowMembersAsync(s, Child(sys, "Storage"), Tr("Storage")).ConfigureAwait(false))
                list.Add(await ReadStorageAsync(s, st).ConfigureAwait(false));
        }).ConfigureAwait(false);

        if (Child(sys, "LogServices") is { } logs) s.LogServices.Add(("system", logs));
        return result;
    }

    private static async Task<JsonObject> ReadStorageAsync(Session s, JsonNode st)
    {
        // Older schemas embed the controllers, newer ones (Storage v1.15) link to a collection of their own.
        var controllers = Child(st, "StorageControllers") is JsonArray embedded
            ? embedded.Where(c => c is not null).Select(c => c!).ToList()
            : await FollowMembersAsync(s, Child(st, "Controllers"), "Controller").ConfigureAwait(false);
        var drives = new JsonArray();
        var driveLinks = Child(st, "Drives") as JsonArray ?? [];
        if (driveLinks.Count > MaxMembers) s.Warn(Tr($"Drives: more than {MaxMembers}, only the first ones read"));
        foreach (var link in driveLinks.Take(MaxMembers))
        {
            JsonNode? d;
            try
            {
                d = await s.FollowAsync(link).ConfigureAwait(false);
            }
            catch (Exception ex) when (!CollectContext.IsFatal(ex))
            {
                // A broken drive (404, 500) should not cost the whole controller.
                s.Warn(Tr($"Drive {Shorten(Text(link, "@odata.id") ?? "?")} not readable ({ex.Message})"));
                continue;
            }
            if (d is not null && Present(d))
                drives.Add(new JsonObject
                {
                    ["name"] = Value(d, "Name") ?? Value(d, "Id"),
                    ["manufacturer"] = Value(d, "Manufacturer"),
                    ["model"] = Value(d, "Model"),
                    ["serialNumber"] = Value(d, "SerialNumber"),
                    ["revision"] = Value(d, "Revision"),
                    ["capacityBytes"] = Value(d, "CapacityBytes"),
                    ["mediaType"] = Value(d, "MediaType"),
                    ["protocol"] = Value(d, "Protocol"),
                    ["hotspare"] = Value(d, "HotspareType"),
                    ["failurePredicted"] = Value(d, "FailurePredicted"),
                    ["lifeLeftPercent"] = Value(d, "PredictedMediaLifeLeftPercent"),
                    ["health"] = Health(d),
                    ["state"] = Value(Child(d, "Status"), "State"),
                });
        }
        var volumes = (await FollowMembersAsync(s, Child(st, "Volumes"), "Volumes").ConfigureAwait(false)).Select(v => (JsonNode?)new JsonObject
        {
            ["name"] = Value(v, "Name") ?? Value(v, "Id"),
            ["raidType"] = Value(v, "RAIDType") ?? Value(v, "VolumeType"),
            ["capacityBytes"] = Value(v, "CapacityBytes"),
            ["encrypted"] = Value(v, "Encrypted"),
            ["health"] = Health(v),
        }).ToArray();
        return new JsonObject
        {
            ["name"] = Value(st, "Name") ?? Value(st, "Id"),
            ["health"] = Health(st),
            ["controllers"] = new JsonArray(controllers.Select(c => (JsonNode?)new JsonObject
            {
                ["name"] = Value(c, "Name"),
                ["manufacturer"] = Value(c, "Manufacturer"),
                ["model"] = Value(c, "Model"),
                ["serialNumber"] = Value(c, "SerialNumber"),
                ["firmwareVersion"] = Value(c, "FirmwareVersion"),
                ["cacheMiB"] = Value(Child(c, "CacheSummary"), "TotalCacheSizeMiB"),
                ["health"] = Health(c),
            }).ToArray()),
            ["drives"] = drives,
            ["volumes"] = new JsonArray(volumes),
        };
    }

    // ---------- Chassis: power supplies, fans, temperatures ----------

    private static async Task<JsonObject> ReadChassisAsync(CollectContext ctx, Session s, JsonNode ch)
    {
        var name = Text(ch, "Id") ?? "?";
        var placement = Child(Child(ch, "Location"), "Placement");
        var result = new JsonObject
        {
            ["id"] = Value(ch, "Id"),
            ["name"] = Value(ch, "Name"),
            ["type"] = Value(ch, "ChassisType"),
            ["manufacturer"] = Value(ch, "Manufacturer"),
            ["model"] = Value(ch, "Model"),
            ["sku"] = Value(ch, "SKU"),
            ["serialNumber"] = Value(ch, "SerialNumber"),
            ["partNumber"] = Value(ch, "PartNumber"),
            ["assetTag"] = Value(ch, "AssetTag"),
            ["health"] = Health(ch),
            // Only the location in the data center, not the postal address.
            ["placement"] = placement is null ? null : new JsonObject
            {
                ["room"] = Value(placement, "Room") ?? Value(Child(Child(ch, "Location"), "PostalAddress"), "Room"),
                ["row"] = Value(placement, "Row"),
                ["rack"] = Value(placement, "Rack"),
                ["rackOffset"] = Value(placement, "RackOffset"),
            },
        };

        // Power supplies: new schema (PowerSubsystem) first, otherwise the older Power.
        if (Child(ch, "PowerSubsystem") is not null || Child(ch, "Power") is not null)
            await ctx.SectionAsync(Tr($"Read power supplies ({name})"), async () =>
            {
                if (await s.FollowAsync(Child(ch, "PowerSubsystem")).ConfigureAwait(false) is { } sub)
                {
                    result["powerSupplies"] = new JsonArray((await FollowMembersAsync(s, Child(sub, "PowerSupplies"), Tr("Power supplies")).ConfigureAwait(false))
                        .Where(Present).Select(p => (JsonNode?)MapPowerSupply(p)).ToArray());
                    result["powerCapacityWatts"] = Value(sub, "CapacityWatts");
                    // In the new schema power consumption is only in sensors; most BMCs also provide the older Power.
                    if (Child(ch, "Power") is not null && await s.FollowAsync(Child(ch, "Power")).ConfigureAwait(false) is { } legacy)
                        result["powerConsumedWatts"] = Value(Embedded(legacy, "PowerControl").FirstOrDefault(), "PowerConsumedWatts");
                }
                else if (await s.FollowAsync(Child(ch, "Power")).ConfigureAwait(false) is { } power)
                {
                    result["powerSupplies"] = new JsonArray(Embedded(power, "PowerSupplies").Where(Present).Select(p => (JsonNode?)MapPowerSupply(p)).ToArray());
                    var control = Embedded(power, "PowerControl").FirstOrDefault();
                    result["powerConsumedWatts"] = Value(control, "PowerConsumedWatts");
                    result["powerCapacityWatts"] = Value(control, "PowerCapacityWatts");
                }
            }).ConfigureAwait(false);

        // Temperatures: the older Thermal first, because it includes thresholds and state per sensor (in the new schema they
        // are only in the individual sensors, i.e. one request per sensor).
        if (Child(ch, "Thermal") is not null || Child(ch, "ThermalSubsystem") is not null)
            await ctx.SectionAsync(Tr($"Read fans and temperatures ({name})"), async () =>
            {
                if (await s.FollowAsync(Child(ch, "Thermal")).ConfigureAwait(false) is { } thermal)
                {
                    result["fans"] = new JsonArray(Embedded(thermal, "Fans").Where(Present).Select(f => (JsonNode?)new JsonObject
                    {
                        ["name"] = Value(f, "Name") ?? Value(f, "FanName"),
                        ["reading"] = Value(f, "Reading"),
                        ["unit"] = Value(f, "ReadingUnits"),
                        ["health"] = Health(f),
                    }).ToArray());
                    result["temperatures"] = new JsonArray(Embedded(thermal, "Temperatures").Where(Present).Select(t => (JsonNode?)new JsonObject
                    {
                        ["name"] = Value(t, "Name"),
                        ["celsius"] = Value(t, "ReadingCelsius"),
                        ["upperCritical"] = Value(t, "UpperThresholdCritical"),
                        ["health"] = Health(t),
                    }).ToArray());
                }
                else if (await s.FollowAsync(Child(ch, "ThermalSubsystem")).ConfigureAwait(false) is { } sub)
                {
                    result["fans"] = new JsonArray((await FollowMembersAsync(s, Child(sub, "Fans"), Tr("Fans")).ConfigureAwait(false)).Where(Present).Select(f =>
                    {
                        var rpm = Value(Child(f, "SpeedPercent"), "SpeedRPM");
                        return (JsonNode?)new JsonObject
                        {
                            ["name"] = Value(f, "Name") ?? Value(f, "Id"),
                            ["reading"] = rpm ?? Value(Child(f, "SpeedPercent"), "Reading"),
                            ["unit"] = rpm is null ? "Percent" : "RPM",
                            ["health"] = Health(f),
                        };
                    }).ToArray());
                    if (await s.FollowAsync(Child(sub, "ThermalMetrics")).ConfigureAwait(false) is { } metrics)
                        result["temperatures"] = new JsonArray(Embedded(metrics, "TemperatureReadingsCelsius").Select(t => (JsonNode?)new JsonObject
                        {
                            ["name"] = Value(t, "DeviceName"),
                            ["celsius"] = Value(t, "Reading"),
                        }).ToArray());
                }
            }).ConfigureAwait(false);

        return result;
    }

    private static JsonObject MapPowerSupply(JsonNode p) => new()
    {
        ["name"] = Value(p, "Name") ?? Value(p, "Id"),
        ["manufacturer"] = Value(p, "Manufacturer"),
        ["model"] = Value(p, "Model"),
        ["serialNumber"] = Value(p, "SerialNumber"),
        ["partNumber"] = Value(p, "PartNumber"),
        ["firmwareVersion"] = Value(p, "FirmwareVersion"),
        ["capacityWatts"] = Value(p, "PowerCapacityWatts"),
        ["health"] = Health(p),
        // New schema: reason for the state (e.g. "predicted failure").
        ["conditions"] = Child(Child(p, "Status"), "Conditions") is JsonArray conditions
            ? new JsonArray(conditions.Select(c => Value(c, "Message")).Where(m => m is not null).ToArray())
            : null,
    };

    // ---------- BMC ----------

    private static async Task<JsonObject> ReadManagerAsync(CollectContext ctx, Session s, JsonNode m)
    {
        var result = new JsonObject
        {
            ["id"] = Value(m, "Id"),
            ["type"] = Value(m, "ManagerType"),
            ["model"] = Value(m, "Model"),
            ["firmwareVersion"] = Value(m, "FirmwareVersion"),
            ["health"] = Health(m),
        };
        await ctx.SectionAsync(Tr($"Read BMC network ({Text(m, "Id") ?? "?"})"), async () =>
            result["ethernet"] = new JsonArray((await FollowMembersAsync(s, Child(m, "EthernetInterfaces"), Tr("BMC network")).ConfigureAwait(false))
                .Select(n => (JsonNode?)MapEthernet(n)).ToArray())).ConfigureAwait(false);
        if (Child(m, "LogServices") is { } logs) s.LogServices.Add(("bmc", logs));
        return result;
    }

    private static JsonObject MapEthernet(JsonNode n) => new()
    {
        ["name"] = Value(n, "Name") ?? Value(n, "Id"),
        ["description"] = Value(n, "Description"),
        ["mac"] = Value(n, "MACAddress") ?? Value(n, "PermanentMACAddress"),
        ["speedMbps"] = Value(n, "SpeedMbps"),
        ["linkStatus"] = Value(n, "LinkStatus"),
        ["enabled"] = Value(n, "InterfaceEnabled"),
        ["hostName"] = Value(n, "HostName"),
        ["fqdn"] = Value(n, "FQDN"),
        ["vlan"] = Child(n, "VLAN") is { } vlan && Value(vlan, "VLANEnable") is JsonValue on && on.TryGetValue<bool>(out var b) && b ? Value(vlan, "VLANId") : null,
        ["ipv4"] = new JsonArray(Embedded(n, "IPv4Addresses").Where(a => Text(a, "Address") is { Length: > 0 } and not "0.0.0.0").Select(a => (JsonNode?)new JsonObject
        {
            ["address"] = Value(a, "Address"),
            ["subnetMask"] = Value(a, "SubnetMask"),
            ["gateway"] = Value(a, "Gateway"),
            ["origin"] = Value(a, "AddressOrigin"),
        }).ToArray()),
        ["health"] = Health(n),
    };

    private static JsonObject MapFirmware(JsonNode f) => new()
    {
        ["name"] = Value(f, "Name") ?? Value(f, "Id"),
        ["version"] = Value(f, "Version"),
        ["updateable"] = Value(f, "Updateable"),
        ["releaseDate"] = Value(f, "ReleaseDate"),
        ["health"] = Health(f),
    };

    // ---------- Event logs ----------

    /// <summary>
    /// Logs with logons and configuration changes (Dell Lifecycle log, iLO Event Log, Audit) are not read: large volume, little
    /// hardware, but user names and addresses.
    /// </summary>
    [GeneratedRegex(@"^(lclog|iel|sl|journal)$|lifecycle|audit|security", RegexOptions.IgnoreCase)]
    private static partial Regex SkippedLog();

    /// <summary>
    /// Logon and session messages in general logs (e.g. XCC, iRMC, OpenBMC, Dell "USR…"), as far as recognizable by ID or text:
    /// they name users and source addresses, including those of our own failed attempts.
    /// </summary>
    [GeneratedRegex(@"(^|\W)(USR\d|Security|Login|Logon|Session|Account|Authentication)|\b(log ?in|log ?on|logged (in|on|out)|password|passwort|kennwort|sessions?|anmeld\w*)\b", RegexOptions.IgnoreCase)]
    private static partial Regex AccountEvent();

    private static async Task<JsonObject> ReadEventsAsync(Session s)
    {
        var entries = new List<JsonObject>();
        var logs = new JsonArray();
        long critical = 0, warning = 0;
        foreach (var (source, link) in s.LogServices)
        {
            foreach (var service in await FollowMembersAsync(s, link, Tr("Log services")).ConfigureAwait(false))
            {
                var id = Text(service, "Id") ?? "";
                var name = Text(service, "Name") ?? id;
                if (SkippedLog().IsMatch(id) || SkippedLog().IsMatch(name)) continue;
                logs.Add(name);
                if (await s.FollowAsync(Child(service, "Entries")).ConfigureAwait(false) is not { } collection) continue;
                foreach (var e in await MembersAsync(s, collection, Tr($"Log {name}"), inlineOnly: true).ConfigureAwait(false))
                {
                    var severity = Text(e, "Severity");
                    if (AccountEvent().IsMatch(Text(e, "MessageId") ?? "") || AccountEvent().IsMatch(Text(e, "Message") ?? "")) continue;
                    if (string.Equals(severity, "Critical", StringComparison.OrdinalIgnoreCase)) critical++;
                    else if (string.Equals(severity, "Warning", StringComparison.OrdinalIgnoreCase)) warning++;
                    else continue;
                    entries.Add(new JsonObject
                    {
                        ["created"] = Value(e, "Created"),
                        ["severity"] = severity,
                        ["message"] = Value(e, "Message"),
                        ["messageId"] = Value(e, "MessageId"),
                        ["log"] = name,
                        ["source"] = source,
                    });
                }
            }
        }
        return new JsonObject
        {
            ["truncated"] = s.Truncated,
            ["logs"] = logs,
            ["critical"] = critical,
            ["warning"] = warning,
            // Most recent first; those without a timestamp at the end.
            ["entries"] = new JsonArray(entries
                .OrderByDescending(e => Created(e) ?? DateTimeOffset.MinValue)
                .Take(MaxEvents).Select(e => (JsonNode?)e).ToArray()),
        };
    }

    private static DateTimeOffset? Created(JsonNode e) =>
        DateTimeOffset.TryParse(Text(e, "created"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;

    // ---------- Helpers ----------

    /// <summary>Empty slots (State "Absent") are included in the list by many BMCs.</summary>
    private static bool Present(JsonNode? n) => !string.Equals(Text(Child(n, "Status"), "State"), "Absent", StringComparison.OrdinalIgnoreCase);

    /// <summary>Last path segment of the links of a list ("/redfish/v1/Chassis/1U" → "1U").</summary>
    private static IEnumerable<string> LinkIds(JsonNode? links) =>
        (links as JsonArray ?? []).Select(l => Text(l, "@odata.id")?.TrimEnd('/').Split('/')[^1]).Where(id => !string.IsNullOrEmpty(id)).Select(id => id!);

    private static IEnumerable<JsonNode> Embedded(JsonNode? n, string key) =>
        Child(n, key) is JsonArray a ? a.Where(x => x is not null).Select(x => x!).Take(MaxMembers) : [];

    private static JsonNode? Health(JsonNode? n) => Value(Child(n, "Status"), "Health");

    /// <summary>Child of an object; null also if the device does not supply an object at this point (e.g. "Oem": []).</summary>
    private static JsonNode? Child(JsonNode? node, string key) => (node as JsonObject)?[key];

    private static JsonNode? Value(JsonNode? node, string key) => Child(node, key) is JsonValue v
        ? v.TryGetValue<string>(out var text) && text.Length > MaxTextLength ? JsonValue.Create(TextLimit.Shorten(text, MaxTextLength)) : v.DeepClone()
        : null;

    private static string? Text(JsonNode? node, string key) => Child(node, key) is JsonValue v ? v.ToString() : null;

    private static string Shorten(string s) => TextLimit.Shorten(s, 80);
}
