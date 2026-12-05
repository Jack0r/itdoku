using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;

namespace ItDoku.Collectors.Redfish;

/// <summary>
/// Liest ausgewählte Redfish-Ressourcen (kein freies Durchlaufen aller Verweise). Jeder Teil ist ein eigener
/// Abschnitt: Fehlt ihn ein BMC oder verweigert es ihn, bleiben die übrigen Teile erhalten.
/// </summary>
internal static partial class RedfishReader
{
    // Schutz gegen ausufernde oder endlose Listen (z. B. ein Ereignisprotokoll mit Zehntausenden Einträgen).
    internal const int MaxMembers = 1000;
    internal const int MaxPages = 20;
    /// <summary>Höchstzahl der Anfragen je Gerät; ein BMC mit vielen Gehäusen und Laufwerken braucht wenige Hundert.</summary>
    internal const int MaxRequests = 2000;
    /// <summary>So viele der jüngsten Warnungen und Fehler aus den Ereignisprotokollen kommen ins Dokument.</summary>
    internal const int MaxEvents = 50;

    /// <summary>Längere Texte vom Gerät werden gekürzt (Schutz vor übergroßen Antworten in Rohdaten und Dokument).</summary>
    internal const int MaxTextLength = 4000;

    private const string Root = "/redfish/v1";

    public static Uri BaseUri(string host) => new UriBuilder(Uri.UriSchemeHttps, host).Uri;

    /// <summary>Ein Lesevorgang an einem BMC: Verbindung, Anfragezähler, Hinweise.</summary>
    private sealed class Session(SafeHttp http, Uri baseUri, CollectContext ctx, CancellationToken ct)
    {
        private int _requests;
        public Uri BaseUri => baseUri;
        /// <summary>Die Anmeldeprobe ist durch: Ein späteres 401 betrifft eine einzelne Ressource, nicht das Kennwort.</summary>
        public bool LoggedIn { get; set; }
        /// <summary>Protokolldienste von Systemen und BMCs, gelesen am Ende in einem eigenen Abschnitt.</summary>
        public List<(string Source, JsonNode Link)> LogServices { get; } = [];
        public CancellationToken Ct => ct;
        /// <summary>Ein Protokoll wurde wegen einer Grenze nicht vollständig gelesen (Zählung und „jüngste“ dann unsicher).</summary>
        public bool Truncated { get; set; }
        private bool _stopped;
        public bool Stopped => _stopped;

        public async Task<JsonNode> GetAsync(Uri uri) =>
            await GetAsync(uri, notFoundAsNull: false).ConfigureAwait(false) ?? throw new InvalidOperationException("unerreichbar");

        public async Task<JsonNode?> GetAsync(Uri uri, bool notFoundAsNull)
        {
            // Nach einem 401 keine weiteren Anfragen: Jede abgelehnte Basic-Anfrage zählt am BMC als Fehlversuch.
            if (_stopped) throw new IOException("übersprungen (Lesen nach einer Ablehnung oder an der Anfragegrenze beendet)");
            if (Interlocked.Increment(ref _requests) > MaxRequests)
            {
                _stopped = true;
                Warn($"Mehr als {MaxRequests} Anfragen an dieses Gerät, Lesen abgebrochen");
                throw new IOException("Anfragegrenze erreicht");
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
                // Sonst verwürfe der Runner alles Gelesene und versuchte das nächste Profil (ein weiterer Fehlversuch).
                // Ohne innere Ausnahme, sonst gälte sie als fatal.
                throw new IOException($"{uri.AbsolutePath}: abgelehnt (HTTP 401)");
            }
        }

        /// <summary>Folgt einem Verweis; null, wenn keiner da ist oder er nicht zu diesem Dienst gehört.</summary>
        public async Task<JsonNode?> FollowAsync(JsonNode? link)
        {
            var id = Text(link, "@odata.id");
            if (id is null) return null;
            var uri = Resolve(baseUri, id);
            if (uri is null)
            {
                Warn($"Verweis außerhalb des Redfish-Dienstes nicht verfolgt: {Shorten(id)}");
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

    /// <summary>Hängt das Ergebnis gleich zu Beginn unter „redfish“ in die Ausgabe (bleibt bei Zeitlimit erhalten).</summary>
    public static async Task<JsonObject> ReadAsync(CollectContext ctx, CredentialProfile credential, Uri baseUri, CancellationToken ct)
    {
        // Geräte-Konten: Ein 401 sperrt das Profil nur für dieses BMC (der Runner versucht dort das nächste).
        using var http = new SafeHttp(ctx.Transport, HttpWritePolicy.ReadOnly, credential, ctx.Target.ConnectName, deviceAccounts: true);
        http.SetSessionHeader("Accept", "application/json");
        http.SetSessionHeader("OData-Version", "4.0");
        var s = new Session(http, baseUri, ctx, ct);

        // Erste Anfrage mit Anmeldung, allein und vor allem anderen: Lehnt das BMC ab, endet der Auftrag hier
        // mit genau einem Fehlversuch (BMCs sperren Konten oft schon nach wenigen).
        ctx.Step("Anmeldung am BMC prüfen");
        // null: Redfish-Gerät ohne Server (z. B. Gehäuse-Management).
        var systems = await s.GetAsync(new Uri(baseUri, Root + "/Systems"), notFoundAsNull: true).ConfigureAwait(false);
        s.LoggedIn = true;
        // Bewusst kein MarkAuthenticated: Das Zertifikat ist beim ersten Kontakt ungeprüft, ein fremder Dienst könnte jedes Kennwort „annehmen“.

        // Gleich anhängen: Bei Zeitlimit oder Abbruch bleibt das schon Gelesene erhalten.
        var raw = new JsonObject();
        ctx.Output.Data["redfish"] = raw;
        JsonNode? root = null;
        await ctx.SectionAsync("Redfish-Dienst lesen", async () =>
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
            await ctx.SectionAsync("Systeme lesen", async () => members = await MembersAsync(s, systems, "Systeme").ConfigureAwait(false)).ConfigureAwait(false);
        foreach (var member in members)
            await ctx.SectionAsync($"System lesen ({Text(member, "Id") ?? "?"})", async () =>
                systemList.Add(await ReadSystemAsync(ctx, s, member).ConfigureAwait(false))).ConfigureAwait(false);
        if (systemList.Count == 0 && ctx.Output.Warnings.Count == 0)
            s.Warn("Das Gerät meldet keine Server-Systeme (z. B. Gehäuse-Management ohne eigenen Server).");

        // Zuweisen erst nach dem Lesen der Sammlung: Fehlt der Schlüssel, ist der Teil gescheitert; leer heißt „keine“.
        await ctx.SectionAsync("Gehäuse lesen", async () =>
        {
            var collection = await s.GetAsync(new Uri(baseUri, Root + "/Chassis")).ConfigureAwait(false);
            var list = new JsonArray();
            foreach (var member in await MembersAsync(s, collection, "Gehäuse").ConfigureAwait(false))
                list.Add(await ReadChassisAsync(ctx, s, member).ConfigureAwait(false));
            raw["chassis"] = list;
        }).ConfigureAwait(false);

        await ctx.SectionAsync("BMC lesen", async () =>
        {
            var collection = await s.GetAsync(new Uri(baseUri, Root + "/Managers")).ConfigureAwait(false);
            var list = new JsonArray();
            foreach (var member in await MembersAsync(s, collection, "BMC").ConfigureAwait(false))
                list.Add(await ReadManagerAsync(ctx, s, member).ConfigureAwait(false));
            raw["managers"] = list;
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Firmware-Inventar lesen", async () =>
        {
            root ??= await s.GetAsync(new Uri(baseUri, Root + "/")).ConfigureAwait(false);
            var update = await s.FollowAsync(Child(root, "UpdateService")).ConfigureAwait(false);
            if (await s.FollowAsync(Child(update, "FirmwareInventory")).ConfigureAwait(false) is not { } inventory) return;
            // Dell führt neben „Installed-…“ auch „Previous-…“ (Vorversion) und „Available-…“ (bereitgestellt, nicht aktiv).
            raw["firmware"] = new JsonArray((await MembersAsync(s, inventory, "Firmware-Inventar").ConfigureAwait(false))
                .Where(f => Text(f, "Id") is not { } id || !(id.StartsWith("Previous-", StringComparison.OrdinalIgnoreCase) || id.StartsWith("Available-", StringComparison.OrdinalIgnoreCase)))
                .Select(f => (JsonNode?)MapFirmware(f)).ToArray());
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Ereignisprotokolle lesen", async () =>
            raw["events"] = await ReadEventsAsync(s).ConfigureAwait(false)).ConfigureAwait(false);

        return raw;
    }

    // ---------- Verweise und Listen ----------

    /// <summary>
    /// Nur relative Pfade unterhalb von /redfish/v1 auf demselben Dienst. Der Basic-Header ginge sonst an jeden
    /// Rechner, auf den ein (manipuliertes) Gerät verweist, auch an einen im Zielbereich.
    /// </summary>
    internal static Uri? Resolve(Uri baseUri, string odataId)
    {
        var id = odataId.Split('#', 2)[0];
        if (!id.StartsWith(Root, StringComparison.Ordinal) || id.Length > Root.Length && id[Root.Length] is not ('/' or '?')) return null;
        // Kodierte Punkte und Backslashes legt mancher Webserver anders aus als .NET: lieber nicht folgen.
        if (id.Contains('\\', StringComparison.Ordinal) || id.Contains("%2e", StringComparison.OrdinalIgnoreCase)
            || id.Contains("%2f", StringComparison.OrdinalIgnoreCase) || id.Contains("%5c", StringComparison.OrdinalIgnoreCase)) return null;
        if (!Uri.TryCreate(baseUri, id, out var uri)) return null;
        // Nach dem Auflösen erneut prüfen: „..“, kodierte Zeichen und Backslashes werden erst hier normalisiert.
        if (uri.Scheme != baseUri.Scheme || !string.Equals(uri.Authority, baseUri.Authority, StringComparison.OrdinalIgnoreCase)) return null;
        var path = uri.AbsolutePath;
        return path == Root || path.StartsWith(Root + "/", StringComparison.Ordinal) ? uri : null;
    }

    /// <summary>
    /// Mitglieder einer Sammlung, seitenweise über nextLink. Eingebettete Mitglieder (z. B. Protokolleinträge)
    /// werden übernommen, reine Verweise einzeln gelesen.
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
                    s.Warn($"{what}: mehr als {MaxMembers} Einträge, nur die ersten gelesen");
                    s.Truncated = true;
                    return result;
                }
                // Manche BMCs schicken zum Verweis noch @odata.type mit: Das ist kein eingebetteter Inhalt.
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
                        // Ein defektes Mitglied (404, 500) soll nicht die ganze Liste kosten.
                        s.Warn($"{what}: {Shorten(Text(obj, "@odata.id") ?? "?")} nicht lesbar ({ex.Message})");
                    }
                }
            }
            if (references > 0)
            {
                // Einträge einzeln nachzuladen wären bis zu MaxMembers Anfragen je Protokoll.
                s.Warn($"{what}: Einträge nur als Verweise geliefert, nicht gelesen");
                return result;
            }
            var next = Text(page, "Members@odata.nextLink") ?? Text(page, "@odata.nextLink");
            if (next is null) return result;
            var uri = Resolve(s.BaseUri, next);
            if (uri is null || !seen.Add(uri.PathAndQuery)) return result;
            if (pages >= MaxPages)
            {
                s.Warn($"{what}: mehr als {MaxPages} Seiten, nur die ersten gelesen");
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
            // Dell: Service-Tag und Express Service Code (für den Support); sonst steht der Service-Tag im SKU.
            ["serviceTag"] = Value(oemDell, "ChassisServiceTag"),
            ["expressServiceCode"] = Value(oemDell, "ExpressServiceCode"),
            // Zuordnung im Dokument bei Blade- und Mehrknoten-Gehäusen (sonst bekäme jeder Server alle Gehäuse).
            ["chassisIds"] = new JsonArray(LinkIds(Child(Child(sys, "Links"), "Chassis")).Select(id => (JsonNode?)id).ToArray()),
        };

        await ctx.SectionAsync($"Prozessoren lesen ({name})", async () =>
            result["processors"] = new JsonArray((await FollowMembersAsync(s, Child(sys, "Processors"), "Prozessoren").ConfigureAwait(false))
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

        await ctx.SectionAsync($"Arbeitsspeicher lesen ({name})", async () =>
            result["memory"] = new JsonArray((await FollowMembersAsync(s, Child(sys, "Memory"), "Arbeitsspeicher").ConfigureAwait(false))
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

        await ctx.SectionAsync($"Netzwerkkarten lesen ({name})", async () =>
            result["ethernet"] = new JsonArray((await FollowMembersAsync(s, Child(sys, "EthernetInterfaces"), "Netzwerkkarten").ConfigureAwait(false))
                .Select(n => (JsonNode?)MapEthernet(n)).ToArray())).ConfigureAwait(false);

        await ctx.SectionAsync($"Speicher-Controller lesen ({name})", async () =>
        {
            var list = new JsonArray();
            result["storage"] = list;
            foreach (var st in await FollowMembersAsync(s, Child(sys, "Storage"), "Speicher").ConfigureAwait(false))
                list.Add(await ReadStorageAsync(s, st).ConfigureAwait(false));
        }).ConfigureAwait(false);

        if (Child(sys, "LogServices") is { } logs) s.LogServices.Add(("system", logs));
        return result;
    }

    private static async Task<JsonObject> ReadStorageAsync(Session s, JsonNode st)
    {
        // Ältere Schemas betten die Controller ein, neuere (Storage v1.15) verweisen auf eine eigene Sammlung.
        var controllers = Child(st, "StorageControllers") is JsonArray embedded
            ? embedded.Where(c => c is not null).Select(c => c!).ToList()
            : await FollowMembersAsync(s, Child(st, "Controllers"), "Controller").ConfigureAwait(false);
        var drives = new JsonArray();
        var driveLinks = Child(st, "Drives") as JsonArray ?? [];
        if (driveLinks.Count > MaxMembers) s.Warn($"Laufwerke: mehr als {MaxMembers}, nur die ersten gelesen");
        foreach (var link in driveLinks.Take(MaxMembers))
        {
            JsonNode? d;
            try
            {
                d = await s.FollowAsync(link).ConfigureAwait(false);
            }
            catch (Exception ex) when (!CollectContext.IsFatal(ex))
            {
                // Ein defektes Laufwerk (404, 500) soll nicht den ganzen Controller kosten.
                s.Warn($"Laufwerk {Shorten(Text(link, "@odata.id") ?? "?")} nicht lesbar ({ex.Message})");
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

    // ---------- Gehäuse: Netzteile, Lüfter, Temperaturen ----------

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
            // Nur der Platz im Rechenzentrum, nicht die Postanschrift.
            ["placement"] = placement is null ? null : new JsonObject
            {
                ["room"] = Value(placement, "Room") ?? Value(Child(Child(ch, "Location"), "PostalAddress"), "Room"),
                ["row"] = Value(placement, "Row"),
                ["rack"] = Value(placement, "Rack"),
                ["rackOffset"] = Value(placement, "RackOffset"),
            },
        };

        // Netzteile: neues Schema (PowerSubsystem) zuerst, sonst das ältere Power.
        if (Child(ch, "PowerSubsystem") is not null || Child(ch, "Power") is not null)
            await ctx.SectionAsync($"Netzteile lesen ({name})", async () =>
            {
                if (await s.FollowAsync(Child(ch, "PowerSubsystem")).ConfigureAwait(false) is { } sub)
                {
                    result["powerSupplies"] = new JsonArray((await FollowMembersAsync(s, Child(sub, "PowerSupplies"), "Netzteile").ConfigureAwait(false))
                        .Where(Present).Select(p => (JsonNode?)MapPowerSupply(p)).ToArray());
                    result["powerCapacityWatts"] = Value(sub, "CapacityWatts");
                    // Die Leistungsaufnahme steht im neuen Schema nur in Sensoren; das ältere Power liefern die meisten BMCs mit.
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

        // Temperaturen: das ältere Thermal zuerst, weil es Schwellwerte und Zustand je Sensor mitliefert
        // (im neuen Schema stehen sie nur in den einzelnen Sensoren, also eine Anfrage je Sensor).
        if (Child(ch, "Thermal") is not null || Child(ch, "ThermalSubsystem") is not null)
            await ctx.SectionAsync($"Lüfter und Temperaturen lesen ({name})", async () =>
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
                    result["fans"] = new JsonArray((await FollowMembersAsync(s, Child(sub, "Fans"), "Lüfter").ConfigureAwait(false)).Where(Present).Select(f =>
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
        // Neues Schema: Grund des Zustands (z. B. „vorhergesagter Ausfall“).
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
        await ctx.SectionAsync($"BMC-Netzwerk lesen ({Text(m, "Id") ?? "?"})", async () =>
            result["ethernet"] = new JsonArray((await FollowMembersAsync(s, Child(m, "EthernetInterfaces"), "BMC-Netzwerk").ConfigureAwait(false))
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

    // ---------- Ereignisprotokolle ----------

    /// <summary>
    /// Protokolle mit Anmeldungen und Konfigurationsänderungen (Dell Lifecycle-Log, iLO Event Log, Audit) werden
    /// nicht gelesen: viel Umfang, wenig Hardware, dafür Benutzernamen und Adressen.
    /// </summary>
    [GeneratedRegex(@"^(lclog|iel|sl|journal)$|lifecycle|audit|security", RegexOptions.IgnoreCase)]
    private static partial Regex SkippedLog();

    /// <summary>
    /// Anmelde- und Sitzungsmeldungen in allgemeinen Protokollen (z. B. XCC, iRMC, OpenBMC, Dell „USR…“), soweit an
    /// Kennung oder Text erkennbar: Sie nennen Benutzer und Quelladressen, auch die der eigenen Fehlversuche.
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
            foreach (var service in await FollowMembersAsync(s, link, "Protokolldienste").ConfigureAwait(false))
            {
                var id = Text(service, "Id") ?? "";
                var name = Text(service, "Name") ?? id;
                if (SkippedLog().IsMatch(id) || SkippedLog().IsMatch(name)) continue;
                logs.Add(name);
                if (await s.FollowAsync(Child(service, "Entries")).ConfigureAwait(false) is not { } collection) continue;
                foreach (var e in await MembersAsync(s, collection, $"Protokoll {name}", inlineOnly: true).ConfigureAwait(false))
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
            // Die jüngsten zuerst; ohne Zeitstempel ans Ende.
            ["entries"] = new JsonArray(entries
                .OrderByDescending(e => Created(e) ?? DateTimeOffset.MinValue)
                .Take(MaxEvents).Select(e => (JsonNode?)e).ToArray()),
        };
    }

    private static DateTimeOffset? Created(JsonNode e) =>
        DateTimeOffset.TryParse(Text(e, "created"), CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;

    // ---------- Hilfen ----------

    /// <summary>Leere Steckplätze (State „Absent“) stehen bei vielen BMCs mit in der Liste.</summary>
    private static bool Present(JsonNode? n) => !string.Equals(Text(Child(n, "Status"), "State"), "Absent", StringComparison.OrdinalIgnoreCase);

    /// <summary>Letztes Pfadstück der Verweise einer Liste („/redfish/v1/Chassis/1U“ → „1U“).</summary>
    private static IEnumerable<string> LinkIds(JsonNode? links) =>
        (links as JsonArray ?? []).Select(l => Text(l, "@odata.id")?.TrimEnd('/').Split('/')[^1]).Where(id => !string.IsNullOrEmpty(id)).Select(id => id!);

    private static IEnumerable<JsonNode> Embedded(JsonNode? n, string key) =>
        Child(n, key) is JsonArray a ? a.Where(x => x is not null).Select(x => x!).Take(MaxMembers) : [];

    private static JsonNode? Health(JsonNode? n) => Value(Child(n, "Status"), "Health");

    /// <summary>Kind eines Objekts; null auch dann, wenn das Gerät an dieser Stelle kein Objekt liefert (z. B. "Oem": []).</summary>
    private static JsonNode? Child(JsonNode? node, string key) => (node as JsonObject)?[key];

    private static JsonNode? Value(JsonNode? node, string key) => Child(node, key) is JsonValue v
        ? v.TryGetValue<string>(out var text) && text.Length > MaxTextLength ? JsonValue.Create(TextLimit.Shorten(text, MaxTextLength)) : v.DeepClone()
        : null;

    private static string? Text(JsonNode? node, string key) => Child(node, key) is JsonValue v ? v.ToString() : null;

    private static string Shorten(string s) => TextLimit.Shorten(s, 80);
}
