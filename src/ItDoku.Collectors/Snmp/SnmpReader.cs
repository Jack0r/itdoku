using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Liest ein Netzwerkgerät über Standard-MIBs. Ergebnis unter „snmp“: Systemdaten, Module (ENTITY-MIB), Ports (IF-MIB)
/// mit VLANs (Q-BRIDGE), LAG, PoE, Nachbarn (LLDP, CDP) und Anzahl gelernter MAC-Adressen, dazu IP-Adressen, ARP-,
/// MAC- und Routentabelle (begrenzt; für die Netzwerkkarte) sowie Spanning Tree (Root-Bridge, nicht weiterleitende Ports). Jede Tabelle ist ein eigener Schritt: Was ein Gerät nicht
/// kennt oder nicht freigibt, fehlt, der Rest bleibt.
/// </summary>
internal static class SnmpReader
{
    /// <summary>
    /// Zeitlimit je Anfrage (mit einem zweiten Versuch). Kurz, weil viele gefundene Systeme gar kein SNMP haben und
    /// UDP keine Ablehnung kennt: Jedes solche Ziel kostet je Profil 2 × dieses Limit.
    /// </summary>
    internal static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Schlüssel, unter dem der Auftrag, der ein Gerät gelesen hat, sich für weitere Adressen desselben Geräts nennt.</summary>
    internal const string ReadByKey = "snmp.readBy";

    // Obergrenzen gegen sehr große oder fehlerhafte Agenten; ein Stack mit 8 × 52 Ports liegt weit darunter.
    internal const int MaxPorts = 4096;
    internal const int MaxEntities = 500;
    internal const int MaxVlans = 4094;
    internal const int MaxMacs = 20_000;
    internal const int MaxArp = 20_000;
    internal const int MaxRoutes = 5000;
    internal const int MaxNeighbors = 2000;
    internal const int MaxAddresses = 2000;
    /// <summary>Werte je Walk einer Tabellenspalte, die je Gerät nur einmal vorkommt (ENTITY-Klassen).</summary>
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
    /// <summary>ipForwarding.0: 1 = Gerät routet, 2 = nicht (logische Ansicht: Router oder nur mehrere Verwaltungsadressen).</summary>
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
        // Mitschnitt: alles, was diese Verbindung liest; übernommen nur, wenn dieser Auftrag das Gerät gelesen hat.
        var recorded = ctx.SnmpCapture is null ? null : new List<SnmpValue>();
        var snmp = await SafeSnmp.CreateAsync(ctx.Transport.WithTimeout(timeout), ctx.Target.Address, credential, ct, port,
            recorded is null ? null : v => { lock (recorded) recorded.Add(v); }).ConfigureAwait(false);

        ctx.Step(v3 ? "Anmelden (SNMPv3)" : "Anfragen (SNMPv2c)");
        IReadOnlyList<SnmpValue> sys;
        try
        {
            sys = await snmp.GetAsync([SysDescr, SysObjectId, SysUpTime, SysContact, SysName, SysLocation, BridgeAddress], ct).ConfigureAwait(false);
        }
        catch (SnmpNoResponseException ex)
        {
            // UDP kennt keine Ablehnung: Keine Antwort heißt kein SNMP, Port gefiltert oder (v2c) falsche Community. Gilt nur
            // für dieses Gerät; der Runner versucht das nächste Profil, ohne es für den Lauf zu sperren.
            throw new AuthenticationFailedException(
                $"{ctx.Target.Address}: {SnmpTexts.NoAnswer} mit Profil „{credential.Name}“ "
                + (v3 ? "(kein SNMP oder Port gefiltert)" : "(kein SNMP, Port gefiltert oder Community falsch)"), ex, targetOnly: true);
        }
        // Kein MarkAuthenticated: Bei v2c beweist eine Antwort nichts über das Gerät.
        ctx.MarkLoginAccepted();

        var byOid = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var v in sys.Where(v => !v.IsMissing)) byOid.TryAdd(v.Oid, v);
        var bridgeMac = Mac(byOid.GetValueOrDefault(BridgeAddress)?.Raw);
        // Mehrere Adressen desselben Geräts (Router, Layer-3-Switch) nur einmal: Erkennung an der Bridge-MAC, die je Gerät
        // eindeutig ist. Ohne sie (Router, Access Points) je Adresse, damit nicht zwei Geräte mit Werksnamen verschmelzen.
        var key = bridgeMac is not null ? $"snmp:mac:{bridgeMac}" : $"snmp:addr:{ctx.Target.Address}";

        // Für die SSH-CLI: welche Plattform hier antwortet (je Adresse, auch wenn eine andere Adresse das Gerät liest).
        if (NetCli.NetPlatforms.FromSnmp(Text(byOid.GetValueOrDefault(SysObjectId)), Text(byOid.GetValueOrDefault(SysDescr))) is { } platform)
            ctx.Publish(NetCli.NetPlatforms.SnmpPublishedKey, $"{ctx.Target.Address.Trim()}|{platform}");
        else if (StorageCli.StoragePlatforms.FromSnmp(Text(byOid.GetValueOrDefault(SysObjectId)), Text(byOid.GetValueOrDefault(SysDescr))) is { } storage)
            ctx.Publish(StorageCli.StoragePlatforms.SnmpPublishedKey, $"{ctx.Target.Address.Trim()}|{storage}");
        // Firewalls nur als Hinweis: Ihr API-Schlüssel geht nie an ein Gerät, das nur SNMP für eine Firewall hält.
        if (Firewall.FirewallPlatforms.FromSnmp(Text(byOid.GetValueOrDefault(SysObjectId)), Text(byOid.GetValueOrDefault(SysDescr))) is { } firewall)
        {
            // Für Linux: ein erkanntes Firewall-Gerät bekommt kein Linux-Profil (wie Netzwerkgeräte und Speichersysteme).
            ctx.Publish(Firewall.FirewallPlatforms.SnmpPublishedKey, $"{ctx.Target.Address.Trim()}|{firewall.Id}");
            if (Firewall.FirewallPlatforms.Listed(ctx.Target) is null && Firewall.FirewallCollector.Reads(firewall))
                ctx.Output.Warnings.Add(Firewall.FirewallPlatforms.ListHint(firewall, ctx.Target.Address.Trim()));
        }

        var raw = new JsonObject();
        var read = await ctx.OnceAsync(key, async () =>
        {
            ctx.Output.Data["snmp"] = raw;
            // Ersetzen: Wird ein Versuch verworfen und liest danach eine andere Adresse, soll diese genannt werden.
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
            if (byOid.Count == 0) Warn(ctx, "Systemdaten nicht lesbar (Leserechte des SNMP-Zugangs prüfen)");
            IReadOnlyList<string> upsMibs = [];
            await ctx.SectionAsync("USV erkennen", async () => upsMibs = await UpsReader.ProbeAsync(snmp, objectId, ct).ConfigureAwait(false))
                .ConfigureAwait(false);
            string? vendorTree = null;
            try
            {
                if (upsMibs.Count > 0)
                {
                    // USV: Bridge-, VLAN-, MAC- und Routentabellen hat eine USV-Netzwerkkarte nicht oder nur ohne Aussage.
                    raw["class"] = "ups";
                    await UpsReader.ReadAsync(ctx, snmp, raw, upsMibs, ct).ConfigureAwait(false);
                }
                else
                    await ReadAllAsync(ctx, snmp, raw, ct).ConfigureAwait(false);
                // Zuletzt, wenn alles Übrige gelesen ist: Was hier scheitert, kostet nur den Mitschnitt.
                if (ctx.SnmpCapture?.Mode == SnmpCaptureMode.VendorTree)
                    vendorTree = await WalkVendorTreeAsync(ctx, snmp, objectId, Text(byOid.GetValueOrDefault(SysDescr)), ct).ConfigureAwait(false);
                return true;
            }
            finally
            {
                // Auch bei Zeitlimit oder Fehler: Was gelesen ist, gehört in den Mitschnitt.
                if (recorded is not null)
                {
                    SnmpValue[] values;
                    lock (recorded) values = [.. recorded];
                    ctx.SnmpCapture!.Commit(new CapturedDevice(key, ctx.Target.Address, ctx.Target.HostName, values,
                        ctx.SnmpCapture.Mode == SnmpCaptureMode.VendorTree ? vendorTree ?? "nicht abgeschlossen (Abbruch oder Zeitlimit des Auftrags)" : null));
                }
            }
        }).ConfigureAwait(false);

        if (!read)
        {
            var reader = ctx.Published(ReadByKey).GetValueOrDefault(key) ?? "eine andere Adresse";
            ctx.Output.Data.Clear();
            ctx.Output.Status = CollectStatus.Covered;
            ctx.Output.Warnings.Add($"Wird über {reader} dokumentiert (gleiches Gerät, Bridge-MAC {bridgeMac})");
        }
    }

    /// <summary>
    /// Höchstdauer des Walks durch den Herstellerbaum. Er läuft zuletzt und muss vor dem Zeitlimit des Auftrags enden,
    /// sonst gälte die ganze Abfrage als gescheitert.
    /// </summary>
    internal static readonly TimeSpan VendorWalkBudget = TimeSpan.FromMinutes(3);

    /// <summary>Herstellerbaum für den Mitschnitt; liefert, was in der Übersicht des Mitschnitts steht; Abbrüche und Gerätefehler werfen nicht.</summary>
    private static async Task<string> WalkVendorTreeAsync(CollectContext ctx, SafeSnmp snmp, string? objectId, string? description, CancellationToken ct)
    {
        var root = VendorRoot(objectId);
        if (root is null) return "nicht gelesen: keine Herstellerkennung (sysObjectID)";
        if (SafeSnmp.VendorWalkRefusal(root) is { } reason) return $"nicht gelesen ({root}): {reason}";
        // WLAN-Controller von Cisco (AireOS, Catalyst 9800) bedienen unter 1.3.6.1.4.1.9 viele CISCO-LWAPP-MIBs (AAA, Clients,
        // Mesh, Local-Auth), deren Schlüsselspalten nicht recherchiert und damit nicht gesperrt sind.
        if (Wlan.AireOsReader.IsController(objectId) || NetCli.NetPlatforms.FromSnmp(objectId, description) == NetCli.NetPlatforms.Cisco9800Cli)
            return $"nicht gelesen ({root}): Cisco WLAN-Controller (Schlüssel und Clients in weiteren CISCO-LWAPP-MIBs nicht gesperrt)";
        ctx.Step("Herstellerbaum mitschneiden");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(VendorWalkBudget);
        try
        {
            var walk = await snmp.WalkVendorTreeAsync(root, budget.Token).ConfigureAwait(false);
            return $"gelesen ({root}): {walk.Values.Count} Werte"
                   + (walk.Truncated ? $", nach {SafeSnmp.VendorWalkMaxValues} Werten gekürzt" : "")
                   + (walk.SkippedDenied > 0 ? $", {walk.SkippedDenied} gesperrte Bereiche übersprungen" : "");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return $"abgebrochen ({root}): nach {VendorWalkBudget.TotalMinutes:0} Minuten, Gelesenes enthalten";
        }
        catch (OperationCanceledException)
        {
            // Zeitlimit des Auftrags oder Abbruch des Laufs: Alles Übrige ist gelesen, der Auftrag soll daran nicht scheitern.
            return $"abgebrochen ({root}): Zeitlimit des Auftrags oder Abbruch des Laufs, Gelesenes enthalten";
        }
        catch (AuthenticationFailedException)
        {
            return $"abgebrochen ({root}): Anmeldung abgelehnt, Gelesenes enthalten";
        }
        catch (SnmpNoResponseException)
        {
            return $"abgebrochen ({root}): Gerät antwortet nicht mehr, Gelesenes enthalten";
        }
        catch (SnmpErrorException)
        {
            return $"abgebrochen ({root}): Gerät meldet einen Fehler, Gelesenes enthalten";
        }
        catch (ReadOnlyViolationException ex)
        {
            // Die Transport-Schicht hat abgelehnt, bevor etwas gesendet wurde (Mitschnitt nicht für den Lauf freigegeben).
            return $"nicht gelesen ({root}): {ex.Message}";
        }
    }

    /// <summary>1.3.6.1.4.1.&lt;Nummer&gt; aus sysObjectID, sonst null.</summary>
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

        // Verstummt das Gerät mitten im Lesen, kostete jede weitere Tabelle zwei Zeitlimits: dann die übrigen auslassen.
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

        await Part("Module lesen", () => ReadEntitiesAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        await Part("Ports lesen", () => ReadPortsAsync(ctx, snmp, ports, ct)).ConfigureAwait(false);
        await Part("Bridge-Ports lesen", async () =>
        {
            foreach (var (idx, v) in await ColumnAsync(ctx, snmp, BasePortIfIndex, MaxPorts, "Bridge-Ports", ct).ConfigureAwait(false))
                if (int.TryParse(idx, NumberStyles.None, CultureInfo.InvariantCulture, out var bp) && Int(v) is { } ifIndex)
                    bridge[bp] = ifIndex;
        }).ConfigureAwait(false);
        await Part("VLANs lesen", () => ReadVlansAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        await Part("Link-Aggregation lesen", () => ReadLagsAsync(ctx, snmp, ports, ct)).ConfigureAwait(false);
        await Part("Spanning Tree lesen", () => ReadStpAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        await Part("MAC-Tabelle lesen", () => ReadFdbAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        var neighbors = new JsonArray();
        await Part("LLDP-Nachbarn lesen", () => ReadLldpAsync(ctx, snmp, neighbors, ports, bridge, ct)).ConfigureAwait(false);
        await Part("CDP-Nachbarn lesen", () => ReadCdpAsync(ctx, snmp, neighbors, ports, ct)).ConfigureAwait(false);
        raw["neighbors"] = neighbors;
        await Part("PoE lesen", () => ReadPoeAsync(ctx, snmp, raw, ports, bridge, ct)).ConfigureAwait(false);
        await Part("IP-Adressen lesen", () => ReadAddressesAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        await Part("ARP-Tabelle lesen", () => ReadArpAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        await Part("Routen lesen", () => ReadRoutesAsync(ctx, snmp, raw, ct)).ConfigureAwait(false);
        // Zuletzt: Ein Agent, der das Objekt nicht kennt und schweigt, kostet so nur diesen einen Wert.
        await Part("Routing-Status lesen", () => ReadForwardingAsync(snmp, raw, ct)).ConfigureAwait(false);
        raw["ports"] = new JsonArray(ports.Values.Select(p => (JsonNode)p).ToArray());
        // Schwelle des Projekts für die Netzwerkkarte (siehe NetworkMapSettings); das Dokument rechnet damit.
        raw["uplinkMacs"] = ctx.Map.UplinkMacs;

        // Zuletzt: Herstellerprofil (braucht die ENTITY- und Port-Indizes von oben). Ohne Profil bleibt es bei den
        // Standard-MIBs; das Dokument nennt das.
        await Part("Geräteprofil lesen", async () =>
        {
            var objectId = raw["system"]?["objectId"]?.GetValue<string>();
            if (await ProfileReader.SelectAsync(snmp, objectId, ct).ConfigureAwait(false) is { } profile)
            {
                // Klasse gleich nach der Auswahl: Verstummt das Gerät beim Lesen, steht das NAS trotzdem im
                // Speicherkapitel (mit dem, was gelesen ist, und den Hinweisen zur Abfrage).
                if (profile.Class == "storage") raw["class"] = "storage";
                await ProfileReader.ReadAsync(ctx, snmp, profile, raw, ct).ConfigureAwait(false);
                if (profile.Class == "storage") await HostStorageReader.ReadAsync(snmp, raw, ctx.Output.Warnings, ct).ConfigureAwait(false);
            }
            else
                raw["profileMissing"] = true;
        }).ConfigureAwait(false);
        // Cisco AireOS-Controller: zusätzlich ins WLAN-Kapitel (gemeinsames WLAN-Modell).
        if (Wlan.AireOsReader.IsController(raw["system"]?["objectId"]?.GetValue<string>()) && raw["system"] is JsonObject system)
            await Part("WLAN-Controller lesen", async () =>
                {
                    if (await Wlan.AireOsReader.ReadAsync(snmp, system, ctx.Output.Warnings, ct).ConfigureAwait(false) is { } wlan)
                        ctx.Output.Data["wlan"] = wlan;
                }).ConfigureAwait(false);
        // Nur Zwischenwert fürs Profil; auch wenn das Gerät vorher verstummt ist, nicht in die Rohdaten.
        raw.Remove("entityIndexes");
        // Hat das Profil nichts geliefert, ist es kein bestätigtes Speichersystem.
        if (raw["profile"] is null && (string?)raw["class"] == "storage") raw.Remove("class");

        if (silent) Warn(ctx, "Gerät antwortet nicht mehr: übrige Teile nicht gelesen");
    }

    // ---------- ENTITY-MIB ----------

    private static readonly Dictionary<int, string> EntityClasses = new()
    {
        [3] = "chassis", [6] = "powerSupply", [7] = "fan", [9] = "module", [11] = "stack",
    };

    /// <summary>entPhysicalClass, deren Indizes Herstellerprofile im Modus entity abfragen (3 chassis … 12 cpu).</summary>
    private static readonly int[] ProfileEntityClasses = [3, 6, 7, 8, 9, 11, 12];

    private static async Task ReadEntitiesAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, CancellationToken ct)
    {
        var classes = await ColumnAsync(ctx, snmp, EntPhysical + ".5", MaxEntityRows, "Module", ct).ConfigureAwait(false);
        // Ports und Sensoren nicht: Die Ports kommen aus der IF-MIB, Sensoren sind kein Inventar.
        var wanted = classes
            .Select(kv => (Index: kv.Key, Class: Int(kv.Value)))
            .Where(e => e.Class is { } c && EntityClasses.ContainsKey(c))
            .ToList();
        if (wanted.Count > MaxEntities) Warn(ctx, $"Mehr als {MaxEntities} Module: nur die ersten {MaxEntities} übernommen");
        // Indizes von Chassis, Netzteilen, Lüftern, Sensoren, Modulen, Stacks und CPUs: Herstellerprofile lesen ihre
        // Sensor- und Netzteiltabellen per GET an genau diesen Indizes statt per Walk im Herstellerbaum. Ports und
        // Steckplätze nicht (bei großen Stacks Hunderte, ohne Werte in den Profiltabellen). Nur Zwischenwert: nach dem
        // Profil wieder entfernt.
        raw["entityIndexes"] = new JsonArray(classes
            .Where(kv => Int(kv.Value) is { } c && ProfileEntityClasses.Contains(c)
                         && int.TryParse(kv.Key, NumberStyles.None, CultureInfo.InvariantCulture, out _))
            .Select(kv => (JsonNode)new JsonObject { ["index"] = int.Parse(kv.Key, CultureInfo.InvariantCulture), ["class"] = Int(kv.Value) })
            .ToArray());
        var list = new JsonArray();
        foreach (var (index, cls) in wanted.Take(MaxEntities))
        {
            ct.ThrowIfCancellationRequested();
            // Je Eintrag eine GET-Anfrage mit allen Feldern: weniger Anfragen als ganze Spalten über alle Sensoren.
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
        // Statische Tabelle (konfiguriert, Index = VLAN-ID); manche Geräte füllen nur die aktuelle (Index Zeitmarke.VLAN-ID).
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

        foreach (var (idx, v) in await ColumnAsync(ctx, snmp, Pvid, MaxPorts, "Port-VLANs", ct).ConfigureAwait(false))
            if (int.TryParse(idx, NumberStyles.None, CultureInfo.InvariantCulture, out var bp) && bridge.TryGetValue(bp, out var ifIndex)
                && ports.TryGetValue(ifIndex, out var port) && Int(v) is { } pvid)
                port["pvid"] = pvid;
    }

    /// <summary>Q-BRIDGE-Portliste: Byte 0, höchstes Bit = Bridge-Port 1. Mehr als 512 Byte (4096 Ports) sieht die MIB nicht vor.</summary>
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
        foreach (var (idx, v) in await ColumnAsync(ctx, snmp, LagAttachedAgg, MaxPorts, "Link-Aggregation", ct).ConfigureAwait(false))
        {
            // Wert = ifIndex der Aggregation; 0 oder der eigene Index heißt „in keiner Aggregation“.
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
        // dot1dStpPriority, dot1dStpDesignatedRoot, dot1dStpRootCost, dot1dStpRootPort. Nur die Instanz der BRIDGE-MIB:
        // Per-VLAN-Instanzen (Cisco PVST+, über Community-Index) und MSTP-Instanzen liest das nicht.
        var values = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var v in await snmp.GetAsync([$"{Stp}.2.0", $"{Stp}.5.0", $"{Stp}.6.0", $"{Stp}.7.0"], ct).ConfigureAwait(false))
            if (!v.IsMissing) values.TryAdd(v.Oid, v);
        // BridgeId: 2 Byte Priorität, 6 Byte MAC. Ohne sie läuft kein STP (oder der Agent kennt es nicht).
        if (values.GetValueOrDefault($"{Stp}.5.0")?.Raw is not { Length: 8 } root) return;
        var rootMac = Mac(root[2..]);
        var rootPort = Int(values.GetValueOrDefault($"{Stp}.7.0"));
        var states = await ColumnAsync(ctx, snmp, $"{Stp}.15.1.3", MaxPorts, "STP-Ports", ct).ConfigureAwait(false);
        // Global abgeschaltetes STP: Viele Switches melden trotzdem eine Root-Bridge (sich selbst) und Root-Port 0, aber jeden
        // Port als „disabled“. Dann ist das Gerät keine Root-Bridge und es gibt nichts zu melden.
        if (states.Count > 0 && states.Values.All(v => State(StpStates, v) == "disabled")) return;
        var blocked = 0;
        foreach (var (idx, v) in states)
        {
            // Weiterleitend und abgeschaltet sind der Normalfall; nur das andere ist für die Karte eine Aussage.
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
            // Root-Port 0: Dieses Gerät ist selbst die Root-Bridge.
            ["isRoot"] = rootPort == 0 || rootMac is not null && rootMac == (string?)raw["system"]?["bridgeMac"],
            ["rootPortIfIndex"] = rootPort is > 0 && bridge.TryGetValue(rootPort.Value, out var rp) ? rp : null,
            ["blockedPorts"] = blocked,
        };
    }

    // ---------- BRIDGE-MIB / Q-BRIDGE-MIB: MAC-Tabelle ----------

    private static async Task ReadFdbAsync(CollectContext ctx, SafeSnmp snmp, JsonObject raw, SortedDictionary<int, JsonObject> ports,
        Dictionary<int, int> bridge, CancellationToken ct)
    {
        // Q-BRIDGE: Index FDB-ID.MAC (bei getrennten Tabellen je VLAN meist die VLAN-ID, bei einer gemeinsamen 0 oder 1;
        // daher „fdbId“, nicht „vlan“); sonst die alte BRIDGE-MIB: Index MAC.
        var entries = await ColumnAsync(ctx, snmp, QFdbPort, MaxMacs, "MAC-Tabelle", ct).ConfigureAwait(false);
        var withFdbId = true;
        if (entries.Count == 0)
        {
            entries = await ColumnAsync(ctx, snmp, FdbPort, MaxMacs, "MAC-Tabelle", ct).ConfigureAwait(false);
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
        var chassisType = await ColumnAsync(ctx, snmp, LldpRem + ".4", MaxNeighbors, "LLDP-Nachbarn", ct).ConfigureAwait(false);
        if (chassisType.Count == 0) return;
        var chassis = await ColumnAsync(ctx, snmp, LldpRem + ".5", MaxNeighbors, "LLDP-Nachbarn", ct).ConfigureAwait(false);
        var portType = await ColumnAsync(ctx, snmp, LldpRem + ".6", MaxNeighbors, "LLDP-Nachbarn", ct).ConfigureAwait(false);
        var portId = await ColumnAsync(ctx, snmp, LldpRem + ".7", MaxNeighbors, "LLDP-Nachbarn", ct).ConfigureAwait(false);
        var portDesc = await ColumnAsync(ctx, snmp, LldpRem + ".8", MaxNeighbors, "LLDP-Nachbarn", ct).ConfigureAwait(false);
        var sysName = await ColumnAsync(ctx, snmp, LldpRem + ".9", MaxNeighbors, "LLDP-Nachbarn", ct).ConfigureAwait(false);
        var sysDesc = await ColumnAsync(ctx, snmp, LldpRem + ".10", MaxNeighbors, "LLDP-Nachbarn", ct).ConfigureAwait(false);
        var locPortId = await ColumnAsync(ctx, snmp, LldpLocPort + ".3", MaxPorts, "LLDP-Ports", ct).ConfigureAwait(false);
        var locPortDesc = await ColumnAsync(ctx, snmp, LldpLocPort + ".4", MaxPorts, "LLDP-Ports", ct).ConfigureAwait(false);
        // Verwaltungsadressen stehen im Index: Zeitmarke.lokaler Port.Nachbar.Adresstyp.Länge.Adressbytes.
        var addresses = new Dictionary<string, string>();
        foreach (var idx in (await ColumnAsync(ctx, snmp, LldpRemManAddrIfSubtype, MaxNeighbors, "LLDP-Adressen", ct).ConfigureAwait(false)).Keys)
        {
            // Mit Längenbyte vor der Adresse (MIB) oder, bei manchen Agenten, ohne.
            if (Numbers(idx) is { Length: 9 } p && p[3] == 1 && p[4] == 4)
                addresses.TryAdd($"{p[1]}.{p[2]}", $"{p[5]}.{p[6]}.{p[7]}.{p[8]}");
            else if (Numbers(idx) is { Length: 8 } q && q[3] == 1)
                addresses.TryAdd($"{q[1]}.{q[2]}", $"{q[4]}.{q[5]}.{q[6]}.{q[7]}");
        }

        foreach (var idx in chassisType.Keys)
        {
            // Index Zeitmarke.lokaler Port.Nachbar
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
                // Untertyp 4 (Chassis) bzw. 3 (Port): MAC-Adresse als Bytes.
                ["chassisId"] = Int(chassisType[idx]) == 4 ? Mac(chassisValue?.Raw) : Text(chassisValue),
                // Ist die Port-ID eine MAC, sagt die Beschreibung mehr; sonst ist die ID meist der Portname.
                ["port"] = Int(portType.GetValueOrDefault(idx)) == 3
                    ? Text(portDesc.GetValueOrDefault(idx)) ?? Mac(portValue?.Raw)
                    : Text(portValue) ?? Text(portDesc.GetValueOrDefault(idx)),
                ["description"] = Text(sysDesc.GetValueOrDefault(idx)),
                ["address"] = addresses.GetValueOrDefault($"{p[1]}.{p[2]}"),
            });
        }
    }

    /// <summary>
    /// Lokaler LLDP-Port zu ifIndex: zuerst über den Namen (Port-ID oder -Beschreibung gleich ifName/ifDescr), sonst
    /// über die Bridge-Port-Nummer, die die LLDP-MIB dafür vorsieht.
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
        var deviceId = await ColumnAsync(ctx, snmp, Cdp + ".6", MaxNeighbors, "CDP-Nachbarn", ct).ConfigureAwait(false);
        if (deviceId.Count == 0) return;
        var addressType = await ColumnAsync(ctx, snmp, Cdp + ".3", MaxNeighbors, "CDP-Nachbarn", ct).ConfigureAwait(false);
        var address = await ColumnAsync(ctx, snmp, Cdp + ".4", MaxNeighbors, "CDP-Nachbarn", ct).ConfigureAwait(false);
        var devicePort = await ColumnAsync(ctx, snmp, Cdp + ".7", MaxNeighbors, "CDP-Nachbarn", ct).ConfigureAwait(false);
        var platform = await ColumnAsync(ctx, snmp, Cdp + ".8", MaxNeighbors, "CDP-Nachbarn", ct).ConfigureAwait(false);
        foreach (var (idx, v) in deviceId)
        {
            // Index ifIndex.Nachbar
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
        // Index Gruppe.Port. Eine Zuordnung zum ifIndex sieht die MIB nicht vor; üblich ist bei einer Gruppe Port = Bridge-Port.
        var groups = status.Keys.Select(k => Numbers(k)?.FirstOrDefault()).Distinct().Count();
        var list = new JsonArray();
        foreach (var (idx, v) in status)
        {
            if (Numbers(idx) is not { Length: 2 } p) continue;
            int? ifIndex = groups == 1 && bridge.TryGetValue(p[1], out var i) && ports.ContainsKey(i) ? i : null;
            var state = State(PoeStates, v);
            // pethPsePortPowerClassifications: 1–5 = Klasse 0–4.
            var poeClass = Int(cls.GetValueOrDefault(idx)) is { } c and >= 1 and <= 5 ? c - 1 : (int?)null;
            list.Add(new JsonObject { ["group"] = p[0], ["port"] = p[1], ["ifIndex"] = ifIndex, ["status"] = state, ["class"] = poeClass });
            if (ifIndex is { } known)
            {
                ports[known]["poe"] = state;
                if (poeClass is not null) ports[known]["poeClass"] = poeClass;
            }
        }
        raw["poePorts"] = list;

        // In Einzelschritten: Dahinter liegt kaum noch etwas in mib-2, ein Überhang von 19 Objekten reichte bis in den
        // Herstellerbaum (Net-SNMP 2021 …). So ist es genau ein Objekt, meist die nächste Spalte derselben Tabelle.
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
        var ifIndex = await ColumnAsync(ctx, snmp, IpAddrIfIndex, MaxAddresses, "IP-Adressen", ct).ConfigureAwait(false);
        var mask = await ColumnAsync(ctx, snmp, IpAddrMask, MaxAddresses, "IP-Adressen", ct).ConfigureAwait(false);
        raw["addresses"] = new JsonArray(ifIndex.Where(kv => Numbers(kv.Key) is { Length: 4 }).Select(kv => (JsonNode)new JsonObject
        {
            ["address"] = kv.Key,
            ["mask"] = Text(mask.GetValueOrDefault(kv.Key)),
            ["ifIndex"] = Int(kv.Value),
        }).ToArray());
    }

    /// <summary>ipForwarding.0; alte Agenten antworten auf unbekannte Objekte mit einem Fehler: dann bleibt es unbekannt.</summary>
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
        var types = await ColumnAsync(ctx, snmp, ArpType, MaxArp, "ARP-Tabelle", ct).ConfigureAwait(false);
        foreach (var (idx, v) in await ColumnAsync(ctx, snmp, ArpPhys, MaxArp, "ARP-Tabelle", ct).ConfigureAwait(false))
        {
            // Index ifIndex.IPv4; Typ 2 = ungültig (gelöscht, noch nicht aufgeräumt).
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
        var cidr = await ColumnAsync(ctx, snmp, CidrRouteIfIndex, MaxRoutes, "Routen", ct).ConfigureAwait(false);
        if (cidr.Count > 0)
        {
            var proto = await ColumnAsync(ctx, snmp, CidrRouteProto, MaxRoutes, "Routen", ct).ConfigureAwait(false);
            foreach (var (idx, v) in cidr)
            {
                // Index Ziel(4).Maske(4).TOS.Nächster Hop(4)
                if (Numbers(idx) is not { Length: 13 } p) continue;
                list.Add(Route($"{p[0]}.{p[1]}.{p[2]}.{p[3]}", $"{p[4]}.{p[5]}.{p[6]}.{p[7]}", $"{p[9]}.{p[10]}.{p[11]}.{p[12]}", Int(v),
                    Int(proto.GetValueOrDefault(idx))));
            }
        }
        else
        {
            // Alte Tabelle (RFC 1213): Index = Ziel, je eine Route je Ziel.
            var ifIndex = await ColumnAsync(ctx, snmp, RouteTable + ".2", MaxRoutes, "Routen", ct).ConfigureAwait(false);
            var nextHop = await ColumnAsync(ctx, snmp, RouteTable + ".7", MaxRoutes, "Routen", ct).ConfigureAwait(false);
            var proto = await ColumnAsync(ctx, snmp, RouteTable + ".9", MaxRoutes, "Routen", ct).ConfigureAwait(false);
            var mask = await ColumnAsync(ctx, snmp, RouteTable + ".11", MaxRoutes, "Routen", ct).ConfigureAwait(false);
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

    // ---------- Hilfen ----------

    /// <summary>Liest eine Tabellenspalte; Schlüssel ist der Index hinter der Spalten-OID. Gekürzt mit Hinweis.</summary>
    private static async Task<Dictionary<string, SnmpValue>> ColumnAsync(CollectContext ctx, SafeSnmp snmp, string column, int max, string what,
        CancellationToken ct, bool singleSteps = false)
    {
        var walk = await snmp.WalkAsync(column, ct, max, singleSteps).ConfigureAwait(false);
        if (walk.Truncated) Warn(ctx, $"{what}: mehr als {max} Einträge, gekürzt");
        var result = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        foreach (var v in walk.Values)
            if (!v.IsMissing && v.Oid.StartsWith(column + ".", StringComparison.Ordinal))
                result.TryAdd(v.Oid[(column.Length + 1)..], v);
        return result;
    }

    /// <summary>Aktuelle VLAN-Tabelle: Index Zeitmarke.VLAN-ID auf die VLAN-ID kürzen.</summary>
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

    /// <summary>Text aus dem Gerät: Steuerzeichen raus, eine Zeile, gekürzt; leer = null.</summary>
    internal static string? Text(SnmpValue? v)
    {
        if (v is null || v.IsMissing) return null;
        var sb = new StringBuilder(v.Value.Length);
        foreach (var ch in v.Value)
            // Auch unsichtbare Formatzeichen (Bidi-Steuerung, Nullbreite): Sie könnten Namen im Dokument verfälscht zeigen.
            sb.Append(char.IsControl(ch) || char.GetUnicodeCategory(ch) == UnicodeCategory.Format ? ' ' : ch);
        var text = string.Join(' ', sb.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return text.Length == 0 ? null : CollectorText.Shorten(text);
    }

    /// <summary>MAC als „AA:BB:CC:DD:EE:FF“; nur bei genau sechs Bytes und nicht alles null.</summary>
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
