using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Snmp;
using ItDoku.Transports.Snmp;
using static ItDoku.Collectors.Wlan.WlanData;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Cisco AireOS-Controller (2504 bis 8540, vWLC, WiSM2, Mobility Express) über SNMP ins gemeinsame WLAN-Modell, aus
/// AIRESPACE-WIRELESS-MIB, AIRESPACE-SWITCHING-MIB und den CISCO-LWAPP-MIBs. Gelesen wird Spalte für Spalte aus der
/// Freigabeliste in <see cref="SafeSnmp"/> (<see cref="SafeSnmp.WlanRoots"/>): nie die Spalten mit PSK, WEP-, MPSK- oder
/// RADIUS-Schlüssel und Kennwörtern, nie Clients, Rogues oder Sitzungen. Je Tabelle wird nur eine Spalte gewalkt, deren
/// Nachbarn keine Geheimnisse enthalten (GETBULK liefert immer auch Objekte hinter dem Ende); die übrigen Zellen kommen per
/// GET für genau die gefundenen Zeilen. Die Sicherheit wertet dieselbe Regel aus wie bei RESTCONF (<see cref="CiscoReader.Wlan"/>).
/// OIDs nach den MIB-Dateien (CISCO-PRODUCTS-MIB 10/2024); an einem echten Controller nicht geprüft.
/// </summary>
internal static class AireOsReader
{
    public const string PlatformId = "cisco-aireos";
    public const string Vendor = "Cisco";
    public const string Family = "AireOS (SNMP)";

    /// <summary>
    /// sysObjectIDs der AireOS-Controller nach CISCO-PRODUCTS-MIB. Nicht der Catalyst 9800 (RESTCONF bzw. SSH-CLI; seine
    /// AIRESPACE-Tabellen sind nicht belegt) und nicht der 5760 (IOS-XE Converged Access).
    /// </summary>
    internal static readonly IReadOnlySet<string> ObjectIds = new HashSet<string>(StringComparer.Ordinal)
    {
        "1.3.6.1.4.1.9.1.1279", "1.3.6.1.4.1.9.1.1927", // 2504
        "1.3.6.1.4.1.9.1.2427", // 3504
        "1.3.6.1.4.1.9.1.1069", "1.3.6.1.4.1.9.1.1926", // 5508
        "1.3.6.1.4.1.9.1.2170", // 5520
        "1.3.6.1.4.1.9.1.1295", // 7510
        "1.3.6.1.4.1.9.1.1615", // 8510
        "1.3.6.1.4.1.9.1.2171", // 8540
        "1.3.6.1.4.1.9.1.1631", // vWLC
        "1.3.6.1.4.1.9.1.1293", // WiSM2
        // Mobility Express (AireOS auf einem AP); welche Kennung ein 1800/2800/3800 meldet, ist nicht belegt.
        "1.3.6.1.4.1.9.1.2958", "1.3.6.1.4.1.9.1.2665", "1.3.6.1.4.1.9.1.2670", "1.3.6.1.4.1.9.1.2840", "1.3.6.1.4.1.9.1.2841",
        "1.3.6.1.4.1.9.1.2850", "1.3.6.1.4.1.9.1.2852", "1.3.6.1.4.1.9.1.2878", "1.3.6.1.4.1.9.1.2880", "1.3.6.1.4.1.9.1.2898",
        "1.3.6.1.4.1.9.1.2966", "1.3.6.1.4.1.9.1.3050", "1.3.6.1.4.1.9.1.3051",
    };

    public static bool IsController(string? objectId) => objectId is not null && ObjectIds.Contains(objectId.TrimStart('.'));

    // ---------- OIDs (Spalten; Präfixe stehen einzeln in SafeSnmp.WlanRoots) ----------

    internal const string Inventory = "1.3.6.1.4.1.14179.1.1.1";
    internal const string MachineModel = Inventory + ".3.0";
    internal const string SerialNumber = Inventory + ".4.0";
    internal const string ProductVersion = Inventory + ".14.0";

    internal const string Ap = "1.3.6.1.4.1.14179.2.2.1.1"; // bsnAPEntry, Index: Basis-MAC (6 Oktette)
    internal const string ApName = Ap + ".3";
    internal const string ApMode = Ap + ".5";
    internal const string ApStatus = Ap + ".6";
    internal const string ApSoftware = Ap + ".8";
    internal const string ApModel = Ap + ".16";
    internal const string ApSerial = Ap + ".17";
    internal const string ApIp = Ap + ".19";
    internal const string ApGroup = Ap + ".30";
    internal const string ApEthernetMac = Ap + ".33";
    internal const string ApAdmin = Ap + ".37";

    internal const string Radio = "1.3.6.1.4.1.14179.2.2.2.1"; // bsnAPIfEntry, Index: AP-MAC + Slot
    internal const string RadioType = Radio + ".2";
    internal const string RadioChannel = Radio + ".4";
    internal const string RadioOper = Radio + ".12";
    internal const string RadioAdmin = Radio + ".34";
    internal const string RadioWidth = "1.3.6.1.4.1.9.9.513.1.2.1.1.23"; // cLAp11ChannelBandwidth, Index nach der MIB ebenso AP-MAC + Slot (angenommen gleich)

    internal const string Ess = "1.3.6.1.4.1.14179.2.1.1.1"; // bsnDot11EssEntry, Index: WLAN-ID
    internal const string EssSsid = Ess + ".2";
    internal const string EssAdmin = Ess + ".6";
    internal const string EssStaticWep = Ess + ".8";
    internal const string Ess8021x = Ess + ".13";
    internal const string Ess8021xEncryption = Ess + ".14";
    internal const string EssWpa = Ess + ".16";
    internal const string EssWeb = Ess + ".29";
    internal const string EssInterface = Ess + ".42";
    internal const string EssWpaPsk = Ess + ".45";
    internal const string EssBroadcast = Ess + ".51";
    internal const string EssRsn = Ess + ".53";
    internal const string EssRsnPsk = Ess + ".56";
    internal const string WlanProfile = "1.3.6.1.4.1.9.9.512.1.1.1.1.3"; // cLWlanProfileName, gleicher Index

    internal const string Sec = "1.3.6.1.4.1.9.9.521.1.1.1.1"; // cLWSecDot11EssCckmEntry, gleicher Index
    internal const string SecWpaSupport = Sec + ".1"; // WPA/WPA2 als Layer-2-Sicherheit; ersetzt die veralteten bsn-Schalter
    internal const string SecWpa1 = Sec + ".2";
    internal const string SecWpa2 = Sec + ".4";
    internal const string SecAkm = Sec + ".6";
    internal const string SecWpa3 = Sec + ".17";

    internal const string Interface = "1.3.6.1.4.1.14179.1.2.13.1"; // agentInterfaceConfigEntry, Index: Name (Länge + Bytes)
    internal const string InterfaceVlan = Interface + ".2";

    internal const string RadiusAuth = "1.3.6.1.4.1.14179.2.5.1.1"; // bsnRadiusAuthServerEntry
    internal const string RadiusAuthAddress = RadiusAuth + ".2";
    internal const string RadiusAuthPort = RadiusAuth + ".3";
    internal const string RadiusAuthStatus = RadiusAuth + ".5";
    internal const string RadiusAcct = "1.3.6.1.4.1.14179.2.5.2.1"; // bsnRadiusAccServerEntry
    internal const string RadiusAcctAddress = RadiusAcct + ".2";
    internal const string RadiusAcctPort = RadiusAcct + ".3";
    internal const string RadiusAcctStatus = RadiusAcct + ".5";

    internal const string User = "1.3.6.1.4.1.14179.2.5.11.1"; // bsnLocalManagementUserEntry, Index: Name (Länge + Bytes)
    internal const string UserAccess = User + ".3";

    /// <summary>Alle Spalten und Skalare, die dieser Leser abfragt; ein Test gleicht sie mit der Freigabeliste ab.</summary>
    internal static IReadOnlyList<string> Columns { get; } =
    [
        MachineModel, SerialNumber, ProductVersion,
        ApName, ApMode, ApStatus, ApSoftware, ApModel, ApSerial, ApIp, ApGroup, ApEthernetMac, ApAdmin,
        RadioType, RadioChannel, RadioOper, RadioAdmin, RadioWidth,
        EssSsid, EssAdmin, EssStaticWep, Ess8021x, Ess8021xEncryption, EssWpa, EssWeb, EssInterface, EssWpaPsk, EssBroadcast, EssRsn, EssRsnPsk,
        WlanProfile, SecWpaSupport, SecWpa1, SecWpa2, SecAkm, SecWpa3,
        InterfaceVlan,
        RadiusAuthAddress, RadiusAuthPort, RadiusAuthStatus, RadiusAcctAddress, RadiusAcctPort, RadiusAcctStatus,
        UserAccess,
    ];

    /// <summary>
    /// Höchstens so viele Zeilen je Tabelle, wie das Modell übernimmt (<see cref="WlanData.MaxRows"/>; die größten
    /// Controller tragen 6000 APs); die Funktabelle hat bis zu drei Zeilen je AP.
    /// </summary>
    internal const int MaxTableRows = MaxRows;
    internal const int MaxRadioRows = 3 * MaxRows;

    // ---------- Lesen ----------

    /// <summary>
    /// Liest das WLAN-Modell; Hinweise gehen an <paramref name="warnings"/> und stehen zusätzlich im Modell („warnings“).
    /// null, wenn das Gerät keine der AIRESPACE-Tabellen bedient (z. B. ein Embedded Wireless Controller auf einem AP mit
    /// einer Mobility-Express-Kennung): Ein leerer Controller im WLAN-Kapitel sähe gelesen aus.
    /// </summary>
    public static async Task<JsonObject?> ReadAsync(SafeSnmp snmp, JsonObject system, ICollection<string> warnings, CancellationToken ct)
    {
        var notes = new List<string>();
        var scalars = await GetCellsAsync(snmp, [MachineModel, SerialNumber, ProductVersion], notes, ct).ConfigureAwait(false);
        // AP- und Funktabelle in Runden zu 20 Zeilen: Der Überhang bleibt in ihren Nachbarspalten; ohne APs folgen weitere,
        // dann ebenso leere AP-Tabellen und die Skalare von bsnGlobalDot11Config (14179.2.3.1), keine Schlüssel.
        var aps = await TableAsync(snmp, "Access Points", ApName, [ApMode, ApStatus, ApSoftware, ApModel, ApSerial, ApIp, ApGroup, ApEthernetMac, ApAdmin],
            singleSteps: false, MaxTableRows, notes, ct).ConfigureAwait(false);
        var radios = await TableAsync(snmp, "Funkmodule", RadioType, [RadioChannel, RadioOper, RadioAdmin, RadioWidth], singleSteps: false, MaxRadioRows,
            notes, ct).ConfigureAwait(false);
        // Einzelschritte: Hinter der SSID-Spalte liegen in derselben Zeile Schlüsselspalten, hinter den Konten weitere
        // AAA-Tabellen (GETBULK holte sonst bis zu 20 Objekte darüber hinaus); bei den Schnittstellen nur aus Vorsicht.
        // Bei einer leeren Tabelle bleibt ein Objekt dahinter (verworfen): nach den WLANs eine Client- oder Rogue-Zeile,
        // nach den Konten ein Schalter (bsnRadiusAuthKeyWrapEnable), nach den Schnittstellen die NTP-Einstellungen.
        var wlans = await TableAsync(snmp, "WLANs", EssSsid, [EssAdmin, EssStaticWep, Ess8021x, Ess8021xEncryption, EssWpa, EssWeb, EssInterface,
            EssWpaPsk, EssBroadcast, EssRsn, EssRsnPsk, WlanProfile, SecWpaSupport, SecWpa1, SecWpa2, SecAkm, SecWpa3], singleSteps: true, MaxTableRows,
            notes, ct).ConfigureAwait(false);
        if (scalars.Count == 0 && aps.Rows.Count == 0 && wlans.Rows.Count == 0)
        {
            warnings.Add("Kennung eines Cisco AireOS-Controllers, aber keine AIRESPACE-Daten (z. B. Embedded Wireless Controller): nicht im Kapitel WLAN-Controller.");
            return null;
        }
        var interfaces = await TableAsync(snmp, "Schnittstellen", InterfaceVlan, [], singleSteps: true, MaxTableRows, notes, ct).ConfigureAwait(false);
        var auth = await FixedTableAsync(snmp, RadiusAuthAddress, [RadiusAuthPort, RadiusAuthStatus], notes, ct).ConfigureAwait(false);
        var acct = await FixedTableAsync(snmp, RadiusAcctAddress, [RadiusAcctPort, RadiusAcctStatus], notes, ct).ConfigureAwait(false);
        var users = await TableAsync(snmp, "Verwaltungskonten", UserAccess, [], singleSteps: true, MaxTableRows, notes, ct).ConfigureAwait(false);
        return Build(system, scalars, aps, radios, wlans, interfaces, auth, acct, users, notes, warnings);
    }

    /// <summary>Zeilen einer Tabelle: Index → Spalte → Wert. Gewalkt wird nur <paramref name="key"/>, der Rest per GET.</summary>
    internal sealed class Table
    {
        public SortedDictionary<string, Dictionary<string, SnmpValue>> Rows { get; } = new(IndexComparer.Instance);
        public SnmpValue? Cell(string index, string column) => Rows.GetValueOrDefault(index)?.GetValueOrDefault(column);
    }

    private static async Task<Table> TableAsync(SafeSnmp snmp, string name, string key, IReadOnlyList<string> columns, bool singleSteps, int maxRows,
        List<string> notes, CancellationToken ct)
    {
        var table = new Table();
        SnmpWalk walk;
        try
        {
            walk = await snmp.WalkAsync(key, ct, maxRows, singleSteps).ConfigureAwait(false);
        }
        catch (SnmpErrorException)
        {
            // Tabelle unbekannt (ältere Version) bzw. vom Gerät mit Fehler beantwortet: nur diese fehlt.
            notes.Add($"{name}: vom Controller mit Fehler beantwortet, die Angaben fehlen.");
            return table;
        }
        if (walk.Truncated) notes.Add($"{name}: mehr als {maxRows} Zeilen, nur die ersten gelesen.");
        foreach (var v in walk.Values.Where(v => !v.IsMissing && SafeSnmp.IsUnder(v.Oid, key) && v.Oid != key))
            table.Rows[v.Oid[(key.Length + 1)..]] = new(StringComparer.Ordinal) { [key] = v };
        // Je MIB eigene GET-Blöcke: Ein Agent ohne CISCO-LWAPP-MIB (ältere Version, Fehlerstatus statt noSuchObject)
        // kostet so nur deren Spalten, nicht die ganze Zeile.
        foreach (var group in columns.GroupBy(c => c.StartsWith("1.3.6.1.4.1.14179.", StringComparison.Ordinal)))
        {
            var cells = table.Rows.Keys.SelectMany(i => group.Select(c => c + "." + i)).ToList();
            foreach (var v in (await GetCellsAsync(snmp, cells, notes, ct).ConfigureAwait(false)).Values)
                foreach (var c in group)
                    if (SafeSnmp.IsUnder(v.Oid, c) && table.Rows.GetValueOrDefault(v.Oid[(c.Length + 1)..]) is { } row)
                        row[c] = v;
        }
        return table;
    }

    /// <summary>Höchste Zeile der RADIUS-Tabellen (bsnRadiusAuthServerIndex bzw. bsnRadiusAccServerIndex: 1..17).</summary>
    internal const int RadiusRows = 17;

    /// <summary>
    /// RADIUS-Tabellen ohne Walk, per GET auf alle möglichen Zeilen: Hinter einer leeren Tabelle folgen nur die (ebenso leeren)
    /// Statistiktabellen und dann bsnUsersTable mit Kennwörtern; schon ein Einzelschritt holte von dort ein Objekt.
    /// </summary>
    private static async Task<Table> FixedTableAsync(SafeSnmp snmp, string key, IReadOnlyList<string> columns, List<string> notes, CancellationToken ct)
    {
        var table = new Table();
        var indices = Enumerable.Range(1, RadiusRows).Select(i => i.ToString(CultureInfo.InvariantCulture)).ToList();
        var values = await GetCellsAsync(snmp, [.. indices.SelectMany(i => columns.Prepend(key).Select(c => c + "." + i))], notes, ct).ConfigureAwait(false);
        foreach (var i in indices)
        {
            if (values.GetValueOrDefault(key + "." + i) is not { } first) continue;
            var row = new Dictionary<string, SnmpValue>(StringComparer.Ordinal) { [key] = first };
            foreach (var c in columns)
                if (values.GetValueOrDefault(c + "." + i) is { } v) row[c] = v;
            table.Rows[i] = row;
        }
        return table;
    }

    /// <summary>GET in Blöcken; ein Block, den das Gerät mit Fehler beantwortet (v1-Agent, unbekanntes Objekt), fehlt nur selbst.</summary>
    private static async Task<Dictionary<string, SnmpValue>> GetCellsAsync(SafeSnmp snmp, IReadOnlyList<string> oids, List<string> notes, CancellationToken ct)
    {
        var result = new Dictionary<string, SnmpValue>(StringComparer.Ordinal);
        var failed = 0;
        foreach (var chunk in oids.Chunk(ProfileReader.ValuesPerGet))
        {
            try
            {
                foreach (var v in await snmp.GetAsync(chunk, ct).ConfigureAwait(false))
                    if (!v.IsMissing) result[v.Oid] = v;
            }
            catch (SnmpErrorException)
            {
                failed++;
            }
        }
        if (failed > 0) notes.Add($"{failed} Abfrage(n) vom Controller mit Fehler beantwortet; die betroffenen Werte fehlen.");
        return result;
    }

    // ---------- Modell ----------

    internal static JsonObject Build(JsonObject system, IReadOnlyDictionary<string, SnmpValue> scalars, Table aps, Table radios, Table wlans,
        Table interfaces, Table auth, Table acct, Table users, List<string> notes, ICollection<string> warnings)
    {
        var data = new WlanData();
        var model = SnmpReader.Text(scalars.GetValueOrDefault(MachineModel));
        var version = SnmpReader.Text(scalars.GetValueOrDefault(ProductVersion));
        var hostname = WlanJson.Text(system, "name");
        SetText(data.System, "controller", model is null ? "Cisco AireOS-Controller" : $"Cisco AireOS-Controller ({model})");
        SetText(data.System, "api", "SNMP (AIRESPACE- und CISCO-LWAPP-MIBs)");
        SetText(data.System, "version", version);
        SetText(data.System, "hostname", hostname);
        var controller = new JsonObject();
        SetText(controller, "name", hostname ?? "Controller");
        SetText(controller, "type", "Controller");
        SetText(controller, "model", model);
        SetText(controller, "serial", SnmpReader.Text(scalars.GetValueOrDefault(SerialNumber)));
        SetText(controller, "firmware", version);
        Add(data.Devices, controller);

        ReadAps(aps, radios, data);
        var vlans = interfaces.Rows.Keys.Select(i => (Name: StringIndex(i), Vlan: Number(interfaces.Cell(i, InterfaceVlan))))
            .Where(x => x.Name is not null).ToDictionary(x => x.Name!, x => x.Vlan, StringComparer.Ordinal);
        // Namen außerhalb von druckbarem ASCII (Index nicht eindeutig als Text lesbar) fehlen nicht still.
        var unreadable = interfaces.Rows.Count - vlans.Count + users.Rows.Keys.Count(i => StringIndex(i) is null);
        if (unreadable > 0) notes.Add($"{unreadable} Schnittstellen- bzw. Kontennamen nicht als Text lesbar, sie fehlen.");
        foreach (var (name, vlan) in vlans.OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
        {
            var row = new JsonObject();
            SetText(row, "name", name);
            if (vlan is { } v) SetNumber(row, "vlan", v); // 0: ohne Tag (untagged)
            SetText(row, "purpose", "Schnittstelle");
            Add(data.Networks, row);
        }
        var (noSecurityTable, unknown) = ReadWlans(wlans, vlans, data);
        if (noSecurityTable)
            notes.Add("WPA-Versionen und Schlüsselverwaltung nicht lesbar (CISCO-LWAPP-WLAN-SECURITY-MIB fehlt): Sicherheit der WPA-WLANs nur als Text, ohne Bewertung der WPA-Version.");
        if (unknown > 0)
            notes.Add($"Sicherheit von {unknown} WLAN(s) nicht lesbar (Werte fehlen): ohne Bewertung.");

        var radius = new CiscoReader.RadiusGroups();
        foreach (var (table, address, port, status, isAuth) in new[] { (auth, RadiusAuthAddress, RadiusAuthPort, RadiusAuthStatus, true), (acct, RadiusAcctAddress, RadiusAcctPort, RadiusAcctStatus, false) })
            foreach (var i in table.Rows.Keys)
                // Status 0: abgeschaltet; ohne Port keine sinnvolle Zeile.
                if (Ip(table.Cell(i, address)) is { } ip && Number(table.Cell(i, status)) != 0 && Number(table.Cell(i, port)) is { } p)
                    radius.Add(null, ip, isAuth ? p : null, isAuth ? null : p);
        radius.AddTo(data.Radius);

        if (users.Rows.Count > 0)
        {
            var admins = new JsonArray();
            foreach (var i in users.Rows.Keys)
            {
                if (StringIndex(i) is not { } name) continue;
                var row = new JsonObject();
                SetText(row, "name", name);
                SetText(row, "role", Number(users.Cell(i, UserAccess)) switch { 1 => "nur lesen", 2 => "lesen und schreiben", _ => null });
                Add(admins, row);
            }
            data.Admins = admins;
        }

        foreach (var list in data.Truncated())
            notes.Add($"{list}: mehr als {MaxRows} Einträge, nur die ersten übernommen (Hinweise gelten nur für diese)");
        var json = data.ToJson(PlatformId, Vendor, Family, 161);
        foreach (var note in notes) warnings.Add(note);
        if (notes.Count > 0) json["warnings"] = new JsonArray([.. notes.Select(n => (JsonNode)JsonValue.Create(n))]);
        return json;
    }

    private static void ReadAps(Table aps, Table radios, WlanData data)
    {
        // Funkmodule je AP (Index der Funktabelle: AP-Index + Slot).
        var radioTexts = new Dictionary<string, List<(long Order, string Text)>>(StringComparer.Ordinal);
        foreach (var i in radios.Rows.Keys)
        {
            var dot = i.LastIndexOf('.');
            if (dot < 0 || !long.TryParse(i[(dot + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var slot)) continue;
            var (band, order) = Number(radios.Cell(i, RadioType)) switch
            {
                1 => ("2,4 GHz", 0),
                2 => ("5 GHz", 1),
                6 => ("6 GHz", 2),
                7 => ("5/6 GHz (XOR)", 1),
                _ => ((string?)null, 3),
            };
            if (band is null) continue;
            var width = Number(radios.Cell(i, RadioWidth)) switch { 3 => 20L, 4 => 40L, 5 => 80L, 6 => 160L, _ => (long?)null };
            var text = CiscoReader.RadioText(band, Number(radios.Cell(i, RadioChannel)), width, Number(radios.Cell(i, RadioAdmin)) == 2,
                Number(radios.Cell(i, RadioOper)) == 1);
            var ap = i[..dot];
            if (!radioTexts.TryGetValue(ap, out var parts)) radioTexts[ap] = parts = [];
            parts.Add((order * 100 + slot, text));
        }

        var groups = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var i in aps.Rows.Keys)
        {
            var row = new JsonObject();
            var group = SnmpReader.Text(aps.Cell(i, ApGroup));
            SetText(row, "site", group);
            SetText(row, "name", SnmpReader.Text(aps.Cell(i, ApName)));
            SetText(row, "type", "Access Point" + (Mode(Number(aps.Cell(i, ApMode))) is { } mode ? $" ({mode})" : ""));
            SetText(row, "model", SnmpReader.Text(aps.Cell(i, ApModel)));
            SetText(row, "serial", SnmpReader.Text(aps.Cell(i, ApSerial)));
            SetText(row, "ip", Ip(aps.Cell(i, ApIp)));
            SetText(row, "mac", SnmpReader.Mac(aps.Cell(i, ApEthernetMac)?.Raw)?.ToLowerInvariant() ?? MacIndex(i)); // wie die anderen Leser
            SetText(row, "firmware", SnmpReader.Text(aps.Cell(i, ApSoftware)));
            var status = Number(aps.Cell(i, ApStatus));
            var disabled = Number(aps.Cell(i, ApAdmin)) == 2;
            SetText(row, "state", (status switch { 1 => "verbunden", 2 => "trennt sich", 3 => "lädt Software", _ => null }) is { } s
                ? s + (disabled ? ", abgeschaltet" : "") : disabled ? "abgeschaltet" : null);
            SetBool(row, "connected", status is 1 or 3 ? true : status == 2 ? false : null);
            if (radioTexts.TryGetValue(i, out var parts)) SetText(row, "radios", string.Join("; ", parts.OrderBy(p => p.Order).Select(p => p.Text)));
            Add(data.Devices, row);
            if (group is not null) groups.Add(group);
        }
        foreach (var name in groups)
        {
            var site = new JsonObject();
            SetText(site, "name", name);
            SetText(site, "reference", "AP-Gruppe");
            Add(data.Sites, site);
        }
    }

    /// <summary>bsnAPMonitorOnlyMode; remote(2) ist H-REAP bzw. FlexConnect, local(0) der Normalfall.</summary>
    private static string? Mode(long? mode) => mode switch
    {
        1 => "Monitor",
        2 => "FlexConnect",
        3 => "Rogue Detector",
        4 => "Sniffer",
        5 => "Mesh",
        6 => "SE-Connect",
        _ => null,
    };

    /// <summary>
    /// WLANs; gibt zurück, ob die Sicherheitstabelle (WPA-Versionen) bei mindestens einem WPA-WLAN fehlte, und wie viele
    /// WLANs ohne lesbare Sicherheit blieben (fehlende Werte gelten nie als „aus“, sonst stünde ein gesichertes WLAN als offen da).
    /// </summary>
    private static (bool MissingSecurityTable, int Unknown) ReadWlans(Table wlans, IReadOnlyDictionary<string, long?> vlans, WlanData data)
    {
        var missing = false;
        var unknown = 0;
        foreach (var i in wlans.Rows.Keys)
        {
            long? N(string column) => Number(wlans.Cell(i, column));
            var ssid = SnmpReader.Text(wlans.Cell(i, EssSsid));
            // Maßgeblich ist der Schalter der Sicherheitstabelle; die bsn-Schalter (in der MIB veraltet) nur als Rückfall.
            bool? wpa = wlans.Cell(i, SecWpaSupport) is { } support ? Truth(support)
                : (N(EssWpa), N(EssRsn)) is (null, null) ? null : N(EssWpa) == 1 || N(EssRsn) == 1;
            JsonObject Text(string? security, string? securityClass)
            {
                var r = new JsonObject();
                SetText(r, "name", ssid);
                SetBool(r, "enabled", N(EssAdmin) is { } a ? a == 1 : null);
                SetBool(r, "hidden", N(EssBroadcast) is { } b ? b == 0 : null);
                SetText(r, "security", security);
                SetText(r, "securityClass", securityClass);
                return r;
            }
            JsonObject row;
            if (wpa is null || N(EssStaticWep) is null || N(Ess8021x) is null || N(EssWeb) is null)
            {
                unknown++;
                row = Text("nicht lesbar", null);
            }
            else if (wpa == true && wlans.Cell(i, SecWpa2) is null && wlans.Cell(i, SecWpa1) is null)
            {
                // Ohne Sicherheitstabelle sind die bsn-Spalten nicht eindeutig (WPA bzw. WPA2): nur als Text.
                missing = true;
                var psk = N(EssWpaPsk) == 1 || N(EssRsnPsk) == 1;
                row = Text("WPA/WPA2 " + (psk ? "PSK" : "802.1X") + (N(EssWeb) == 1 ? ", Web-Anmeldung" : "") + " (Version nicht lesbar)",
                    psk ? "personal" : "enterprise");
            }
            else if (wpa == false && N(Ess8021x) == 1 && N(Ess8021xEncryption) is not (0 or 2 or 3))
            {
                // 802.1X ohne WEP-Schlüssel (none bzw. unbekannt): weder offen noch eine bekannte Klasse, keine Bewertung.
                row = Text("802.1X ohne Verschlüsselung", null);
            }
            else
            {
                var dynamicWep = N(Ess8021x) == 1 && N(Ess8021xEncryption) is 0 or 2 or 3;
                // Schlüsselverwaltung und WPA-Versionen gelten nur mit eingeschaltetem WPA.
                var akm = wpa == true ? wlans.Cell(i, SecAkm)?.Raw : null;
                var entry = new JsonObject
                {
                    ["profile-name"] = SnmpReader.Text(wlans.Cell(i, WlanProfile)),
                    ["apf-vap-id-data"] = new JsonObject
                    {
                        ["ssid"] = ssid,
                        ["wlan-status"] = N(EssAdmin) is { } a ? a == 1 : null,
                        ["broadcast-ssid"] = N(EssBroadcast) is { } b ? b == 1 : null,
                    },
                    // Alle Schalter ausdrücklich: Die Standardwerte des YANG-Modells gelten hier nicht.
                    ["wep-enabled"] = N(EssStaticWep) == 1 || dynamicWep,
                    ["wpa1-enabled"] = wpa == true && Truth(wlans.Cell(i, SecWpa1)),
                    ["wpa2-enabled"] = wpa == true && Truth(wlans.Cell(i, SecWpa2)),
                    ["wpa3-enabled"] = wpa == true && Truth(wlans.Cell(i, SecWpa3)),
                    ["auth-key-mgmt-dot1x"] = Bit(akm, 0) || Bit(akm, 1) || Bit(akm, 3) || Bit(akm, 5) || Bit(akm, 7),
                    ["auth-key-mgmt-psk"] = Bit(akm, 2) || Bit(akm, 4) || Bit(akm, 6),
                    ["auth-key-mgmt-sae"] = Bit(akm, 8) || Bit(akm, 10) || Bit(akm, 11) || Bit(akm, 12),
                    ["akm-owe"] = Bit(akm, 9),
                    ["webauth-enabled"] = N(EssWeb) == 1,
                };
                row = CiscoReader.Wlan(JsonSerializer.SerializeToElement(entry));
            }
            if (SnmpReader.Text(wlans.Cell(i, EssInterface)) is { } name)
            {
                SetText(row, "network", name);
                if (vlans.GetValueOrDefault(name) is { } vlan) SetNumber(row, "vlan", vlan);
            }
            Add(data.Ssids, row);
        }
        return (missing, unknown);
    }

    // ---------- Werte ----------

    private static long? Number(SnmpValue? v) =>
        v is not null && long.TryParse(v.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) ? n : null;

    /// <summary>TruthValue: true(1), false(2).</summary>
    private static bool Truth(SnmpValue? v) => Number(v) == 1;

    /// <summary>BITS: Bit 0 ist das höchste Bit des ersten Bytes.</summary>
    internal static bool Bit(byte[]? raw, int bit) => raw is not null && bit / 8 < raw.Length && (raw[bit / 8] & (0x80 >> (bit % 8))) != 0;

    /// <summary>Spalten vom Typ IpAddress (Wert als Text); 0.0.0.0 heißt „nicht gesetzt“.</summary>
    private static string? Ip(SnmpValue? v) => v is { Type: "IPAddress" } && v.Value != "0.0.0.0" ? v.Value : null;

    /// <summary>MAC aus einem Index mit 6 Zahlen (bsnAPDot3MacAddress, laut MIB die Basis-MAC der Funkmodule, nicht die Ethernet-MAC).</summary>
    internal static string? MacIndex(string index)
    {
        var parts = index.Split('.');
        if (parts.Length != 6) return null;
        var bytes = new byte[6];
        for (var k = 0; k < 6; k++)
            if (!byte.TryParse(parts[k], NumberStyles.None, CultureInfo.InvariantCulture, out bytes[k])) return null;
        return string.Join(':', bytes.Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
    }

    /// <summary>Text-Index ohne IMPLIED: Länge, dann die Zeichen (agentInterfaceName, bsnLocalManagementUserName).</summary>
    internal static string? StringIndex(string index)
    {
        var parts = index.Split('.');
        if (parts.Length < 2 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var length) || length != parts.Length - 1)
            return null;
        var chars = new char[length];
        for (var k = 0; k < length; k++)
            if (!byte.TryParse(parts[k + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var b) || b < 0x20 || b > 0x7e) return null;
            else chars[k] = (char)b;
        return new string(chars);
    }

    /// <summary>Indizes numerisch je Teil sortieren (so wie das Gerät sie liefert), nicht als Text.</summary>
    private sealed class IndexComparer : IComparer<string>
    {
        public static readonly IndexComparer Instance = new();

        public int Compare(string? x, string? y)
        {
            var a = (x ?? "").Split('.');
            var b = (y ?? "").Split('.');
            for (var k = 0; k < Math.Min(a.Length, b.Length); k++)
            {
                var c = long.TryParse(a[k], out var m) && long.TryParse(b[k], out var n) ? m.CompareTo(n) : string.CompareOrdinal(a[k], b[k]);
                if (c != 0) return c;
            }
            return a.Length.CompareTo(b.Length);
        }
    }
}
