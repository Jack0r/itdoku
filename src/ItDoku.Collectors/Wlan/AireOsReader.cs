using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Collectors.Snmp;
using ItDoku.Transports.Snmp;
using static ItDoku.Collectors.Wlan.WlanData;

namespace ItDoku.Collectors.Wlan;

/// <summary>
/// Cisco AireOS controllers (2504 to 8540, vWLC, WiSM2, Mobility Express) via SNMP into the common WLAN model, from
/// AIRESPACE-WIRELESS-MIB, AIRESPACE-SWITCHING-MIB and the CISCO-LWAPP-MIBs. Reading is column by column from the allow list in
/// <see cref="SafeSnmp"/> (<see cref="SafeSnmp.WlanRoots"/>): never the columns with PSK, WEP, MPSK or RADIUS keys and
/// passwords, never clients, rogues or sessions. Per table only one column is walked whose neighbors contain no secrets
/// (GETBULK always also returns objects beyond the end); the other cells come via GET for exactly the rows found. Security is
/// evaluated by the same rule as with RESTCONF (<see cref="CiscoReader.Wlan"/>).
/// OIDs per the MIB files (CISCO-PRODUCTS-MIB 10/2024); not verified on a real controller.
/// </summary>
internal static class AireOsReader
{
    public const string PlatformId = "cisco-aireos";
    public const string Vendor = "Cisco";
    public const string Family = "AireOS (SNMP)";

    /// <summary>
    /// sysObjectIDs of the AireOS controllers per CISCO-PRODUCTS-MIB. Not the Catalyst 9800 (RESTCONF or SSH CLI; its AIRESPACE
    /// tables are not documented) and not the 5760 (IOS-XE Converged Access).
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
        // Mobility Express (AireOS on an AP); which identifier a 1800/2800/3800 reports is not documented.
        "1.3.6.1.4.1.9.1.2958", "1.3.6.1.4.1.9.1.2665", "1.3.6.1.4.1.9.1.2670", "1.3.6.1.4.1.9.1.2840", "1.3.6.1.4.1.9.1.2841",
        "1.3.6.1.4.1.9.1.2850", "1.3.6.1.4.1.9.1.2852", "1.3.6.1.4.1.9.1.2878", "1.3.6.1.4.1.9.1.2880", "1.3.6.1.4.1.9.1.2898",
        "1.3.6.1.4.1.9.1.2966", "1.3.6.1.4.1.9.1.3050", "1.3.6.1.4.1.9.1.3051",
    };

    public static bool IsController(string? objectId) => objectId is not null && ObjectIds.Contains(objectId.TrimStart('.'));

    // ---------- OIDs (columns; prefixes are listed individually in SafeSnmp.WlanRoots) ----------

    internal const string Inventory = "1.3.6.1.4.1.14179.1.1.1";
    internal const string MachineModel = Inventory + ".3.0";
    internal const string SerialNumber = Inventory + ".4.0";
    internal const string ProductVersion = Inventory + ".14.0";

    internal const string Ap = "1.3.6.1.4.1.14179.2.2.1.1"; // bsnAPEntry, index: base MAC (6 octets)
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

    internal const string Radio = "1.3.6.1.4.1.14179.2.2.2.1"; // bsnAPIfEntry, index: AP MAC + slot
    internal const string RadioType = Radio + ".2";
    internal const string RadioChannel = Radio + ".4";
    internal const string RadioOper = Radio + ".12";
    internal const string RadioAdmin = Radio + ".34";
    internal const string RadioWidth = "1.3.6.1.4.1.9.9.513.1.2.1.1.23"; // cLAp11ChannelBandwidth, index per the MIB likewise AP MAC + slot (assumed the same)

    internal const string Ess = "1.3.6.1.4.1.14179.2.1.1.1"; // bsnDot11EssEntry, index: WLAN ID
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
    internal const string WlanProfile = "1.3.6.1.4.1.9.9.512.1.1.1.1.3"; // cLWlanProfileName, same index

    internal const string Sec = "1.3.6.1.4.1.9.9.521.1.1.1.1"; // cLWSecDot11EssCckmEntry, same index
    internal const string SecWpaSupport = Sec + ".1"; // WPA/WPA2 as layer 2 security; replaces the deprecated bsn flags
    internal const string SecWpa1 = Sec + ".2";
    internal const string SecWpa2 = Sec + ".4";
    internal const string SecAkm = Sec + ".6";
    internal const string SecWpa3 = Sec + ".17";

    internal const string Interface = "1.3.6.1.4.1.14179.1.2.13.1"; // agentInterfaceConfigEntry, index: name (length + bytes)
    internal const string InterfaceVlan = Interface + ".2";

    internal const string RadiusAuth = "1.3.6.1.4.1.14179.2.5.1.1"; // bsnRadiusAuthServerEntry
    internal const string RadiusAuthAddress = RadiusAuth + ".2";
    internal const string RadiusAuthPort = RadiusAuth + ".3";
    internal const string RadiusAuthStatus = RadiusAuth + ".5";
    internal const string RadiusAcct = "1.3.6.1.4.1.14179.2.5.2.1"; // bsnRadiusAccServerEntry
    internal const string RadiusAcctAddress = RadiusAcct + ".2";
    internal const string RadiusAcctPort = RadiusAcct + ".3";
    internal const string RadiusAcctStatus = RadiusAcct + ".5";

    internal const string User = "1.3.6.1.4.1.14179.2.5.11.1"; // bsnLocalManagementUserEntry, index: name (length + bytes)
    internal const string UserAccess = User + ".3";

    /// <summary>All columns and scalars this reader queries; a test compares them with the allow list.</summary>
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
    /// At most as many rows per table as the model takes over (<see cref="WlanData.MaxRows"/>; the largest controllers carry
    /// 6000 APs); the radio table has up to three rows per AP.
    /// </summary>
    internal const int MaxTableRows = MaxRows;
    internal const int MaxRadioRows = 3 * MaxRows;

    // ---------- Reading ----------

    /// <summary>
    /// Reads the WLAN model; notes go to <paramref name="warnings"/> and are also stored in the model ("warnings").
    /// null if the device serves none of the AIRESPACE tables (e.g. an Embedded Wireless Controller on an AP with a Mobility
    /// Express identifier): an empty controller in the WLAN chapter would look as if it had been read.
    /// </summary>
    public static async Task<JsonObject?> ReadAsync(SafeSnmp snmp, JsonObject system, ICollection<string> warnings, CancellationToken ct)
    {
        var notes = new List<string>();
        var scalars = await GetCellsAsync(snmp, [MachineModel, SerialNumber, ProductVersion], notes, ct).ConfigureAwait(false);
        // AP and radio table in rounds of 20 rows: the overrun stays within their neighboring columns; without APs more
        // follow, then likewise empty AP tables and the scalars of bsnGlobalDot11Config (14179.2.3.1), no keys.
        var aps = await TableAsync(snmp, "Access Points", ApName, [ApMode, ApStatus, ApSoftware, ApModel, ApSerial, ApIp, ApGroup, ApEthernetMac, ApAdmin],
            singleSteps: false, MaxTableRows, notes, ct).ConfigureAwait(false);
        var radios = await TableAsync(snmp, Tr("Radios"), RadioType, [RadioChannel, RadioOper, RadioAdmin, RadioWidth], singleSteps: false, MaxRadioRows,
            notes, ct).ConfigureAwait(false);
        // Single steps: behind the SSID column there are key columns in the same row, behind the accounts further AAA tables
        // (GETBULK would otherwise fetch up to 20 objects beyond them); for the interfaces only out of caution.
        // With an empty table one object behind it remains (discarded): after the WLANs a client or rogue row, after the
        // accounts a flag (bsnRadiusAuthKeyWrapEnable), after the interfaces the NTP settings.
        var wlans = await TableAsync(snmp, "WLANs", EssSsid, [EssAdmin, EssStaticWep, Ess8021x, Ess8021xEncryption, EssWpa, EssWeb, EssInterface,
            EssWpaPsk, EssBroadcast, EssRsn, EssRsnPsk, WlanProfile, SecWpaSupport, SecWpa1, SecWpa2, SecAkm, SecWpa3], singleSteps: true, MaxTableRows,
            notes, ct).ConfigureAwait(false);
        if (scalars.Count == 0 && aps.Rows.Count == 0 && wlans.Rows.Count == 0)
        {
            warnings.Add(Tr("Identifier of a Cisco AireOS controller, but no AIRESPACE data (e.g. Embedded Wireless Controller): not "
                            + "in the WLAN controller chapter."));
            return null;
        }
        var interfaces = await TableAsync(snmp, Tr("Interfaces"), InterfaceVlan, [], singleSteps: true, MaxTableRows, notes, ct).ConfigureAwait(false);
        var auth = await FixedTableAsync(snmp, RadiusAuthAddress, [RadiusAuthPort, RadiusAuthStatus], notes, ct).ConfigureAwait(false);
        var acct = await FixedTableAsync(snmp, RadiusAcctAddress, [RadiusAcctPort, RadiusAcctStatus], notes, ct).ConfigureAwait(false);
        var users = await TableAsync(snmp, Tr("Management accounts"), UserAccess, [], singleSteps: true, MaxTableRows, notes, ct).ConfigureAwait(false);
        return Build(system, scalars, aps, radios, wlans, interfaces, auth, acct, users, notes, warnings);
    }

    /// <summary>Rows of a table: index → column → value. Only <paramref name="key"/> is walked, the rest comes via
    /// GET.</summary>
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
            // Table unknown (older version) or answered by the device with an error: only this one is missing.
            notes.Add(Tr($"{name}: answered with an error by the controller, the details are missing."));
            return table;
        }
        if (walk.Truncated) notes.Add(Tr($"{name}: more than {maxRows} rows, only the first ones read."));
        foreach (var v in walk.Values.Where(v => !v.IsMissing && SafeSnmp.IsUnder(v.Oid, key) && v.Oid != key))
            table.Rows[v.Oid[(key.Length + 1)..]] = new(StringComparer.Ordinal) { [key] = v };
        // Separate GET blocks per MIB: an agent without CISCO-LWAPP-MIB (older version, error status instead of noSuchObject)
        // thus only costs their columns, not the whole row.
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

    /// <summary>Highest row of the RADIUS tables (bsnRadiusAuthServerIndex or bsnRadiusAccServerIndex: 1..17).</summary>
    internal const int RadiusRows = 17;

    /// <summary>
    /// RADIUS tables without a walk, via GET on all possible rows: after an empty table only the (likewise empty) statistics
    /// tables follow and then bsnUsersTable with passwords; even a single step would fetch an object from there.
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

    /// <summary>GET in blocks; a block the device answers with an error (v1 agent, unknown object) is the only thing
    /// missing.</summary>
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
        if (failed > 0) notes.Add(Tr($"{failed} query/queries answered with an error by the controller; the affected values are "
                                     + $"missing."));
        return result;
    }

    // ---------- Model ----------

    internal static JsonObject Build(JsonObject system, IReadOnlyDictionary<string, SnmpValue> scalars, Table aps, Table radios, Table wlans,
        Table interfaces, Table auth, Table acct, Table users, List<string> notes, ICollection<string> warnings)
    {
        var data = new WlanData();
        var model = SnmpReader.Text(scalars.GetValueOrDefault(MachineModel));
        var version = SnmpReader.Text(scalars.GetValueOrDefault(ProductVersion));
        var hostname = WlanJson.Text(system, "name");
        SetText(data.System, "controller", model is null ? Tr("Cisco AireOS controller") : $"{Tr("Cisco AireOS controller")} ({model})");
        SetText(data.System, "api", Tr("SNMP (AIRESPACE and CISCO-LWAPP MIBs)"));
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
        // Names outside printable ASCII (index not unambiguously readable as text) are not missing silently.
        var unreadable = interfaces.Rows.Count - vlans.Count + users.Rows.Keys.Count(i => StringIndex(i) is null);
        if (unreadable > 0) notes.Add(Tr($"{unreadable} interface or account names not readable as text, they are missing."));
        foreach (var (name, vlan) in vlans.OrderBy(x => x.Key, StringComparer.OrdinalIgnoreCase))
        {
            var row = new JsonObject();
            SetText(row, "name", name);
            if (vlan is { } v) SetNumber(row, "vlan", v); // 0: untagged
            SetText(row, "purpose", Tr("Interface"));
            Add(data.Networks, row);
        }
        var (noSecurityTable, unknown) = ReadWlans(wlans, vlans, data);
        if (noSecurityTable)
            notes.Add(Tr("WPA versions and key management not readable (CISCO-LWAPP-WLAN-SECURITY-MIB missing): security of the WPA "
                         + "WLANs as text only, without assessing the WPA version."));
        if (unknown > 0)
            notes.Add(Tr($"Security of {unknown} WLAN(s) not readable (values missing): not assessed."));

        var radius = new CiscoReader.RadiusGroups();
        foreach (var (table, address, port, status, isAuth) in new[] { (auth, RadiusAuthAddress, RadiusAuthPort, RadiusAuthStatus, true), (acct, RadiusAcctAddress, RadiusAcctPort, RadiusAcctStatus, false) })
            foreach (var i in table.Rows.Keys)
                // Status 0: switched off; without a port no meaningful row.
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
                SetText(row, "role", Number(users.Cell(i, UserAccess)) switch { 1 => Tr("read access only"), 2 => Tr("read and write"), _ => null });
                Add(admins, row);
            }
            data.Admins = admins;
        }

        foreach (var list in data.Truncated())
            notes.Add(Tr($"{list}: more than {MaxRows} entries, only the first ones included (notes apply only to these)"));
        var json = data.ToJson(PlatformId, Vendor, Family, 161);
        foreach (var note in notes) warnings.Add(note);
        if (notes.Count > 0) json["warnings"] = new JsonArray([.. notes.Select(n => (JsonNode)JsonValue.Create(n))]);
        return json;
    }

    private static void ReadAps(Table aps, Table radios, WlanData data)
    {
        // Radios per AP (index of the radio table: AP index + slot).
        var radioTexts = new Dictionary<string, List<(long Order, string Text)>>(StringComparer.Ordinal);
        foreach (var i in radios.Rows.Keys)
        {
            var dot = i.LastIndexOf('.');
            if (dot < 0 || !long.TryParse(i[(dot + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var slot)) continue;
            var (band, order) = Number(radios.Cell(i, RadioType)) switch
            {
                1 => (Tr("2.4 GHz"), 0),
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
            SetText(row, "mac", SnmpReader.Mac(aps.Cell(i, ApEthernetMac)?.Raw)?.ToLowerInvariant() ?? MacIndex(i)); // like the other readers
            SetText(row, "firmware", SnmpReader.Text(aps.Cell(i, ApSoftware)));
            var status = Number(aps.Cell(i, ApStatus));
            var disabled = Number(aps.Cell(i, ApAdmin)) == 2;
            SetText(row, "state", (status switch { 1 => Tr("connected"), 2 => Tr("disconnecting"), 3 => Tr("downloading software"), _ => null }) is { } s
                ? s + (disabled ? Tr(", turned off") : "") : disabled ? Tr("turned off") : null);
            SetBool(row, "connected", status is 1 or 3 ? true : status == 2 ? false : null);
            if (radioTexts.TryGetValue(i, out var parts)) SetText(row, "radios", string.Join("; ", parts.OrderBy(p => p.Order).Select(p => p.Text)));
            Add(data.Devices, row);
            if (group is not null) groups.Add(group);
        }
        foreach (var name in groups)
        {
            var site = new JsonObject();
            SetText(site, "name", name);
            SetText(site, "reference", Tr("AP group"));
            Add(data.Sites, site);
        }
    }

    /// <summary>bsnAPMonitorOnlyMode; remote(2) is H-REAP or FlexConnect, local(0) the normal case.</summary>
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
    /// WLANs; returns whether the security table (WPA versions) was missing for at least one WPA WLAN, and how many WLANs
    /// remained without readable security (missing values never count as "off", otherwise a secured WLAN would appear as open).
    /// </summary>
    private static (bool MissingSecurityTable, int Unknown) ReadWlans(Table wlans, IReadOnlyDictionary<string, long?> vlans, WlanData data)
    {
        var missing = false;
        var unknown = 0;
        foreach (var i in wlans.Rows.Keys)
        {
            long? N(string column) => Number(wlans.Cell(i, column));
            var ssid = SnmpReader.Text(wlans.Cell(i, EssSsid));
            // The flag of the security table is authoritative; the bsn flags (deprecated in the MIB) only as a fallback.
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
                row = Text(Tr("not readable"), null);
            }
            else if (wpa == true && wlans.Cell(i, SecWpa2) is null && wlans.Cell(i, SecWpa1) is null)
            {
                // Without the security table the bsn columns are ambiguous (WPA or WPA2): text only.
                missing = true;
                var psk = N(EssWpaPsk) == 1 || N(EssRsnPsk) == 1;
                row = Text(Tr($"WPA/WPA2 {(psk ? "PSK" : "802.1X")}{(N(EssWeb) == 1 ? Tr(", web logon") : "")} (version not readable)"),
                    psk ? "personal" : "enterprise");
            }
            else if (wpa == false && N(Ess8021x) == 1 && N(Ess8021xEncryption) is not (0 or 2 or 3))
            {
                // 802.1X without WEP key (none or unknown): neither open nor a known class, no assessment.
                row = Text(Tr("802.1X without encryption"), null);
            }
            else
            {
                var dynamicWep = N(Ess8021x) == 1 && N(Ess8021xEncryption) is 0 or 2 or 3;
                // Key management and WPA versions only apply with WPA enabled.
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
                    // All flags explicitly: the defaults of the YANG model do not apply here.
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

    // ---------- Values ----------

    private static long? Number(SnmpValue? v) =>
        v is not null && long.TryParse(v.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) ? n : null;

    /// <summary>TruthValue: true(1), false(2).</summary>
    private static bool Truth(SnmpValue? v) => Number(v) == 1;

    /// <summary>BITS: bit 0 is the most significant bit of the first byte.</summary>
    internal static bool Bit(byte[]? raw, int bit) => raw is not null && bit / 8 < raw.Length && (raw[bit / 8] & (0x80 >> (bit % 8))) != 0;

    /// <summary>Columns of type IpAddress (value as text); 0.0.0.0 means "not set".</summary>
    private static string? Ip(SnmpValue? v) => v is { Type: "IPAddress" } && v.Value != "0.0.0.0" ? v.Value : null;

    /// <summary>MAC from an index with 6 numbers (bsnAPDot3MacAddress, per the MIB the base MAC of the radios, not the Ethernet
    /// MAC).</summary>
    internal static string? MacIndex(string index)
    {
        var parts = index.Split('.');
        if (parts.Length != 6) return null;
        var bytes = new byte[6];
        for (var k = 0; k < 6; k++)
            if (!byte.TryParse(parts[k], NumberStyles.None, CultureInfo.InvariantCulture, out bytes[k])) return null;
        return string.Join(':', bytes.Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
    }

    /// <summary>Text index without IMPLIED: length, then the characters (agentInterfaceName,
    /// bsnLocalManagementUserName).</summary>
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

    /// <summary>Sort indexes numerically per part (the way the device returns them), not as text.</summary>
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
