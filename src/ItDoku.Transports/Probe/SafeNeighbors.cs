using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using ItDoku.Core.Net;
using ItDoku.Core.Scope;

namespace ItDoku.Transports.Probe;

/// <summary>
/// MAC-Adresse eines Geräts im selben Netz aus der Nachbartabelle von Windows (ARP bzw. IPv6-Nachbarn). Liest nur die
/// Tabelle, die Ping und Port-Prüfung ohnehin gefüllt haben; es geht kein eigenes Paket hinaus (kein SendARP).
/// Geräte hinter einem Router stehen nicht in der Tabelle und bekommen keine MAC (nie die des Routers).
/// </summary>
public static class SafeNeighbors
{
    /// <summary>Ein Eintrag der Nachbartabelle; Zustand wie NL_NEIGHBOR_STATE.</summary>
    internal readonly record struct Neighbor(IPAddress Address, string? Mac, int State);

    // NL_NEIGHBOR_STATE: 0 Unreachable, 1 Incomplete, 2 Probe, 3 Delay, 4 Stale, 5 Reachable, 6 Permanent.
    private const int StateProbe = 2;

    /// <summary>
    /// MAC und Quelle („ARP“ oder „eigener Rechner“), sonst null; auch bei einem Fehler beim Lesen der Tabelle (nur Anzeige).
    /// </summary>
    /// <param name="own">Adressen des eigenen Rechners (<see cref="OwnAddresses"/>, einmal je Suche ermittelt).</param>
    public static (string Mac, string Source)? MacFor(TransportSettings settings, IPAddress ip, IReadOnlyDictionary<IPAddress, string> own)
    {
        var decision = settings.Scope.Check(ip);
        if (!decision.Allowed) throw new ScopeViolationException(decision.Reason);
        // Der eigene Rechner steht nie in seiner eigenen Nachbartabelle.
        if (own.TryGetValue(ip, out var mine)) return (mine, "eigener Rechner");
        try
        {
            return Pick(ReadTable(ip.AddressFamily), ip) is { } mac ? (mac, "ARP") : null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return null;
        }
    }

    /// <summary>
    /// Eintrag für die Adresse, wenn er gültig ist: Zustand mindestens „Probe“ (nicht unvollständig oder unerreichbar),
    /// MAC einer einzelnen Netzwerkkarte (nicht 00-…, keine Gruppen- oder Broadcast-Adresse).
    /// </summary>
    internal static string? Pick(IEnumerable<Neighbor> table, IPAddress ip) =>
        table.Where(n => n.Address.Equals(ip) && n.State >= StateProbe && MacVendors.IsUnicast(n.Mac))
            .Select(n => n.Mac)
            .FirstOrDefault();

    /// <summary>Eigene Adressen mit der MAC ihrer Netzwerkkarte (ohne Loopback und Karten ohne MAC); leer bei einem Fehler.</summary>
    public static IReadOnlyDictionary<IPAddress, string> OwnAddresses()
    {
        var own = new Dictionary<IPAddress, string>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                var mac = MacVendors.Format(nic.GetPhysicalAddress().GetAddressBytes());
                if (!MacVendors.IsUnicast(mac)) continue;
                foreach (var a in nic.GetIPProperties().UnicastAddresses) own.TryAdd(a.Address, mac!);
            }
        }
        catch (NetworkInformationException)
        {
            // Ohne Liste der eigenen Karten fehlt nur die eigene MAC.
        }
        return own;
    }

    // MIB_IPNET_TABLE2: ULONG NumEntries, dann (auf 8 Byte ausgerichtet) MIB_IPNET_ROW2 zu je 88 Byte:
    // SOCKADDR_INET Address (0, 28 Byte), InterfaceIndex (28), InterfaceLuid (32), PhysicalAddress[32] (40),
    // PhysicalAddressLength (72), State (76), Flags (80), ReachabilityTime (84).
    private const int RowSize = 88;
    private const int FirstRow = 8;

    private static List<Neighbor> ReadTable(AddressFamily family)
    {
        var list = new List<Neighbor>();
        var af = family == AddressFamily.InterNetworkV6 ? (ushort)23 : (ushort)2;
        if (GetIpNetTable2(af, out var table) != 0 || table == IntPtr.Zero) return list;
        try
        {
            var count = Marshal.ReadInt32(table);
            for (var i = 0; i < count; i++)
            {
                var row = table + FirstRow + i * RowSize;
                var rowFamily = (ushort)Marshal.ReadInt16(row);
                var bytes = new byte[rowFamily == 23 ? 16 : 4];
                if (rowFamily == 2) Marshal.Copy(row + 4, bytes, 0, 4);
                else if (rowFamily == 23) Marshal.Copy(row + 8, bytes, 0, 16);
                else continue;
                var length = Marshal.ReadInt32(row + 72);
                string? mac = null;
                if (length == 6)
                {
                    var raw = new byte[6];
                    Marshal.Copy(row + 40, raw, 0, 6);
                    mac = MacVendors.Format(raw);
                }
                list.Add(new Neighbor(new IPAddress(bytes), mac, Marshal.ReadInt32(row + 76)));
            }
        }
        finally
        {
            FreeMibTable(table);
        }
        return list;
    }

    // Nur aus System32 laden, nie aus dem (portablen) Programmordner.
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetIpNetTable2(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void FreeMibTable(IntPtr memory);
}
