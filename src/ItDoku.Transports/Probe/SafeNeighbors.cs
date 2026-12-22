using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using ItDoku.Core.Net;
using ItDoku.Core.Scope;

namespace ItDoku.Transports.Probe;

/// <summary>
/// MAC address of a device in the same network from the Windows neighbor table (ARP or IPv6 neighbors). Only reads the table
/// that ping and port check have filled anyway; no packet of its own goes out (no SendARP).
/// Devices behind a router are not in the table and get no MAC (never the router's).
/// </summary>
public static class SafeNeighbors
{
    /// <summary>An entry of the neighbor table; state as NL_NEIGHBOR_STATE.</summary>
    internal readonly record struct Neighbor(IPAddress Address, string? Mac, int State);

    // NL_NEIGHBOR_STATE: 0 Unreachable, 1 Incomplete, 2 Probe, 3 Delay, 4 Stale, 5 Reachable, 6 Permanent.
    private const int StateProbe = 2;

    /// <summary>
    /// MAC and source ("ARP" or "this computer"), otherwise null; also on an error while reading the table (display only).
    /// </summary>
    /// <param name="own">Addresses of this computer (<see cref="OwnAddresses"/>, determined once per discovery).</param>
    public static (string Mac, string Source)? MacFor(TransportSettings settings, IPAddress ip, IReadOnlyDictionary<IPAddress, string> own)
    {
        var decision = settings.Scope.Check(ip);
        if (!decision.Allowed) throw new ScopeViolationException(decision.Reason);
        // This computer never appears in its own neighbor table.
        if (own.TryGetValue(ip, out var mine)) return (mine, Tr("this computer"));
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
    /// Entry for the address if it is valid: state at least "Probe" (not incomplete or unreachable), MAC of a single network
    /// card (not 00-…, no group or broadcast address).
    /// </summary>
    internal static string? Pick(IEnumerable<Neighbor> table, IPAddress ip) =>
        table.Where(n => n.Address.Equals(ip) && n.State >= StateProbe && MacVendors.IsUnicast(n.Mac))
            .Select(n => n.Mac)
            .FirstOrDefault();

    /// <summary>Own addresses with the MAC of their network card (without loopback and cards without a MAC); empty on an
    /// error.</summary>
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
            // Without the list of own cards only the own MAC is missing.
        }
        return own;
    }

    // MIB_IPNET_TABLE2: ULONG NumEntries, then (aligned to 8 bytes) MIB_IPNET_ROW2 of 88 bytes each:
    // SOCKADDR_INET Address (0, 28 bytes), InterfaceIndex (28), InterfaceLuid (32), PhysicalAddress[32] (40),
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

    // Load only from System32, never from the (portable) program folder.
    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int GetIpNetTable2(ushort family, out IntPtr table);

    [DllImport("iphlpapi.dll"), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void FreeMibTable(IntPtr memory);
}
