namespace ItDoku.Core.Model;

/// <summary>
/// SNMP capture of a run: the values read from each network device are stored masked as an snmprec file (folder "capture" in
/// the run folder), to build device profiles and test data from them without having to go back to the customer.
/// </summary>
public enum SnmpCaptureMode
{
    /// <summary>No capture (default).</summary>
    Off,

    /// <summary>Only what ITDoku reads anyway.</summary>
    Read,

    /// <summary>
    /// In addition the vendor's whole tree (from sysObjectID), without the blocked areas. Reads objects that ITDoku does not
    /// otherwise read; for devices of new vendors.
    /// </summary>
    VendorTree,
}
