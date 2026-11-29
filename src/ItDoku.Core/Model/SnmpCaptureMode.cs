namespace ItDoku.Core.Model;

/// <summary>
/// SNMP-Mitschnitt eines Laufs: Die gelesenen Werte jedes Netzwerkgeräts werden maskiert als snmprec-Datei abgelegt
/// (Ordner „mitschnitt“ im Laufordner), um daraus Geräteprofile und Testdaten zu bauen, ohne erneut zum Kunden zu müssen.
/// </summary>
public enum SnmpCaptureMode
{
    /// <summary>Kein Mitschnitt (Standard).</summary>
    Off,

    /// <summary>Nur was ITDoku ohnehin liest.</summary>
    Read,

    /// <summary>
    /// Zusätzlich der ganze Baum des Herstellers (aus sysObjectID), ohne die gesperrten Bereiche. Liest Objekte, die ITDoku
    /// sonst nicht liest; für Geräte neuer Hersteller.
    /// </summary>
    VendorTree,
}
