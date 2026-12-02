using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Collectors.Wlan;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Collectors.Engine;

/// <summary>
/// Was ein Gerät braucht, damit ITDoku es auslesen kann (Hinweis „braucht: …“ im Assistenten). Eine Stelle für diese Texte;
/// die Rollen stimmen mit dem Datenblatt überein. Gefragt wird mit dem Ziel nach Anwendung der Geräteliste (Plattform je Gerät).
/// </summary>
public static class AccessNeeds
{
    public static string For(Target target)
    {
        if (target.Fingerprint(FirewallPlatforms.ListedFingerprint) is not null)
            return $"API-Schlüssel mit Leserechten (FortiGate, Palo Alto) bzw. API-Konto (Sophos), Zweck „{Purpose(CredentialPurpose.Firewall)}“";
        if (target.Fingerprint(WlanPlatforms.ListedFingerprint) is not null)
            return $"Lesekonto oder API-Schlüssel des Controllers, Zweck „{Purpose(CredentialPurpose.Wlan)}“";
        if (target.Fingerprint(ProxmoxFingerprints.Server) is not null)
            return "Proxmox-API-Token mit Rolle PVEAuditor (Art „API-Token (Proxmox)“)";
        if (target.Fingerprint(VsphereFingerprints.ApiType) is not null)
            return $"vSphere-Konto mit Rolle „Nur lesen“ (z. B. itdoku@vsphere.local), Zweck „{Purpose(CredentialPurpose.Virtualization)}“";
        return target.Kind switch
        {
            TargetKind.Windows => "Konto mit Leserechten per WMI (Domänenkonto oder lokaler Administrator); ohne Profil das angemeldete Konto",
            TargetKind.Linux => $"SSH-Konto (Kennwort oder Schlüssel), Zweck „{Purpose(CredentialPurpose.Linux)}“",
            TargetKind.Bmc => $"lokales Konto des Management-Boards mit Leserolle, Zweck „{Purpose(CredentialPurpose.Bmc)}“",
            TargetKind.Hypervisor => $"vSphere-Konto „Nur lesen“ bzw. Proxmox-Token mit PVEAuditor, Zweck „{Purpose(CredentialPurpose.Virtualization)}“",
            TargetKind.NetworkDevice => $"SNMPv3-Benutzer mit Leserechten oder SSH-Konto, Zweck „{Purpose(CredentialPurpose.Network)}“",
            TargetKind.Storage => $"Konto mit Leserolle (meist „monitor“), Zweck „{Purpose(CredentialPurpose.Storage)}“",
            TargetKind.Ups => "SNMPv3-Benutzer oder Community mit Leserechten",
            _ => "SNMP-Profil (SNMPv3 oder Community) oder in der Liste die Plattform wählen",
        };
    }

    /// <summary>Zweck mit demselben Text wie in der Auswahl (eine Stelle für die Texte).</summary>
    private static string Purpose(CredentialPurpose purpose) => CredentialPurposes.Label(purpose);
}
