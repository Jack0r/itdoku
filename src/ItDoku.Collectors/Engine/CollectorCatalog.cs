using ItDoku.Collectors.ActiveDirectory;
using ItDoku.Collectors.Linux;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Redfish;
using ItDoku.Collectors.Snmp;
using ItDoku.Collectors.Veeam;
using ItDoku.Collectors.Vsphere;
using ItDoku.Collectors.Windows;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Ssh;

namespace ItDoku.Collectors.Engine;

/// <summary>Alle verfügbaren Collectors und die Zuordnung zu Zielen und Zugangsprofilen.</summary>
public static class CollectorCatalog
{
    public static IReadOnlyList<ICollector> All { get; } = [new WindowsCollector(), new AdCollector(), new VeeamCollector(), new RedfishCollector(), new VcenterCollector(), new EsxiCollector(), new ProxmoxCollector(), new SnmpCollector(), new LinuxCollector(), new NetCliCollector(), new StorageCliCollector(), new StorageApi.StorageApiCollector(), new Firewall.FirewallCollector(), new Wlan.WlanCollector()];

    /// <summary>
    /// Ob ein Profil an diesen Collector (und dieses Ziel) darf: passende Art, passender Zweck, vom Collector angenommen
    /// und an Domänencontrollern nur als Domänenkonto. Ohne Ziel: ob es an irgendein Ziel dieses Collectors dürfte.
    /// </summary>
    public static bool Fits(ICollector collector, CredentialProfile profile, Target? target = null) =>
        collector.CredentialKinds.Contains(profile.Kind)
        && (profile.Purpose == CredentialPurpose.All || profile.Purpose == collector.Purpose)
        && collector.Accepts(profile)
        && (target is null || collector.Accepts(profile, target) && profile.AppliesTo(target.Address))
        // Ein DC hat keine lokalen Konten: „admin“ oder „.\admin“ träfe dort das gleichnamige Domänenkonto (Fehlversuch,
        // womöglich Sperre) und sperrte das Profil für die Server, für die es gedacht war. Gilt für jeden Collector am DC außer
        // WLAN-Controllern: Deren Konten verwaltet der Controller selbst (selbst betrieben oft auf dem einzigen Server, also dem DC).
        && !(target is not null && IsDomainController(target) && profile.Kind == CredentialKind.UserPassword && !CollectionRunner.IsDomainAccount(profile)
             && collector.Purpose != CredentialPurpose.Wlan);

    /// <summary>Kerberos (88) und LDAP (389) offen. Ohne Suche sind die Ports unbekannt; dann greift die Regel nicht.</summary>
    public static bool IsDomainController(Target target) => target.OpenPorts.Contains(88) && target.OpenPorts.Contains(389);

    /// <summary>
    /// Ob ein Profil überhaupt irgendwo verwendet würde (z. B. nicht bei einem Domänenkonto nur für BMCs).
    /// Assistent und Befehlszeile lehnen solche Profile ab, statt still auf das angemeldete Konto zurückzufallen.
    /// </summary>
    public static bool IsUsable(CredentialProfile profile) => All.Any(c => Fits(c, profile));

    /// <summary>
    /// Prüfung beim Anlegen eines Profils (Assistent und Befehlszeile): Fehlertext oder null. Ein vSphere-SSO-Konto
    /// (Standarddomäne vsphere.local) mit anderem Zweck ginge nur an Windows, würde dort abgelehnt und gesperrt.
    /// </summary>
    public static string? ProfileProblem(CredentialProfile profile)
    {
        if (profile.Kind is CredentialKind.SnmpV3 or CredentialKind.SnmpCommunity)
            return SnmpProfiles.Problem(profile) ?? (IsUsable(profile) ? null : UnusableProfileText(profile.Purpose));
        if (profile.HasEnableSecret && profile.Purpose != CredentialPurpose.Network)
            return "Ein enable-Kennwort gibt es nur bei Profilen für Netzwerkgeräte.";
        if (profile.HasEnableSecret && !DeviceShell.IsSendableSecret(profile.RevealEnableSecret()))
            return "Das enable-Kennwort darf nur druckbare ASCII-Zeichen enthalten (keine Umlaute, keine Zeilenumbrüche).";
        if (profile.Kind == CredentialKind.SshKey)
        {
            if (profile.Purpose is not (CredentialPurpose.Linux or CredentialPurpose.Network or CredentialPurpose.Storage))
                return "SSH-Schlüssel gehen nur an Linux, Netzwerkgeräte oder Speichersysteme (Zweck „Nur Linux“, „Nur Netzwerkgeräte“ bzw. „Nur Speichersysteme“).";
            if (string.IsNullOrWhiteSpace(profile.UserName)) return "Benutzer für den SSH-Schlüssel fehlt.";
            // Wie bei RVTools: Schon das Prüfen einer Datei im Netz wäre eine Anmeldung ohne Zielbereich-Prüfung. Auch eine
            // Verknüpfung auf dem Weg (Junction, symbolischer Link) kann auf eine Freigabe zeigen; seit dem Tresor wird der Pfad
            // auch ohne Zutun des Technikers geprüft (beim Öffnen).
            if (profile.KeyFile is not null && !LocalPaths.IsLocal(profile.KeyFile))
                return "SSH-Schlüsseldatei liegt im Netzwerk oder hinter einer Verknüpfung (Freigabe, Netzlaufwerk, Junction). Bitte zuerst lokal oder auf den Stick kopieren.";
            if (profile.KeyFile is null || !File.Exists(profile.KeyFile)) return $"SSH-Schlüsseldatei nicht gefunden: {profile.KeyFile}";
            return null;
        }
        if (profile.Purpose == CredentialPurpose.Wlan)
        {
            if (profile.Kind is not (CredentialKind.ApiKey or CredentialKind.UserPassword))
                return "WLAN-Controller-Profile sind ein API-Schlüssel oder Benutzer und Kennwort.";
            if (profile.Kind == CredentialKind.ApiKey && Wlan.WlanPlatforms.KeyPlatform(profile) is null)
                return $"Für welchen WLAN-Controller ist der Schlüssel? Möglich: {string.Join(", ", Wlan.WlanPlatforms.KeyPlatforms.Select(p => p.Id))}.";
            // Ein Schlüssel nach den Regeln seiner Plattform; Benutzer und Kennwort (UniFi, Aruba) nach denselben Regeln.
            return Wlan.WlanPlatforms.KeyPlatform(profile)?.Api == Transports.Http.WlanApiKind.Omada
                ? Transports.Http.SafeOmadaApi.SecretProblem(profile)
                : Transports.Http.SafeUniFiApi.SecretProblem(profile);
        }
        if (profile.Kind == CredentialKind.ApiKey || profile.Purpose == CredentialPurpose.Firewall)
        {
            if (profile.Kind is not (CredentialKind.ApiKey or CredentialKind.UserPassword))
                return "Firewall-Profile sind ein API-Schlüssel (FortiGate, Palo Alto) oder Benutzer und Kennwort (Sophos).";
            if (profile.Purpose != CredentialPurpose.Firewall)
                return "API-Schlüssel gehen nur an eingetragene Firewalls oder WLAN-Controller (Zweck „Nur Firewalls (API)“ bzw. „Nur WLAN-Controller (API)“).";
            if (profile.Kind == CredentialKind.ApiKey && Firewall.FirewallPlatforms.KeyPlatform(profile) is null)
                return $"Für welche Firewall ist der Schlüssel? Möglich: {string.Join(", ", Firewall.FirewallPlatforms.KeyPlatforms.Select(p => p.Id))}.";
            if (profile.Kind == CredentialKind.UserPassword && (string.IsNullOrWhiteSpace(profile.UserName) || profile.UserName.Any(char.IsControl)))
                return "Benutzer für die Firewall fehlt oder enthält Steuerzeichen.";
            // Ohne Geheimnis (Befehlszeile vor der Abfrage) nur Art und Zweck; mit Geheimnis dieselbe Prüfung wie beim Verbinden.
            return profile.Secret is null ? null : Transports.Http.SafeFirewallApi.SecretProblem(profile.RevealSecret());
        }
        if (profile.Kind == CredentialKind.ApiToken)
            return ProxmoxTokens.IdProblem(profile.UserName) ?? (IsUsable(profile) ? null : UnusableProfileText(profile.Purpose));
        var user = profile.UserName?.Trim() ?? "";
        if ((user.EndsWith("@vsphere.local", StringComparison.OrdinalIgnoreCase) || user.StartsWith(@"vsphere.local\", StringComparison.OrdinalIgnoreCase))
            && profile.Purpose != CredentialPurpose.Virtualization)
            return "vSphere-Konten (…@vsphere.local) bitte mit dem Zweck „Nur Virtualisierung“ anlegen: Nur dann gehen sie ans vCenter, und Windows-Server versuchen sie nicht.";
        return IsUsable(profile) ? null : UnusableProfileText(profile.Purpose);
    }

    /// <summary>Fehlertext für ein Profil, das <see cref="IsUsable"/> nicht erfüllt, je nach gewähltem Zweck.</summary>
    public static string UnusableProfileText(CredentialPurpose purpose) => purpose switch
    {
        CredentialPurpose.Bmc => @"Dieses Profil würde nirgends verwendet: Domänenkonten und lokale Windows-Konten (.\name) gehen nie an Management-Boards.",
        CredentialPurpose.Virtualization => @"Dieses Profil würde nirgends verwendet: Lokale Windows-Konten (.\name) gehen nie an vCenter oder ESXi.",
        _ => "Dieses Profil würde nirgends verwendet.",
    };

    /// <summary>
    /// Plant die Aufträge: je Ziel jeder passende Collector, mit allen Profilen passender Art
    /// in der vom Techniker festgelegten Reihenfolge. Passt ein auf bestimmte Geräte eingeschränktes Profil, gehen an dieses
    /// Ziel nur die eingeschränkten (Ausnahme je Gerät): Ein allgemeines Profil mit anderem Kennwort würde dort sonst zuerst
    /// abgelehnt, für den ganzen Lauf gesperrt und zählte beim Kunden als Fehlversuch.
    /// </summary>
    public static IReadOnlyList<CollectJob> Plan(IEnumerable<Target> targets, IReadOnlyList<CredentialProfile> profiles, IEnumerable<ICollector>? collectors = null)
    {
        var list = (collectors ?? All).ToArray();
        var jobs = new List<CollectJob>();
        // Doppelt eingegebene Ziele nur einmal abfragen (sonst doppelte Anmeldungen und Rohdaten).
        foreach (var target in targets.Where(t => !t.Excluded).DistinctBy(t => t.Address.Trim(), StringComparer.OrdinalIgnoreCase))
        {
            foreach (var c in list.Where(c => c.AppliesTo(target)))
            {
                var fitting = profiles.Where(p => Fits(c, p, target)).ToArray();
                if (fitting.Any(p => p.RestrictTo is not null)) fitting = fitting.Where(p => p.RestrictTo is not null).ToArray();
                IReadOnlyList<CredentialProfile?> creds = c.Order(fitting).ToArray();
                // Windows ohne eigenes Profil: angemeldetes Konto (Kerberos) verwenden.
                if (creds.Count == 0 && c.CredentialKinds.Contains(CredentialKind.CurrentUser)) creds = [null];
                if (creds.Count == 0) continue;
                jobs.Add(new CollectJob(target, c, creds));
            }
        }
        return jobs;
    }
}
