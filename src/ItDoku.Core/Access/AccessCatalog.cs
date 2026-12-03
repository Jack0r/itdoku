using ItDoku.Core.Model;

namespace ItDoku.Core.Access;

/// <summary>Warum eine Abfrage scheiterte, soweit sich daraus eine Behebung ableiten lässt (gespeichert in den Rohdaten).</summary>
public enum CollectProblem
{
    /// <summary>Anmeldung abgelehnt (Benutzer, Kennwort, Schlüssel oder Freigabe am Gerät).</summary>
    Rejected,
    /// <summary>Angemeldet, aber ohne Rechte.</summary>
    AccessDenied,
    /// <summary>Kein Profil passte (z. B. Zwei-Faktor-Konto, Schlüssel für eine andere API).</summary>
    NotSuitable,
    /// <summary>Keine Verbindung oder Zeitüberschreitung einer Verbindung.</summary>
    Unreachable,
    /// <summary>Zeitlimit je System überschritten.</summary>
    TimeLimit,
    /// <summary>Zertifikat oder SSH-Host-Schlüssel weicht vom gespeicherten ab.</summary>
    IdentityChanged,
}

/// <summary>
/// Ein Eintrag „Konten und Rechte“: welches Konto ein System braucht, wie man es einrichtet und was bei Ablehnung oder
/// fehlenden Rechten hilft. <see cref="Setup"/> steht wörtlich so im Datenblatt (ein Test hält beide gleich).
/// </summary>
/// <param name="Account">Kurzangabe des Kontos für die Liste („braucht: …“) und das Formular.</param>
/// <param name="Purpose">Zweck des Profils; null, wenn die Art ihn festlegt (Token, SNMP).</param>
/// <param name="Platforms">Plattform-IDs (Geräteliste), für die der Eintrag gilt; leer heißt „je Collector“.</param>
/// <param name="Collectors">Collector-Namen, deren Abfragen dieser Eintrag erklärt.</param>
/// <param name="Rejected">Zusätzlicher Hinweis, wenn die Anmeldung abgelehnt wird.</param>
/// <param name="Denied">Hinweis, wenn Rechte fehlen; sonst gilt <paramref name="Account"/>.</param>
/// <param name="OnlyOwnPurpose">Ein Profil „Alle Systeme“ geht hier nicht hin (vCenter verlangt den Zweck „Virtualisierung“).</param>
public sealed record AccessGuide(
    string Key, string Title, string Account, CredentialPurpose? Purpose, CredentialKind[] Kinds,
    string[] Platforms, string[] Collectors, string? Ports, string? Rejected, string? Denied, string Setup, bool OnlyOwnPurpose = false);

/// <summary>Eine Behebung und die Abfragen, für die sie gilt.</summary>
public sealed record AccessFix(string Text, string Affected);

/// <summary>
/// Eine Stelle für Rolle, Rechte, Einrichtung und Behebung je System: Hinweis „braucht: …“ in der Geräteliste, Hinweise im
/// Formular, Spalte „Behebung“ im Abfrageprotokoll und die Liste im Ergebnis-Schritt lesen alle hier.
/// </summary>
public static partial class AccessCatalog
{
    public static AccessGuide? ByKey(string? key) => key is null ? null : All.FirstOrDefault(g => g.Key == key);

    /// <summary>Eintrag für eine Plattform der Geräteliste (z. B. „fortigate“), sonst null.</summary>
    public static AccessGuide? ForPlatform(string? platform) =>
        platform is null ? null : All.FirstOrDefault(g => g.Platforms.Contains(platform, StringComparer.OrdinalIgnoreCase));

    /// <summary>
    /// Eintrag für eine Abfrage: der einzige des Collectors, sonst der mit passender Plattform, sonst der allgemeine (ohne
    /// Plattformen). Ohne passenden Eintrag null: Ein geratener Eintrag (z. B. FortiGate für eine unbekannte Firewall) gäbe eine
    /// falsche Behebung.
    /// </summary>
    public static AccessGuide? Find(string collector, string? platform)
    {
        var candidates = All.Where(g => g.Collectors.Contains(collector)).ToList();
        if (candidates.Count == 1) return candidates[0];
        return candidates.FirstOrDefault(g => platform is not null && g.Platforms.Contains(platform, StringComparer.OrdinalIgnoreCase))
               ?? candidates.FirstOrDefault(g => g.Platforms.Length == 0);
    }

    /// <summary>Einrichtung als Fließtext für die Oberfläche (ohne Markdown-Auszeichnung des Datenblatts).</summary>
    public static string PlainSetup(AccessGuide guide) =>
        guide.Setup.Replace("`", "", StringComparison.Ordinal).Replace("**", "", StringComparison.Ordinal);

    /// <summary>Was das System braucht, in einer Zeile: Konto und, wo es darauf ankommt, der Zweck des Profils.</summary>
    public static string Need(AccessGuide guide) =>
        // Für Windows reicht auch „Alle Systeme“; dort wäre der Zweck nur Ballast.
        guide.Purpose is { } p && p != CredentialPurpose.Windows ? $"{guide.Account}, Zweck „{CredentialPurposes.Label(p)}“" : guide.Account;

    /// <summary>Behebung zu einer gescheiterten Abfrage; null, wenn die Fehlerart nichts Bestimmtes nahelegt.</summary>
    public static string? Fix(CollectorOutput output) =>
        output.Status is CollectStatus.Failed or CollectStatus.Skipped && output.Problem is { } problem ? Fix(problem, ByKey(output.AccessGuide)) : null;

    /// <summary>
    /// Behebungen eines Laufs für den Ergebnis-Schritt: gleiche Behebung einmal, mit den betroffenen Abfragen
    /// („System (Bereich)“, höchstens <paramref name="maxAffected"/>, dann „und n weitere“), nach System sortiert.
    /// </summary>
    public static IReadOnlyList<AccessFix> Fixes(IEnumerable<CollectorOutput> outputs, int maxAffected = 8) =>
        [.. outputs.OrderBy(o => o.HostName ?? o.Target, StringComparer.OrdinalIgnoreCase)
            .Select(o => (Output: o, Fix: Fix(o)))
            .Where(x => x.Fix is not null)
            .GroupBy(x => x.Fix!)
            .Select(g =>
            {
                var affected = g.Select(x => $"{x.Output.HostName ?? x.Output.Target} ({x.Output.Collector})").Distinct().ToList();
                var text = string.Join(", ", affected.Take(maxAffected));
                return new AccessFix(g.Key, affected.Count > maxAffected ? $"{text} und {affected.Count - maxAffected} weitere" : text);
            })];

    public static string Fix(CollectProblem problem, AccessGuide? guide) => problem switch
    {
        // Hat der Eintrag einen eigenen Text (SNMP, Token, Schlüssel), passt „Benutzer und Kennwort“ nicht.
        CollectProblem.Rejected => guide is null
            ? "Benutzer und Kennwort (bzw. Schlüssel) prüfen."
            : $"{guide.Rejected ?? "Benutzer und Kennwort (bzw. Schlüssel) prüfen."} Nötig: {Need(guide)}.",
        CollectProblem.AccessDenied => guide is null
            ? "Dem Konto Leserechte auf dem System geben."
            : guide.Denied ?? $"Dem Konto die nötige Rolle geben: {guide.Account}.",
        CollectProblem.NotSuitable => guide is null
            ? "Ein passendes Profil anlegen."
            : $"Ein passendes Profil anlegen: {Need(guide)}.",
        CollectProblem.Unreachable => guide?.Ports is { } ports
            ? $"Erreichbarkeit und Firewall zwischen diesem Rechner und dem System prüfen (Ports {ports})."
            : "Erreichbarkeit und Firewall zwischen diesem Rechner und dem System prüfen.",
        CollectProblem.TimeLimit => "Das System antwortet langsam: im Schritt Projekt unter „Erweitert“ das „Zeitlimit je System“ erhöhen.",
        CollectProblem.IdentityChanged => "Zertifikat oder SSH-Host-Schlüssel hat sich geändert. Ist das gewollt (z. B. neues Zertifikat), im Schritt Projekt "
            + "unter „Erweitert“ den Eintrag bei „Gespeicherte Zertifikate und SSH-Host-Schlüssel“ vergessen (bzw. itdoku-cli forget); sonst die Ursache klären.",
        _ => "",
    };

    /// <summary>
    /// Einträge, zu denen ein neues Profil passt: gleiche Art, passender Zweck („Alle Systeme“ gilt für Windows, BMC und
    /// ESXi, nicht für das vCenter), bei API-Schlüsseln nur die gewählte Plattform.
    /// </summary>
    public static IReadOnlyList<AccessGuide> ForProfile(CredentialKind kind, CredentialPurpose purpose, string? platform = null) =>
        All.Where(g => g.Kinds.Contains(kind)
                       && (g.Purpose is null || g.Purpose == purpose
                           || (purpose == CredentialPurpose.All && !g.OnlyOwnPurpose && g.Purpose is CredentialPurpose.Windows or CredentialPurpose.Bmc or CredentialPurpose.Virtualization))
                       && (platform is null || g.Platforms.Contains(platform, StringComparer.OrdinalIgnoreCase)))
           .ToList();

    /// <summary>Regeln einer Profilart: wohin das Profil geht und was dabei zu beachten ist (Hinweise im Formular).</summary>
    public static IReadOnlyList<string> KindNotes(CredentialKind kind, CredentialPurpose purpose) => kind switch
    {
        CredentialKind.UserPassword => purpose == CredentialPurpose.Network ? [PasswordNote, NetworkNote] : [PasswordNote],
        CredentialKind.SshKey => purpose == CredentialPurpose.Network ? [SshKeyNote, NetworkNote] : [SshKeyNote],
        CredentialKind.ApiKey => ["Der Schlüssel geht nur an Geräte, bei denen in der Liste die passende Plattform gewählt ist (oder die unter „Erweitert“ eingetragen sind, z. B. 10.0.0.1=fortigate), nur über HTTPS und nur mit festen Leseanfragen. Bitte einen Schlüssel nur mit Leserechten anlegen."],
        CredentialKind.ApiToken => ["Das Token geht nur an Systeme, die sich bei der Suche als Proxmox VE ausgeben (Port 8006). Ein Gerät im Netz kann das vortäuschen, daher ein Token anlegen, das nur lesen darf: Benutzer (z. B. itdoku@pve) mit der Rolle PVEAuditor auf „/“, Token mit Rechtetrennung und dieselbe Rolle am Token."],
        CredentialKind.SnmpV3 => [SnmpNote + " Am Gerät einen v3-Benutzer mit Leserechten (read view) und authPriv anlegen."],
        CredentialKind.SnmpCommunity => [SnmpNote],
        _ => [],
    };

    private const string SnmpNote =
        "SNMP-Profile gehen nur an Netzwerkgeräte und Systeme, die die Suche nicht als Windows, Hypervisor oder Management-Board erkannt hat, SNMPv3 vor SNMPv2c. Nur lesend (GET).";

    private const string PasswordNote =
        "Konten ohne Domäne (z. B. root) auf den Zweck ihres Systems stellen: An Windows-Servern abgelehnt, wären sie für den ganzen Lauf gesperrt. "
        + "Linux-Konten auf „Nur Linux (SSH)“, Switch-Konten auf „Nur Netzwerkgeräte (SSH)“ stellen; „Alle Systeme“ geht nie per SSH hinaus. "
        + "Ans vCenter gehen nur Konten mit Domäne und Zweck „Nur Virtualisierung“, an ESXi und Management-Boards nur Konten ohne Domäne. "
        + "Kennwörter für Speichersysteme gehen nur an eingetragene Systeme oder per SNMP erkannte mit Host-Schlüssel aus einem früheren Lauf, für Firewalls und WLAN-Controller nur an Geräte mit gewählter Plattform.";

    private const string SshKeyNote =
        "SSH-Profile für Linux gehen nur an Systeme, die die Suche mit einem Linux-SSH-Banner gefunden hat, solche für Netzwerkgeräte nur an erkannte Switches und Router, solche für Speichersysteme nur an eingetragene oder per SNMP erkannte Systeme. Beim ersten Kontakt wird der Host-Schlüssel gespeichert (je Kunde), ein späterer abweichender Schlüssel bricht ab. Ein Schlüssel ist sicherer als ein Kennwort: Beim ersten Kontakt ist der Server noch nicht bestätigt.";

    private const string NetworkNote =
        "Netzwerkgeräte: nur Switches und Router mit gewählter Plattform oder solche, die SNMP oder ihr SSH-Banner erkennen lassen. ITDoku sendet nur feste show-/display-Befehle. Am besten ein Konto, das die Konfiguration schon lesen darf (z. B. privilege 15 oder Read-only-Rolle). Das enable-Kennwort geht nur an Geräte mit gewählter Plattform oder solche, deren Host-Schlüssel aus einem früheren Lauf bekannt ist, höchstens einmal je Verbindung und nach zwei Ablehnungen an kein weiteres Gerät.";
}
