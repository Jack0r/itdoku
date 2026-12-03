using System.Globalization;
using ItDoku.Core.Net;

namespace ItDoku.Core.Model;

/// <summary>
/// Merkmale der Gerätesuche in <see cref="Target.Fingerprints"/>, die nur angezeigt und dokumentiert werden. Sie stammen
/// vom Gerät selbst oder aus dem Netz (NetBIOS-Name, Zertifikat, Webserver) und ändern deshalb weder die Einstufung
/// (<see cref="Target.Kind"/>) noch den Verbindungsnamen (<see cref="Target.ConnectName"/>): Davon hängt ab, wohin
/// Zugangsdaten gehen.
/// </summary>
public static class TargetFacts
{
    /// <summary>MAC-Adresse „AA-BB-CC-DD-EE-FF“.</summary>
    public const string Mac = "net.mac";
    /// <summary>Woher die MAC stammt: „ARP“ (Nachbartabelle, gleiches Netz), „NetBIOS“ (Antwort des Geräts) oder „eigener Rechner“.</summary>
    public const string MacSource = "net.mac.source";
    /// <summary>Antwortzeit des Pings in Millisekunden.</summary>
    public const string PingMs = "ping.ms";
    /// <summary>TTL der Ping-Antwort (Hinweis auf das Betriebssystem, z. B. 128 Windows, 64 Linux, 255 Netzwerkgeräte).</summary>
    public const string PingTtl = "ping.ttl";
    public const string NetBiosName = "netbios.name";
    /// <summary>Arbeitsgruppe oder Domäne laut NetBIOS.</summary>
    public const string NetBiosGroup = "netbios.group";
    /// <summary>Inhaber des TLS-Zertifikats (CN) auf Port 443.</summary>
    public const string TlsSubject = "tls.subject";
    public const string TlsIssuer = "tls.issuer";
    /// <summary>Ablauf des Zertifikats (yyyy-MM-dd).</summary>
    public const string TlsNotAfter = "tls.notAfter";
    /// <summary>Server-Kennung des Webservers.</summary>
    public const string HttpServer = "http.server";
    /// <summary>Titel der Startseite.</summary>
    public const string HttpTitle = "http.title";
    /// <summary>Name laut PTR-Eintrag (Rückwärtsauflösung); nur Anzeige, Verbindungsname ist <see cref="Target.HostName"/>.</summary>
    public const string DnsName = "dns.name";
    /// <summary>Wer gefragt wurde: IP des DNS-Servers des Kunden oder <see cref="DnsWindows"/>.</summary>
    public const string DnsServer = "dns.server";
    /// <summary>Ergebnis: <see cref="DnsOk"/>, <see cref="DnsDiffers"/>, <see cref="DnsMissing"/>, <see cref="DnsUnverified"/>, <see cref="DnsNoAnswer"/>.</summary>
    public const string DnsCheck = "dns.check";
    public const string DnsWindows = "Windows";
    /// <summary>Der Name zeigt wieder auf diese Adresse.</summary>
    public const string DnsOk = "ok";
    /// <summary>Der Name zeigt verbindlich nicht (oder gar nicht) auf diese Adresse: PTR vermutlich veraltet.</summary>
    public const string DnsDiffers = "abweichend";
    /// <summary>Verbindlich kein PTR-Eintrag.</summary>
    public const string DnsMissing = "ohne PTR";
    /// <summary>PTR vorhanden, Gegenprüfung nicht beantwortet.</summary>
    public const string DnsUnverified = "ungeprüft";
    /// <summary>Der DNS-Server hat nicht (verbindlich) geantwortet.</summary>
    public const string DnsNoAnswer = "keine Antwort";

    public static string? MacOf(Target t) => t.Fingerprint(Mac);

    /// <summary>Hersteller der Netzwerkkarte (aus der MAC), sonst null.</summary>
    public static string? VendorOf(Target t) => MacVendors.Vendor(t.Fingerprint(Mac));

    /// <summary>
    /// Angezeigter Name: DNS-Name, sonst NetBIOS-Name mit Kennzeichnung (den wählt das Gerät selbst, er ist ungeprüft);
    /// nur zur Anzeige, nie zum Verbinden.
    /// </summary>
    public static string? NameOf(Target t) => t.HostName
        ?? (t.Fingerprint(DnsName) is { } dns
            ? dns + (t.Fingerprint(DnsCheck) switch { DnsOk => " (DNS)", DnsDiffers => " (PTR veraltet?)", _ => " (DNS, ungeprüft)" })
            : null)
        ?? (t.Fingerprint(NetBiosName) is { } nb ? nb + " (NetBIOS)" : null);

    /// <summary>Hinweis zum DNS-Namen für Liste und Dokument; null, wenn nichts auffällt oder nicht gefragt wurde.</summary>
    public static string? DnsNote(Target t) => t.Fingerprint(DnsCheck) switch
    {
        DnsDiffers => $"PTR veraltet? ({t.Fingerprint(DnsName)} zeigt nicht auf {t.Address})",
        DnsMissing => "kein PTR-Eintrag",
        DnsUnverified => "DNS-Name nicht gegengeprüft",
        _ => null,
    };

    /// <summary>Pingzeit als Text („&lt;1 ms“, „12 ms“), sonst leer.</summary>
    public static string PingText(Target t) => t.Fingerprint(PingMs) switch
    {
        null => "",
        "0" => "<1 ms",
        var ms => ms + " ms",
    };

    /// <summary>Weitere Merkmale in einer Zeile (TTL, NetBIOS, Zertifikat, Webserver), für Hinweise und Dokument.</summary>
    public static string Summary(Target t)
    {
        var parts = new List<string>();
        if (DnsNote(t) is { } dns) parts.Add(dns);
        if (t.Fingerprint(PingTtl) is { } ttl) parts.Add("TTL " + ttl);
        if (t.Fingerprint(NetBiosName) is { } nb)
            parts.Add("NetBIOS " + nb + (t.Fingerprint(NetBiosGroup) is { } g ? $" ({g})" : ""));
        if (t.Fingerprint(TlsSubject) is { } cn)
            parts.Add("Zertifikat " + cn + (t.Fingerprint(TlsIssuer) is { } i && i != cn ? $" von {i}" : " (selbst ausgestellt)")
                + (t.Fingerprint(TlsNotAfter) is { } end ? $", gültig bis {end}" : ""));
        if (t.Fingerprint(HttpServer) is { } server) parts.Add("Webserver " + server);
        if (t.Fingerprint(HttpTitle) is { } title) parts.Add($"Startseite „{title}“");
        return string.Join(" · ", parts);
    }

    /// <summary>Bezeichnung der Geräteart für Liste und Dokument.</summary>
    public static string KindLabel(TargetKind kind) => kind switch
    {
        TargetKind.Windows => "Windows",
        TargetKind.Linux => "Linux",
        TargetKind.Bmc => "Server-Management (BMC)",
        TargetKind.NetworkDevice => "Netzwerkgerät",
        TargetKind.Hypervisor => "Hypervisor",
        TargetKind.Storage => "Storage",
        TargetKind.Ups => "USV",
        TargetKind.Printer => "Drucker",
        TargetKind.Other => "Sonstiges",
        _ => "unbekannt",
    };

    /// <summary>
    /// Text vom Gerät für Anzeige und Dokument: ohne Steuerzeichen, Leerraum zusammengefasst, auf <paramref name="max"/>
    /// Zeichen gekürzt; leer wird null.
    /// </summary>
    public static string? Clean(string? text, int max = 120)
    {
        if (text is null) return null;
        // Steuer-, Format- und Zeilentrennzeichen sowie einzelne Surrogate (kein gültiger Text) werden zu Leerzeichen.
        var chars = text.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            var c = chars[i];
            var pairStart = char.IsHighSurrogate(c) && i + 1 < chars.Length && char.IsLowSurrogate(chars[i + 1]);
            if (pairStart) { i++; continue; }
            if (char.IsControl(c) || char.IsSurrogate(c) || c is '\uFFFE' or '\uFFFF'
                || char.GetUnicodeCategory(c) is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                chars[i] = ' ';
        }
        var clean = string.Join(' ', new string(chars).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        if (clean.Length > max)
        {
            // Kein Surrogat-Paar zerschneiden.
            var cut = char.IsHighSurrogate(clean[max - 1]) ? max - 1 : max;
            clean = clean[..cut].TrimEnd() + "…";
        }
        return clean.Length == 0 ? null : clean;
    }
}
