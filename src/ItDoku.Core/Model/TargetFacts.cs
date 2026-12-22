using System.Globalization;
using ItDoku.Core.Net;

namespace ItDoku.Core.Model;

/// <summary>
/// Device discovery attributes in <see cref="Target.Fingerprints"/> that are only displayed and documented. They come from the
/// device itself or from the network (NetBIOS name, certificate, web server) and therefore change neither the classification
/// (<see cref="Target.Kind"/>) nor the connection name (<see cref="Target.ConnectName"/>): where credentials go depends on
/// these.
/// </summary>
public static class TargetFacts
{
    /// <summary>MAC address "AA-BB-CC-DD-EE-FF".</summary>
    public const string Mac = "net.mac";
    /// <summary>Where the MAC comes from: "ARP" (neighbour table, same network), "NetBIOS" (reply of the device) or "own
    /// computer".</summary>
    public const string MacSource = "net.mac.source";
    /// <summary>Ping response time in milliseconds.</summary>
    public const string PingMs = "ping.ms";
    /// <summary>TTL of the ping reply (hint at the operating system, e.g. 128 Windows, 64 Linux, 255 network devices).</summary>
    public const string PingTtl = "ping.ttl";
    public const string NetBiosName = "netbios.name";
    /// <summary>Workgroup or domain according to NetBIOS.</summary>
    public const string NetBiosGroup = "netbios.group";
    /// <summary>Subject of the TLS certificate (CN) on port 443.</summary>
    public const string TlsSubject = "tls.subject";
    public const string TlsIssuer = "tls.issuer";
    /// <summary>Expiry of the certificate (yyyy-MM-dd).</summary>
    public const string TlsNotAfter = "tls.notAfter";
    /// <summary>Server identification of the web server.</summary>
    public const string HttpServer = "http.server";
    /// <summary>Title of the start page.</summary>
    public const string HttpTitle = "http.title";
    /// <summary>Name according to the PTR record (reverse lookup); display only, the connection name is <see
    /// cref="Target.HostName"/>.</summary>
    public const string DnsName = "dns.name";
    /// <summary>Who was asked: IP of the customer's DNS server or <see cref="DnsWindows"/>.</summary>
    public const string DnsServer = "dns.server";
    /// <summary>Result: <see cref="DnsOk"/>, <see cref="DnsDiffers"/>, <see cref="DnsMissing"/>, <see cref="DnsUnverified"/>,
    /// <see cref="DnsNoAnswer"/>.</summary>
    public const string DnsCheck = "dns.check";
    public const string DnsWindows = "Windows";
    /// <summary>The name points back to this address.</summary>
    public const string DnsOk = "ok";
    /// <summary>The name authoritatively does not point (or points nowhere) to this address: PTR probably outdated.</summary>
    public const string DnsDiffers = "differs";
    /// <summary>Authoritatively no PTR record.</summary>
    public const string DnsMissing = "no PTR";
    /// <summary>PTR present, cross-check not answered.</summary>
    public const string DnsUnverified = "unverified";
    /// <summary>The DNS server did not answer (authoritatively).</summary>
    public const string DnsNoAnswer = "no response";

    public static string? MacOf(Target t) => t.Fingerprint(Mac);

    /// <summary>Vendor of the network card (from the MAC), otherwise null.</summary>
    public static string? VendorOf(Target t) => MacVendors.Vendor(t.Fingerprint(Mac));

    /// <summary>
    /// Displayed name: DNS name, otherwise NetBIOS name with a marker (the device chooses it itself, it is unverified);
    /// for display only, never for connecting.
    /// </summary>
    public static string? NameOf(Target t) => t.HostName
        ?? (t.Fingerprint(DnsName) is { } dns
            ? dns + (t.Fingerprint(DnsCheck) switch { DnsOk => " (DNS)", DnsDiffers => Tr(" (PTR outdated?)"), _ => Tr(" (DNS, unverified)") })
            : null)
        ?? (t.Fingerprint(NetBiosName) is { } nb ? nb + " (NetBIOS)" : null);

    /// <summary>Note on the DNS name for list and document; null if nothing is unusual or nothing was asked.</summary>
    public static string? DnsNote(Target t) => t.Fingerprint(DnsCheck) switch
    {
        DnsDiffers => Tr($"PTR outdated? ({t.Fingerprint(DnsName)} does not point to {t.Address})"),
        DnsMissing => Tr("no PTR record"),
        DnsUnverified => Tr("DNS name not cross-checked"),
        _ => null,
    };

    /// <summary>Ping time as text ("&lt;1 ms", "12 ms"), otherwise empty.</summary>
    public static string PingText(Target t) => t.Fingerprint(PingMs) switch
    {
        null => "",
        "0" => "<1 ms",
        var ms => ms + " ms",
    };

    /// <summary>Further attributes in one line (TTL, NetBIOS, certificate, web server), for hints and document.</summary>
    public static string Summary(Target t)
    {
        var parts = new List<string>();
        if (DnsNote(t) is { } dns) parts.Add(dns);
        if (t.Fingerprint(PingTtl) is { } ttl) parts.Add("TTL " + ttl);
        if (t.Fingerprint(NetBiosName) is { } nb)
            parts.Add("NetBIOS " + nb + (t.Fingerprint(NetBiosGroup) is { } g ? $" ({g})" : ""));
        if (t.Fingerprint(TlsSubject) is { } cn)
            parts.Add(Tr($"Certificate {cn}{(t.Fingerprint(TlsIssuer) is { } i && i != cn ? Tr($" issued by {i}") : Tr(" (self-signed)"))}{(t.Fingerprint(TlsNotAfter) is { } end ? Tr($", valid until {end}") : "")}"));
        if (t.Fingerprint(HttpServer) is { } server) parts.Add(Tr($"Web server {server}"));
        if (t.Fingerprint(HttpTitle) is { } title) parts.Add(Tr($"Home page \"{title}\""));
        return string.Join(" · ", parts);
    }

    /// <summary>Label of the device type for list and document.</summary>
    public static string KindLabel(TargetKind kind) => kind switch
    {
        TargetKind.Windows => "Windows",
        TargetKind.Linux => "Linux",
        TargetKind.Bmc => Tr("Server management (BMC)"),
        TargetKind.NetworkDevice => Tr("Network device"),
        TargetKind.Hypervisor => "Hypervisor",
        TargetKind.Storage => "Storage",
        TargetKind.Ups => Tr("UPS"),
        TargetKind.Printer => Tr("Printer"),
        TargetKind.Other => Tr("Other"),
        _ => Tr("unknown"),
    };

    /// <summary>
    /// Text from the device for display and document: without control characters, whitespace collapsed, truncated to <paramref
    /// name="max"/> characters; empty becomes null.
    /// </summary>
    public static string? Clean(string? text, int max = 120)
    {
        if (text is null) return null;
        // Control, format and line separator characters as well as lone surrogates (not valid text) become spaces.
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
            // Do not cut a surrogate pair apart.
            var cut = char.IsHighSurrogate(clean[max - 1]) ? max - 1 : max;
            clean = clean[..cut].TrimEnd() + "…";
        }
        return clean.Length == 0 ? null : clean;
    }
}
