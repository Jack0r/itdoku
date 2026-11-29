using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Snmp;

namespace ItDoku.Collectors.Snmp;

/// <summary>Was von einem Gerät mitgeschnitten wurde (unmaskiert, nur im Speicher).</summary>
/// <param name="VendorTree">Ergebnis des Walks durch den Herstellerbaum; null, wenn er nicht gewählt war.</param>
internal sealed record CapturedDevice(string Key, string Target, string? HostName, IReadOnlyList<SnmpValue> Values, string? VendorTree);

/// <summary>
/// SNMP-Mitschnitt eines Laufs. Die Geräte werden im Speicher gesammelt und erst am Ende des Laufs gemeinsam maskiert und
/// geschrieben (<see cref="WriteAll"/>): Nur so kennt die Maskierung alle Namen und Adressen, und unmaskierte Werte
/// erreichen nie die Platte. Bricht das Programm ab, gibt es keinen Mitschnitt.
/// </summary>
public sealed class SnmpCaptureStore
{
    public const string FolderName = "mitschnitt";

    private readonly ConcurrentDictionary<string, CapturedDevice> _devices = new(StringComparer.Ordinal);
    private readonly byte[] _key;
    private readonly IReadOnlyList<CredentialProfile> _profiles;
    private readonly string? _customer;

    /// <param name="profiles">Zugangsdaten des Laufs: Werte, die ein Geheimnis daraus enthalten, fallen weg; Benutzernamen
    /// werden ersetzt. Erst beim Schreiben im Klartext geholt.</param>
    /// <param name="customer">Kundenname des Projekts, wird überall ersetzt.</param>
    public SnmpCaptureStore(SnmpCaptureMode mode, string directory, IReadOnlyList<CredentialProfile> profiles, string? customer)
        : this(mode, directory, profiles, customer, RandomNumberGenerator.GetBytes(32))
    {
    }

    /// <param name="key">Nur Tests: fester Schlüssel. Sonst zufällig je Lauf und nirgends gespeichert.</param>
    internal SnmpCaptureStore(SnmpCaptureMode mode, string directory, IReadOnlyList<CredentialProfile> profiles, string? customer, byte[] key)
    {
        if (mode == SnmpCaptureMode.Off) throw new ArgumentOutOfRangeException(nameof(mode));
        Mode = mode;
        Directory = directory;
        _profiles = profiles;
        _customer = customer;
        _key = key;
    }

    public SnmpCaptureMode Mode { get; }
    public string Directory { get; }
    public int Count => _devices.Count;

    /// <summary>Unmaskiert, nur für Tests (Gegenprobe der Leck-Suche).</summary>
    internal IReadOnlyCollection<CapturedDevice> Devices => _devices.Values.ToArray();

    /// <summary>Ein gelesenes Gerät; liest ein anderer Auftrag dasselbe Gerät erneut (verworfener Versuch), gilt der neuere.</summary>
    internal void Commit(CapturedDevice device) => _devices[device.Key] = device;

    /// <summary>Maskiert alle Geräte und schreibt je Gerät eine snmprec-Datei und die Übersicht mitschnitt.json.</summary>
    /// <returns>Anzahl geschriebener Geräte.</returns>
    public int WriteAll()
    {
        var devices = _devices.Values.OrderBy(d => d.Key, StringComparer.Ordinal).ToList();
        if (devices.Count == 0) return 0;
        // Alle Geheimnisse, nicht nur die der SNMP-Profile: Ein Kennwort kann auch als Community dienen.
        var masker = new SnmpMasker(_key, SnmpMasker.ProfileSerialColumns(),
            _profiles.SelectMany(p => new[] { p.RevealSecret(), p.RevealPrivacySecret() }).Where(s => s.Length > 0));
        if (_customer is { Length: > 0 }) masker.LearnCustomer(_customer);
        foreach (var user in _profiles.Select(p => p.UserName).OfType<string>()) masker.LearnUser(user);
        // Werte mit einem Geheimnis werden weder gelernt noch geschrieben.
        var kept = devices.ToDictionary(d => d.Key, d => d.Values.Where(v => !masker.ContainsSecret(v)).ToList());
        masker.ForgetSecrets();
        foreach (var d in devices) masker.Learn(kept[d.Key], d.Target, d.HostName);

        System.IO.Directory.CreateDirectory(Directory);
        var index = new JsonArray();
        var n = 0;
        foreach (var d in devices)
        {
            n++;
            var objectId = d.Values.FirstOrDefault(v => v.Oid == "1.3.6.1.2.1.1.2.0")?.Value;
            var vendor = SnmpVendors.FromObjectId(objectId);
            var file = $"{n:00}-{Slug(vendor)}.snmprec";
            var masked = kept[d.Key].Select(masker.Mask).ToList();
            var dropped = d.Values.Count - kept[d.Key].Count;
            File.WriteAllText(Path.Combine(Directory, file), Snmprec.Write(masked), new UTF8Encoding(false));
            index.Add(new JsonObject
            {
                ["datei"] = file,
                ["adresse"] = masker.MaskTarget(d.Target),
                ["name"] = masked.FirstOrDefault(v => v.Oid == "1.3.6.1.2.1.1.5.0")?.Value,
                ["objectId"] = objectId,
                ["hersteller"] = vendor,
                ["werte"] = masked.Where(v => Snmprec.IsSupported(v.Type)).Select(v => v.Oid).Distinct(StringComparer.Ordinal).Count(),
                ["herstellerbaum"] = d.VendorTree,
            });
            if (dropped > 0) ((JsonObject)index[^1]!)["mitZugangsdatenVerworfen"] = dropped;
        }
        var summary = new JsonObject
        {
            ["modus"] = Mode == SnmpCaptureMode.VendorTree ? "gelesene Werte und Herstellerbaum" : "gelesene Werte",
            ["hinweis"] = "Maskiert: IPv4-Adressen (präfixerhaltend, letztes Oktett und private Bereiche bleiben), MAC-Adressen "
                          + "(Herstellerteil bleibt), Gerätenamen, Standort, Kontakt, Port-Beschreibungen, Seriennummern, E-Mail-Adressen, "
                          + "Kundenname und Benutzernamen; auch in Texten und in OID-Indizes der Standard-Tabellen. In Indizes von "
                          + "Herstellerbäumen nur Adressen und MACs, die im Lauf auch anderswo vorkommen. Werte mit einer Zugangsdate "
                          + "des Laufs fehlen. "
                          + "Pseudonymisiert, nicht anonym: Wer das Netz kennt, kann vieles zuordnen. Freitexte aus Herstellerbäumen "
                          + "können weitere Kundendaten enthalten: vor der Weitergabe prüfen. Abspielen z. B. mit snmpsim "
                          + "(Dateiname = Community).",
            ["geraete"] = index,
        };
        File.WriteAllText(Path.Combine(Directory, "mitschnitt.json"), summary.ToJsonString(new JsonSerializerOptions
            {
                WriteIndented = true,
                // Umlaute lesbar lassen; die Datei wird nie in HTML eingebettet.
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.Create(System.Text.Unicode.UnicodeRanges.All),
            }),
            new UTF8Encoding(false));
        return devices.Count;
    }

    private static string Slug(string? vendor)
    {
        var s = new string((vendor ?? "unbekannt").ToLowerInvariant().Select(c => char.IsAsciiLetterOrDigit(c) ? c : '-').ToArray()).Trim('-');
        while (s.Contains("--", StringComparison.Ordinal)) s = s.Replace("--", "-", StringComparison.Ordinal);
        return s.Length == 0 ? "unbekannt" : s;
    }
}
