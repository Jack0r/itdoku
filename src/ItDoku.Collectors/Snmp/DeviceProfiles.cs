using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ItDoku.Collectors.Snmp;

/// <summary>
/// Geräteprofil eines Herstellers: welche herstellereigenen Objekte zusätzlich zu den Standard-MIBs gelesen werden
/// (Modell, Seriennummer, Firmware, Sensoren, HA, Lizenzen). Ein neuer Hersteller ist eine JSON-Datei unter
/// Snmp/Profiles, eingebettet ins Programm. Jede OID muss zusätzlich in der Freigabeliste von SafeSnmp stehen; ein
/// Test prüft beides in beide Richtungen. Unbekannte Felder in einer Datei sind ein Fehler (sonst ginge eine falsch
/// geschriebene OID still verloren).
/// </summary>
internal sealed record DeviceProfile
{
    /// <summary>Herstellername im Dokument.</summary>
    public required string Vendor { get; init; }
    /// <summary>Produktfamilie, wenn ein Hersteller mehrere Profile hat (z. B. „EdgeOS“).</summary>
    public string? Family { get; init; }
    /// <summary>MIB-Datei, aus der die Objekte stammen.</summary>
    public required string Mib { get; init; }
    /// <summary>Wo die MIB gelesen wurde (Nachweis für Prüfung und Pflege).</summary>
    public required string Source { get; init; }
    /// <summary>network oder storage.</summary>
    public required string Class { get; init; }
    public required ProfileMatch Match { get; init; }
    public IReadOnlyList<ProfileValue> Values { get; init; } = [];
    public IReadOnlyList<ProfileTable> Tables { get; init; } = [];
    /// <summary>Gefährliche Bäume dieses Herstellers (Wirkung beim Lesen, Geheimnisse); müssen in SafeSnmp.DeniedRoots stehen.</summary>
    public IReadOnlyList<ProfileDenied> Denied { get; init; } = [];

    public string Name => Family is null ? Vendor : $"{Vendor} {Family}";
}

/// <summary>
/// Zuordnung: Präfixe der sysObjectID; dazu optional eine Probe (ein Skalar des Herstellers). Hat ein passendes Profil
/// eine Probe, wird sie immer gefragt (geteilte Präfixe wie FASTPATH 4413); mit <see cref="ProbeGeneric"/> auch bei
/// Geräten mit allgemeiner Kennung (Net-SNMP 8072: Synology, QNAP, UniFi).
/// </summary>
internal sealed record ProfileMatch
{
    public IReadOnlyList<string> ObjectIds { get; init; } = [];
    public string? Probe { get; init; }
    /// <summary>Probe auch bei Geräten mit allgemeiner Kennung (Net-SNMP) versuchen.</summary>
    public bool ProbeGeneric { get; init; }
}

/// <summary>Ein Skalar (OID mit .0).</summary>
internal sealed record ProfileValue
{
    /// <summary>model, serial oder firmware: füllt die Eckdaten des Geräts; sonst null.</summary>
    public string? Key { get; init; }
    public required string Label { get; init; }
    public required string Oid { get; init; }
    /// <summary>Name des Objekts in der MIB (Nachweis; geprüft gegen eine Sperrliste von Wörtern).</summary>
    public required string Object { get; init; }
    public string? Unit { get; init; }
    /// <summary>Faktor für den Rohwert (z. B. 0.1 für Zehntel).</summary>
    public decimal? Scale { get; init; }
    /// <summary>Aufzählung: Rohwert → Text.</summary>
    public IReadOnlyDictionary<string, string>? States { get; init; }
    /// <summary>Rohwerte, die ein Problem bedeuten (Hinweis im Dokument); Textwerte ohne Beachtung der Großschreibung.</summary>
    public IReadOnlyList<string> Problems { get; init; } = [];
    /// <summary>bytes oder kilobytes: als Größe mit Binärpräfix (KB, MB, GB …) statt als Zahl.</summary>
    public string? Format { get; init; }
}

/// <summary>
/// Eine Tabelle; gelesen werden nur die genannten Spalten. Wie, sagt <see cref="Read"/>: möglichst per GET mit bekannten
/// Indizes, weil ein Walk am Ende stets ein Objekt hinter der Spalte vom Gerät holt (und manche Objekte schon beim
/// Lesen etwas auslösen, z. B. MikroTik mtxrScriptRun).
/// </summary>
internal sealed record ProfileTable
{
    public required string Title { get; init; }
    /// <summary>Entry-OID (Tabelle + .1).</summary>
    public required string Entry { get; init; }
    public required string Object { get; init; }
    /// <summary>
    /// entity: Index ist entPhysicalIndex (aus der ENTITY-MIB des Geräts); sequence: 0, 1, 2 … (oder ab
    /// <see cref="Starts"/>) per GET, bis ein ganzer Block fehlt; walk: Walk in Einzelschritten, nur mit <see cref="Anchor"/>.
    /// </summary>
    public required string Read { get; init; }
    /// <summary>
    /// Nur bei sequence: Startindizes, wenn der Hersteller in Lücken zählt (z. B. Cisco je Stack-Mitglied 1001, 2001 …);
    /// je Start wird bis zum ersten leeren Block gelesen. Ohne Angabe ab 0.
    /// </summary>
    public IReadOnlyList<int>? Starts { get; init; }
    /// <summary>Nur bei entity: entPhysicalClass der Zeilen (z. B. 3 Gehäuse, 8 Sensor); ohne Angabe alle gelesenen.</summary>
    public IReadOnlyList<int>? EntityClasses { get; init; }
    /// <summary>
    /// Nur bei walk: ein Skalar dieses Profils, der hinter der Tabelle liegt. Der Walk läuft nur, wenn der Anker im Lauf
    /// geantwortet hat; dann landet der Überhang spätestens dort und nie in einem gesperrten Baum dazwischen.
    /// </summary>
    public string? Anchor { get; init; }
    public required IReadOnlyList<ProfileColumn> Columns { get; init; }
}

internal sealed record ProfileDenied
{
    public required string Oid { get; init; }
    public required string Object { get; init; }
    public required string Reason { get; init; }
}

internal sealed record ProfileColumn
{
    public required int Column { get; init; }
    public required string Label { get; init; }
    public required string Object { get; init; }
    public string? Unit { get; init; }
    public decimal? Scale { get; init; }
    public IReadOnlyDictionary<string, string>? States { get; init; }
    public IReadOnlyList<string> Problems { get; init; } = [];
    /// <summary>Wie bei <see cref="ProfileValue.Format"/>.</summary>
    public string? Format { get; init; }
    /// <summary>Diese Spalte benennt die Zeile in Hinweisen (sonst die erste Textspalte).</summary>
    public bool Name { get; init; }

    public string Oid(ProfileTable table) => $"{table.Entry}.{Column.ToString(System.Globalization.CultureInfo.InvariantCulture)}";
}

internal static class DeviceProfiles
{
    internal const string NetSnmpPrefix = "1.3.6.1.4.1.8072.";
    /// <summary>Höchstens so viele Proben je Gerät (je eine Anfrage; eine stumme Probe beendet das Proben ohnehin).</summary>
    internal const int MaxProbes = 6;
    internal const int MaxRows = 200;
    internal static readonly string[] ReadModes = ["entity", "sequence", "walk"];
    internal static readonly string[] Formats = ["bytes", "kilobytes"];

    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };

    private static readonly Lazy<IReadOnlyList<DeviceProfile>> Loaded = new(Load);

    public static IReadOnlyList<DeviceProfile> All => Loaded.Value;

    /// <summary>Liest die eingebetteten Profile; ein fehlerhaftes Profil ist ein Programmfehler (Test prüft alle).</summary>
    internal static IReadOnlyList<DeviceProfile> Load()
    {
        var assembly = typeof(DeviceProfiles).Assembly;
        return assembly.GetManifestResourceNames()
            .Where(n => n.Contains(".Snmp.Profiles.", StringComparison.Ordinal) && n.EndsWith(".json", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal)
            .Select(n => Parse(assembly, n))
            .ToList();
    }

    private static DeviceProfile Parse(Assembly assembly, string resource)
    {
        using var stream = assembly.GetManifestResourceStream(resource)!;
        using var reader = new StreamReader(stream);
        return Parse(reader.ReadToEnd(), resource);
    }

    /// <summary>Ein Profil aus JSON, streng: unbekannte Felder, fehlende Pflichtfelder und unbekannte Lesemodi sind Fehler.</summary>
    internal static DeviceProfile Parse(string json, string name)
    {
        try
        {
            var profile = JsonSerializer.Deserialize<DeviceProfile>(json, Options) ?? throw new JsonException("leer");
            foreach (var v in profile.Values)
            {
                if (v.Format is { } f && (!Formats.Contains(f) || v.States is not null || v.Scale is not null || v.Unit is not null))
                    throw new JsonException($"Wert {v.Object}: Format {f} unbekannt oder zusammen mit states/scale/unit");
                if (v.States is not null && v.Problems.Any(p => !v.States.ContainsKey(p)))
                    throw new JsonException($"Wert {v.Object}: Problemwert ohne Zustand");
            }
            if (profile.Values.GroupBy(v => v.Oid).FirstOrDefault(g => g.Count() > 1) is { } dupValue)
                throw new JsonException($"Wert {dupValue.Key} doppelt");
            foreach (var t in profile.Tables)
            {
                if (!ReadModes.Contains(t.Read)) throw new JsonException($"Tabelle {t.Object}: Lesemodus {t.Read} unbekannt");
                if ((t.Read == "walk") != (t.Anchor is not null)) throw new JsonException($"Tabelle {t.Object}: Anker genau bei walk");
                if (t.Anchor is { } a && profile.Values.All(v => v.Oid != a)) throw new JsonException($"Tabelle {t.Object}: Anker {a} fehlt unter values");
                if (t.Starts is not null && (t.Read != "sequence" || t.Starts.Count == 0 || t.Starts.Any(i => i < 0) || t.Starts.Distinct().Count() != t.Starts.Count))
                    throw new JsonException($"Tabelle {t.Object}: starts nur bei sequence, nicht leer, nicht negativ, ohne Doppel");
                if (t.EntityClasses is not null && (t.Read != "entity" || t.EntityClasses.Count == 0))
                    throw new JsonException($"Tabelle {t.Object}: entityClasses nur bei entity, nicht leer");
                if (t.Columns.Count == 0 || t.Columns.GroupBy(c => c.Column).Any(g => g.Count() > 1))
                    throw new JsonException($"Tabelle {t.Object}: Spalten fehlen oder doppelt");
                foreach (var c in t.Columns)
                {
                    if (c.Format is { } f && (!Formats.Contains(f) || c.States is not null || c.Scale is not null || c.Unit is not null))
                        throw new JsonException($"Spalte {c.Object}: Format {f} unbekannt oder zusammen mit states/scale/unit");
                    if (c.States is not null && c.Problems.Any(p => !c.States.ContainsKey(p)))
                        throw new JsonException($"Spalte {c.Object}: Problemwert ohne Zustand");
                }
                if (t.Columns.Count(c => c.Name) > 1) throw new JsonException($"Tabelle {t.Object}: mehr als eine Namensspalte");
            }
            return profile;
        }
        catch (JsonException ex)
        {
            throw new InvalidOperationException($"Geräteprofil {name} ist fehlerhaft: {ex.Message}", ex);
        }
    }

    /// <summary>Profile, deren sysObjectID-Präfix passt (längster Präfix zuerst).</summary>
    internal static IReadOnlyList<DeviceProfile> ByObjectId(string? objectId) =>
        objectId is null ? [] : All
            .Select(p => (Profile: p, Length: p.Match.ObjectIds.Where(prefix => Matches(objectId, prefix)).Select(x => x.Length).DefaultIfEmpty(-1).Max()))
            .Where(x => x.Length >= 0)
            .OrderByDescending(x => x.Length)
            // Bei gleich langem Präfix zuerst die mit Probe: Ein Profil ohne Probe nimmt jedes Gerät und ist Rückfall.
            .ThenBy(x => x.Profile.Match.Probe is null)
            .Select(x => x.Profile)
            .ToList();

    internal static bool IsGeneric(string? objectId) =>
        objectId is null || objectId.StartsWith(NetSnmpPrefix, StringComparison.Ordinal) || objectId == "1.3.6.1.4.1";

    private static bool Matches(string objectId, string prefix) =>
        objectId == prefix || objectId.StartsWith(prefix + ".", StringComparison.Ordinal);

    /// <summary>Alle OIDs, die Profile lesen (Skalare und Tabellenspalten).</summary>
    internal static IEnumerable<string> Oids(DeviceProfile p) =>
        p.Values.Select(v => v.Oid)
            .Concat(p.Tables.SelectMany(t => t.Columns.Select(c => c.Oid(t))))
            .Concat(p.Match.Probe is { } probe ? [probe] : []);
}
