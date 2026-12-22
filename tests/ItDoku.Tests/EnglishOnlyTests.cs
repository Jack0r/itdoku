using System.Text.RegularExpressions;

namespace ItDoku.Tests;

/// <summary>
/// The repository is English; German lives only in the language files. Finds umlauts and frequent German words. German that has a
/// purpose (e.g. prompts of a German device) is listed below with its reason.
/// </summary>
public sealed partial class EnglishOnlyTests
{
    private static readonly string[] Extensions = [".cs", ".xaml", ".ps1", ".sh", ".py", ".json", ".md", ".yml", ".csproj", ".props", ".config", ".slnx", ".txt", ".http"];
    private static readonly string[] SkippedFolders = ["bin", "obj", ".git", ".vs", ".idea", ".claude", "artifacts", "publish", "TestResults", "_work", "Output"];

    /// <summary>The German language itself, and generated files without text of ours.</summary>
    private static readonly string[] SkippedFiles =
        ["src/ItDoku.Core/Languages/de.json", "src/ItDoku.Cli/Help/de.txt", "tests/ItDoku.Tests/EnglishOnlyTests.cs", "packages.lock.json", "settings.local.json"];

    /// <summary>File, German words that are allowed there, and why.</summary>
    private static readonly (string File, string[] Words, string Reason)[] Allowed =
    [
        ("build/ui-shots.ps1", ["Weiter"], "the language switch itself"),
        ("src/ItDoku.Collectors/Firewall/FirewallData.cs", ["geheimnis", "kennwort", "passwort", "schlüssel"], "German prompts, or secrets in German free text (redaction)"),
        ("src/ItDoku.Collectors/NetCli/ConfigRedactor.cs", ["a-zäöü", "geheimnis", "kennwort", "passwort", "schlüssel"], "secrets in German free text (redaction)"),
        ("src/ItDoku.Collectors/Redfish/RedfishReader.cs", ["kennwort", "passwort"], "German prompts, or secrets in German free text (redaction)"),
        ("src/ItDoku.Collectors/StorageApi/StorageJson.cs", ["Kennwort"], "German prompts, or secrets in German free text (redaction)"),
        ("src/ItDoku.Collectors/StorageApi/SynologyReader.cs", ["Laufwerk"], "drive names of a German DSM"),
        ("src/ItDoku.Collectors/StorageCli/StorageCliCollector.cs", ["geheimnis", "kennwort", "passwort"], "German prompts, or secrets in German free text (redaction)"),
        ("src/ItDoku.Collectors/Vsphere/RvToolsImport.cs", ["falsch"], "German Excel exports"),
        ("src/ItDoku.Report/DocumentBuilder.cs", ["AUTORITÄT"], "account names of a German Windows"),
        ("src/ItDoku.Transports/Ssh/DeviceShell.cs", ["benutzer", "kennwort", "passwort"], "German prompts, or secrets in German free text (redaction)"),
        ("src/ItDoku.Transports/Ssh/SafeSsh.cs", ["abgelaufen", "kennwort", "passwort", "ändern"], "German prompts, or secrets in German free text (redaction)"),
        ("tests/ItDoku.Tests/AdCollectorTests.cs", ["Domänen", "Müller"], "output of a German system"),
        ("tests/ItDoku.Tests/AdValuesTests.cs", ["Bäckerei"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/CiscoTests.cs", ["Passwört", "zzzqä"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/CliRunPathTests.Excel.cs", ["fehlt"], "tests of the translation"),
        ("tests/ItDoku.Tests/CodeReviewTests.cs", ["Anmeldung", "Fehler", "bei"], "output of a German system"),
        ("tests/ItDoku.Tests/CompanyDocumentTests.cs", ["Größe"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/CompanyTemplateTests.cs", ["Müller", "Straße", "Söhne", "Örtchen"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/CustomerProfileTests.cs", ["Kennwort", "Passwort"], "redaction of German free text"),
        ("tests/ItDoku.Tests/CustomerVaultTests.cs", ["pässword-ä€", "ä€😀"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/DeviceShellTests.cs", ["Passwört"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/ExcelExportTests.Renderer.cs", ["äöü"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/FirewallApiTests.cs", ["zzzqä"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/FirewallTests.cs", ["Administratorkennwort", "Geheimnis", "Kennwort", "kennwort", "schlüssel"], "redaction of German free text"),
        ("tests/ItDoku.Tests/HpeWsapiTests.cs", ["Kennwört", "nicht in Ordnung"], "non-ASCII input on purpose, test of the translation"),
        ("tests/ItDoku.Tests/LinuxTests.cs", ["Kennwort"], "output of a German system"),
        ("tests/ItDoku.Tests/NetCliTests.cs", ["Administratorkennwort", "Geheimnis", "Kennwort", "Kennwortrichtlinie", "Kennwört", "Wartungspasswort"], "redaction of German free text, non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/OmadaTests.cs", ["zzzqaä"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/OntapFixtures.cs", ["Benutzer", "Domänen"], "output of a German system"),
        ("tests/ItDoku.Tests/OntapTests.cs", ["Benutzer", "Domänen", "Kennwört"], "output of a German system"),
        ("tests/ItDoku.Tests/PanOsFixtures.cs", ["Kennwort"], "redaction of German free text"),
        ("tests/ItDoku.Tests/PowerStoreTests.cs", ["Passwört"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/RedactionTests.Limits.cs", ["Prüfung äöü ß"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/SafeDnsClientTests.cs", ["zzzqä"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/SantricityTests.cs", ["Kennwört"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/SecurityReviewTests.cs", ["Fehler", "Netzwerkpfad", "gefunden", "nicht"], "output of a German system"),
        ("tests/ItDoku.Tests/SnmpCaptureTests.cs", ["Gebäude"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/SnmpCollectorTests.cs", ["zzzqä"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/StorageCliCollectorTests.cs", ["Kennwort", "Kennwortrichtlinie"], "redaction of German free text"),
        ("tests/ItDoku.Tests/SynologyFixtures.cs", ["Kennwort"], "redaction of German free text"),
        ("tests/ItDoku.Tests/SynologyTests.cs", ["Kennwört"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/TextsTests.cs", ["fehlt", "firma", "kunde", "mit", "nur", "siehe"], "tests of the translation"),
        ("tests/ItDoku.Tests/UniFiFixtures.cs", ["ö<&>"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/UnityTests.cs", ["Kennwört"], "non-ASCII input on purpose"),
        ("tests/ItDoku.Tests/WizardLanguageTests.cs", ["Kein"], "tests of the translation"),
        ("tests/ItDoku.Tests/WizardViewModelTests.cs", ["kennwört", "mit", "schlüssel"], "non-ASCII input on purpose"),
    ];

    [GeneratedRegex("[äöüßÄÖÜ„]")]
    private static partial Regex Umlaut();

    // Words that do not exist in English and do not occur as part of a name in the code.
    [GeneratedRegex(@"\b(und|oder|nicht|kein|keine|keinen|wird|werden|wurde|wurden|ist|sind|mit|auf|aus|bei|von|vom|zum|zur|dem|eine|einen|einer|eines|nur|auch|noch|wenn|dann|sonst|nach|ohne|durch|"
                    + @"Kunde\w*|Laufwerk\w*|Kennwort\w*|Passwort\w*|Zertifikat\w*|Speicher\w*|Netzwerk\w*|Dokumente|Datei\w*|Ordner\w*|Fehler\w*|Benutzer\w*|Gegenprobe|Etappe|fehlt|gelesen|liest|"
                    + @"Vorlage\w*|Drucker|Adressen|Dienste|Seiten|erlaubt|abgelaufen|Tage|Stunden|Zeilen|Lizenz\w*|Firma|Anmeldung|Aufgabe\w*|Notiz|Beschreibung|geheim\w*|kaputt|falsch\w*|alle|asynchron|Bericht|fremd\w*|echt|anderswo|woanders|Einleitung|Ausgabe|Antwort|Anfragen|abgelehnt|unbekannt\w*|verboten|Vermerk|"
                    + @"Sitzung\w*|Hersteller|Nachbar\w*|Techniker|Redaktion|vorher|beendet|Zugriff\w*|gefunden|wert|weiter|siehe|Zustand|Rechner|Drucker|Notiz|morgen|monatlich|Abschnitt\w*)\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GermanWord();

    private static bool LooksGerman(string line) => Umlaut().IsMatch(line) || GermanWord().IsMatch(line.Replace("MIT", "", StringComparison.Ordinal)); // the license

    private static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ItDoku.slnx"))) dir = dir.Parent;
        Assert.NotNull(dir);
        return dir.FullName;
    }

    private static IEnumerable<string> Files(string dir)
    {
        foreach (var f in Directory.EnumerateFiles(dir).Where(f => Extensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))) yield return f;
        foreach (var d in Directory.EnumerateDirectories(dir).Where(d => !SkippedFolders.Contains(Path.GetFileName(d), StringComparer.OrdinalIgnoreCase)))
            foreach (var f in Files(d)) yield return f;
    }

    [Fact]
    public void Repository_contains_no_german_outside_the_language_files()
    {
        var root = Root();
        var found = new List<string>();
        var used = new HashSet<(string, string)>();
        var count = 0;
        foreach (var path in Files(root))
        {
            var name = Path.GetRelativePath(root, path).Replace('\\', '/');
            if (SkippedFiles.Any(s => name.EndsWith(s, StringComparison.Ordinal))) continue;
            count++;
            var allowed = Allowed.Where(x => x.File == name).SelectMany(x => x.Words).ToList();
            var number = 0;
            foreach (var line in File.ReadLines(path))
            {
                number++;
                // Longest first, so that "Kennwort" does not leave the rest of "Kennwortrichtlinie".
                var rest = line;
                foreach (var word in allowed.OrderByDescending(w => w.Length).Where(w => rest.Contains(w, StringComparison.Ordinal)))
                {
                    used.Add((name, word));
                    rest = rest.Replace(word, "", StringComparison.Ordinal);
                }
                if (LooksGerman(rest)) found.Add($"{name}:{number}: {line.Trim()[..Math.Min(line.Trim().Length, 160)]}");
            }
        }
        Assert.True(count > 300, $"only {count} files checked");
        Assert.True(found.Count == 0, $"{found.Count} lines look German:\n" + string.Join("\n", found.Take(200)));
        // An exception nobody needs any more would hide new German text.
        Assert.Equal([], Allowed.SelectMany(a => a.Words.Where(w => !used.Contains((a.File, w))).Select(w => $"{a.File}: {w}")));
    }

    [Theory]
    [InlineData("// Gerät nicht lesbar", true)]
    [InlineData("Assert.Fail(\"fehlt\");", true)]
    [InlineData("// This device could not be read (status: failed).", false)]
    [InlineData("public string? Description { get; } // for the note", false)]
    public void Check_recognizes_german(string line, bool german) => Assert.Equal(german, LooksGerman(line));
}
