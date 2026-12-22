using ItDoku.Collectors.Firewall;
using ItDoku.Collectors.NetCli;
using ItDoku.Collectors.StorageApi;
using ItDoku.Collectors.StorageCli;
using ItDoku.Collectors.Wlan;
using ItDoku.Core.Model;

namespace ItDoku.Cli;

/// <summary>Help of the command line, one embedded file per language (Help/en.txt, Help/de.txt).</summary>
internal static class HelpText
{
    public static string Current => For(Texts.Current);

    /// <summary>Platforms and defaults come from the code, so that the help cannot name outdated ones.</summary>
    internal static string For(Language language) => Template(language)
        .Replace("{netPlatforms}", string.Join(", ", NetPlatforms.Ids))
        .Replace("{storagePlatforms}", string.Join(", ", StoragePlatforms.Ids))
        .Replace("{storageApiPlatforms}", string.Join(", ", StorageApiPlatforms.Ids))
        .Replace("{firewallPlatforms}", string.Join(", ", FirewallPlatforms.All.Select(p => $"{p.Id}, Port {p.DefaultPort}")))
        .Replace("{wlanPlatforms}", string.Join(", ", WlanPlatforms.All.Select(p => $"{p.Id}, Port {p.DefaultPort}")))
        .Replace("{upsRuntime}", UpsThresholds.DefaultRuntimeMinutes.ToString(Texts.Culture))
        .Replace("{upsLoad}", UpsThresholds.DefaultLoadPercent.ToString(Texts.Culture))
        .Replace("{upsBatteryAge}", UpsThresholds.DefaultBatteryAgeYears.ToString(Texts.Culture))
        .Replace("{uplinkMacs}", NetworkMapSettings.DefaultUplinkMacs.ToString(Texts.Culture));

    private static string Template(Language language)
    {
        var name = $"ItDoku.Cli.Help.{(language == Language.German ? "de" : "en")}.txt";
        using var stream = typeof(HelpText).Assembly.GetManifestResourceStream(name)
                           ?? throw new InvalidOperationException($"Help file {name} is missing in the program.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().TrimEnd();
    }
}
