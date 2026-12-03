using System.Security;
using ItDoku.Collectors.Discovery;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Transports.Preflight;

namespace ItDoku.Cli;

internal static class CliMain
{
    public static async Task<int> RunAsync(string[] args)
    {
        var command = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler onCancel = (_, e) =>
        {
            // Erstes Strg+C: geordnet abbrechen (Rohdaten bleiben erhalten); zweites: sofort beenden.
            if (cts.IsCancellationRequested) return;
            e.Cancel = true;
            cts.Cancel();
            Console.WriteLine("Abbruch angefordert … (nochmals Strg+C beendet sofort)");
        };
        Console.CancelKeyPress += onCancel;
        try
        {
            // "preflight <Ordner>" ist die dokumentierte Kurzform (Spurentest, CLAUDE.md).
            var rest = args.Skip(1).ToArray();
            if (command == "preflight" && rest is [var folder] && !folder.StartsWith("--", StringComparison.Ordinal))
                rest = ["--output", folder];
            if (!AllowedOptions.TryGetValue(command, out var allowed))
                return command is "help" or "--help" or "-h" or "/?" ? Help() : Help(1);
            var opts = Options.Parse(rest, allowed);
            return command switch
            {
                "preflight" => Preflight(opts),
                "run" => await Run(opts, cts.Token),
                "forget" => Forget(opts),
                "compare" => Compare(opts, cts.Token),
                _ => Report(opts),
            };
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("Abgebrochen.");
            return 2;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException
                                       or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Fehler: " + ex.Message);
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= onCancel;
        }
    }

    // Ein Tippfehler wie "--exlcude" darf nicht still ignoriert werden (der Host würde sonst abgefragt).
    private static readonly Dictionary<string, string[]> AllowedOptions = new(StringComparer.Ordinal)
    {
        ["preflight"] = ["output"],
        ["run"] = ["customer", "range", "exclude", "target", "user", "purpose", "storage-device", "token", "snmp-user", "snmp-auth", "snmp-priv", "snmp-community", "output", "rvtools", "ups-runtime", "ups-load", "ups-battery-age", "uplink-macs", "mitschnitt", "ssh-key", "linux-sudo", "network-device", "enable", "firewall-device", "firewall-key", "wlan-device", "wlan-key"],
        ["report"] = ["run", "customer"],
        ["forget"] = ["customer", "output", "target"],
        ["compare"] = ["run", "old"],
    };

    private static int Preflight(Options o)
    {
        var output = o.Single("output") ?? RunPlanning.DefaultOutputDirectory;
        var results = PreflightRunner.Run(output);
        foreach (var r in results)
            Console.WriteLine($"[{Label(r.Status)}] {r.Name}: {r.Message}");
        return results.Any(r => r.Status == CheckStatus.Error) ? 1 : 0;
    }

    /// <summary>
    /// Gespeicherte TLS-Zertifikate und SSH-Host-Schlüssel eines Kunden anzeigen (ohne --target) oder vergessen.
    /// Ein --target ohne Treffer ist ein Fehler, damit ein Tippfehler nicht still „erledigt“ meldet.
    /// </summary>
    private static int Forget(Options o)
    {
        var customer = o.Single("customer") ?? throw new ArgumentException("--customer fehlt");
        var output = o.Single("output") ?? RunPlanning.DefaultOutputDirectory;
        var peers = KnownPeers.List(output, customer);
        var targets = o.Many("target");
        Console.WriteLine($"Kundenordner: {Path.GetFullPath(RunStore.CustomerDirectory(output, customer))}");
        if (targets.Count == 0)
        {
            if (peers.Count == 0) Console.WriteLine("Keine gespeicherten Zertifikate oder Host-Schlüssel.");
            foreach (var p in peers) Console.WriteLine($"{p.Kind,-18} {p.Key,-28} {p.Fingerprint}");
            return 0;
        }
        var chosen = new List<KnownPeer>();
        foreach (var target in targets)
        {
            var matches = KnownPeers.Matching(peers, target);
            if (matches.Count == 0) throw new ArgumentException($"--target {target}: kein gespeicherter Eintrag (ohne --target werden alle aufgelistet)");
            chosen.AddRange(matches);
        }
        chosen = [.. chosen.Distinct()];
        foreach (var p in chosen) Console.WriteLine($"Vergessen: {p.Kind} {p.Key} ({p.Fingerprint})");
        Console.WriteLine($"{KnownPeers.Forget(output, customer, chosen)} Einträge vergessen; beim nächsten Kontakt gelten diese Geräte wieder als neu.");
        return 0;
    }

    /// <summary>
    /// Einträge aus --network-device, --storage-device, --firewall-device bzw. --wlan-device; eine Plattform einer anderen Art ist ein
    /// Tippfehler (unbekannte Plattformen meldet die Prüfung der Geräteliste).
    /// </summary>
    private static List<NetworkDeviceEntry> DeviceOption(Options o, string option)
    {
        var entries = o.Many(option).SelectMany(e => RunPlanning.ParseNetworkDevices(e)).ToList();
        foreach (var e in entries)
        {
            var (belongs, what) = ItDoku.Collectors.Engine.DeviceList.CliOption(e.Platform) ?? (option, "");
            if (belongs != option)
                throw new ArgumentException($"--{option} {e.Address}={e.Platform}: {what}, dafür --{belongs}");
        }
        return entries;
    }

    private static async Task<int> Run(Options o, CancellationToken ct)
    {
        var project = new ProjectDefinition
        {
            Customer = o.Single("customer") ?? throw new ArgumentException("--customer fehlt"),
            Ranges = o.Many("range"),
            Exclusions = o.Many("exclude"),
            OutputDirectory = o.Single("output") ?? RunPlanning.DefaultOutputDirectory,
            RvToolsFiles = o.Many("rvtools").Select(FullPath).ToList(),
            Ups = new UpsThresholds
            {
                RuntimeMinutes = Number(o, "ups-runtime") ?? UpsThresholds.DefaultRuntimeMinutes,
                LoadPercent = Number(o, "ups-load") ?? UpsThresholds.DefaultLoadPercent,
                BatteryAgeYears = Number(o, "ups-battery-age") ?? UpsThresholds.DefaultBatteryAgeYears,
            },
            Map = new NetworkMapSettings { UplinkMacs = Number(o, "uplink-macs") ?? NetworkMapSettings.DefaultUplinkMacs },
            SnmpCapture = o.Single("mitschnitt") switch
            {
                null => SnmpCaptureMode.Off,
                "gelesen" => SnmpCaptureMode.Read,
                "hersteller" => SnmpCaptureMode.VendorTree,
                _ => throw new ArgumentException("--mitschnitt: erlaubt sind gelesen, hersteller"),
            },
            LinuxSudo = o.Single("linux-sudo") switch
            {
                null or "nein" => false,
                "ja" => true,
                _ => throw new ArgumentException("--linux-sudo: erlaubt sind ja, nein"),
            },
            // Eine Liste für Netzwerkgeräte, Speichersysteme und Firewalls: die Plattform entscheidet; die Option muss zu ihr passen.
            NetworkDevices = [.. DeviceOption(o, "network-device"), .. DeviceOption(o, "storage-device"), .. DeviceOption(o, "firewall-device"), .. DeviceOption(o, "wlan-device")],
        };
        var explicitTargets = o.Many("target");
        var problems = RunPlanning.Validate(project, explicitTargets);
        if (problems.Count > 0)
            throw new ArgumentException(string.Join(" ", problems));

        // Vor der Kennwortabfrage prüfen, damit ein Tippfehler nicht erst nach der Eingabe auffällt.
        var purpose = CredentialPurposes.Parse(o.Single("purpose"))
                      ?? throw new ArgumentException("--purpose: erlaubt sind alle, windows, bmc, virtualisierung, linux, netzwerk, speicher, firewall, wlan");
        if (purpose != CredentialPurpose.All && o.Single("user") is null)
            throw new ArgumentException("--purpose gilt für das Profil aus --user");
        // SSH-Schlüssel gehen nur an Linux, Netzwerkgeräte oder Speichersysteme; ohne --purpose an Linux (bisheriges Verhalten).
        var keyFile = o.Single("ssh-key") is { } key ? FullPath(key) : null;
        if (keyFile is not null && (o.Single("user") is null
                                    || o.Single("purpose") is not null && purpose is not (CredentialPurpose.Linux or CredentialPurpose.Network or CredentialPurpose.Storage)))
            throw new ArgumentException("--ssh-key gilt für das Profil aus --user und nur für Linux, Netzwerkgeräte oder Speichersysteme (--purpose linux, netzwerk, speicher oder ohne --purpose)");
        if (keyFile is not null && o.Single("purpose") is null) purpose = CredentialPurpose.Linux;
        var withEnable = o.Single("enable") switch
        {
            null or "nein" => false,
            "ja" => true,
            _ => throw new ArgumentException("--enable: erlaubt sind ja, nein"),
        };
        if (withEnable && (o.Single("user") is null || purpose != CredentialPurpose.Network))
            throw new ArgumentException("--enable ja gilt nur für das Profil aus --user mit --purpose netzwerk");
        // Name im Protokoll nach dem Zweck, damit Ablehnungen an BMCs nicht als „Windows“ erscheinen.
        var profileName = purpose switch
        {
            CredentialPurpose.Bmc => "BMC", CredentialPurpose.Virtualization => "Virtualisierung", CredentialPurpose.Linux => "Linux",
            CredentialPurpose.Network => "Netzwerk", CredentialPurpose.Storage => "Speicher", CredentialPurpose.Firewall => "Firewall", CredentialPurpose.Wlan => "WLAN-Controller", _ => "Windows",
        };
        var userKind = keyFile is null ? CredentialKind.UserPassword : CredentialKind.SshKey;
        if (o.Single("user") is { } u
            && CollectorCatalog.ProfileProblem(new CredentialProfile { Name = profileName, Kind = userKind, UserName = u, Purpose = purpose, KeyFile = keyFile }) is { } problem)
            throw new ArgumentException(problem);
        // API-Schlüssel je Plattform (fortigate, panos, unifi bzw. omada), der Schlüssel wird abgefragt; geht nur an eingetragene Geräte dieser Plattform.
        var apiKeys = new List<(string Option, string Platform, CredentialPurpose Purpose)>();
        foreach (var (option, keyPurpose) in new[] { ("firewall-key", CredentialPurpose.Firewall), ("wlan-key", CredentialPurpose.Wlan) })
        {
            var platforms = o.Many(option).Select(k => k.Trim().ToLowerInvariant()).ToList();
            foreach (var platform in platforms)
                if (CollectorCatalog.ProfileProblem(KeyProfile(platform, keyPurpose, null)) is { } keyKindProblem)
                    throw new ArgumentException($"--{option}: {keyKindProblem}");
            if (platforms.Distinct(StringComparer.Ordinal).Count() < platforms.Count)
                throw new ArgumentException($"--{option}: je Plattform ein Schlüssel");
            apiKeys.AddRange(platforms.Select(p => (option, p, keyPurpose)));
        }
        var tokenIds = o.Many("token");
        foreach (var id in tokenIds)
            if (CollectorCatalog.ProfileProblem(TokenProfile(id, null)) is { } tokenProblem)
                throw new ArgumentException("--token: " + tokenProblem);
        for (var i = 1; i < tokenIds.Count; i++)
            if (ProxmoxTokens.DuplicateProblem(tokenIds.Take(i), tokenIds[i]) is { } duplicate)
                throw new ArgumentException("--token: " + duplicate);
        var snmpUsers = o.Many("snmp-user");
        var snmpCommunities = o.Many("snmp-community");
        var snmpAuth = SnmpProfiles.DefaultAuth;
        var snmpPriv = SnmpProfiles.DefaultPriv;
        if (o.Single("snmp-auth") is { } authName && !SnmpProfiles.AuthNames.TryGetValue(authName, out snmpAuth))
            throw new ArgumentException("--snmp-auth: erlaubt sind " + string.Join(", ", SnmpProfiles.AuthNames.Keys));
        if (o.Single("snmp-priv") is { } privName && !SnmpProfiles.PrivNames.TryGetValue(privName, out snmpPriv))
            throw new ArgumentException("--snmp-priv: erlaubt sind " + string.Join(", ", SnmpProfiles.PrivNames.Keys));
        if ((o.Single("snmp-auth") ?? o.Single("snmp-priv")) is not null && snmpUsers.Count == 0)
            throw new ArgumentException("--snmp-auth und --snmp-priv gelten für die Profile aus --snmp-user");
        foreach (var name in snmpUsers)
            if (CollectorCatalog.ProfileProblem(SnmpV3Profile(name, snmpAuth, snmpPriv, null, null)) is { } snmpProblem)
                throw new ArgumentException("--snmp-user: " + snmpProblem);
        if (snmpUsers.Distinct(StringComparer.Ordinal).Count() < snmpUsers.Count || snmpCommunities.Distinct(StringComparer.OrdinalIgnoreCase).Count() < snmpCommunities.Count)
            throw new ArgumentException("--snmp-user bzw. --snmp-community doppelt angegeben");
        if (snmpCommunities.Count > 0)
            Console.Error.WriteLine("Hinweis: SNMPv2c überträgt Community und gelesene Daten unverschlüsselt; wo möglich --snmp-user (SNMPv3) verwenden.");
        // Eine eingetragene Firewall bzw. ein Controller ohne passendes Profil fehlte sonst still im Dokument.
        foreach (var hint in RunPlanning.ListingsWithoutProfile(project.NetworkDevices, apiKeys.Select(k => k.Platform).ToList(),
                     o.Single("user") is null ? null : purpose, o.Single("user")))
            Console.Error.WriteLine("Hinweis: " + hint);
        // Proxmox wird nur über die Suche erkannt (Kennung auf Port 8006); feste Ziele werden nicht abgetastet.
        if (tokenIds.Count > 0 && explicitTargets.Count > 0)
            Console.Error.WriteLine("Hinweis: Mit --target wird Proxmox nicht erkannt; für Proxmox die Server über --range angeben.");
        if (project.SnmpCapture == SnmpCaptureMode.VendorTree)
            Console.Error.WriteLine("Achtung: --mitschnitt hersteller liest den ganzen Herstellerbaum jedes SNMP-Geräts, auch Objekte, die ITDoku sonst "
                                    + "nicht liest. Gesperrte Bereiche bleiben außen vor, bei unbekannten Herstellern kann es aber Objekte geben, die beim "
                                    + "Lesen etwas auslösen. Nur mit Zustimmung des Kunden; Freitexte im Mitschnitt vor der Weitergabe prüfen.");
        if (project.LinuxSudo)
            Console.Error.WriteLine("Hinweis: --linux-sudo ja: Das Linux-Skript ruft einzelne Lesebefehle mit „sudo -n“ auf. Steht das Konto nicht in "
                                    + "sudoers, meldet sudo jeden Versuch im Auth-Log und per Mail an root; nur nach Absprache mit dem Kunden.");

        var profiles = new List<CredentialProfile>();
        if (o.Single("user") is { } user)
        {
            Console.Write(keyFile is null ? $"Kennwort für {user}: " : $"Passphrase des Schlüssels für {user} (leer, wenn keine): ");
            var userSecret = ReadSecret();
            SecureString? enableSecret = null;
            if (withEnable)
            {
                Console.Write("enable-Kennwort (Cisco IOS): ");
                enableSecret = ReadSecret();
            }
            var userProfile = new CredentialProfile
            {
                Name = profileName, Kind = userKind, UserName = user, Secret = userSecret, Purpose = purpose, KeyFile = keyFile, EnableSecret = enableSecret,
            };
            if (purpose is CredentialPurpose.Firewall or CredentialPurpose.Wlan && CollectorCatalog.ProfileProblem(userProfile) is { } secretProblem)
            {
                userSecret.Dispose();
                throw new ArgumentException("--user: " + secretProblem);
            }
            profiles.Add(userProfile);
        }
        foreach (var (option, label, keyPurpose) in apiKeys)
        {
            Console.Write($"API-Schlüssel für {label}: ");
            var apiKey = ReadSecret();
            var keyProfile = KeyProfile(label, keyPurpose, apiKey);
            if (CollectorCatalog.ProfileProblem(keyProfile) is { } keyProblem)
            {
                apiKey.Dispose();
                throw new ArgumentException($"--{option}: {keyProblem}");
            }
            profiles.Add(keyProfile);
        }
        foreach (var id in tokenIds)
        {
            Console.Write($"Secret für {id}: ");
            var secret = ReadSecret();
            if (!ProxmoxTokens.IsValidSecret(secret))
            {
                secret.Dispose();
                throw new ArgumentException("--token: " + ProxmoxTokens.SecretProblem);
            }
            profiles.Add(TokenProfile(id, secret));
        }
        foreach (var name in snmpUsers)
        {
            Console.Write($"Auth-Passphrase für SNMPv3-Benutzer {name}: ");
            var auth = ReadSecret();
            Console.Write($"Privacy-Passphrase für SNMPv3-Benutzer {name}: ");
            var priv = ReadSecret();
            if (!SnmpProfiles.IsValidPassphrase(auth) || !SnmpProfiles.IsValidPassphrase(priv))
            {
                auth.Dispose();
                priv.Dispose();
                throw new ArgumentException("--snmp-user: " + SnmpProfiles.PassphraseProblem);
            }
            profiles.Add(SnmpV3Profile(name, snmpAuth, snmpPriv, auth, priv));
        }
        foreach (var label in snmpCommunities)
        {
            Console.Write($"Community für {label}: ");
            var community = ReadSecret();
            if (community.Length == 0)
            {
                community.Dispose();
                throw new ArgumentException("--snmp-community: Community fehlt");
            }
            // Die Bezeichnung wird Profilname (Protokoll, Rohdaten, Dokument): nicht die Community selbst.
            if (CredentialProfile.SecretEquals(community, label))
            {
                community.Dispose();
                throw new ArgumentException("--snmp-community: Bezeichnung ist gleich der Community. Bitte eine Bezeichnung wie „intern“ angeben, nicht die Community selbst.");
            }
            profiles.Add(new CredentialProfile { Name = "SNMP " + label, Kind = CredentialKind.SnmpCommunity, Secret = community });
        }

        var progress = new ConsoleProgress();
        using var session = new RunSession(project, progress);
        Console.WriteLine($"Laufordner: {session.Store.Directory}");

        // Nur RVTools-Import (kein Bereich, kein Ziel): keine Suche, keine Verbindung.
        IReadOnlyList<Target> targets = explicitTargets.Count > 0 ? RunPlanning.ManualTargets(explicitTargets)
            : project.Ranges.Count == 0 ? []
            : await session.DiscoverAsync(new DiscoveryOptions(), ct);

        var outputs = await session.CollectAsync(targets, profiles, ct);
        var files = ReportWriter.WriteAll(session.Store.Directory, project.Customer, session.Started);
        Console.WriteLine($"Word: {files.Word}");
        Console.WriteLine($"HTML: {files.Html}");
        return outputs.Any(r => r.Status == CollectStatus.Failed) ? 3 : 0;
    }

    private static int Report(Options o)
    {
        var dir = o.Single("run") ?? throw new ArgumentException("--run <Laufordner> fehlt");
        // Kunde und Datum aus run.json; der Ordner kann umbenannt oder kopiert sein (Erstelldatum ändert sich beim Kopieren).
        var info = RunInfo.Read(dir);
        var customer = o.Single("customer") ?? info?.Customer
            ?? throw new ArgumentException("Kunde unbekannt (keine run.json im Laufordner): --customer angeben");
        var files = ReportWriter.WriteAll(dir, customer, info?.Started ?? DateTimeOffset.Now);
        Console.WriteLine($"Word: {files.Word}");
        Console.WriteLine($"HTML: {files.Html}");
        return 0;
    }

    private static int Compare(Options o, CancellationToken ct)
    {
        var dir = o.Single("run") ?? throw new ArgumentException("--run <Laufordner> fehlt");
        if (RunInfo.Read(dir) is null) throw new ArgumentException($"Keine lesbare run.json in {dir}: kein Laufordner von ITDoku?");
        var old = o.Single("old") ?? ItDoku.Report.Compare.CompareWriter.EarlierRuns(dir).FirstOrDefault()?.Directory
            ?? throw new ArgumentException("Kein früherer Lauf desselben Kunden neben diesem Laufordner: --old <Laufordner> angeben");
        var files = ItDoku.Report.Compare.CompareWriter.Write(old, dir, ct);
        Console.WriteLine($"Verglichen mit: {Path.GetFullPath(old)}");
        Console.WriteLine(files.Comparison.SummaryText + ".");
        Console.WriteLine($"Word: {files.Word}");
        Console.WriteLine($"HTML: {files.Html}");
        if (files.MainNote is { } note) Console.WriteLine("Hinweis: " + note);
        return 0;
    }

    /// <summary>Proxmox-API-Token: geht nur an Proxmox, der Zweck steht damit fest.</summary>
    private static CredentialProfile TokenProfile(string tokenId, System.Security.SecureString? secret) => new()
    {
        Name = "Proxmox " + tokenId, Kind = CredentialKind.ApiToken, UserName = tokenId, Secret = secret, Purpose = CredentialPurpose.Virtualization,
    };

    /// <summary>
    /// API-Schlüssel einer Plattform (Plattform-ID im Benutzerfeld): geht nur an eingetragene Geräte dieser Plattform. Eine unbekannte
    /// oder zur Option unpassende Plattform ergibt ein Profil, das <see cref="CollectorCatalog.ProfileProblem"/> mit Text ablehnt.
    /// </summary>
    private static CredentialProfile KeyProfile(string platform, CredentialPurpose purpose, System.Security.SecureString? secret) =>
        ApiKeyPlatforms.Find(platform) is { } known && known.Purpose == purpose
            ? ApiKeyPlatforms.Profile(known, secret)
            : new CredentialProfile { Name = platform, Kind = CredentialKind.ApiKey, UserName = platform, Secret = secret, Purpose = purpose };

    /// <summary>SNMPv3 (authPriv): geht nur an Netzwerkgeräte, der Zweck steht mit der Art fest.</summary>
    private static CredentialProfile SnmpV3Profile(string user, SnmpAuthProtocol auth, SnmpPrivProtocol priv, System.Security.SecureString? authSecret,
        System.Security.SecureString? privSecret) => new()
    {
        Name = "SNMPv3 " + user, Kind = CredentialKind.SnmpV3, UserName = user, SnmpAuth = auth, SnmpPriv = priv, Secret = authSecret, PrivacySecret = privSecret,
    };

    private static string FullPath(string file)
    {
        try
        {
            return Path.GetFullPath(file);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new ArgumentException($"--rvtools: ungültiger Pfad „{file}“");
        }
    }

    private static System.Security.SecureString ReadSecret()
    {
        var s = new System.Security.SecureString();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace && s.Length > 0) s.RemoveAt(s.Length - 1);
            else if (!char.IsControl(key.KeyChar)) s.AppendChar(key.KeyChar);
        }
        Console.WriteLine();
        s.MakeReadOnly();
        return s;
    }

    private static string Label(CheckStatus s) => s switch
    {
        CheckStatus.Ok => " OK ",
        CheckStatus.Info => "INFO",
        CheckStatus.Warning => "WARN",
        _ => "FEHL",
    };

    private static int Help(int exitCode = 0)
    {
        Console.WriteLine($"""
            itdoku-cli preflight [<Ordner> | --output <Ordner>]
                Vorabprüfung dieses Rechners.
            itdoku-cli run --customer <Name> --range <CIDR> [--range …] [--exclude <IP>] [--target <Host> …]
                           [--user <Benutzer> [--purpose alle|windows|bmc|virtualisierung|linux|netzwerk|speicher|firewall|wlan]
                            [--ssh-key <Datei>] [--enable ja|nein]]
                           [--linux-sudo ja|nein] [--network-device <Adresse=Plattform> …]
                           [--storage-device <Adresse=Plattform[:Port]> …] [--firewall-device <Adresse=Plattform[:Port]> …]
                           [--firewall-key fortigate|panos …] [--wlan-device <Adresse=Plattform[:Port][@ID]> …]
                           [--wlan-key unifi|omada …] [--output <Ordner>]
                           [--token <benutzer@realm!name> …] [--rvtools <Datei.xlsx> …]
                           [--snmp-user <Benutzer> … [--snmp-auth sha256|sha384|sha512|sha1|md5]
                            [--snmp-priv aes128|aes192|aes256|des]] [--snmp-community <Bezeichnung> …]
                           [--ups-runtime <Minuten>] [--ups-load <Prozent>] [--ups-battery-age <Jahre>]
                           [--uplink-macs <Anzahl>] [--mitschnitt gelesen|hersteller]
                Systeme suchen (oder nur --target abfragen), auslesen und Dokumente erzeugen.
                Ohne --user wird das angemeldete Konto verwendet (Kerberos). --purpose: wo das Profil
                versucht wird (Standard alle; bmc = nur Management-Boards, Konto ohne Domäne;
                virtualisierung (oder vsphere) = nur vCenter und ESXi; linux = nur Linux per SSH; netzwerk = nur
                Switches und Router per SSH-CLI; speicher = nur Speichersysteme per SSH-CLI oder API; „alle“ geht nie per SSH
                hinaus). --ssh-key: privater Schlüssel für das Profil aus --user (linux, netzwerk oder speicher; ohne
                --purpose linux); die Passphrase wird abgefragt. --enable ja: zusätzlich ein enable-Kennwort für
                Cisco IOS abfragen (nur mit --purpose netzwerk).
                Linux wird nur an Systemen gelesen, die die Suche (--range) mit einem Linux-SSH-Banner gefunden hat.
                --network-device / --storage-device <Adresse=Plattform>: Gerät für die SSH-CLI eintragen (auch ohne
                Suche). Netzwerk: {string.Join(", ", ItDoku.Collectors.NetCli.NetPlatforms.Ids)};
                Speicher: {string.Join(", ", ItDoku.Collectors.StorageCli.StoragePlatforms.Ids)}.
                Ohne Eintrag erkennt ITDoku die Plattform über SNMP oder (Cisco, Comware) den SSH-Banner.
                --storage-device <Adresse=Plattform[:Port]> mit {string.Join(", ", ItDoku.Collectors.StorageApi.StorageApiPlatforms.Ids)}:
                Speichersystem für das Lesen über seine API eintragen (Port 443, wenn keiner angegeben ist); die API
                wird nur an eingetragenen Systemen gelesen, mit einem Profil für speicher (Benutzer und Kennwort).
                --firewall-device <Adresse=Plattform[:Port]>: Firewall für das Lesen über ihre API eintragen
                ({string.Join(", ", ItDoku.Collectors.Firewall.FirewallPlatforms.All.Select(p => $"{p.Id}, Port {p.DefaultPort}"))}). Firewalls werden nur
                gelesen, wenn sie eingetragen sind. --firewall-key fortigate|panos: API-Schlüssel für diese Plattform (wird
                abgefragt); Sophos: --user mit --purpose firewall. Firewall-Profile gehen nur an eingetragene Firewalls.
                --wlan-device <Adresse=Plattform[:Port][@ID]>: WLAN-Controller eintragen
                ({string.Join(", ", ItDoku.Collectors.Wlan.WlanPlatforms.All.Select(p => $"{p.Id}, Port {p.DefaultPort}"))}; selbst betriebener UniFi-Controller meist
                unifi:8443, Omada-Hardware-Controller meist omada:443; nennt der Omada-Controller seine Omada-ID nicht ohne
                Anmeldung, sie anhängen: omada:443@<Omada-ID>; Aruba Instant mit der IPv4-Adresse des Conductor-AP).
                Ein Controller auf einem Windows- oder Linux-Server wird dort weiter wie bisher gelesen.
                --wlan-key unifi: API-Schlüssel (UniFi Network ab 10 für SSIDs und Netze; wird abgefragt); ältere Controller:
                --user (lokales Lesekonto ohne Zwei-Faktor) mit --purpose wlan. --wlan-key omada: API-Schlüssel mit Recht
                „View“ (ab Controller 6.4) oder Client-ID:Client-Secret einer Open-API-Anwendung mit Leserolle (wird abgefragt).
                Aruba (aruba-os8, aruba-instant): --user (lokales Konto mit Rolle read-only) mit --purpose wlan; an Instant
                nur, wenn die REST-API (allow-rest-api) antwortet. Cisco Catalyst 9800 (cisco-9800, RESTCONF): --user
                (lokales Konto, ab IOS-XE 17.5 Privilege 1 mit NACM-Leseregeln) mit --purpose wlan. Geht nur an
                eingetragene Controller.
                --linux-sudo ja: einzelne Lesebefehle mit „sudo -n“ (Firewall-Regeln, LVM, Seriennummer, Crontabs,
                Container); Standard nein. Ohne Eintrag in sudoers meldet sudo jeden Versuch an root.
                --token: Proxmox-API-Token (Secret wird abgefragt), geht nur an Proxmox-Server.
                --snmp-user: SNMPv3-Benutzer (Auth- und Privacy-Passphrase werden abgefragt; Standard
                sha256/aes128). --snmp-community: SNMPv2c mit einer Bezeichnung (nicht der Community selbst);
                die Community wird abgefragt; unverschlüsselt.
                SNMP-Profile gehen nur an Netzwerkgeräte und nicht erkannte Systeme, v3 vor v2c.
                --rvtools: RVTools-Export übernehmen; ohne --range und --target nur der Import.
                --ups-runtime <Minuten> (Standard {UpsThresholds.DefaultRuntimeMinutes}), --ups-load <Prozent> ({UpsThresholds.DefaultLoadPercent}), --ups-battery-age <Jahre> ({UpsThresholds.DefaultBatteryAgeYears}):
                ab wann das Dokument bei USVs auf knappe Laufzeit, hohe Last oder alte Batterien hinweist.
                --uplink-macs <Anzahl> (Standard {NetworkMapSettings.DefaultUplinkMacs}): Netzwerkkarte; ein Port ohne LLDP/CDP-Nachbarn mit so
                vielen MAC-Adressen gilt als Uplink (bekannte Systeme werden ihm nur zugeordnet, wenn es keinen anderen Port gibt).
                --mitschnitt: SNMP-Werte jedes SNMP-Geräts (Netzwerk, USV, Speicher) pseudonymisiert als snmprec-Datei im
                Laufordner (mitschnitt\) ablegen, für neue Geräteprofile. gelesen = nur was ITDoku ohnehin liest;
                hersteller = zusätzlich der ganze Herstellerbaum ohne die gesperrten Bereiche (liest mehr als sonst;
                nur mit Zustimmung des Kunden).
            itdoku-cli report --run <Laufordner> [--customer <Name>]
                Dokumente aus vorhandenen Rohdaten neu erzeugen.
            itdoku-cli compare --run <Laufordner> [--old <früherer Laufordner>]
                Änderungsbericht (Word und HTML) zwischen zwei Läufen desselben Kunden im Ordner von --run anlegen.
                Ohne --old: der vorherige Lauf im selben Kundenordner. Was in einem der Läufe nicht gelesen wurde,
                gilt als „nicht vergleichbar“, nie als entfernt.
            itdoku-cli forget --customer <Name> [--output <Ordner>] [--target <Adresse[:Port]> …]
                Gespeicherte TLS-Zertifikate und SSH-Host-Schlüssel des Kunden auflisten (ohne --target) oder
                vergessen. Adresse:Port trifft ein Zertifikat, eine bloße Adresse alle Zertifikate dieser Adresse und
                ihren SSH-Host-Schlüssel. Nur bei bekanntem Wechsel (Firmware-Update, neues Zertifikat, HA-Partner):
                beim nächsten Kontakt gilt das Gerät wieder als neu. Nicht während eines Laufs desselben Kunden.
            """);
        return exitCode;
    }

    private static int? Number(Options o, string key) =>
        o.Single(key) is not { } text ? null
        : int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n
        : throw new ArgumentException($"--{key}: ganze Zahl erwartet");

    private sealed class ConsoleProgress : IProgress<RunEvent>
    {
        private readonly Lock _lock = new();

        public void Report(RunEvent e)
        {
            lock (_lock)
            {
                Console.ForegroundColor = e.Level switch
                {
                    RunEventLevel.Error => ConsoleColor.Red,
                    RunEventLevel.Warning => ConsoleColor.Yellow,
                    RunEventLevel.Success => ConsoleColor.Green,
                    RunEventLevel.Step => ConsoleColor.Gray,
                    _ => ConsoleColor.White,
                };
                Console.WriteLine(e.Format());
                Console.ResetColor();
            }
        }
    }

    private sealed class Options
    {
        private readonly Dictionary<string, List<string>> _values = new(StringComparer.OrdinalIgnoreCase);

        public static Options Parse(IEnumerable<string> args, IReadOnlyCollection<string> allowed)
        {
            var o = new Options();
            string? key = null;
            foreach (var a in args)
            {
                if (a.StartsWith("--", StringComparison.Ordinal))
                {
                    if (key is not null && o._values[key].Count == 0)
                        throw new ArgumentException($"--{key} ohne Wert");
                    key = a[2..];
                    if (!allowed.Contains(key, StringComparer.OrdinalIgnoreCase))
                        throw new ArgumentException($"Unbekannte Option --{key} (erlaubt: {string.Join(", ", allowed.Select(k => "--" + k))})");
                    if (!o._values.ContainsKey(key)) o._values[key] = [];
                }
                else if (key is not null)
                {
                    o._values[key].Add(a);
                }
                else
                {
                    throw new ArgumentException($"Unerwartetes Argument: {a}");
                }
            }
            if (key is not null && o._values[key].Count == 0)
                throw new ArgumentException($"--{key} ohne Wert");
            return o;
        }

        public string? Single(string key) => _values.TryGetValue(key, out var v) && v.Count > 0 ? v[^1] : null;
        public List<string> Many(string key) => _values.TryGetValue(key, out var v) ? [.. v] : [];
    }
}
