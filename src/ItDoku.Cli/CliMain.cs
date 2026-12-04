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
                "run" => await RunAndForget(opts, cts.Token),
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
        ["run"] = ["customer", "kunde", "rueckfrage", "range", "exclude", "target", "user", "purpose", "storage-device", "token", "snmp-user", "snmp-auth", "snmp-priv", "snmp-community", "output", "rvtools", "ups-runtime", "ups-load", "ups-battery-age", "uplink-macs", "mitschnitt", "ssh-key", "linux-sudo", "network-device", "enable", "firewall-device", "firewall-key", "wlan-device", "wlan-key", "dns", "excel"],
        ["report"] = ["run", "customer", "excel"],
        ["forget"] = ["customer", "output", "target"],
        ["compare"] = ["run", "old", "excel"],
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

    /// <summary>Geheimnisse nicht länger im Speicher als der Lauf, auch nach einem Fehler oder Abbruch.</summary>
    private static async Task<int> RunAndForget(Options o, CancellationToken ct)
    {
        var profiles = new List<CredentialProfile>();
        try
        {
            return await Run(o, profiles, ct);
        }
        finally
        {
            foreach (var p in profiles) p.DisposeSecrets();
        }
    }

    private static async Task<int> Run(Options o, List<CredentialProfile> profiles, CancellationToken ct)
    {
        // --kunde: Projektangaben aus dem Kundenprofil (kunde.json); vor jeder Abfrage geladen, damit ein Fehler gleich auffällt.
        var saved = o.Single("kunde") is { } kunde ? LoadProfile(o, kunde) : null;
        // Vor dem Lauf geprüft: Ein Tippfehler soll nicht erst nach Stunden der Abfrage auffallen.
        var excel = Excel(o);
        var confirm = o.Single("rueckfrage") switch
        {
            null or "ja" => true,
            "nein" => false,
            _ => throw new ArgumentException("--rueckfrage: erlaubt sind ja, nein"),
        };
        if (saved is null && o.Single("rueckfrage") is not null) throw new ArgumentException("--rueckfrage gilt nur mit --kunde");
        var overrides = new ProfileOverrides(Number(o, "ups-runtime"), Number(o, "ups-load"), Number(o, "ups-battery-age"), Number(o, "uplink-macs"));
        var project = new ProjectDefinition
        {
            Customer = saved?.Customer ?? o.Single("customer") ?? throw new ArgumentException("--customer (oder --kunde) fehlt"),
            Ranges = o.Many("range"),
            Exclusions = o.Many("exclude"),
            DnsServers = o.Many("dns"),
            OutputDirectory = o.Single("output") ?? RunPlanning.DefaultOutputDirectory,
            RvToolsFiles = o.Many("rvtools").Select(FullPath).ToList(),
            Ups = new UpsThresholds
            {
                RuntimeMinutes = overrides.UpsRuntimeMinutes ?? UpsThresholds.DefaultRuntimeMinutes,
                LoadPercent = overrides.UpsLoadPercent ?? UpsThresholds.DefaultLoadPercent,
                BatteryAgeYears = overrides.UpsBatteryAgeYears ?? UpsThresholds.DefaultBatteryAgeYears,
            },
            Map = new NetworkMapSettings { UplinkMacs = overrides.UplinkMacs ?? NetworkMapSettings.DefaultUplinkMacs },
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
        if (saved is not null) project = ProfileRun.Project(saved, project, overrides);
        // Mit Profil: dessen Systeme von Hand plus --target (die Suche bleibt, wie im Profil vorgesehen).
        var manualTargets = saved is null ? explicitTargets : ProfileRun.ManualTargets(saved, explicitTargets);
        // Vor Validate, das für einen reinen localhost-Lauf 127.0.0.1 als Zielbereich ergänzt (siehe ProfileRun.Discover).
        var enteredRanges = project.Ranges.ToList();
        var problems = RunPlanning.Validate(project, manualTargets);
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
        // Eine eingetragene Firewall bzw. ein Controller ohne passendes Profil fehlte sonst still im Dokument. Mit Kundenprofil
        // kommen weitere Zugangsprofile aus Tresor und Vorlagen; der Hinweis wäre dort oft falsch.
        if (saved is null)
            foreach (var hint in RunPlanning.ListingsWithoutProfile(project.NetworkDevices, apiKeys.Select(k => k.Platform).ToList(),
                         o.Single("user") is null ? null : purpose, o.Single("user")))
                Console.Error.WriteLine("Hinweis: " + hint);
        // Proxmox wird nur über die Suche erkannt (Kennung auf Port 8006); feste Ziele werden nicht abgetastet.
        if (saved is null && tokenIds.Count > 0 && explicitTargets.Count > 0)
            Console.Error.WriteLine("Hinweis: Mit --target wird Proxmox nicht erkannt; für Proxmox die Server über --range angeben.");
        if (project.SnmpCapture == SnmpCaptureMode.VendorTree)
            Console.Error.WriteLine("Achtung: --mitschnitt hersteller liest den ganzen Herstellerbaum jedes SNMP-Geräts, auch Objekte, die ITDoku sonst "
                                    + "nicht liest. Gesperrte Bereiche bleiben außen vor, bei unbekannten Herstellern kann es aber Objekte geben, die beim "
                                    + "Lesen etwas auslösen. Nur mit Zustimmung des Kunden; Freitexte im Mitschnitt vor der Weitergabe prüfen.");
        if (project.LinuxSudo)
            Console.Error.WriteLine("Hinweis: --linux-sudo ja: Das Linux-Skript ruft einzelne Lesebefehle mit „sudo -n“ auf. Steht das Konto nicht in "
                                    + "sudoers, meldet sudo jeden Versuch im Auth-Log und per Mail an root; nur nach Absprache mit dem Kunden.");

        // Was die Datei vorgibt, steht hier vor jeder Kennwortabfrage: kunde.json liegt auf dem Stick und kann verändert sein.
        var discover = saved is not null && ProfileRun.Discover(saved, enteredRanges, o.Many("range"));
        if (saved is not null) ShowPlan(saved, project, enteredRanges, manualTargets, discover, confirm);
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
        // Nach den Profilen der Befehlszeile: Ein gleichnamiges von dort gilt für diesen Lauf statt Tresor oder Vorlage.
        if (saved is not null)
        {
            ProfileCredentials(saved, project, profiles);
            // Erst jetzt sind alle Profile bekannt (Befehlszeile, Tresor, Vorlagen).
            foreach (var hint in ProfileRun.UnreadListings(project.NetworkDevices, profiles))
                Console.Error.WriteLine("Hinweis: " + Shown(hint));
        }

        var progress = new ConsoleProgress();
        using var session = new RunSession(project, progress);
        Console.WriteLine($"Laufordner: {session.Store.Directory}");

        IReadOnlyList<Target> targets;
        IReadOnlyCollection<string>? deselected = null;
        IReadOnlyList<NetworkDeviceEntry>? devices = null;
        if (saved is null)
        {
            // Nur RVTools-Import (kein Bereich, kein Ziel): keine Suche, keine Verbindung.
            targets = explicitTargets.Count > 0 ? RunPlanning.ManualTargets(explicitTargets)
                : project.Ranges.Count == 0 ? []
                : await session.DiscoverAsync(new DiscoveryOptions(), ct);
        }
        else
        {
            var discovered = discover ? await session.DiscoverAsync(new DiscoveryOptions(), ct) : [];
            var skipped = ProfileRun.Deselected(saved, manualTargets, project);
            targets = ProfileRun.Targets(discovered, manualTargets, skipped);
            // Nur gefundene: Wie im Assistenten sind abgewählt die Geräte, die gefunden, aber bewusst nicht gelesen wurden.
            deselected = skipped.Where(a => discovered.Any(t => DeviceList.SameAddress(t.Address, a))).ToList();
            devices = ProfileRun.Devices(project, saved, targets);
            var known = ProfileRun.Known(discovered, manualTargets, project);
            if (deselected.Count > 0) Console.WriteLine($"Laut Kundenprofil abgewählt (nicht gelesen): {Shown(string.Join(", ", deselected))}");
            if (ProfileRun.NewAddresses(saved, known) is { Count: > 0 } fresh) Console.WriteLine($"Neu (nicht im Kundenprofil): {Shown(string.Join(", ", fresh))}");
            SaveProfile(saved, project, enteredRanges, manualTargets, discover, known, profiles, session);
        }

        var outputs = await session.CollectAsync(targets, profiles, ct, deselected, devices);
        var files = ReportWriter.WriteWithCustomerRedaction(session.Store.Directory, project.Customer, session.Started, excel: excel);
        PrintFiles(files);
        return outputs.Any(r => r.Status == CollectStatus.Failed) ? 3 : 0;
    }

    private static CustomerProfile LoadProfile(Options o, string customer)
    {
        if (o.Single("customer") is not null)
            throw new ArgumentException("--kunde und --customer nicht zusammen: --kunde nimmt den Kunden aus dem Kundenprofil");
        var output = o.Single("output") ?? RunPlanning.DefaultOutputDirectory;
        var profile = CustomerProfiles.Load(output, customer)
                      ?? throw new ArgumentException($"Kein Kundenprofil für „{customer}“ in {Path.GetFullPath(output)}: Das Profil legt der Assistent beim ersten Lauf an; ohne Profil --customer verwenden");
        // Unbekannte Felder einer neueren Version gingen beim Zurückschreiben verloren; lieber gar nicht erst laufen.
        if (profile.Version > CustomerProfile.CurrentVersion)
            throw new IOException($"Das Kundenprofil stammt von einer neueren ITDoku-Version (Aufbau {profile.Version}); bitte diese verwenden.");
        return profile;
    }

    /// <summary>
    /// Zeigt vollständig, was aus dem Profil kommt und wohin Zugangsdaten gehen können, und fragt vor jeder Kennworteingabe nach
    /// (abschaltbar mit --rueckfrage nein, etwa für Skripte, die den Inhalt selbst prüfen). Im Assistenten steht all das sichtbar
    /// in den Feldern; hier soll eine veränderte kunde.json nicht unbemerkt Geräte unterschieben.
    /// </summary>
    private static void ShowPlan(CustomerProfile saved, ProjectDefinition project, IReadOnlyCollection<string> ranges,
        IReadOnlyCollection<string> manualTargets, bool discover, bool confirm)
    {
        static string List(IEnumerable<string> items) => items.Any() ? Shown(string.Join(", ", items)) : "–";
        Console.WriteLine($"Kundenprofil: {Shown(saved.Customer)}");
        Console.WriteLine($"  Zielbereiche:     {List(ranges)}" + (ranges.Count == 0 ? "" : discover ? " (wird durchsucht)" : " (nur Zielbereich, keine Suche)"));
        Console.WriteLine($"  Ausnahmen:        {List(project.Exclusions)}");
        Console.WriteLine($"  Systeme von Hand: {List(manualTargets)}");
        Console.WriteLine($"  Geräteliste:      {List(project.NetworkDevices.Select(e => $"{e.Address}={e.Platform}"))}");
        Console.WriteLine($"  DNS-Server:       {List(project.DnsServers)}");
        Console.WriteLine($"  Plattform je Gerät (aus dem Assistenten): {List(saved.DevicePlatforms.Where(e => DeviceList.Ids.Contains(e.Platform.Trim(), StringComparer.OrdinalIgnoreCase)).Select(e => $"{e.Address}={e.Platform}"))}");
        Console.WriteLine($"  Abgewählt:        {List(saved.Deselected)}");
        Console.WriteLine($"  Vorlagen:         {List(saved.Credentials.Select(c => $"{c.Name} [{Describe(c)}]"))}");
        if (!confirm) return;
        Console.Write("Mit diesen Angaben fortfahren (Zugangsdaten gehen an Geräte in diesen Bereichen)? [j/N] ");
        var answer = Console.ReadLine()?.Trim();
        if (!string.Equals(answer, "j", StringComparison.OrdinalIgnoreCase) && !string.Equals(answer, "ja", StringComparison.OrdinalIgnoreCase))
            throw new OperationCanceledException();
    }

    /// <summary>Art, Zweck, Benutzer, Schlüsseldatei und Bindung einer Vorlage, damit niemand ein Kennwort für den falschen Zweck eingibt.</summary>
    private static string Describe(SavedCredential c)
    {
        var parts = new List<string> { KindText(c.Kind) };
        if (c.Kind is CredentialKind.UserPassword or CredentialKind.SshKey) parts.Add("Zweck " + PurposeText(c.Purpose));
        if (c.UserName is { Length: > 0 } u && c.Kind is not (CredentialKind.SnmpCommunity or CredentialKind.ApiKey)) parts.Add(u);
        if (c.Kind == CredentialKind.ApiKey && c.UserName is { Length: > 0 } platform) parts.Add("für " + platform);
        if (c.KeyFile is { Length: > 0 } key) parts.Add("Schlüssel " + key);
        if (c.RestrictTo is { Count: > 0 } only) parts.Add("nur " + string.Join(", ", only));
        return string.Join(", ", parts);
    }

    private static string KindText(CredentialKind kind) => kind switch
    {
        CredentialKind.ApiToken => "Proxmox-Token", CredentialKind.SnmpV3 => "SNMPv3", CredentialKind.SnmpCommunity => "SNMP-Community",
        CredentialKind.SshKey => "SSH-Schlüssel", CredentialKind.ApiKey => "API-Schlüssel", _ => "Benutzer und Kennwort",
    };

    private static string PurposeText(CredentialPurpose purpose) => purpose switch
    {
        CredentialPurpose.Windows => "Windows", CredentialPurpose.Bmc => "BMC", CredentialPurpose.Virtualization => "Virtualisierung",
        CredentialPurpose.Linux => "Linux", CredentialPurpose.Network => "Netzwerk", CredentialPurpose.Storage => "Speicher",
        CredentialPurpose.Firewall => "Firewall", CredentialPurpose.Wlan => "WLAN", _ => "alle",
    };

    /// <summary>Text aus kunde.json für die Konsole: ohne Steuerzeichen, damit kein Name eine eigene Abfrage vortäuschen kann.</summary>
    private static string Shown(string? text) =>
        string.Concat((text ?? "").Select(c => char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.Control or System.Globalization.UnicodeCategory.Format
            or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator ? '?' : c));

    /// <summary>
    /// Zugangsprofile aus dem Tresor (Hauptkennwort wird abgefragt; leer: ohne Tresor) und für die übrigen Vorlagen des Profils
    /// das Geheimnis abfragen. Der Tresor wird nur gelesen, nie geschrieben; Sitzung und Einträge gleich wieder freigegeben.
    /// Gerätegebundene Vorlagen werden nicht verwendet (siehe <see cref="ProfileRun.Templates"/>).
    /// </summary>
    private static void ProfileCredentials(CustomerProfile saved, ProjectDefinition project, List<CredentialProfile> profiles)
    {
        var (usable, boundTemplates) = ProfileRun.Templates(saved.Credentials);
        var bound = boundTemplates.Select(b => b.Name).ToList();
        if (CustomerVaults.Exists(project.OutputDirectory, project.Customer))
        {
            Console.Write("Hauptkennwort des Tresors (leer: ohne Tresor): ");
            using var master = ReadSecret();
            if (master.Length > 0)
            {
                // Ein falsches Hauptkennwort ist ein Fehler (VaultUnlockException): kein stilles Weiter ohne die Profile.
                var (session, entries) = CustomerVaults.Open(project.OutputDirectory, project.Customer, master);
                try
                {
                    session.Dispose();
                    var (use, vaultBound) = ProfileRun.FromVault(entries, profiles.Select(p => p.Name));
                    bound.AddRange(vaultBound.Where(n => !bound.Contains(n, StringComparer.OrdinalIgnoreCase)));
                    using var empty = new SecureString();
                    foreach (var e in use)
                    {
                        if (CredentialFactory.TryCreate(e.Credential, e.Secret ?? empty, e.Privacy, e.Enable, profiles, out var profile) is { } problem)
                        {
                            Console.Error.WriteLine($"Hinweis: Profil „{Shown(e.Credential.Name)}“ aus dem Tresor nicht verwendet: {Shown(problem)}");
                            continue;
                        }
                        profiles.Add(profile!);
                        Console.WriteLine($"Aus dem Tresor: {Shown(e.Credential.Name)} [{Describe(e.Credential)}]");
                    }
                }
                finally
                {
                    foreach (var e in entries) e.Dispose();
                }
            }
        }
        foreach (var t in ProfileRun.ToPrompt(usable, profiles.Select(p => p.Name)))
            if (PromptTemplate(t, profiles) is { } profile) profiles.Add(profile);
        if (bound.Count > 0)
            Console.Error.WriteLine("Hinweis: Nur für bestimmte Geräte gespeichert und darum nicht verwendet (unter derselben Adresse kann inzwischen "
                                    + $"ein anderes Gerät stehen; im Assistenten die Geräte markieren oder --user angeben): {Shown(string.Join(", ", bound))}");
    }

    /// <summary>Geheimnis für eine Vorlage abfragen; null, wenn der Techniker sie auslässt (leer bzw. bei SSH-Schlüsseln Esc).</summary>
    private static CredentialProfile? PromptTemplate(SavedCredential t, IReadOnlyCollection<CredentialProfile> existing)
    {
        // Vorab (Schlüsseldatei, Zweck): Wer ein Kennwort eintippt, soll nicht erst danach hören, dass die Vorlage nicht geht.
        // Firewalls und WLAN-Controller prüft der Katalog nur mit Geheimnis, dort erst nach der Eingabe.
        if (t.Purpose is not (CredentialPurpose.Firewall or CredentialPurpose.Wlan))
        {
            using var none = new SecureString();
            if (CollectorCatalog.ProfileProblem(CredentialFactory.Candidate(t, none, null)) is { } early)
            {
                Console.Error.WriteLine($"Hinweis: Vorlage „{Shown(t.Name)}“ nicht verwendet: {Shown(early)}");
                return null;
            }
        }
        var ssh = t.Kind == CredentialKind.SshKey;
        var label = t.Kind switch
        {
            CredentialKind.ApiToken => "Secret", CredentialKind.SnmpV3 => "Auth-Passphrase", CredentialKind.SnmpCommunity => "Community",
            CredentialKind.SshKey => "Passphrase des Schlüssels", CredentialKind.ApiKey => "API-Schlüssel", _ => "Kennwort",
        };
        // Ein Schlüssel ohne Passphrase ist gültig: Dort lässt erst Esc die Vorlage aus.
        // Art und Zweck sichtbar: Ein in der Datei veränderter Zweck schickte das Kennwort sonst an ganz andere Geräte.
        Console.Write($"{label} für Vorlage „{Shown(t.Name)}“ [{Shown(Describe(t))}] ({(ssh ? "leer, wenn keine; Esc: auslassen" : "leer oder Esc: auslassen")}): ");
        var secret = ReadSecret(allowSkip: true);
        if (secret is null || (!ssh && secret.Length == 0))
        {
            secret?.Dispose();
            Console.WriteLine($"  Vorlage „{Shown(t.Name)}“ ausgelassen.");
            return null;
        }
        SecureString? privacy = null, enable = null;
        try
        {
            if (t.Kind == CredentialKind.SnmpV3)
            {
                Console.Write($"Privacy-Passphrase für Vorlage „{Shown(t.Name)}“ (Esc: auslassen): ");
                privacy = ReadSecret(allowSkip: true);
                if (privacy is null)
                {
                    Console.WriteLine($"  Vorlage „{Shown(t.Name)}“ ausgelassen.");
                    return null;
                }
            }
            if (t.Purpose == CredentialPurpose.Network && t.Kind is CredentialKind.UserPassword or CredentialKind.SshKey)
            {
                Console.Write("enable-Kennwort (Cisco IOS; leer, wenn keins): ");
                enable = ReadSecret();
            }
            // Wie bei einem Eintrag aus dem Tresor: Hinweis und weiter, statt alle schon eingegebenen Geheimnisse zu verwerfen.
            if (CredentialFactory.TryCreate(t, secret, privacy, enable, existing, out var profile) is { } problem)
            {
                Console.Error.WriteLine($"Hinweis: Vorlage „{Shown(t.Name)}“ nicht verwendet: {Shown(problem)}");
                return null;
            }
            return profile;
        }
        finally
        {
            secret.Dispose();
            privacy?.Dispose();
            enable?.Dispose();
        }
    }

    /// <summary>
    /// Wie im Assistenten beim Laufstart: Projektangaben samt Ergänzungen der Befehlszeile, Vorlagen und den Lauf ins Kundenprofil.
    /// Ein Fehler hier hält den Lauf nicht auf.
    /// </summary>
    private static void SaveProfile(CustomerProfile saved, ProjectDefinition project, IReadOnlyCollection<string> ranges, IReadOnlyCollection<string> manualTargets,
        bool discover, IReadOnlyCollection<string> known, IReadOnlyList<CredentialProfile> profiles, RunSession session)
    {
        try
        {
            var now = ProfileRun.Snapshot(saved, project, ranges, manualTargets, discover, known, profiles);
            var customerDir = RunStore.CustomerDirectory(project.OutputDirectory, project.Customer);
            var before = CustomerProfiles.Update(project.OutputDirectory, project.Customer,
                p => CustomerProfiles.RecordRun(p, now, session.RunId, session.Started, customerDir, session.Store.Directory));
            Console.WriteLine(ProfileChanges.Describe(before, now));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Console.Error.WriteLine("Hinweis: Kundenprofil nicht gespeichert: " + ex.Message);
        }
    }

    /// <summary>
    /// Laufordner nur lokal und ohne Verknüpfung auf dem Weg (wie im Assistenten): Schon das Lesen einer Freigabe wäre eine Anmeldung
    /// dort, und ITDoku schreibt das Dokument in den Ordner.
    /// </summary>
    private static string LocalRun(string dir, string option) =>
        LocalPaths.IsLocal(dir) ? dir : throw new ArgumentException($"{option}: {dir} liegt im Netzwerk oder hinter einer Verknüpfung; bitte zuerst lokal kopieren.");

    private static int Report(Options o)
    {
        var dir = LocalRun(o.Single("run") ?? throw new ArgumentException("--run <Laufordner> fehlt"), "--run");
        // Kunde und Datum aus run.json; der Ordner kann umbenannt oder kopiert sein (Erstelldatum ändert sich beim Kopieren).
        var info = RunInfo.Read(dir);
        var customer = o.Single("customer") ?? info?.Customer
            ?? throw new ArgumentException("Kunde unbekannt (keine run.json im Laufordner): --customer angeben");
        var files = ReportWriter.WriteWithCustomerRedaction(dir, customer, info?.Started ?? DateTimeOffset.Now, excel: Excel(o));
        PrintFiles(files);
        return 0;
    }

    private static void PrintFiles(ReportFiles files)
    {
        if (files.RedactionNote is { } note) Console.Error.WriteLine("Hinweis: " + note);
        Console.WriteLine($"Word: {files.Word}");
        Console.WriteLine($"HTML: {files.Html}");
        if (files.Excel is { } excel) Console.WriteLine($"Excel: {excel}");
    }

    /// <summary>--excel ja: auch die Excel-Datei (eine vorhandene wird ohnehin mitgeschrieben).</summary>
    private static bool Excel(Options o) => o.Single("excel") switch
    {
        null or "nein" => false,
        "ja" => true,
        _ => throw new ArgumentException("--excel: erlaubt sind ja, nein"),
    };

    private static int Compare(Options o, CancellationToken ct)
    {
        var excel = Excel(o);
        var dir = LocalRun(o.Single("run") ?? throw new ArgumentException("--run <Laufordner> fehlt"), "--run");
        if (RunInfo.Read(dir) is null) throw new ArgumentException($"Keine lesbare run.json in {dir}: kein Laufordner von ITDoku?");
        var old = (o.Single("old") is { } given ? LocalRun(given, "--old") : null) ?? ItDoku.Report.Compare.CompareWriter.EarlierRuns(dir).FirstOrDefault()?.Directory
            ?? throw new ArgumentException("Kein früherer Lauf desselben Kunden neben diesem Laufordner: --old <Laufordner> angeben");
        var files = ItDoku.Report.Compare.CompareWriter.Write(old, dir, ct, excel);
        Console.WriteLine($"Verglichen mit: {Path.GetFullPath(old)}");
        Console.WriteLine(files.Comparison.SummaryText + ".");
        Console.WriteLine($"Word: {files.Word}");
        Console.WriteLine($"HTML: {files.Html}");
        if (files.Excel is { } excelFile) Console.WriteLine($"Excel: {excelFile}");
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

    private static SecureString ReadSecret() => ReadSecret(allowSkip: false)!;

    /// <param name="allowSkip">Esc bricht die Eingabe ab (null), z. B. um eine Vorlage auszulassen.</param>
    private static SecureString? ReadSecret(bool allowSkip)
    {
        var s = new SecureString();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (allowSkip && key.Key == ConsoleKey.Escape)
            {
                s.Dispose();
                Console.WriteLine();
                return null;
            }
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
                           [--uplink-macs <Anzahl>] [--mitschnitt gelesen|hersteller] [--dns <IP> …] [--excel ja]
                Systeme suchen (oder nur --target abfragen), auslesen und Dokumente erzeugen.
            itdoku-cli run --kunde <Name> [--output <Ordner>] [--rueckfrage ja|nein] [weitere Optionen von run außer --customer]
                Wiederholungslauf aus dem Kundenprofil (kunde.json im Kundenordner; legt der Assistent beim ersten Lauf
                eines Kunden an, ein Lauf mit --customer nicht). Aus dem Profil kommen Bereiche, Ausnahmen, Systeme von
                Hand, Geräteliste, DNS-Server, Einstellungen, Abwahl und je Gerät gewählte Plattformen. --range, --exclude, --target
                und die Geräte-Optionen ergänzen sie, Schwellen überschreiben sie; alles wird ins Profil übernommen.
                Gesucht wird, wenn das Profil es vorsieht oder --range angegeben ist, dann in allen Bereichen (--target
                schaltet die Suche hier nicht ab). Vor jeder Kennworteingabe zeigt ITDoku, was aus dem Profil kommt, und
                fragt nach (--rueckfrage nein: ohne Nachfrage). Zugangsdaten: Gibt es einen Tresor, wird sein
                Hauptkennwort abgefragt (leer: ohne Tresor; er wird nur gelesen); für die übrigen Vorlagen wird das
                Geheimnis abgefragt (leer oder Esc: auslassen; bei SSH-Schlüsseln leer = ohne Passphrase). Vorlagen nur
                für bestimmte Geräte werden nicht verwendet. Beim Start wird das Profil wie im Assistenten aktualisiert
                (Angaben dieses Laufs, Vorlagen ergänzt, Laufliste).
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
                --dns: DNS-Server des Kunden (IP-Adresse im Zielbereich) für die Namen der Geräte, mehrfach möglich, in
                dieser Reihenfolge gefragt; mit --kunde ersetzt es die Server des Profils. Ohne: Windows-Resolver, aber nur,
                wenn dieser Rechner private DNS-Server nutzt.
                --ups-runtime <Minuten> (Standard {UpsThresholds.DefaultRuntimeMinutes}), --ups-load <Prozent> ({UpsThresholds.DefaultLoadPercent}), --ups-battery-age <Jahre> ({UpsThresholds.DefaultBatteryAgeYears}):
                ab wann das Dokument bei USVs auf knappe Laufzeit, hohe Last oder alte Batterien hinweist.
                --uplink-macs <Anzahl> (Standard {NetworkMapSettings.DefaultUplinkMacs}): Netzwerkkarte; ein Port ohne LLDP/CDP-Nachbarn mit so
                vielen MAC-Adressen gilt als Uplink (bekannte Systeme werden ihm nur zugeordnet, wenn es keinen anderen Port gibt).
                --mitschnitt: SNMP-Werte jedes SNMP-Geräts (Netzwerk, USV, Speicher) pseudonymisiert als snmprec-Datei im
                Laufordner (mitschnitt\) ablegen, für neue Geräteprofile. gelesen = nur was ITDoku ohnehin liest;
                hersteller = zusätzlich der ganze Herstellerbaum ohne die gesperrten Bereiche (liest mehr als sonst;
                nur mit Zustimmung des Kunden).
            itdoku-cli report --run <Laufordner> [--customer <Name>] [--excel ja]
                Dokumente aus vorhandenen Rohdaten neu erzeugen.
                --excel ja (auch bei run): zusätzlich alle Tabellen als Excel-Datei; gleiche Tabellen aller Geräte
                stehen auf einem Blatt. Eine vorhandene Excel-Datei wird bei jedem Neuerzeugen mitgeschrieben; was
                von Hand nur im Word-Dokument gelöscht wurde, steht weiter in ihr.
            itdoku-cli compare --run <Laufordner> [--old <früherer Laufordner>] [--excel ja]
                Änderungsbericht (Word und HTML, auf Wunsch Excel) zwischen zwei Läufen desselben Kunden im Ordner von --run anlegen.
                Ohne --old: der vorherige Lauf im selben Kundenordner. Was in einem der Läufe nicht gelesen wurde,
                gilt als „nicht vergleichbar“, nie als entfernt. --excel ja: zusätzlich als Excel-Datei (Grundlage,
                alle Änderungen als Liste, geänderte Konfigurationszeilen); eine vorhandene wird mitgeschrieben.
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
