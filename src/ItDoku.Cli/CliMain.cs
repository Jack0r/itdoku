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
            // First Ctrl+C: cancel in an orderly way (raw data is kept); second: terminate immediately.
            if (cts.IsCancellationRequested) return;
            e.Cancel = true;
            cts.Cancel();
            Console.WriteLine(Tr("Cancellation requested … (press Ctrl+C again to exit immediately)"));
        };
        Console.CancelKeyPress += onCancel;
        try
        {
            // Before anything else, so that every message is already in this language.
            var asked = AskedLanguage(args);
            if (asked is { } language) Texts.SetDefault(language);
            // "preflight <folder>" is the documented short form (trace test, CLAUDE.md).
            var rest = args.Skip(1).ToArray();
            if (command == "preflight" && rest is [var folder, ..] and ([_] or [_, "--lang", _]) && !folder.StartsWith("--", StringComparison.Ordinal))
                rest = ["--output", .. rest];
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
            Console.WriteLine(Tr("Canceled."));
            return 2;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException
                                       or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(Tr($"Error: {ex.Message}"));
            return 1;
        }
        finally
        {
            Console.CancelKeyPress -= onCancel;
        }
    }

    /// <summary>--lang en|de, for every command.</summary>
    private static Language? AskedLanguage(string[] args)
    {
        var i = Array.FindIndex(args, a => a.Equals("--lang", StringComparison.OrdinalIgnoreCase));
        if (i < 0) return null;
        return Texts.Parse(args.ElementAtOrDefault(i + 1)) ?? throw new ArgumentException(Tr("--lang: allowed values are en, de"));
    }

    // A typo like "--exlcude" must not be silently ignored (the host would otherwise be queried).
    private static readonly Dictionary<string, string[]> AllowedOptions = new(StringComparer.Ordinal)
    {
        ["preflight"] = ["output", "lang"],
        ["run"] = ["customer", "profile", "confirm", "range", "exclude", "target", "user", "purpose", "storage-device", "token", "snmp-user", "snmp-auth", "snmp-priv", "snmp-community", "output", "rvtools", "ups-runtime", "ups-load", "ups-battery-age", "uplink-macs", "capture", "ssh-key", "linux-sudo", "network-device", "enable", "firewall-device", "firewall-key", "wlan-device", "wlan-key", "dns", "excel", "lang"],
        ["report"] = ["run", "customer", "excel", "lang"],
        ["forget"] = ["customer", "output", "target", "lang"],
        ["compare"] = ["run", "old", "excel", "lang"],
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
    /// Show or forget a customer's stored TLS certificates and SSH host keys (without --target).
    /// A --target without a match is an error, so that a typo does not silently report "done".
    /// </summary>
    private static int Forget(Options o)
    {
        var customer = o.Single("customer") ?? throw new ArgumentException(Tr("--customer is missing"));
        var output = o.Single("output") ?? RunPlanning.DefaultOutputDirectory;
        var peers = KnownPeers.List(output, customer);
        var targets = o.Many("target");
        Console.WriteLine(Tr($"Customer folder: {Path.GetFullPath(RunStore.CustomerDirectory(output, customer))}"));
        if (targets.Count == 0)
        {
            if (peers.Count == 0) Console.WriteLine(Tr("No stored certificates or host keys."));
            foreach (var p in peers) Console.WriteLine($"{p.Kind,-18} {p.Key,-28} {p.Fingerprint}");
            return 0;
        }
        var chosen = new List<KnownPeer>();
        foreach (var target in targets)
        {
            var matches = KnownPeers.Matching(peers, target);
            if (matches.Count == 0) throw new ArgumentException(Tr($"--target {target}: no stored entry (without --target, all are "
                                                                   + $"listed)"));
            chosen.AddRange(matches);
        }
        chosen = [.. chosen.Distinct()];
        foreach (var p in chosen) Console.WriteLine(Tr($"Forgotten: {p.Kind} {p.Key} ({p.Fingerprint})"));
        Console.WriteLine(Tr($"{KnownPeers.Forget(output, customer, chosen)} entries forgotten; on next contact these devices count "
                             + $"as new again."));
        return 0;
    }

    /// <summary>
    /// Entries from --network-device, --storage-device, --firewall-device or --wlan-device; a platform of another kind is a
    /// typo (unknown platforms are reported by the device list check).
    /// </summary>
    private static List<NetworkDeviceEntry> DeviceOption(Options o, string option)
    {
        var entries = o.Many(option).SelectMany(e => RunPlanning.ParseNetworkDevices(e)).ToList();
        foreach (var e in entries)
        {
            var (belongs, what) = ItDoku.Collectors.Engine.DeviceList.CliOption(e.Platform) ?? (option, "");
            if (belongs != option)
                throw new ArgumentException(Tr($"--{option} {e.Address}={e.Platform}: {what}, use --{belongs} for it"));
        }
        return entries;
    }

    /// <summary>Secrets do not stay in memory longer than the run, even after an error or cancel.</summary>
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
        // --profile: project details from the customer profile (customer.json); loaded before any query so that an error shows
        // up at once.
        var saved = o.Single("profile") is { } profile ? LoadProfile(o, profile) : null;
        // Same language as the earlier runs of the customer, otherwise they could not be compared; --lang takes precedence.
        if (saved is not null && o.Single("lang") is null) Texts.SetDefault(saved.Language);
        // Checked before the run: a typo should not only show up after hours of querying.
        var excel = Excel(o);
        var confirm = o.Single("confirm") switch
        {
            null or "yes" => true,
            "no" => false,
            _ => throw new ArgumentException(Tr("--confirm: allowed values are yes, no")),
        };
        if (saved is null && o.Single("confirm") is not null) throw new ArgumentException(Tr("--confirm only applies with --profile"));
        var overrides = new ProfileOverrides(Number(o, "ups-runtime"), Number(o, "ups-load"), Number(o, "ups-battery-age"), Number(o, "uplink-macs"));
        var project = new ProjectDefinition
        {
            Customer = saved?.Customer ?? o.Single("customer") ?? throw new ArgumentException(Tr("--customer (or --profile) is missing")),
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
            SnmpCapture = o.Single("capture") switch
            {
                null => SnmpCaptureMode.Off,
                "read" => SnmpCaptureMode.Read,
                "vendor" => SnmpCaptureMode.VendorTree,
                _ => throw new ArgumentException(Tr("--capture: allowed values are read, vendor")),
            },
            LinuxSudo = o.Single("linux-sudo") switch
            {
                null or "no" => false,
                "yes" => true,
                _ => throw new ArgumentException(Tr("--linux-sudo: allowed values are yes, no")),
            },
            // One list for network devices, storage systems and firewalls: the platform decides; the option must match it.
            NetworkDevices = [.. DeviceOption(o, "network-device"), .. DeviceOption(o, "storage-device"), .. DeviceOption(o, "firewall-device"), .. DeviceOption(o, "wlan-device")],
        };
        var explicitTargets = o.Many("target");
        if (saved is not null) project = ProfileRun.Project(saved, project, overrides);
        // With a profile: its manually added systems plus --target (discovery stays as the profile provides).
        var manualTargets = saved is null ? explicitTargets : ProfileRun.ManualTargets(saved, explicitTargets);
        // Before Validate, which adds 127.0.0.1 as the target range for a pure localhost run (see ProfileRun.Discover).
        var enteredRanges = project.Ranges.ToList();
        var problems = RunPlanning.Validate(project, manualTargets);
        if (problems.Count > 0)
            throw new ArgumentException(string.Join(" ", problems));

        // Check before the password prompt, so that a typo does not only show up after typing.
        var purpose = CredentialPurposes.Parse(o.Single("purpose"))
                      ?? throw new ArgumentException(Tr("--purpose: allowed values are all, windows, bmc, virtualization, linux, "
                                                        + "network, storage, firewall, wlan"));
        if (purpose != CredentialPurpose.All && o.Single("user") is null)
            throw new ArgumentException(Tr("--purpose applies to the profile from --user"));
        // SSH keys only go to Linux, network devices or storage systems; without --purpose to Linux (previous behavior).
        var keyFile = o.Single("ssh-key") is { } key ? FullPath(key) : null;
        if (keyFile is not null && (o.Single("user") is null
                                    || o.Single("purpose") is not null && purpose is not (CredentialPurpose.Linux or CredentialPurpose.Network or CredentialPurpose.Storage)))
            throw new ArgumentException(Tr("--ssh-key applies to the profile from --user and only to Linux, network devices or "
                                           + "storage systems (--purpose linux, network, storage or no --purpose)"));
        if (keyFile is not null && o.Single("purpose") is null) purpose = CredentialPurpose.Linux;
        var withEnable = o.Single("enable") switch
        {
            null or "no" => false,
            "yes" => true,
            _ => throw new ArgumentException(Tr("--enable: allowed values are yes, no")),
        };
        if (withEnable && (o.Single("user") is null || purpose != CredentialPurpose.Network))
            throw new ArgumentException(Tr("--enable yes only applies to the profile from --user with --purpose network"));
        // Name in the log by purpose, so that rejections at BMCs do not appear as "Windows".
        var profileName = purpose switch
        {
            CredentialPurpose.Bmc => "BMC", CredentialPurpose.Virtualization => Tr("Virtualization"), CredentialPurpose.Linux => "Linux",
            CredentialPurpose.Network => Tr("Network"), CredentialPurpose.Storage => Tr("Storage"), CredentialPurpose.Firewall => "Firewall", CredentialPurpose.Wlan => Tr("WLAN controllers"), _ => "Windows",
        };
        var userKind = keyFile is null ? CredentialKind.UserPassword : CredentialKind.SshKey;
        if (o.Single("user") is { } u
            && CollectorCatalog.ProfileProblem(new CredentialProfile { Name = profileName, Kind = userKind, UserName = u, Purpose = purpose, KeyFile = keyFile }) is { } problem)
            throw new ArgumentException(problem);
        // API keys per platform (fortigate, panos, unifi or omada), the key is prompted for; goes only to listed devices of
        // this platform.
        var apiKeys = new List<(string Option, string Platform, CredentialPurpose Purpose)>();
        foreach (var (option, keyPurpose) in new[] { ("firewall-key", CredentialPurpose.Firewall), ("wlan-key", CredentialPurpose.Wlan) })
        {
            var platforms = o.Many(option).Select(k => k.Trim().ToLowerInvariant()).ToList();
            foreach (var platform in platforms)
                if (CollectorCatalog.ProfileProblem(KeyProfile(platform, keyPurpose, null)) is { } keyKindProblem)
                    throw new ArgumentException($"--{option}: {keyKindProblem}");
            if (platforms.Distinct(StringComparer.Ordinal).Count() < platforms.Count)
                throw new ArgumentException(Tr($"--{option}: one key per platform"));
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
            throw new ArgumentException(Tr($"--snmp-auth: allowed values are {string.Join(", ", SnmpProfiles.AuthNames.Keys)}"));
        if (o.Single("snmp-priv") is { } privName && !SnmpProfiles.PrivNames.TryGetValue(privName, out snmpPriv))
            throw new ArgumentException(Tr($"--snmp-priv: allowed values are {string.Join(", ", SnmpProfiles.PrivNames.Keys)}"));
        if ((o.Single("snmp-auth") ?? o.Single("snmp-priv")) is not null && snmpUsers.Count == 0)
            throw new ArgumentException(Tr("--snmp-auth and --snmp-priv apply to the profiles from --snmp-user"));
        foreach (var name in snmpUsers)
            if (CollectorCatalog.ProfileProblem(SnmpV3Profile(name, snmpAuth, snmpPriv, null, null)) is { } snmpProblem)
                throw new ArgumentException("--snmp-user: " + snmpProblem);
        if (snmpUsers.Distinct(StringComparer.Ordinal).Count() < snmpUsers.Count || snmpCommunities.Distinct(StringComparer.OrdinalIgnoreCase).Count() < snmpCommunities.Count)
            throw new ArgumentException(Tr("--snmp-user or --snmp-community specified twice"));
        if (snmpCommunities.Count > 0)
            Console.Error.WriteLine(Tr("Note: SNMPv2c transmits the community and the data read unencrypted; use --snmp-user "
                                       + "(SNMPv3) where possible."));
        // A listed firewall or controller without a matching profile would otherwise be silently missing from the document.
        // With a customer profile further credential profiles come from the vault and templates; the hint would often be wrong
        // there.
        if (saved is null)
            foreach (var hint in RunPlanning.ListingsWithoutProfile(project.NetworkDevices, apiKeys.Select(k => k.Platform).ToList(),
                         o.Single("user") is null ? null : purpose, o.Single("user")))
                Console.Error.WriteLine(Tr($"Note: {hint}"));
        // Proxmox is only recognized through discovery (identification on port 8006); fixed targets are not probed.
        if (saved is null && tokenIds.Count > 0 && explicitTargets.Count > 0)
            Console.Error.WriteLine(Tr("Note: with --target, Proxmox is not detected; for Proxmox, specify the servers with --range."));
        if (project.SnmpCapture == SnmpCaptureMode.VendorTree)
            Console.Error.WriteLine(Tr("Warning: --capture vendor reads the entire vendor tree of every SNMP device, including "
                                       + "objects that ITDoku does not otherwise read. Blocked areas stay excluded, but with unknown "
                                       + "vendors there may be objects that trigger something when read. Only with the customer's "
                                       + "consent; check free text in the capture before passing it on."));
        if (project.LinuxSudo)
            Console.Error.WriteLine(Tr("Note: --linux-sudo yes: the Linux script runs individual read commands with \"sudo -n\". If "
                                       + "the account is not in sudoers, sudo reports every attempt in the auth log and by mail to "
                                       + "root; only after agreeing this with the customer."));

        // What the file specifies is shown here before any password prompt: customer.json lies on the USB stick and may have
        // been changed.
        var discover = saved is not null && ProfileRun.Discover(saved, enteredRanges, o.Many("range"));
        if (saved is not null) ShowPlan(saved, project, enteredRanges, manualTargets, discover, confirm);
        if (o.Single("user") is { } user)
        {
            Console.Write(keyFile is null ? Tr($"Password for {user}: ") : Tr($"Passphrase of the key for {user} (empty if none): "));
            var userSecret = ReadSecret();
            SecureString? enableSecret = null;
            if (withEnable)
            {
                Console.Write(Tr("Enable password (Cisco IOS): "));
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
            Console.Write(Tr($"API key for {label}: "));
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
            Console.Write(Tr($"Secret for {id}: "));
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
            Console.Write(Tr($"Auth passphrase for SNMPv3 user {name}: "));
            var auth = ReadSecret();
            Console.Write(Tr($"Privacy passphrase for SNMPv3 user {name}: "));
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
            Console.Write(Tr($"Community for {label}: "));
            var community = ReadSecret();
            if (community.Length == 0)
            {
                community.Dispose();
                throw new ArgumentException(Tr("--snmp-community: community is missing"));
            }
            // The label becomes the profile name (log, raw data, document): not the community itself.
            if (CredentialProfile.SecretEquals(community, label))
            {
                community.Dispose();
                throw new ArgumentException(Tr("--snmp-community: the label is the same as the community. Enter a label such as "
                                               + "\"internal\", not the community itself."));
            }
            profiles.Add(new CredentialProfile { Name = "SNMP " + label, Kind = CredentialKind.SnmpCommunity, Secret = community });
        }
        // After the command-line profiles: one of the same name from there applies to this run instead of vault or template.
        if (saved is not null)
        {
            ProfileCredentials(saved, project, profiles);
            // Only now are all profiles known (command line, vault, templates).
            foreach (var hint in ProfileRun.UnreadListings(project.NetworkDevices, profiles))
                Console.Error.WriteLine(Tr($"Note: {Shown(hint)}"));
        }

        var progress = new ConsoleProgress();
        using var session = new RunSession(project, progress);
        Console.WriteLine(Tr($"Run folder: {session.Store.Directory}"));

        IReadOnlyList<Target> targets;
        IReadOnlyCollection<string>? deselected = null;
        IReadOnlyList<NetworkDeviceEntry>? devices = null;
        if (saved is null)
        {
            // RVTools import only (no range, no target): no discovery, no connection.
            targets = explicitTargets.Count > 0 ? RunPlanning.ManualTargets(explicitTargets)
                : project.Ranges.Count == 0 ? []
                : await session.DiscoverAsync(new DiscoveryOptions(), ct);
        }
        else
        {
            var discovered = discover ? await session.DiscoverAsync(new DiscoveryOptions(), ct) : [];
            var skipped = ProfileRun.Deselected(saved, manualTargets, project);
            targets = ProfileRun.Targets(discovered, manualTargets, skipped);
            // Discovered ones only: as in the wizard, deselected means the devices that were found but deliberately not read.
            deselected = skipped.Where(a => discovered.Any(t => DeviceList.SameAddress(t.Address, a))).ToList();
            devices = ProfileRun.Devices(project, saved, targets);
            var known = ProfileRun.Known(discovered, manualTargets, project);
            if (deselected.Count > 0) Console.WriteLine(Tr($"Deselected according to the customer profile (not read): "
                                                           + $"{Shown(string.Join(", ", deselected))}"));
            if (ProfileRun.NewAddresses(saved, known) is { Count: > 0 } fresh) Console.WriteLine(Tr($"New (not in the customer profile): "
                                                                         + $"{Shown(string.Join(", ", fresh))}"));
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
            throw new ArgumentException(Tr("--profile and --customer cannot be combined: --profile takes the customer from the "
                                           + "customer profile"));
        var output = o.Single("output") ?? RunPlanning.DefaultOutputDirectory;
        var profile = CustomerProfiles.Load(output, customer)
                      ?? throw new ArgumentException(Tr($"No customer profile for \"{customer}\" in {Path.GetFullPath(output)}: the "
                                                        + $"wizard creates the profile on the first run; without a profile, use "
                                                        + $"--customer"));
        // Unknown fields of a newer version would be lost on writing back; better not run at all.
        if (profile.Version > CustomerProfile.CurrentVersion)
            throw new IOException(Tr($"The customer profile was written by a newer ITDoku version (format {profile.Version}); use "
                                     + $"that version."));
        return profile;
    }

    /// <summary>
    /// Shows completely what comes from the profile and where credentials can go, and asks for confirmation before any password
    /// entry (can be turned off with --confirm no, e.g. for scripts that check the content themselves). In the wizard all of
    /// this is visible in the fields; here a changed customer.json must not slip in devices unnoticed.
    /// </summary>
    private static void ShowPlan(CustomerProfile saved, ProjectDefinition project, IReadOnlyCollection<string> ranges,
        IReadOnlyCollection<string> manualTargets, bool discover, bool confirm)
    {
        static string List(IEnumerable<string> items) => items.Any() ? Shown(string.Join(", ", items)) : "–";
        Console.WriteLine(Tr($"Customer profile: {Shown(saved.Customer)}"));
        Console.WriteLine(Tr($"  Target ranges:          {List(ranges)}{(ranges.Count == 0 ? "" : discover ? Tr(" (will be searched)") : Tr(" (target range only, no discovery)"))}"));
        Console.WriteLine(Tr($"  Exclusions:             {List(project.Exclusions)}"));
        Console.WriteLine(Tr($"  Manually added systems: {List(manualTargets)}"));
        Console.WriteLine(Tr($"  Device list:            {List(project.NetworkDevices.Select(e => $"{e.Address}={e.Platform}"))}"));
        Console.WriteLine(Tr($"  DNS servers:            {List(project.DnsServers)}"));
        Console.WriteLine(Tr($"  Platform per device (from the wizard): "
                             + $"{List(saved.DevicePlatforms.Where(e => DeviceList.Ids.Contains(e.Platform.Trim(), StringComparer.OrdinalIgnoreCase)).Select(e => $"{e.Address}={e.Platform}"))}"));
        Console.WriteLine(Tr($"  Deselected:             {List(saved.Deselected)}"));
        Console.WriteLine(Tr($"  Templates:              {List(saved.Credentials.Select(c => $"{c.Name} [{Describe(c)}]"))}"));
        if (!confirm) return;
        Console.Write(Tr("Continue with these settings (credentials are sent to devices in these ranges)? [y/N] "));
        var answer = Console.ReadLine()?.Trim();
        // "j" and "ja" in every language: whoever knows the German program does not have to think about it.
        if (answer?.ToLowerInvariant() is not ("y" or "yes" or "j" or "ja"))
            throw new OperationCanceledException();
    }

    /// <summary>Kind, purpose, user, key file and binding of a template, so that nobody enters a password for the wrong
    /// purpose.</summary>
    private static string Describe(SavedCredential c)
    {
        var parts = new List<string> { KindText(c.Kind) };
        if (c.Kind is CredentialKind.UserPassword or CredentialKind.SshKey) parts.Add(Tr($"purpose {PurposeText(c.Purpose)}"));
        if (c.UserName is { Length: > 0 } u && c.Kind is not (CredentialKind.SnmpCommunity or CredentialKind.ApiKey)) parts.Add(u);
        if (c.Kind == CredentialKind.ApiKey && c.UserName is { Length: > 0 } platform) parts.Add(Tr($"for {platform}"));
        if (c.KeyFile is { Length: > 0 } key) parts.Add(Tr($"key {key}"));
        if (c.RestrictTo is { Count: > 0 } only) parts.Add(Tr($"only {string.Join(", ", only)}"));
        return string.Join(", ", parts);
    }

    private static string KindText(CredentialKind kind) => kind switch
    {
        CredentialKind.ApiToken => Tr("Proxmox token"), CredentialKind.SnmpV3 => "SNMPv3", CredentialKind.SnmpCommunity => Tr("SNMP community"),
        CredentialKind.SshKey => Tr("SSH key"), CredentialKind.ApiKey => Tr("API key"), _ => Tr("User and password"),
    };

    private static string PurposeText(CredentialPurpose purpose) => purpose switch
    {
        CredentialPurpose.Windows => "Windows", CredentialPurpose.Bmc => "BMC", CredentialPurpose.Virtualization => Tr("Virtualization"),
        CredentialPurpose.Linux => "Linux", CredentialPurpose.Network => Tr("Network"), CredentialPurpose.Storage => Tr("Storage"),
        CredentialPurpose.Firewall => "Firewall", CredentialPurpose.Wlan => "WLAN", _ => Tr("all"),
    };

    /// <summary>Text from customer.json for the console: without control characters, so that no name can fake a prompt of its
    /// own.</summary>
    private static string Shown(string? text) =>
        string.Concat((text ?? "").Select(c => char.GetUnicodeCategory(c) is System.Globalization.UnicodeCategory.Control or System.Globalization.UnicodeCategory.Format
            or System.Globalization.UnicodeCategory.LineSeparator or System.Globalization.UnicodeCategory.ParagraphSeparator ? '?' : c));

    /// <summary>
    /// Credential profiles from the vault (master password is prompted for; empty: without vault), and prompt for the secret
    /// for the profile's remaining templates. The vault is only read, never written; session and entries are released right
    /// away.
    /// Device-bound templates are not used (see <see cref="ProfileRun.Templates"/>).
    /// </summary>
    private static void ProfileCredentials(CustomerProfile saved, ProjectDefinition project, List<CredentialProfile> profiles)
    {
        var (usable, boundTemplates) = ProfileRun.Templates(saved.Credentials);
        var bound = boundTemplates.Select(b => b.Name).ToList();
        if (CustomerVaults.Exists(project.OutputDirectory, project.Customer))
        {
            Console.Write(Tr("Vault master password (empty: without vault): "));
            using var master = ReadSecret();
            if (master.Length > 0)
            {
                // A wrong master password is an error (VaultUnlockException): no silently carrying on without the profiles.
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
                            Console.Error.WriteLine(Tr($"Note: profile \"{Shown(e.Credential.Name)}\" from the vault not used: "
                                                       + $"{Shown(problem)}"));
                            continue;
                        }
                        profiles.Add(profile!);
                        Console.WriteLine(Tr($"From the vault: {Shown(e.Credential.Name)} [{Describe(e.Credential)}]"));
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
            Console.Error.WriteLine(Tr($"Note: stored for specific devices only and therefore not used (a different device may now be "
                                       + $"at the same address; mark the devices in the wizard or specify --user): "
                                       + $"{Shown(string.Join(", ", bound))}"));
    }

    /// <summary>Prompt for the secret for a template; null if the technician skips it (empty, or Esc for SSH keys).</summary>
    private static CredentialProfile? PromptTemplate(SavedCredential t, IReadOnlyCollection<CredentialProfile> existing)
    {
        // Up front (key file, purpose): whoever types a password should not learn only afterwards that the template does not
        // work.
        // For firewalls and Wi-Fi controllers the catalog checks only with the secret, so there only after input.
        if (t.Purpose is not (CredentialPurpose.Firewall or CredentialPurpose.Wlan))
        {
            using var none = new SecureString();
            if (CollectorCatalog.ProfileProblem(CredentialFactory.Candidate(t, none, null)) is { } early)
            {
                Console.Error.WriteLine(Tr($"Note: template \"{Shown(t.Name)}\" not used: {Shown(early)}"));
                return null;
            }
        }
        var ssh = t.Kind == CredentialKind.SshKey;
        var label = t.Kind switch
        {
            CredentialKind.ApiToken => "Secret", CredentialKind.SnmpV3 => Tr("Auth passphrase"), CredentialKind.SnmpCommunity => "Community",
            CredentialKind.SshKey => Tr("Passphrase of the key"), CredentialKind.ApiKey => Tr("API key"), _ => Tr("Password"),
        };
        // A key without a passphrase is valid: there only Esc skips the template.
        // Kind and purpose visible: a purpose changed in the file would otherwise send the password to completely different
        // devices.
        Console.Write(Tr($"{label} for template \"{Shown(t.Name)}\" [{Shown(Describe(t))}] ({(ssh ? Tr("empty if none; Esc: skip") : Tr("empty or Esc: skip"))}): "));
        var secret = ReadSecret(allowSkip: true);
        if (secret is null || (!ssh && secret.Length == 0))
        {
            secret?.Dispose();
            Console.WriteLine(Tr($"  Template \"{Shown(t.Name)}\" skipped."));
            return null;
        }
        SecureString? privacy = null, enable = null;
        try
        {
            if (t.Kind == CredentialKind.SnmpV3)
            {
                Console.Write(Tr($"Privacy passphrase for template \"{Shown(t.Name)}\" (Esc: skip): "));
                privacy = ReadSecret(allowSkip: true);
                if (privacy is null)
                {
                    Console.WriteLine(Tr($"  Template \"{Shown(t.Name)}\" skipped."));
                    return null;
                }
            }
            if (t.Purpose == CredentialPurpose.Network && t.Kind is CredentialKind.UserPassword or CredentialKind.SshKey)
            {
                Console.Write(Tr("enable password (Cisco IOS; empty if none): "));
                enable = ReadSecret();
            }
            // As with a vault entry: a hint and carry on, instead of discarding all secrets already entered.
            if (CredentialFactory.TryCreate(t, secret, privacy, enable, existing, out var profile) is { } problem)
            {
                Console.Error.WriteLine(Tr($"Note: template \"{Shown(t.Name)}\" not used: {Shown(problem)}"));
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
    /// As in the wizard at run start: project details including command-line additions, templates and the run into the customer
    /// profile.
    /// An error here does not stop the run.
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
            Console.Error.WriteLine(Tr($"Note: customer profile not saved: {ex.Message}"));
        }
    }

    /// <summary>
    /// Run folder only local and without a link on the way (as in the wizard): merely reading a share would be a logon there,
    /// and ITDoku writes the document into the folder.
    /// </summary>
    private static string LocalRun(string dir, string option) =>
        LocalPaths.IsLocal(dir) ? dir : throw new ArgumentException(Tr($"{option}: {dir} is on the network or behind a link; copy it "
                                                                       + $"locally first."));

    private static int Report(Options o)
    {
        var dir = LocalRun(o.Single("run") ?? throw new ArgumentException(Tr("--run <run folder> is missing")), "--run");
        // Customer and date from run.json; the folder may have been renamed or copied (the creation date changes on copying).
        var info = RunInfo.Read(dir);
        var customer = o.Single("customer") ?? info?.Customer
            ?? throw new ArgumentException(Tr("Customer unknown (no run.json in the run folder): specify --customer"));
        var files = ReportWriter.WriteWithCustomerRedaction(dir, customer, info?.Started ?? DateTimeOffset.Now, excel: Excel(o));
        PrintFiles(files);
        return 0;
    }

    private static void PrintFiles(ReportFiles files)
    {
        if (files.RedactionNote is { } note) Console.Error.WriteLine(Tr($"Note: {note}"));
        Console.WriteLine($"Word: {files.Word}");
        Console.WriteLine($"HTML: {files.Html}");
        if (files.Excel is { } excel) Console.WriteLine($"Excel: {excel}");
    }

    /// <summary>--excel yes: also the Excel file (an existing one is rewritten anyway).</summary>
    private static bool Excel(Options o) => o.Single("excel") switch
    {
        null or "no" => false,
        "yes" => true,
        _ => throw new ArgumentException(Tr("--excel: allowed values are yes, no")),
    };

    private static int Compare(Options o, CancellationToken ct)
    {
        var excel = Excel(o);
        var dir = LocalRun(o.Single("run") ?? throw new ArgumentException(Tr("--run <run folder> is missing")), "--run");
        if (RunInfo.Read(dir) is null) throw new ArgumentException(Tr($"No readable run.json in {dir}: not an ITDoku run folder?"));
        var old = (o.Single("old") is { } given ? LocalRun(given, "--old") : null) ?? ItDoku.Report.Compare.CompareWriter.EarlierRuns(dir).FirstOrDefault()?.Directory
            ?? throw new ArgumentException(Tr("No earlier run of the same customer next to this run folder: specify --old <run "
                                              + "folder>"));
        var files = ItDoku.Report.Compare.CompareWriter.Write(old, dir, ct, excel);
        Console.WriteLine(Tr($"Compared with: {Path.GetFullPath(old)}"));
        Console.WriteLine(files.Comparison.SummaryText + ".");
        Console.WriteLine($"Word: {files.Word}");
        Console.WriteLine($"HTML: {files.Html}");
        if (files.Excel is { } excelFile) Console.WriteLine($"Excel: {excelFile}");
        if (files.MainNote is { } note) Console.WriteLine(Tr($"Note: {note}"));
        return 0;
    }

    /// <summary>Proxmox API token: goes only to Proxmox, so the purpose is fixed.</summary>
    private static CredentialProfile TokenProfile(string tokenId, System.Security.SecureString? secret) => new()
    {
        Name = "Proxmox " + tokenId, Kind = CredentialKind.ApiToken, UserName = tokenId, Secret = secret, Purpose = CredentialPurpose.Virtualization,
    };

    /// <summary>
    /// API key of a platform (platform ID in the user field): goes only to listed devices of this platform. An unknown
    /// platform, or one not matching the option, yields a profile that <see cref="CollectorCatalog.ProfileProblem"/> rejects
    /// with a text.
    /// </summary>
    private static CredentialProfile KeyProfile(string platform, CredentialPurpose purpose, System.Security.SecureString? secret) =>
        ApiKeyPlatforms.Find(platform) is { } known && known.Purpose == purpose
            ? ApiKeyPlatforms.Profile(known, secret)
            : new CredentialProfile { Name = platform, Kind = CredentialKind.ApiKey, UserName = platform, Secret = secret, Purpose = purpose };

    /// <summary>SNMPv3 (authPriv): goes only to network devices, the purpose is fixed with the kind.</summary>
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
            throw new ArgumentException(Tr($"--rvtools: invalid path \"{file}\""));
        }
    }

    private static SecureString ReadSecret() => ReadSecret(allowSkip: false)!;

    /// <param name="allowSkip">Esc cancels the input (null), e.g. to skip a template.</param>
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
        _ => Tr("FAIL"),
    };

    private static int Help(int exitCode = 0)
    {
        Console.WriteLine(HelpText.Current);
        return exitCode;
    }

    private static int? Number(Options o, string key) =>
        o.Single(key) is not { } text ? null
        : int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) ? n
        : throw new ArgumentException(Tr($"--{key}: integer expected"));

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
                        throw new ArgumentException(Tr($"--{key} without a value"));
                    key = a[2..];
                    if (!allowed.Contains(key, StringComparer.OrdinalIgnoreCase))
                        throw new ArgumentException(Tr($"Unknown option --{key} (allowed: "
                                                       + $"{string.Join(", ", allowed.Select(k => "--" + k))})"));
                    if (!o._values.ContainsKey(key)) o._values[key] = [];
                }
                else if (key is not null)
                {
                    o._values[key].Add(a);
                }
                else
                {
                    throw new ArgumentException(Tr($"Unexpected argument: {a}"));
                }
            }
            if (key is not null && o._values[key].Count == 0)
                throw new ArgumentException(Tr($"--{key} without a value"));
            return o;
        }

        public string? Single(string key) => _values.TryGetValue(key, out var v) && v.Count > 0 ? v[^1] : null;
        public List<string> Many(string key) => _values.TryGetValue(key, out var v) ? [.. v] : [];
    }
}
