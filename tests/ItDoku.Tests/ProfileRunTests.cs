using System.Net;
using System.Security;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>
/// Lauf aus dem Kundenprofil ohne Assistenten (itdoku-cli run --profile): Was der Techniker im Assistenten entschieden hat (Abwahl,
/// Plattform je Gerät, gerätegebundene Profile), gilt weiter; die Befehlszeile ergänzt Listen und überschreibt Einzelwerte; beim
/// Zurückschreiben geht keine Vorlage verloren. Jede Prüfung mit Gegenprobe. Testdaten anonymisiert (ZZZ QA, 10.0.0.x).
/// </summary>
public sealed class ProfileRunTests
{
    private static SavedCredential Template(string name, params string[] only) =>
        new(name, CredentialKind.UserPassword, @"ZZZQA\admin", CredentialPurpose.Windows, SnmpAuthProtocol.None, SnmpPrivProtocol.None, null,
            only.Length == 0 ? null : [.. only]);

    private static CustomerProfile Profile() => new()
    {
        Customer = "ZZZ QA Kunde",
        Ranges = ["10.0.0.0/24"],
        Exclusions = ["10.0.0.1"],
        ManualTargets = ["10.0.0.8"],
        UseDiscovery = true,
        NetworkDevices = [new NetworkDeviceEntry("10.0.0.9", "zzz-profil")],
        Parallelism = 3,
        ConnectionTimeoutSeconds = 11,
        CollectorTimeoutMinutes = 7,
        Ups = new UpsThresholds { RuntimeMinutes = 21, LoadPercent = 61, BatteryAgeYears = 4 },
        Map = new NetworkMapSettings { UplinkMacs = 17 },
        DevicePlatforms = [new NetworkDeviceEntry("10.0.0.6", "cisco-ios"), new NetworkDeviceEntry("10.0.0.99", "zzz-weg")],
        Deselected = ["10.0.0.7", "10.0.0.8", "10.0.0.9"],
        KnownTargets = ["10.0.0.6", "10.0.0.7"],
        Credentials = [Template("Admin"), Template("Nur Server 5", "10.0.0.5")],
    };

    private static ProjectDefinition Cli(params string[] ranges) => new()
    {
        Customer = "ignoriert",
        OutputDirectory = @"C:\ZZZQA\Ausgabe",
        Ranges = [.. ranges],
        SnmpCapture = SnmpCaptureMode.Read,
        LinuxSudo = true,
    };

    private static Target T(string address) => new() { Address = address };

    [Fact]
    public void Profile_gives_lists_and_settings_command_line_adds_and_overrides()
    {
        var cli = Cli("10.0.1.0/24", "10.0.0.0/24");
        cli.Exclusions = ["10.0.1.1"];
        cli.NetworkDevices = [new NetworkDeviceEntry("10.0.0.9", "zzz-befehlszeile")];
        var project = ProfileRun.Project(Profile(), cli, new ProfileOverrides(UpsLoadPercent: 90));

        Assert.Equal("ZZZ QA Kunde", project.Customer);
        Assert.Equal(["10.0.0.0/24", "10.0.1.0/24"], project.Ranges); // added, duplicates once
        Assert.Equal(["10.0.0.1", "10.0.1.1"], project.Exclusions);
        Assert.Equal("zzz-befehlszeile", Assert.Single(project.NetworkDevices).Platform); // command line replaces the same address
        Assert.Equal((3, 11, 7), (project.Parallelism, project.ConnectionTimeoutSeconds, project.CollectorTimeoutMinutes));
        Assert.Equal(90, project.Ups.LoadPercent);
        Assert.Equal(21, project.Ups.RuntimeMinutes); // Counter-check: not specified, so from the profile
        Assert.Equal(17, project.Map.UplinkMacs);
        // Per run only: from the command line, never from the profile.
        Assert.Equal(SnmpCaptureMode.Read, project.SnmpCapture);
        Assert.True(project.LinuxSudo);
        Assert.Equal(@"C:\ZZZQA\Ausgabe", project.OutputDirectory);

        var plain = ProfileRun.Project(Profile(), Cli(), new ProfileOverrides());
        Assert.Equal("zzz-profil", Assert.Single(plain.NetworkDevices).Platform); // Counter-check without a command line entry
        Assert.Equal(61, plain.Ups.LoadPercent);
    }

    [Fact]
    public void Deselection_applies_to_found_devices_only_like_in_the_wizard()
    {
        var profile = Profile();
        var project = ProfileRun.Project(profile, Cli(), new ProfileOverrides());
        var manual = ProfileRun.ManualTargets(profile, ["10.0.0.20"]);
        Assert.Equal(["10.0.0.8", "10.0.0.20"], manual);

        var deselected = ProfileRun.Deselected(profile, manual, project);
        // 10.0.0.8 by hand, 10.0.0.9 in the device list: explicit choice, is read.
        Assert.Equal(["10.0.0.7"], deselected);
        var targets = ProfileRun.Targets([T("10.0.0.6"), T("10.0.0.7"), T("10.0.0.8")], manual, deselected);
        Assert.Equal(["10.0.0.6", "10.0.0.8", "10.0.0.20"], targets.Select(t => t.Address));

        profile.Deselected = [];
        // Positive control: without deselection in the profile 10.0.0.7 is read.
        Assert.Contains("10.0.0.7", ProfileRun.Targets([T("10.0.0.7")], manual, ProfileRun.Deselected(profile, manual, project)).Select(t => t.Address));
    }

    [Fact]
    public void Search_follows_the_profile_and_a_range_on_the_command_line()
    {
        var profile = Profile();
        Assert.True(ProfileRun.Discover(profile, ["10.0.0.0/24"], []));
        profile.UseDiscovery = false;
        Assert.False(ProfileRun.Discover(profile, ["10.0.0.0/24"], []));
        Assert.True(ProfileRun.Discover(profile, ["10.0.0.0/24", "10.0.1.0/24"], ["10.0.1.0/24"]));
        profile.UseDiscovery = true;
        Assert.False(ProfileRun.Discover(profile, [], [])); // no range, no discovery
    }

    [Fact]
    public void Localhost_only_profile_neither_searches_127_0_0_1_nor_stores_it()
    {
        // Like a profile the wizard creates for a pure localhost run: discovery on, no range.
        var profile = new CustomerProfile { Customer = "ZZZ QA Kunde", ManualTargets = ["localhost"], UseDiscovery = true };
        var project = ProfileRun.Project(profile, Cli(), new ProfileOverrides());
        var manual = ProfileRun.ManualTargets(profile, []);
        var entered = project.Ranges.ToList();
        Assert.Empty(RunPlanning.Validate(project, manual));
        Assert.Equal(["127.0.0.1"], project.Ranges); // Counter-check: the check really adds the local machine
        Assert.False(ProfileRun.Discover(profile, entered, []));
        var now = ProfileRun.Snapshot(profile, project, entered, manual, false, ["localhost"], []);
        Assert.Empty(now.Ranges);
    }

    [Fact]
    public void Platforms_chosen_per_device_apply_only_to_devices_in_this_run()
    {
        var profile = Profile();
        var project = ProfileRun.Project(profile, Cli(), new ProfileOverrides());
        var devices = ProfileRun.Devices(project, profile, [T("10.0.0.6"), T("10.0.0.9")]);
        Assert.Contains(devices, d => d is { Address: "10.0.0.6", Platform: "cisco-ios" });
        // No longer found: the platform must not bring the device back into the run.
        Assert.DoesNotContain(devices, d => d.Address == "10.0.0.99");
        Assert.Equal("zzz-profil", Assert.Single(devices, d => d.Address == "10.0.0.9").Platform);

        profile.DevicePlatforms = [new NetworkDeviceEntry("10.0.0.9", "cisco-ios")];
        // Counter-check: a device list entry takes precedence over the choice in the row (as in the wizard).
        Assert.Equal("zzz-profil", Assert.Single(ProfileRun.Devices(project, profile, [T("10.0.0.9")])).Platform);
    }

    [Fact]
    public void Platform_per_device_from_the_file_must_be_a_plain_known_id()
    {
        var profile = Profile();
        profile.NetworkDevices = [];
        var project = ProfileRun.Project(profile, Cli(), new ProfileOverrides());
        var known = DeviceList.Ids.First();
        profile.DevicePlatforms =
        [
            new NetworkDeviceEntry("10.0.0.6", "fortigate:8443"), // with port: would silently turn the device into a firewall on a freely chosen port
            new NetworkDeviceEntry("10.0.0.7", "zzz-unbekannt"),
            new NetworkDeviceEntry("10.0.0.8", known),
        ];
        var devices = ProfileRun.Devices(project, profile, [T("10.0.0.6"), T("10.0.0.7"), T("10.0.0.8")]);
        Assert.Equal(["10.0.0.8"], devices.Select(d => d.Address)); // Counter-check: the known identifier applies
    }

    [Fact]
    public void Wlan_entry_on_the_command_line_keeps_the_other_entry_of_the_same_address()
    {
        var profile = Profile();
        profile.NetworkDevices = [new NetworkDeviceEntry("10.0.0.9", "cisco-ios"), new NetworkDeviceEntry("10.0.0.10", "cisco-ios")];
        var cli = Cli();
        cli.NetworkDevices = [new NetworkDeviceEntry("10.0.0.9", "cisco-9800"), new NetworkDeviceEntry("10.0.0.10", "cisco-nxos")];
        var project = ProfileRun.Project(profile, cli, new ProfileOverrides());
        // Cisco 9800: network device and controller side by side; a different network device, by contrast, replaces it
        // (counter-check).
        Assert.Equal(["10.0.0.9=cisco-9800", "10.0.0.10=cisco-nxos", "10.0.0.9=cisco-ios"], project.NetworkDevices.Select(e => $"{e.Address}={e.Platform}"));
    }

    [Fact]
    public void Credentials_come_from_command_line_then_vault_then_prompt()
    {
        static VaultEntry V(string name, params string[] only) => new(Template(name, only), CredentialProfile.ToSecure("ZZZ-GEHEIM"));
        var entries = new[] { V("Windows"), V("Admin"), V("Nur Server 5", "10.0.0.5"), V("Nur Tresor") };
        try
        {
            // "Windows" already comes from the command line (--user): that one applies for this run.
            var (use, bound) = ProfileRun.FromVault(entries, ["windows"]);
            Assert.Equal(["Admin", "Nur Tresor"], use.Select(e => e.Credential.Name));
            Assert.Equal(["Nur Server 5"], bound);

            var templates = new[] { Template("Admin"), Template("Linux"), Template("Windows") };
            Assert.Equal(["Linux"], ProfileRun.ToPrompt(templates, ["Windows", "Admin", "Nur Tresor"]).Select(t => t.Name));
            // Counter-check: if "Admin" from the vault did not work (not among the finished profiles), its template is
            // prompted for.
            Assert.Equal(["Admin", "Linux"], ProfileRun.ToPrompt(templates, ["Windows", "Nur Tresor"]).Select(t => t.Name));
        }
        finally
        {
            foreach (var e in entries) e.Dispose();
        }
    }

    [Fact]
    public void Listed_firewall_without_fitting_profile_is_named()
    {
        var devices = new[] { new NetworkDeviceEntry("10.0.0.40", "fortigate"), new NetworkDeviceEntry("10.0.0.41", "cisco-ios") };
        Assert.Equal(["10.0.0.40"], ProfileRun.UnreadListings(devices, []).Select(h => h.Split(' ')[0]));
        using var key = CredentialProfile.ToSecure("ZZZ-api-schluessel");
        var profile = ApiKeyPlatforms.Profile(ApiKeyPlatforms.Find("fortigate")!, key);
        Assert.Empty(ProfileRun.UnreadListings(devices, [profile])); // Counter-check: with a key no note
    }

    [Fact]
    public void Bound_templates_are_not_used_and_survive_writing_back()
    {
        var profile = Profile();
        var (usable, bound) = ProfileRun.Templates(profile.Credentials);
        Assert.Equal(["Admin"], usable.Select(t => t.Name));
        Assert.Equal(["Nur Server 5"], bound.Select(t => t.Name));

        // This run left out Admin and has a profile from the command line; one of the same name without binding does not
        // overwrite the bound template.
        var used = new[]
        {
            new CredentialProfile { Name = "Linux", Kind = CredentialKind.UserPassword, UserName = "zzzqa", Purpose = CredentialPurpose.Linux },
            new CredentialProfile { Name = "nur server 5", Kind = CredentialKind.UserPassword, UserName = "zzzqa", Purpose = CredentialPurpose.Windows },
        };
        var merged = ProfileRun.MergeTemplates(profile.Credentials, used);
        Assert.Equal(["Admin", "Nur Server 5", "Linux"], merged.Select(t => t.Name));
        Assert.Equal(["10.0.0.5"], merged[1].RestrictTo!);

        // Counter-check: a profile of the same name replaces an unbound template (new user).
        var replaced = ProfileRun.MergeTemplates(profile.Credentials,
            [new CredentialProfile { Name = "admin", Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\neu", Purpose = CredentialPurpose.Windows }]);
        Assert.Equal(@"ZZZQA\neu", replaced[0].UserName);
        Assert.Equal(2, replaced.Count);
    }

    [Fact]
    public void Snapshot_keeps_wizard_decisions_and_records_this_run()
    {
        var profile = Profile();
        var project = ProfileRun.Project(profile, Cli("10.0.1.0/24"), new ProfileOverrides(UplinkMacs: 40));
        var known = ProfileRun.Known([T("10.0.0.6"), T("10.0.0.30")], ["10.0.0.8"], project);
        Assert.Equal(["10.0.0.6", "10.0.0.30", "10.0.0.8", "10.0.0.9"], known); // found, by hand, device list
        var now = ProfileRun.Snapshot(profile, project, project.Ranges, ["10.0.0.8"], true, known, []);
        Assert.Equal(["10.0.0.0/24", "10.0.1.0/24"], now.Ranges); // as in the wizard: details of this run
        Assert.Equal(40, now.Map.UplinkMacs);
        Assert.Equal(profile.Deselected, now.Deselected);
        Assert.Equal(profile.DevicePlatforms, now.DevicePlatforms);
        Assert.Equal(known, now.KnownTargets);
        Assert.Equal(2, now.Credentials.Count);
        Assert.Equal(["10.0.0.30", "10.0.0.8", "10.0.0.9"], ProfileRun.NewAddresses(profile, known));
        profile.KnownTargets = [];
        Assert.Empty(ProfileRun.NewAddresses(profile, ["10.0.0.30"])); // first profile: nothing is "new"
    }

    [Fact]
    public void Recording_a_run_keeps_known_addresses_and_puts_the_run_first()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-profilrun-" + Guid.NewGuid().ToString("N"));
        try
        {
            var output = Path.Combine(dir, "Ausgabe");
            var profile = Profile();
            CustomerProfiles.Update(output, profile.Customer, p =>
            {
                p.KnownTargets = ["10.0.0.7"];
                p.Runs = [new RunEntry(Guid.NewGuid(), DateTimeOffset.Now.AddDays(-7), @"C:\ZZZQA\alt")];
            });
            var customerDir = RunStore.CustomerDirectory(output, profile.Customer);
            var runId = Guid.NewGuid();
            var started = DateTimeOffset.Now;
            var project = ProfileRun.Project(profile, Cli(), new ProfileOverrides());
            var now = ProfileRun.Snapshot(profile, project, project.Ranges, [], true, ["10.0.0.30"], []);
            CustomerProfiles.Update(output, profile.Customer, p => CustomerProfiles.RecordRun(p, now, runId, started, customerDir, Path.Combine(customerDir, "lauf")));
            var after = CustomerProfiles.Load(output, profile.Customer)!;
            Assert.Equal(["10.0.0.7", "10.0.0.30"], after.KnownTargets);
            Assert.Equal(runId, after.Runs[0].RunId);
            Assert.Equal("lauf", after.Runs[0].Path); // relative to the customer folder
            Assert.Equal(2, after.Runs.Count); // Counter-check: the old run remains
            Assert.Equal(["Admin", "Nur Server 5"], after.Credentials.Select(c => c.Name));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }
}

/// <summary>One place for checking and building new credential profiles (wizard, vault, command line).</summary>
public sealed class CredentialFactoryTests
{
    private static SecureString S(string text) => CredentialProfile.ToSecure(text);
    private static string Plain(SecureString? s) => s is null ? "" : new NetworkCredential("", s).Password;

    private static SavedCredential Spec(string name, CredentialKind kind, string? user, CredentialPurpose purpose = CredentialPurpose.All, string? keyFile = null) =>
        new(name, kind, user, purpose, kind == CredentialKind.SnmpV3 ? SnmpProfiles.DefaultAuth : SnmpAuthProtocol.None,
            kind == CredentialKind.SnmpV3 ? SnmpProfiles.DefaultPriv : SnmpPrivProtocol.None, keyFile, null);

    [Fact]
    public void Builds_an_own_read_only_copy_and_enable_only_for_network()
    {
        var password = S("ZZZ-Kennwort");
        var enable = S("ZZZ-enable");
        Assert.Null(CredentialFactory.TryCreate(Spec("Switches", CredentialKind.UserPassword, "zzzqa", CredentialPurpose.Network), password, null, enable, [], out var net));
        password.Dispose();
        enable.Dispose();
        Assert.Equal("ZZZ-Kennwort", Plain(net!.Secret)); // own copy survives disposal of the input
        Assert.True(net.Secret!.IsReadOnly());
        Assert.True(net.HasEnableSecret);

        using var p2 = S("ZZZ-Kennwort");
        using var e2 = S("ZZZ-enable");
        Assert.Null(CredentialFactory.TryCreate(Spec("Server", CredentialKind.UserPassword, @"ZZZQA\admin", CredentialPurpose.Windows), p2, null, e2, [], out var win));
        Assert.False(win!.HasEnableSecret); // Counter-check: no enable password goes to Windows
    }

    [Fact]
    public void Rules_per_kind_hold_for_every_caller()
    {
        using var empty = new SecureString();
        using var pw = S("ZZZ-Kennwort");
        using var shortPass = S("kurz");
        using var longPass = S("ZZZ-passphrase-lang");
        using var badToken = S("kein-uuid");
        using var token = S("01234567-89ab-cdef-0123-456789abcdef");
        var existing = new[] { new CredentialProfile { Name = "Admin", Kind = CredentialKind.UserPassword, UserName = "x" } };

        Assert.Contains("Kennwort fehlt", CredentialFactory.TryCreate(Spec("A", CredentialKind.UserPassword, "zzzqa"), empty, null, null, [], out _));
        Assert.Contains("gibt es schon", CredentialFactory.TryCreate(Spec("admin", CredentialKind.UserPassword, "zzzqa"), pw, null, null, existing, out _));
        Assert.Equal(SnmpProfiles.PassphraseProblem, CredentialFactory.TryCreate(Spec("v3", CredentialKind.SnmpV3, "zzzqa"), shortPass, longPass, null, [], out _));
        Assert.Equal(ProxmoxTokens.SecretProblem, CredentialFactory.TryCreate(Spec("PVE", CredentialKind.ApiToken, "zzzqa@pve!doku", CredentialPurpose.Virtualization), badToken, null, null, [], out _));
        using var community = S("intern");
        Assert.Contains("gleich der Community", CredentialFactory.TryCreate(Spec("intern", CredentialKind.SnmpCommunity, null), community, null, null, [], out _));
        // The catalog checks too: a key file on the network is never read.
        Assert.NotNull(CredentialFactory.TryCreate(Spec("Linux", CredentialKind.SshKey, "zzzqa", CredentialPurpose.Linux, @"\\zzzqa.example.invalid\freigabe\id_ed25519"), empty, null, null, [], out _));

        // Counter-checks: valid input passes.
        Assert.Null(CredentialFactory.TryCreate(Spec("v3", CredentialKind.SnmpV3, "zzzqa"), longPass, longPass, null, [], out var v3));
        Assert.Equal("ZZZ-passphrase-lang", Plain(v3!.PrivacySecret));
        Assert.Null(CredentialFactory.TryCreate(Spec("PVE", CredentialKind.ApiToken, "zzzqa@pve!doku", CredentialPurpose.Virtualization), token, null, null, [], out _));
        Assert.Null(CredentialFactory.TryCreate(Spec("SNMP intern", CredentialKind.SnmpCommunity, null), community, null, null, [], out _));
        Assert.Null(CredentialFactory.TryCreate(Spec("Admin 2", CredentialKind.UserPassword, "zzzqa"), pw, null, null, existing, out _));
    }
}
