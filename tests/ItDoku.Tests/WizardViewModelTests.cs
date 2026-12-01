using System.Security;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

public sealed class WizardViewModelTests
{
    private sealed class FakeEngine : IRunEngine
    {
        public List<PreflightResult> PreflightResults { get; } = [new("Betriebssystem", CheckStatus.Ok, "ok"), new("Domäne", CheckStatus.Warning, "keine Domäne")];
        public FakeRun? LastRun { get; private set; }
        public int Starts { get; private set; }
        public Func<CancellationToken, Task<IReadOnlyList<Target>>> Discover { get; set; } = _ => Task.FromResult<IReadOnlyList<Target>>([]);
        public Func<IReadOnlyList<Target>, IReadOnlyList<CredentialProfile>, CancellationToken, Task<IReadOnlyList<CollectorOutput>>> Collect { get; set; } =
            (t, _, _) => Task.FromResult<IReadOnlyList<CollectorOutput>>(t.Select(x => new CollectorOutput { Collector = "windows", Target = x.Address }).ToArray());

        public Exception? ReportFailure { get; set; }
        /// <summary>Simuliert Berichtspfade außerhalb des Laufordners (dürfen nicht geöffnet werden).</summary>
        public string? ReportDirectory { get; set; }
        public Exception? PreflightFailure { get; set; }
        public Exception? StartFailure { get; set; }

        public IReadOnlyList<PreflightResult> Preflight(string outputDirectory) => PreflightFailure is { } f ? throw f : PreflightResults;

        public IRunHandle Start(ProjectDefinition project, IProgress<RunEvent> progress)
        {
            if (StartFailure is { } f) throw f;
            Starts++;
            LastRun = new FakeRun(this, project, progress);
            return LastRun;
        }
    }

    private sealed class FakeRun(FakeEngine engine, ProjectDefinition project, IProgress<RunEvent> progress) : IRunHandle
    {
        public ProjectDefinition Project { get; } = project;
        public IProgress<RunEvent> Progress { get; } = progress;
        public bool Disposed { get; private set; }
        public bool ReportWritten { get; private set; }
        public IReadOnlyList<Target>? CollectedTargets { get; private set; }
        public IReadOnlyList<CredentialProfile>? CollectedProfiles { get; private set; }
        public IReadOnlyCollection<string>? Deselected { get; private set; }
        public string Directory => @"X:\Ausgabe\ZZZ QA\lauf";

        public int DiscoverCalls { get; private set; }

        public Task<IReadOnlyList<Target>> DiscoverAsync(CancellationToken ct)
        {
            DiscoverCalls++;
            return engine.Discover(ct);
        }

        public Task<IReadOnlyList<CollectorOutput>> CollectAsync(IReadOnlyList<Target> targets, IReadOnlyList<CredentialProfile> profiles, CancellationToken ct,
            IReadOnlyCollection<string>? deselected = null)
        {
            Deselected = deselected;
            CollectedTargets = targets;
            CollectedProfiles = profiles;
            return engine.Collect(targets, profiles, ct);
        }

        public ReportFiles WriteReport()
        {
            ReportWritten = true;
            if (engine.ReportFailure is { } failure) throw failure;
            var dir = engine.ReportDirectory ?? Directory;
            return new ReportFiles(dir + @"\a.docx", dir + @"\a.html");
        }

        public void Dispose() => Disposed = true;
    }

    private sealed class FakeShell : IShell
    {
        public List<string> Opened { get; } = [];
        public void Open(string path) => Opened.Add(path);
        public string? PickFolder(string initialDirectory) => @"X:\Stick";
        public List<string> PickedFiles { get; } = [];
        public IReadOnlyList<string> PickRvToolsFiles() => PickedFiles;
        public bool ConfirmAnswer { get; set; } = true;
        public List<string> Confirmations { get; } = [];
        public bool Confirm(string message)
        {
            Confirmations.Add(message);
            return ConfirmAnswer;
        }
    }

    private static (WizardViewModel Vm, FakeEngine Engine, FakeShell Shell) Create()
    {
        var engine = new FakeEngine();
        var shell = new FakeShell();
        var vm = new WizardViewModel(engine, shell, a => new SyncProgress<RunEvent>(a))
        {
            Customer = "ZZZ QA Kunde",
            RangesText = "10.0.0.0/24",
            OutputDirectory = @"X:\Ausgabe",
        };
        return (vm, engine, shell);
    }

    private static SecureString Secret(string s) => CredentialProfile.ToSecure(s);

    [Fact]
    public async Task Invalid_project_stays_on_first_step()
    {
        var (vm, engine, _) = Create();
        vm.Customer = " ";
        vm.RangesText = "10.1.2.3/8";
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, vm.Step);
        Assert.Contains("Kundenname", vm.Error);
        Assert.Contains("10.0.0.0/8", vm.Error); // Vorschlag aus IpRange
        Assert.Equal(0, engine.Starts);

        // Gegenprobe: gültige Angaben führen zur Vorabprüfung
        vm.Customer = "ZZZ QA Kunde";
        vm.RangesText = "10.0.0.0/8";
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Preflight, vm.Step);
        Assert.Null(vm.Error);
        Assert.Equal(2, vm.PreflightResults.Count);
    }

    [Theory]
    [InlineData("", "localhost", true)]
    [InlineData("", "srv01.firma.local", false)]
    [InlineData("", "", false)]
    public async Task Without_ranges_only_localhost_is_allowed(string ranges, string manual, bool allowed)
    {
        var (vm, _, _) = Create();
        vm.RangesText = ranges;
        vm.ManualTargetsText = manual;
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(allowed ? WizardStep.Preflight : WizardStep.Project, vm.Step);
    }

    [Fact]
    public async Task Without_discovery_a_manual_target_is_required()
    {
        var (vm, _, _) = Create();
        vm.UseDiscovery = false;
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, vm.Step);
        vm.ManualTargetsText = "10.0.0.5";
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Preflight, vm.Step);
    }

    [Fact]
    public async Task Preflight_error_blocks_and_warning_does_not()
    {
        var (vm, engine, _) = Create();
        engine.PreflightResults.Add(new PreflightResult("Ausgabeordner", CheckStatus.Error, "nicht beschreibbar"));
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Preflight, vm.Step);
        Assert.NotNull(vm.Error);

        // Gegenprobe: nur Warnungen
        engine.PreflightResults.RemoveAt(engine.PreflightResults.Count - 1);
        vm.BackCommand.Execute(null);
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Credentials, vm.Step);
    }

    [Fact]
    public void Credentials_are_validated_and_copied()
    {
        var (vm, _, _) = Create();
        vm.NewUserName = @"ZZZQA\admin";
        Assert.False(vm.AddCredential(new SecureString()));
        Assert.Empty(vm.Credentials);

        var input = Secret("geheim");
        Assert.True(vm.AddCredential(input));
        var profile = vm.Credentials.Single().Profile;
        Assert.Equal(@"ZZZQA\admin", profile.Name); // Name fällt auf den Benutzer zurück
        Assert.True(profile.Secret!.IsReadOnly());
        input.Dispose(); // die PasswordBox gibt ihre Kopie frei; das Profil behält seine eigene
        Assert.Equal("geheim", profile.RevealSecret());

        vm.NewUserName = @"ZZZQA\admin";
        Assert.False(vm.AddCredential(Secret("x"))); // doppelter Name
        Assert.Single(vm.Credentials);
    }

    [Fact]
    public void Profile_purpose_is_taken_over_and_useless_profiles_are_refused()
    {
        var (vm, _, _) = Create();
        Assert.Equal(CredentialPurpose.All, vm.NewPurpose!.Value); // Standard wie bisher

        // Domänen- und lokale Windows-Konten nur für BMCs würden nie verwendet: ablehnen, statt still nichts zu tun.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Bmc);
        foreach (var user in new[] { @".\admin", @"ZZZQA\admin" })
        {
            vm.NewUserName = user;
            Assert.False(vm.AddCredential(Secret("x")));
            Assert.Equal(CollectorCatalog.UnusableProfileText(CredentialPurpose.Bmc), vm.Error);
            Assert.Empty(vm.Credentials);
        }
        Assert.Contains(@"(.\name)", CollectorCatalog.UnusableProfileText(CredentialPurpose.Bmc), StringComparison.Ordinal);

        // Gegenprobe: dasselbe Konto für Windows, und ein BMC-Konto für BMCs.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);
        Assert.True(vm.AddCredential(Secret("x")));
        vm.NewUserName = "root";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Bmc);
        Assert.True(vm.AddCredential(Secret("x")));
        Assert.Equal(CredentialPurpose.Bmc, vm.NewPurpose!.Value); // bleibt für das nächste BMC-Konto stehen

        Assert.Equal([CredentialPurpose.Windows, CredentialPurpose.Bmc], vm.Credentials.Select(c => c.Profile.Purpose));
        Assert.Equal("Nur Management-Boards (BMC)", vm.Credentials[1].Purpose);
    }

    [Fact]
    public void Firewall_api_keys_have_no_user_and_only_go_to_firewalls()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiKey);
        Assert.False(vm.NewHasUser);
        Assert.True(vm.NewIsApiKey);
        vm.NewUserName = "wird ignoriert";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.All); // gilt für Schlüssel nicht

        Assert.False(vm.AddCredential(new SecureString()));
        Assert.Equal("API-Schlüssel fehlt.", vm.Error);
        Assert.False(vm.AddCredential(Secret("schlüssel-mit-umlaut")));
        Assert.Contains("ASCII", vm.Error, StringComparison.Ordinal);
        Assert.Empty(vm.Credentials);

        Assert.Equal("fortigate", vm.NewKeyPlatform.Id); // Standard: erste Plattform mit Schlüssel
        Assert.Equal(["fortigate", "panos", "unifi", "omada"], vm.KeyPlatforms.Select(p => p.Id));
        Assert.True(vm.AddCredential(Secret("zzzqaKey0123")));
        var profile = vm.Credentials.Single().Profile;
        // Die Plattform steht im Benutzerfeld; der eingegebene Benutzer wird nicht übernommen.
        Assert.Equal((CredentialKind.ApiKey, CredentialPurpose.Firewall, "fortigate", "FortiGate (API-Schlüssel)"), (profile.Kind, profile.Purpose, profile.UserName, profile.Name));
        Assert.Equal("FortiGate (API-Schlüssel)", vm.Credentials.Single().Purpose);
        // Ein zweiter FortiGate-Schlüssel ohne Namen kollidiert und bittet um einen Namen.
        Assert.False(vm.AddCredential(Secret("zzzqaKey4567")));
        Assert.Contains("Profilnamen", vm.Error, StringComparison.Ordinal);
        vm.NewKeyPlatform = vm.KeyPlatforms.Single(p => p.Id == "panos");
        Assert.True(vm.AddCredential(Secret("zzzqaKey4567")));
        Assert.Equal(("panos", "PAN-OS (API-Schlüssel)"), (vm.Credentials[^1].Profile.UserName, vm.Credentials[^1].Purpose));
        // UniFi: derselbe Profiltyp, der Zweck folgt aus der Plattform (WLAN-Controller, nicht Firewall).
        vm.NewKeyPlatform = vm.KeyPlatforms.Single(p => p.Id == "unifi");
        Assert.True(vm.AddCredential(Secret("zzzqaKey8901")));
        Assert.Equal((CredentialPurpose.Wlan, "unifi", "UniFi Network (API-Schlüssel)"),
            (vm.Credentials[^1].Profile.Purpose, vm.Credentials[^1].Profile.UserName, vm.Credentials[^1].Purpose));
        // Omada: Client-ID:Secret im selben Profiltyp; eine Client-ID mit Sonderzeichen wird abgelehnt (Gegenprobe).
        vm.NewKeyPlatform = vm.KeyPlatforms.Single(p => p.Id == "omada");
        Assert.False(vm.AddCredential(Secret("zzzqa/client:secret")));
        Assert.Contains("Client-ID", vm.Error, StringComparison.Ordinal);
        Assert.True(vm.AddCredential(Secret("zzzqaclient:zzzqaSecret")));
        Assert.Equal((CredentialPurpose.Wlan, "omada"), (vm.Credentials[^1].Profile.Purpose, vm.Credentials[^1].Profile.UserName));

        // Sophos: Benutzer und Kennwort mit Zweck „Nur Firewalls“; das Kennwort muss druckbares ASCII sein.
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.UserPassword);
        vm.NewUserName = "zzzqa-api";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Firewall);
        Assert.False(vm.AddCredential(Secret("kennwort€")));
        Assert.True(vm.AddCredential(Secret("kennwort!")));
        Assert.Equal(CredentialPurpose.Firewall, vm.Credentials[^1].Profile.Purpose);

        // UniFi-Lesekonto: Das Kennwort geht maskiert im JSON-Rumpf, Umlaute sind erlaubt; Steuerzeichen nicht.
        vm.NewProfileName = "ZZZ QA UniFi";
        vm.NewUserName = "zzzqa-leser";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Wlan);
        Assert.False(vm.AddCredential(Secret("kenn\twort")));
        Assert.Contains("Steuerzeichen", vm.Error, StringComparison.Ordinal);
        Assert.True(vm.AddCredential(Secret("kennwört€")));
        Assert.Equal(CredentialPurpose.Wlan, vm.Credentials[^1].Profile.Purpose);
    }

    private const string ZzzqaTokenSecret = "5f0c1a2b-3c4d-4e5f-8a9b-0c1d2e3f4a5b";

    [Fact]
    public void Same_proxmox_token_id_is_refused_a_second_time()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiToken);
        vm.NewProfileName = "ZZZ QA Token 1";
        vm.NewUserName = "itdoku@pve!zzzqa";
        Assert.True(vm.AddCredential(Secret(ZzzqaTokenSecret)));

        vm.NewProfileName = "ZZZ QA Token 2";
        vm.NewUserName = "itdoku@pve!zzzqa";
        Assert.False(vm.AddCredential(Secret(ZzzqaTokenSecret)));
        Assert.Contains("schon eingetragen", vm.Error, StringComparison.Ordinal);
        // Gegenprobe: Proxmox unterscheidet Groß- und Kleinschreibung, ein anderer Tokenname geht.
        vm.NewUserName = "itdoku@pve!Zzzqa";
        Assert.True(vm.AddCredential(Secret(ZzzqaTokenSecret)));
        Assert.Equal(2, vm.Credentials.Count);
    }

    [Fact]
    public void Proxmox_token_is_added_with_fixed_purpose()
    {
        var (vm, _, _) = Create();
        var changed = new List<string?>();
        vm.PropertyChanged += (_, e) => changed.Add(e.PropertyName);
        Assert.False(vm.NewIsToken);
        Assert.Equal("Benutzer (DOMÄNE\\name)", vm.NewUserLabel);

        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiToken);

        Assert.True(vm.NewIsToken);
        Assert.False(vm.NewIsPassword);
        Assert.Contains("Token-ID", vm.NewUserLabel, StringComparison.Ordinal);
        Assert.Equal("Secret (UUID)", vm.NewSecretLabel);
        Assert.Contains(nameof(WizardViewModel.NewUserLabel), changed);
        Assert.Contains(nameof(WizardViewModel.NewSecretLabel), changed);

        // Ein anderer Zweck in der Auswahl gilt für Tokens nicht.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);
        vm.NewUserName = " itdoku@pve!zzzqa ";
        Assert.True(vm.AddCredential(Secret(ZzzqaTokenSecret)));

        var item = Assert.Single(vm.Credentials);
        Assert.Equal(CredentialKind.ApiToken, item.Profile.Kind);
        Assert.Equal(CredentialPurpose.Virtualization, item.Profile.Purpose);
        Assert.Equal("itdoku@pve!zzzqa", item.Profile.UserName);
        Assert.Equal("Proxmox (API-Token)", item.Purpose);
        Assert.Equal(ZzzqaTokenSecret, item.Profile.RevealSecret());
        Assert.Null(vm.Error);

        // Gegenprobe: zurück auf Kennwort, dann gilt der gewählte Zweck wieder und die Beschriftung ist die alte.
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.UserPassword);
        Assert.Equal("Kennwort", vm.NewSecretLabel);
        vm.NewUserName = @"ZZZQA\admin";
        Assert.True(vm.AddCredential(Secret("geheim")));
        Assert.Equal(CredentialPurpose.Windows, vm.Credentials[1].Profile.Purpose);
        Assert.Equal(CredentialKind.UserPassword, vm.Credentials[1].Profile.Kind);
        Assert.Equal(CredentialPurposes.Label(CredentialPurpose.Windows), vm.Credentials[1].Purpose);
    }

    [Theory]
    [InlineData("itdoku@pve!zzzqa", "zzzqa-kein-uuid", ProxmoxTokens.SecretProblem)]
    [InlineData("itdoku@pve!zzzqa", "{" + ZzzqaTokenSecret + "}", ProxmoxTokens.SecretProblem)]
    [InlineData("itdoku@pve!zzzqa", "", "Secret fehlt.")]
    [InlineData("", ZzzqaTokenSecret, "Token-ID fehlt (z. B. " + ProxmoxTokens.Example + ").")]
    [InlineData("itdoku@pve", ZzzqaTokenSecret, "Token-ID bitte als benutzer@realm!tokenname angeben (z. B. " + ProxmoxTokens.Example + ").")]
    public void Invalid_proxmox_token_is_refused(string id, string secret, string error)
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiToken);
        vm.NewUserName = id;

        Assert.False(vm.AddCredential(Secret(secret)));
        Assert.Equal(error, vm.Error);
        Assert.Empty(vm.Credentials);

        // Gegenprobe: mit gültiger ID und UUID im selben Zustand angenommen, der Fehler verschwindet.
        vm.NewUserName = "itdoku@pve!zzzqa";
        Assert.True(vm.AddCredential(Secret(ZzzqaTokenSecret)));
        Assert.Null(vm.Error);
        Assert.Single(vm.Credentials);
    }

    [Fact]
    public void Removing_a_profile_disposes_its_secret()
    {
        var (vm, _, _) = Create();
        vm.NewUserName = @"ZZZQA\admin";
        vm.AddCredential(Secret("geheim"));
        var profile = vm.Credentials.Single().Profile;
        vm.RemoveCredentialCommand.Execute(vm.Credentials.Single());
        Assert.Empty(vm.Credentials);
        Assert.Throws<ObjectDisposedException>(() => profile.Secret!.Length);
    }

    // ---------- SNMP-Profile ----------

    private const string ZzzqaAuth = "zzzqa-auth-passphrase";
    private const string ZzzqaPriv = "zzzqa-priv-passphrase";

    [Fact]
    public void Snmp_v3_profile_is_added_with_user_passphrases_and_protocols()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        Assert.True(vm.NewIsSnmpV3);
        Assert.True(vm.NewHasUser);
        Assert.False(vm.NewIsPassword);
        Assert.Equal("SNMPv3-Benutzer", vm.NewUserLabel);
        Assert.Equal("Auth-Passphrase", vm.NewSecretLabel);
        Assert.Equal(SnmpProfiles.DefaultAuth, vm.NewSnmpAuth.Value);
        Assert.Equal(SnmpProfiles.DefaultPriv, vm.NewSnmpPriv.Value);

        vm.NewSnmpAuth = SnmpAuthOption.Options.Single(o => o.Value == SnmpAuthProtocol.Sha512);
        vm.NewSnmpPriv = SnmpPrivOption.Options.Single(o => o.Value == SnmpPrivProtocol.Aes256);
        // Ein anderer Zweck in der Auswahl gilt für SNMP nicht.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Bmc);
        vm.NewUserName = " zzzqa-doku ";
        var auth = Secret(ZzzqaAuth);
        var priv = Secret(ZzzqaPriv);
        Assert.True(vm.AddCredential(auth, priv));
        Assert.Null(vm.Error);

        var item = Assert.Single(vm.Credentials);
        var p = item.Profile;
        Assert.Equal(("zzzqa-doku", "zzzqa-doku", CredentialKind.SnmpV3, CredentialPurpose.All), (p.Name, p.UserName, p.Kind, p.Purpose));
        Assert.Equal((SnmpAuthProtocol.Sha512, SnmpPrivProtocol.Aes256), (p.SnmpAuth, p.SnmpPriv));
        Assert.Equal("Netzwerkgeräte (SNMPv3)", item.Purpose);
        Assert.True(p.Secret!.IsReadOnly());
        Assert.True(p.PrivacySecret!.IsReadOnly());
        // Die PasswordBoxen geben ihre Kopien frei; das Profil behält eigene.
        auth.Dispose();
        priv.Dispose();
        Assert.Equal(ZzzqaAuth, p.RevealSecret());
        Assert.Equal(ZzzqaPriv, p.RevealPrivacySecret());
        Assert.Equal("", vm.NewUserName);
    }

    [Theory]
    [InlineData("zzzqa-doku", ZzzqaAuth, null, "Privacy-Passphrase fehlt.")]
    [InlineData("zzzqa-doku", ZzzqaAuth, "", "Privacy-Passphrase fehlt.")]
    [InlineData("zzzqa-doku", ZzzqaAuth, "zzzqa-7", SnmpProfiles.PassphraseProblem)]
    [InlineData("zzzqa-doku", "zzzqa-7", ZzzqaPriv, SnmpProfiles.PassphraseProblem)]
    [InlineData("zzzqa-doku", "", ZzzqaPriv, "Auth-Passphrase fehlt.")]
    [InlineData("", ZzzqaAuth, ZzzqaPriv, "SNMPv3-Benutzer fehlt.")]
    [InlineData("zzzqa\tdoku", ZzzqaAuth, ZzzqaPriv, "SNMPv3-Benutzer: 1 bis 32 Zeichen (Buchstaben, Ziffern, Satzzeichen), ohne Leerzeichen am Anfang oder Ende.")]
    public void Invalid_snmp_v3_profile_is_refused(string user, string auth, string? priv, string error)
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        vm.NewUserName = user;

        Assert.False(vm.AddCredential(Secret(auth), priv is null ? null : Secret(priv)));
        Assert.Equal(error, vm.Error);
        Assert.Empty(vm.Credentials);

        // Gegenprobe: gültig im selben Zustand angenommen, der Fehler verschwindet.
        vm.NewUserName = "zzzqa-doku";
        Assert.True(vm.AddCredential(Secret(ZzzqaAuth), Secret(ZzzqaPriv)));
        Assert.Null(vm.Error);
        Assert.Single(vm.Credentials);
    }

    [Fact]
    public void Snmp_v3_accepts_exactly_eight_characters()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        vm.NewUserName = "zzzqa-doku";
        Assert.True(vm.AddCredential(Secret("zzzqa-88"), Secret("zzzqa-99")));
    }

    [Fact]
    public void Snmp_community_has_no_user_and_a_default_name()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpCommunity);
        Assert.True(vm.NewIsCommunity);
        Assert.False(vm.NewHasUser);
        Assert.Equal("Community", vm.NewSecretLabel);

        Assert.False(vm.AddCredential(new SecureString()));
        Assert.Equal("Community fehlt.", vm.Error);

        // Ein stehen gebliebener Benutzername geht nicht ins Profil.
        vm.NewUserName = "zzzqa-rest";
        var community = Secret("zzzqa-community");
        Assert.True(vm.AddCredential(community));
        var item = Assert.Single(vm.Credentials);
        Assert.Equal(("SNMP-Community", null, CredentialKind.SnmpCommunity, CredentialPurpose.All), (item.Profile.Name, item.Profile.UserName, item.Profile.Kind, item.Profile.Purpose));
        Assert.Equal((SnmpAuthProtocol.None, SnmpPrivProtocol.None), (item.Profile.SnmpAuth, item.Profile.SnmpPriv));
        Assert.Null(item.Profile.PrivacySecret);
        Assert.Equal("Netzwerkgeräte (SNMPv2c, unverschlüsselt)", item.Purpose);
        community.Dispose();
        Assert.Equal("zzzqa-community", item.Profile.RevealSecret());

        // Zweite Community ohne Namen: Doppelname mit Hinweis auf den Profilnamen.
        Assert.False(vm.AddCredential(Secret("zzzqa-community-2")));
        Assert.Equal("Ein Profil 'SNMP-Community' gibt es schon. Bitte einen Profilnamen angeben.", vm.Error);
        Assert.Single(vm.Credentials);
        // Die Community selbst als Profilname stünde in Protokoll, Rohdaten und Dokument: abgelehnt.
        vm.NewProfileName = "zzzqa-community-2";
        Assert.False(vm.AddCredential(Secret("zzzqa-community-2")));
        Assert.Equal("Profilname ist gleich der Community. Bitte einen anderen Namen wählen.", vm.Error);
        Assert.Single(vm.Credentials);
        // Gegenprobe: mit eigenem Namen geht sie.
        vm.NewProfileName = "ZZZ QA Community 2";
        Assert.True(vm.AddCredential(Secret("zzzqa-community-2")));
        Assert.Equal(2, vm.Credentials.Count);
    }

    [Fact]
    public void Removing_a_snmp_v3_profile_disposes_both_secrets()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        vm.NewUserName = "zzzqa-doku";
        Assert.True(vm.AddCredential(Secret(ZzzqaAuth), Secret(ZzzqaPriv)));
        var profile = vm.Credentials.Single().Profile;
        vm.RemoveCredentialCommand.Execute(vm.Credentials.Single());
        Assert.Throws<ObjectDisposedException>(() => profile.Secret!.Length);
        Assert.Throws<ObjectDisposedException>(() => profile.PrivacySecret!.Length);
    }

    private static async Task GoToTargets(WizardViewModel vm)
    {
        await vm.NextCommand.ExecuteAsync(null); // → Vorabprüfung
        await vm.NextCommand.ExecuteAsync(null); // → Zugangsdaten
        await vm.NextCommand.ExecuteAsync(null); // → Systeme
        Assert.Equal(WizardStep.Targets, vm.Step);
    }

    [Fact]
    public async Task Discovery_preselects_only_supported_systems()
    {
        var (vm, engine, _) = Create();
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>(
        [
            new Target { Address = "10.0.0.10", OpenPorts = [135, 445, 5985] },
            new Target { Address = "10.0.0.20", OpenPorts = [22], Kind = TargetKind.Linux },
        ]);
        vm.ManualTargetsText = "srv-manuell";
        await GoToTargets(vm);

        Assert.Equal(3, vm.Targets.Count);
        Assert.True(vm.Targets.Single(t => t.Address == "10.0.0.10").Selected);
        Assert.False(vm.Targets.Single(t => t.Address == "10.0.0.20").Selected); // wird (noch) nicht ausgelesen
        Assert.True(vm.Targets.Single(t => t.Address == "srv-manuell").Selected);
    }

    [Fact]
    public async Task Run_collects_selected_targets_with_profiles_and_writes_report()
    {
        var (vm, engine, shell) = Create();
        vm.ManualTargetsText = "10.0.0.5 10.0.0.6";
        vm.UseDiscovery = false;
        vm.NewUserName = @"ZZZQA\admin";
        await GoToTargets(vm);
        vm.AddCredential(Secret("geheim"));
        vm.Targets.Single(t => t.Address == "10.0.0.6").Selected = false;

        await vm.NextCommand.ExecuteAsync(null);

        var run = engine.LastRun!;
        Assert.Equal(["10.0.0.5"], run.CollectedTargets!.Select(t => t.Address));
        Assert.Equal(["10.0.0.6"], run.Deselected!); // damit die Liste der Netzwerkgeräte es nicht zurückholt
        Assert.Single(run.CollectedProfiles!);
        Assert.True(run.ReportWritten);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.Contains("1 vollständig", vm.Summary);
        Assert.False(vm.IsBusy);

        vm.OpenWordCommand.Execute(null);
        Assert.Equal([@"X:\Ausgabe\ZZZ QA\lauf\a.docx"], shell.Opened);
    }

    [Fact]
    public async Task Run_without_selection_is_refused()
    {
        var (vm, engine, _) = Create();
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        await GoToTargets(vm);
        vm.SelectAllCommand.Execute(false);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Targets, vm.Step);
        Assert.Null(engine.LastRun!.CollectedTargets);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rvtools_export_alone_needs_no_range_or_system(bool useDiscovery)
    {
        var file = Path.Combine(Path.GetTempPath(), "itdoku-zzzqa-" + Guid.NewGuid().ToString("N") + ".xlsx");
        File.WriteAllText(file, "");
        try
        {
            var (vm, engine, shell) = Create();
            vm.RangesText = "";
            vm.UseDiscovery = useDiscovery;
            // Gegenprobe: ohne Export und ohne Bereich bleibt der Assistent stehen.
            await vm.NextCommand.ExecuteAsync(null);
            Assert.Equal(WizardStep.Project, vm.Step);

            shell.PickedFiles.Add(file);
            vm.AddRvToolsFilesCommand.Execute(null);
            vm.AddRvToolsFilesCommand.Execute(null);
            Assert.Equal([file], vm.RvToolsFiles);
            await GoToTargets(vm);
            Assert.Empty(vm.Targets);
            await vm.NextCommand.ExecuteAsync(null);

            var run = engine.LastRun!;
            Assert.Equal([file], run.Project.RvToolsFiles);
            Assert.Empty(run.CollectedTargets!);
            Assert.Equal(0, run.DiscoverCalls);
            Assert.Equal(WizardStep.Result, vm.Step);

            vm.RemoveRvToolsFileCommand.Execute(file);
            Assert.Empty(vm.RvToolsFiles);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public async Task Cancel_keeps_collected_data_and_still_writes_report()
    {
        var (vm, engine, _) = Create();
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.Collect = async (_, _, ct) =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return [];
        };
        await GoToTargets(vm);

        var running = vm.NextCommand.ExecuteAsync(null);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.True(vm.IsBusy);
        Assert.False(vm.BackCommand.CanExecute(null));
        Assert.True(vm.CancelCommand.CanExecute(null));
        vm.CancelCommand.Execute(null);
        await running.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.Contains("abgebrochen", vm.Summary);
        Assert.True(engine.LastRun!.ReportWritten);
    }

    [Fact]
    public async Task Going_back_to_project_closes_the_run()
    {
        var (vm, engine, _) = Create();
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        await GoToTargets(vm);
        var first = engine.LastRun!;

        vm.BackCommand.Execute(null); // → Zugangsdaten: Lauf bleibt
        Assert.False(first.Disposed);
        vm.BackCommand.Execute(null); // → Vorabprüfung
        vm.BackCommand.Execute(null); // → Projekt: Bereiche können sich ändern
        Assert.True(first.Disposed);
        Assert.Empty(vm.Targets);

        vm.RangesText = "10.0.1.0/24";
        await GoToTargets(vm);
        Assert.Equal(2, engine.Starts);
        Assert.Equal(["10.0.1.0/24"], engine.LastRun!.Project.Ranges);
    }

    [Fact]
    public async Task Events_are_capped_and_update_progress()
    {
        var (vm, engine, _) = Create();
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        await GoToTargets(vm);
        var progress = engine.LastRun!.Progress;
        for (var i = 0; i < WizardViewModel.MaxEvents + 50; i++)
            progress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, $"Schritt {i}", Completed: 3, Total: 7));
        Assert.Equal(WizardViewModel.MaxEvents, vm.Events.Count);
        Assert.Equal("Schritt 50", vm.Events[0].Message);
        Assert.Equal(3, vm.Completed);
        Assert.Equal(7, vm.Total);
    }

    [Fact]
    public async Task New_run_resets_and_discards_secrets()
    {
        var (vm, engine, _) = Create();
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        vm.NewUserName = @"ZZZQA\admin";
        vm.AddCredential(Secret("geheim"));
        var profile = vm.Credentials.Single().Profile;
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);

        vm.NewRunCommand.Execute(null);

        Assert.Equal(WizardStep.Project, vm.Step);
        Assert.Empty(vm.Credentials);
        Assert.Empty(vm.Targets);
        Assert.Null(vm.Report);
        Assert.True(engine.LastRun!.Disposed);
        Assert.Throws<ObjectDisposedException>(() => profile.Secret!.Length);
    }

    [Fact]
    public void Advanced_defaults_match_project_defaults()
    {
        // Einstellbare Werte: Standard exakt wie bisher (ProjectDefinition)
        var (vm, _, _) = Create();
        var defaults = new ProjectDefinition();
        Assert.Equal(defaults.Parallelism, vm.Parallelism);
        Assert.Equal(defaults.ConnectionTimeoutSeconds, vm.ConnectionTimeoutSeconds);
        Assert.Equal(defaults.CollectorTimeoutMinutes, vm.CollectorTimeoutMinutes);
        // USV-Schwellen: Standard exakt die abgestimmten Werte.
        Assert.Equal((10, 80, 4), (vm.UpsRuntimeMinutes, vm.UpsLoadPercent, vm.UpsBatteryAgeYears));
        Assert.Equal(NetworkMapSettings.DefaultUplinkMacs, vm.UplinkMacs);
    }

    [Fact]
    public async Task Uplink_threshold_reaches_the_project_and_is_validated()
    {
        var (vm, engine, _) = CreateManual();
        vm.UplinkMacs = 12;
        await GoToTargets(vm);
        Assert.Equal(12, engine.LastRun!.Project.Map.UplinkMacs);

        // Gegenprobe: ein unplausibler Wert hält den Assistenten auf der Projektseite.
        var (bad, _, _) = CreateManual();
        bad.UplinkMacs = 1;
        await bad.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, bad.Step);
        Assert.Contains("Uplink", bad.Error);
    }

    [Fact]
    public async Task Ups_thresholds_reach_the_project_and_are_validated()
    {
        var (vm, engine, _) = CreateManual();
        vm.UpsRuntimeMinutes = 15;
        vm.UpsLoadPercent = 70;
        vm.UpsBatteryAgeYears = 3;

        await GoToTargets(vm);

        var ups = engine.LastRun!.Project.Ups;
        Assert.Equal((15, 70, 3), (ups.RuntimeMinutes, ups.LoadPercent, ups.BatteryAgeYears));

        // Gegenprobe: ein unplausibler Wert hält den Assistenten auf der Projektseite.
        var (bad, badEngine, _) = CreateManual();
        bad.UpsLoadPercent = 0;
        await bad.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, bad.Step);
        Assert.Contains("USV-Last", bad.Error);
        Assert.Equal(0, badEngine.Starts);
    }

    // ---------- Befunde aus dem Review ----------

    private static (WizardViewModel Vm, FakeEngine Engine, FakeShell Shell) CreateManual()
    {
        var c = Create();
        c.Vm.UseDiscovery = false;
        c.Vm.ManualTargetsText = "10.0.0.5";
        return c;
    }

    [Theory]
    [InlineData(typeof(InvalidOperationException))]
    [InlineData(typeof(IOException))]
    public async Task Unexpected_collect_failure_still_ends_on_result_with_report(Type failure)
    {
        var (vm, engine, _) = CreateManual();
        engine.Collect = (_, _, _) => throw (Exception)Activator.CreateInstance(failure, "Stick weg")!;
        await GoToTargets(vm);

        await vm.NextCommand.ExecuteAsync(null);

        Assert.False(vm.IsBusy);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.True(engine.LastRun!.ReportWritten);
        Assert.Contains("Stick weg", vm.Summary);
        Assert.DoesNotContain("0 vollständig", vm.Summary);
        Assert.True(vm.NewRunCommand.CanExecute(null));
    }

    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(InvalidOperationException))]
    public async Task Report_failure_still_ends_on_result(Type failure)
    {
        var (vm, engine, _) = CreateManual();
        engine.ReportFailure = (Exception)Activator.CreateInstance(failure, "kein Platz")!;
        await GoToTargets(vm);

        await vm.NextCommand.ExecuteAsync(null);

        Assert.False(vm.IsBusy);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.Null(vm.Report);
        Assert.Contains("nicht geschrieben", vm.Summary);
        Assert.Contains("kein Platz", vm.Summary);
        Assert.NotNull(vm.RunDirectory); // Rohdaten bleiben erreichbar
    }

    [Fact]
    public async Task Cancelled_run_reports_no_misleading_counts()
    {
        var (vm, engine, _) = CreateManual();
        engine.Collect = async (_, _, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return [];
        };
        await GoToTargets(vm);
        var running = vm.NextCommand.ExecuteAsync(null);
        vm.CancelCommand.Execute(null);
        await running.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Contains("abgebrochen", vm.Summary);
        Assert.DoesNotContain("0 vollständig", vm.Summary);
    }

    [Fact]
    public async Task Rediscover_is_available_on_targets_step_without_initial_discovery()
    {
        var (vm, _, _) = CreateManual(); // Bereich 10.0.0.0/24 vorhanden, Suche aus
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.False(vm.DiscoverCommand.CanExecute(null)); // Gegenprobe: in Schritt 3 nicht
        await vm.NextCommand.ExecuteAsync(null);
        Assert.True(vm.DiscoverCommand.CanExecute(null));
    }

    [Fact]
    public async Task Discovery_failure_and_cancel_leave_wizard_usable()
    {
        var (vm, engine, _) = CreateManual();
        await GoToTargets(vm);

        engine.Discover = _ => throw new IOException("Stick weg");
        await vm.DiscoverCommand.ExecuteAsync(null);
        Assert.False(vm.IsBusy);
        Assert.Contains("Stick weg", vm.Error);

        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.Discover = async ct =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return [];
        };
        var running = vm.DiscoverCommand.ExecuteAsync(null);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        vm.CancelCommand.Execute(null);
        await running.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.False(vm.IsBusy);
        Assert.Equal("Suche abgebrochen.", vm.Error);
        Assert.True(vm.NextCommand.CanExecute(null));
    }

    [Fact]
    public async Task Discovery_progress_does_not_leak_into_run_progress()
    {
        var (vm, engine, _) = Create();
        await GoToTargets(vm);
        var progress = engine.LastRun!.Progress;
        progress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, "Suche", Completed: 254, Total: 256));
        Assert.Equal(254, vm.Completed);

        engine.Collect = (t, _, _) => Task.FromResult<IReadOnlyList<CollectorOutput>>([]);
        vm.ManualTargetsText = "";
        vm.AddTargetText = "10.0.0.7";
        vm.AddTargetCommand.Execute(null);
        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(0, vm.Completed);
        Assert.Equal(0, vm.Total);
        Assert.DoesNotContain(vm.Events, e => e.Message == "Suche");
    }

    [Fact]
    public async Task Stop_cancels_waits_for_report_and_only_then_returns()
    {
        var (vm, engine, _) = CreateManual();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.Collect = async (_, _, ct) =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return [];
        };
        await GoToTargets(vm);
        _ = vm.NextCommand.ExecuteAsync(null);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        var run = engine.LastRun!;

        Assert.True(await vm.StopAsync(TimeSpan.FromSeconds(10)));

        Assert.True(run.ReportWritten);
        Assert.False(vm.IsBusy);
        Assert.False(run.Disposed); // freigegeben wird erst beim Schließen (Dispose)
        vm.Dispose();
        Assert.True(run.Disposed);
    }

    [Fact]
    public async Task Stop_reports_timeout_when_run_does_not_end()
    {
        var (vm, engine, _) = CreateManual();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource();
        engine.Collect = async (_, _, _) =>
        {
            started.SetResult();
            await release.Task; // ignoriert den Abbruch, wie ein hängender synchroner Aufruf
            return [];
        };
        await GoToTargets(vm);
        var running = vm.NextCommand.ExecuteAsync(null);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.False(await vm.StopAsync(TimeSpan.FromMilliseconds(100)));
        release.SetResult();
        await running.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Localhost_only_skips_discovery_and_refuses_other_targets()
    {
        var (vm, engine, _) = Create();
        vm.RangesText = "";
        vm.ManualTargetsText = "localhost";
        Assert.True(vm.UseDiscovery);
        await GoToTargets(vm);

        Assert.Equal(0, engine.LastRun!.DiscoverCalls);
        Assert.Equal(["localhost"], vm.Targets.Select(t => t.Address));
        Assert.False(vm.DiscoverCommand.CanExecute(null));

        vm.AddTargetText = "srv01.firma.local";
        vm.AddTargetCommand.Execute(null);
        Assert.Single(vm.Targets);
        Assert.NotNull(vm.Error);

        // Gegenprobe: mit Bereich wird gesucht und ein weiteres Ziel angenommen
        var (vm2, engine2, _) = Create();
        await GoToTargets(vm2);
        Assert.Equal(1, engine2.LastRun!.DiscoverCalls);
        vm2.AddTargetText = "srv01.firma.local";
        vm2.AddTargetCommand.Execute(null);
        Assert.Single(vm2.Targets);
        Assert.Null(vm2.Error);
    }

    [Fact]
    public async Task Preflight_exception_blocks_like_an_error()
    {
        var (vm, engine, _) = Create();
        engine.PreflightFailure = new InvalidOperationException("WMI kaputt");
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Contains(vm.PreflightResults, r => r.Status == CheckStatus.Error && r.Message.Contains("WMI kaputt"));
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Preflight, vm.Step);
    }

    [Fact]
    public async Task Failure_to_create_run_is_shown()
    {
        var (vm, engine, _) = CreateManual();
        engine.StartFailure = new IOException("Ordner gesperrt");
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Contains("Ordner gesperrt", vm.Error);
        Assert.False(vm.IsBusy);
        Assert.True(vm.BackCommand.CanExecute(null));
    }

    [Fact]
    public async Task Only_documents_inside_the_run_folder_are_opened()
    {
        var (vm, engine, shell) = CreateManual();
        engine.ReportDirectory = @"X:\Ausgabe\ZZZ QA\lauf-anders"; // Präfix gleich, Ordner fremd
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);

        vm.OpenWordCommand.Execute(null);
        vm.OpenHtmlCommand.Execute(null);
        Assert.Empty(shell.Opened);

        vm.OpenFolderCommand.Execute(null); // Gegenprobe: der Laufordner selbst
        Assert.Equal([@"X:\Ausgabe\ZZZ QA\lauf"], shell.Opened);
    }

    [Fact]
    public async Task Late_events_of_a_closed_run_are_ignored()
    {
        var (vm, engine, _) = CreateManual();
        await GoToTargets(vm);
        var oldProgress = engine.LastRun!.Progress;
        vm.BackCommand.Execute(null);
        vm.BackCommand.Execute(null);
        vm.BackCommand.Execute(null); // Projekt: Lauf geschlossen

        oldProgress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, "alt", Completed: 9, Total: 9));
        Assert.Empty(vm.Events);

        await GoToTargets(vm);
        engine.LastRun!.Progress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, "neu"));
        Assert.Single(vm.Events); // Gegenprobe: der neue Lauf meldet
    }

    [Fact]
    public void Ssh_key_profile_is_linux_only_and_needs_user_and_file()
    {
        var key = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(key, "zzzqa kein echter Schlüssel");
        try
        {
            var (vm, _, _) = Create();
            vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SshKey);
            Assert.True(vm.NewIsSshKey);
            Assert.Equal(("SSH-Benutzer", "Passphrase (leer, wenn keine)"), (vm.NewUserLabel, vm.NewSecretLabel));

            // Gegenproben: ohne Benutzer, ohne Datei.
            vm.NewKeyFile = key;
            Assert.False(vm.AddCredential(Secret("")));
            Assert.Equal("SSH-Benutzer fehlt.", vm.Error);
            vm.NewUserName = "zzzqa-doku";
            vm.NewKeyFile = key + ".fehlt";
            Assert.False(vm.AddCredential(Secret("")));
            Assert.Contains("nicht gefunden", vm.Error, StringComparison.Ordinal);

            // Pfad mit Anführungszeichen (aus dem Explorer kopiert), leere Passphrase.
            vm.NewKeyFile = $"\"{key}\"";
            Assert.True(vm.AddCredential(Secret("")));
            var profile = Assert.Single(vm.Credentials).Profile;
            Assert.Equal((CredentialKind.SshKey, CredentialPurpose.Linux, key, "zzzqa-doku"), (profile.Kind, profile.Purpose, profile.KeyFile, profile.UserName));
            Assert.Equal("", vm.NewKeyFile);
        }
        finally
        {
            File.Delete(key);
        }
    }

    [Fact]
    public void Network_profiles_with_password_or_key_and_an_optional_enable_secret()
    {
        var key = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(key, "zzzqa kein echter Schlüssel");
        try
        {
            var (vm, _, _) = Create();
            Assert.False(vm.NewShowsEnable); // Standard: Benutzer und Kennwort für alle Systeme
            vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Network);
            Assert.True(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-net";
            Assert.True(vm.AddCredential(Secret("zzzqa"), null, Secret("zzzqa-en")));
            var withEnable = vm.Credentials.Last().Profile;
            Assert.Equal((CredentialPurpose.Network, true, "zzzqa-en"), (withEnable.Purpose, withEnable.HasEnableSecret, withEnable.RevealEnableSecret()));
            Assert.Contains("enable", vm.Credentials.Last().Purpose, StringComparison.Ordinal);

            // Gegenprobe: Ein Windows-Profil bekommt kein enable-Kennwort, auch wenn eines übergeben wird.
            vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);
            Assert.False(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-win";
            Assert.True(vm.AddCredential(Secret("zzzqa"), null, Secret("zzzqa-en")));
            Assert.False(vm.Credentials.Last().Profile.HasEnableSecret);

            // SSH-Schlüssel: Linux bleibt Standard, Netzwerkgeräte wählbar.
            vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SshKey);
            Assert.Equal(CredentialPurpose.Linux, vm.NewSshPurpose.Value);
            vm.NewSshPurpose = PurposeOption.SshOptions.Single(o => o.Value == CredentialPurpose.Network);
            Assert.True(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-netkey";
            vm.NewKeyFile = key;
            Assert.True(vm.AddCredential(Secret("")));
            Assert.Equal((CredentialKind.SshKey, CredentialPurpose.Network), (vm.Credentials.Last().Profile.Kind, vm.Credentials.Last().Profile.Purpose));
            Assert.Equal("Netzwerkgeräte (SSH-Schlüssel)", vm.Credentials.Last().Purpose);

            // Speichersysteme: Schlüssel ja, enable nein (nur Cisco IOS kennt es).
            vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SshKey);
            vm.NewSshPurpose = PurposeOption.SshOptions.Single(o => o.Value == CredentialPurpose.Storage);
            Assert.False(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-storagekey";
            vm.NewKeyFile = key;
            Assert.True(vm.AddCredential(Secret("")));
            Assert.Equal((CredentialKind.SshKey, CredentialPurpose.Storage), (vm.Credentials.Last().Profile.Kind, vm.Credentials.Last().Profile.Purpose));
            Assert.Equal("Speichersysteme (SSH-Schlüssel)", vm.Credentials.Last().Purpose);
        }
        finally
        {
            File.Delete(key);
        }
    }

    [Fact]
    public async Task Network_device_list_reaches_the_project_and_bad_entries_are_reported()
    {
        var (vm, engine, _) = Create();
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        vm.NetworkDevicesText = "10.0.0.2=aruba-cx\n10.0.0.3 = dell-os10";
        await GoToTargets(vm);
        Assert.Equal([new NetworkDeviceEntry("10.0.0.2", "aruba-cx"), new NetworkDeviceEntry("10.0.0.3", "dell-os10")], engine.LastRun!.Project.NetworkDevices);

        // Gegenprobe: unbekannte Plattform hält den Assistenten an.
        var (vm2, engine2, _) = Create();
        vm2.UseDiscovery = false;
        vm2.ManualTargetsText = "10.0.0.5";
        vm2.NetworkDevicesText = "10.0.0.2=juniper";
        await vm2.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, vm2.Step);
        Assert.Contains("Unbekannte Plattform", vm2.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Linux_sudo_reaches_the_project_and_is_off_again_for_a_new_run()
    {
        var (vm, engine, _) = Create();
        Assert.False(vm.LinuxSudo); // Standard aus, wie bisher (kein sudo)
        Assert.False(new ProjectDefinition().LinuxSudo);
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        vm.LinuxSudo = true;
        await GoToTargets(vm);
        Assert.True(engine.LastRun!.Project.LinuxSudo);
        await vm.NextCommand.ExecuteAsync(null);

        vm.NewRunCommand.Execute(null);

        Assert.False(vm.LinuxSudo);
        // Gegenprobe: ohne Häkchen kommt kein sudo ins Projekt.
        await GoToTargets(vm);
        Assert.False(engine.LastRun!.Project.LinuxSudo);
    }
    [Fact]
    public void Stored_certificates_can_be_listed_and_forgotten_after_confirmation()
    {
        var root = Path.Combine(Path.GetTempPath(), "itdoku-vm-peers-" + Guid.NewGuid().ToString("N"));
        try
        {
            var (vm, _, shell) = Create();
            vm.OutputDirectory = root;
            var dir = RunStore.CustomerDirectory(root, vm.Customer);
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, ItDoku.Transports.Http.TlsCertificateStore.FileName);
            File.WriteAllText(file, """{"192.0.2.1:443":"SPKI SHA256:aaa","192.0.2.2:443":"SPKI SHA256:bbb"}""");

            vm.LoadKnownPeersCommand.Execute(null);
            Assert.Equal(2, vm.KnownPeerItems.Count);
            vm.KnownPeerItems.Single(p => p.Peer.Key == "192.0.2.1:443").IsSelected = true;

            // Gegenprobe: „Nein“ in der Rückfrage lässt alles stehen.
            shell.ConfirmAnswer = false;
            vm.ForgetKnownPeersCommand.Execute(null);
            Assert.Equal(2, ItDoku.Transports.TofuStore.ReadEntries(file).Count);
            Assert.Contains("192.0.2.1:443", Assert.Single(shell.Confirmations), StringComparison.Ordinal);

            shell.ConfirmAnswer = true;
            vm.ForgetKnownPeersCommand.Execute(null);
            Assert.Equal("192.0.2.2:443", Assert.Single(ItDoku.Transports.TofuStore.ReadEntries(file)).Key);
            Assert.Equal("192.0.2.2:443", Assert.Single(vm.KnownPeerItems).Peer.Key);
            Assert.StartsWith("1 vergessen", vm.KnownPeersStatus, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA Kunde", shell.Confirmations[^1], StringComparison.Ordinal);

            // Anderer Kunde: Die alte Auswahl darf dort nichts vergessen.
            vm.KnownPeerItems.Single().IsSelected = true;
            vm.Customer = "ZZZ QA Anderer";
            Assert.Empty(vm.KnownPeerItems);
            vm.ForgetKnownPeersCommand.Execute(null);
            Assert.Equal(2, shell.Confirmations.Count);
            Assert.Single(ItDoku.Transports.TofuStore.ReadEntries(file));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void Forgetting_without_selection_asks_nothing()
    {
        var (vm, _, shell) = Create();
        vm.ForgetKnownPeersCommand.Execute(null);
        Assert.Empty(shell.Confirmations);
        Assert.Equal("Nichts ausgewählt.", vm.KnownPeersStatus);
    }
}
