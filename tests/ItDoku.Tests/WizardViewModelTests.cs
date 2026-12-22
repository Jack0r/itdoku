using System.Security;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Access;
using ItDoku.Core.Model;
using ItDoku.Core.Net;
using ItDoku.Report;
using ItDoku.ViewModels;

namespace ItDoku.Tests;

public sealed partial class WizardViewModelTests
{
    private sealed class FakeEngine : IRunEngine
    {
        public List<PreflightResult> PreflightResults { get; } = [new("Operating system", CheckStatus.Ok, "ok"), new("Domain", CheckStatus.Warning, "no domain")];
        public FakeRun? LastRun { get; private set; }
        public int Starts { get; private set; }
        public Func<CancellationToken, Task<IReadOnlyList<Target>>> Discover { get; set; } = _ => Task.FromResult<IReadOnlyList<Target>>([]);
        /// <summary>Like the real discovery: hits are reported during discovery (before the result).</summary>
        public bool ReportLive { get; set; } = true;
        public Func<IReadOnlyList<Target>, IReadOnlyList<CredentialProfile>, CancellationToken, Task<IReadOnlyList<CollectorOutput>>> Collect { get; set; } =
            (t, _, _) => Task.FromResult<IReadOnlyList<CollectorOutput>>(t.Select(x => new CollectorOutput { Collector = "windows", Target = x.Address }).ToArray());

        public Exception? ReportFailure { get; set; }
        /// <summary>Simulates report paths outside the run folder (must not be opened).</summary>
        public string? ReportDirectory { get; set; }
        public Exception? PreflightFailure { get; set; }
        public Exception? StartFailure { get; set; }
        public string RunDirectory { get; set; } = @"X:\Output\ZZZ QA\run";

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
        public IReadOnlyList<NetworkDeviceEntry>? Devices { get; private set; }
        public IProgress<Target>? Found { get; private set; }
        public string Directory => engine.RunDirectory;
        public Guid RunId { get; } = Guid.NewGuid();
        public DateTimeOffset Started { get; } = DateTimeOffset.Now;

        public int DiscoverCalls { get; private set; }

        public async Task<IReadOnlyList<Target>> DiscoverAsync(CancellationToken ct, IProgress<Target>? found = null)
        {
            DiscoverCalls++;
            Found = found;
            var hits = await engine.Discover(ct);
            if (engine.ReportLive)
                foreach (var hit in hits) found?.Report(hit);
            return hits;
        }

        public Task<IReadOnlyList<CollectorOutput>> CollectAsync(IReadOnlyList<Target> targets, IReadOnlyList<CredentialProfile> profiles, CancellationToken ct,
            IReadOnlyCollection<string>? deselected = null, IReadOnlyList<NetworkDeviceEntry>? devices = null)
        {
            Deselected = deselected;
            Devices = devices;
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
        public string? PickedFolder { get; set; } = @"X:\Stick";
        public string? PickFolder(string initialDirectory, string? title = null) => PickedFolder;
        public List<string> PickedFiles { get; } = [];
        public IReadOnlyList<string> PickRvToolsFiles() => PickedFiles;
        public string? PickedImage { get; set; }
        public string? PickImageFile() => PickedImage;
        public bool ConfirmAnswer { get; set; } = true;
        public List<string> Confirmations { get; } = [];
        public bool Confirm(string message)
        {
            Confirmations.Add(message);
            return ConfirmAnswer;
        }
        public List<CompanyTemplateViewModel> CompanyTemplates { get; } = [];
        public bool EditCompanyTemplate(CompanyTemplateViewModel template)
        {
            CompanyTemplates.Add(template);
            return false;
        }
    }

    private static (WizardViewModel Vm, FakeEngine Engine, FakeShell Shell) Create()
    {
        var engine = new FakeEngine();
        var shell = new FakeShell();
        var vm = new WizardViewModel(engine, shell, a => new SyncProgress<RunEvent>(a), t => new SyncProgress<Target>(t), new FakeProfiles(), new FakeVaults())
        {
            Customer = "ZZZ QA Customer",
            RangesText = "10.0.0.0/24",
            OutputDirectory = @"X:\Output",
        };
        return (vm, engine, shell);
    }

    internal static WizardViewModel CreateViewModel() => Create().Vm;

    private static SecureString Secret(string s) => CredentialProfile.ToSecure(s);
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Invalid_project_stays_on_first_step()
    {
        var (vm, engine, _) = Create();
        vm.Customer = " ";
        vm.RangesText = "10.1.2.3/8";
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, vm.Step);
        Assert.Contains("Customer name", vm.Error);
        Assert.Contains("10.0.0.0/8", vm.Error); // suggestion from IpRange
        Assert.Equal(0, engine.Starts);

        // Counter-check: valid input leads to the preflight check
        vm.Customer = "ZZZ QA Customer";
        vm.RangesText = "10.0.0.0/8";
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Preflight, vm.Step);
        Assert.Null(vm.Error);
        Assert.Equal(2, vm.PreflightResults.Count);
    }

    [Theory]
    [InlineData("", "localhost", true)]
    [InlineData("", "srv01.company.local", false)]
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
        engine.PreflightResults.Add(new PreflightResult("Output folder", CheckStatus.Error, "not writable"));
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Preflight, vm.Step);
        Assert.NotNull(vm.Error);

        // Counter-check: warnings only
        engine.PreflightResults.RemoveAt(engine.PreflightResults.Count - 1);
        vm.BackCommand.Execute(null);
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Targets, vm.Step);
    }

    [Fact]
    public void Credentials_are_validated_and_copied()
    {
        var (vm, _, _) = Create();
        vm.NewUserName = @"ZZZQA\admin";
        Assert.False(vm.AddCredential(new SecureString()));
        Assert.Empty(vm.Credentials);

        var input = Secret("secret-zzz");
        Assert.True(vm.AddCredential(input));
        var profile = vm.Credentials.Single().Profile;
        Assert.Equal(@"ZZZQA\admin", profile.Name); // name falls back to the user
        Assert.True(profile.Secret!.IsReadOnly());
        input.Dispose(); // the PasswordBox releases its copy; the profile keeps its own
        Assert.Equal("secret-zzz", profile.RevealSecret());

        vm.NewUserName = @"ZZZQA\admin";
        Assert.False(vm.AddCredential(Secret("x"))); // duplicate name
        Assert.Single(vm.Credentials);
    }

    [Fact]
    public void Profile_purpose_is_taken_over_and_useless_profiles_are_refused()
    {
        var (vm, _, _) = Create();
        Assert.Equal(CredentialPurpose.All, vm.NewPurpose!.Value); // default as before

        // Domain and local Windows accounts for BMCs only would never be used: reject instead of silently doing nothing.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Bmc);
        foreach (var user in new[] { @".\admin", @"ZZZQA\admin" })
        {
            vm.NewUserName = user;
            Assert.False(vm.AddCredential(Secret("x")));
            Assert.Equal(CollectorCatalog.UnusableProfileText(CredentialPurpose.Bmc), vm.Error);
            Assert.Empty(vm.Credentials);
        }
        Assert.Contains(@"(.\name)", CollectorCatalog.UnusableProfileText(CredentialPurpose.Bmc), StringComparison.Ordinal);

        // Counter-check: the same account for Windows, and a BMC account for BMCs.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);
        Assert.True(vm.AddCredential(Secret("x")));
        vm.NewUserName = "root";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Bmc);
        Assert.True(vm.AddCredential(Secret("x")));
        Assert.Equal(CredentialPurpose.Bmc, vm.NewPurpose!.Value); // stays for the next BMC account

        Assert.Equal([CredentialPurpose.Windows, CredentialPurpose.Bmc], vm.Credentials.Select(c => c.Profile.Purpose));
        Assert.Equal("Management boards only (BMC)", vm.Credentials[1].Purpose);
    }

    [Fact]
    public void Firewall_api_keys_have_no_user_and_only_go_to_firewalls()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiKey);
        Assert.False(vm.NewHasUser);
        Assert.True(vm.NewIsApiKey);
        vm.NewUserName = "is ignored";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.All); // does not apply to keys

        Assert.False(vm.AddCredential(new SecureString()));
        Assert.Equal("API key is missing.", vm.Error);
        Assert.False(vm.AddCredential(Secret("schlüssel-mit-umlaut"))); // umlaut on purpose: keys must be ASCII
        Assert.Contains("ASCII", vm.Error, StringComparison.Ordinal);
        Assert.Empty(vm.Credentials);

        Assert.Equal("fortigate", vm.NewKeyPlatform.Id); // default: first platform with a key
        Assert.Equal(["fortigate", "panos", "unifi", "omada"], vm.KeyPlatforms.Select(p => p.Id));
        Assert.True(vm.AddCredential(Secret("zzzqaKey0123")));
        var profile = vm.Credentials.Single().Profile;
        // The platform is in the user field; the entered user is not taken over.
        Assert.Equal((CredentialKind.ApiKey, CredentialPurpose.Firewall, "fortigate", "FortiGate (API key)"), (profile.Kind, profile.Purpose, profile.UserName, profile.Name));
        Assert.Equal("FortiGate (API key)", vm.Credentials.Single().Purpose);
        // A second FortiGate key without a name collides and asks for a name.
        Assert.False(vm.AddCredential(Secret("zzzqaKey4567")));
        Assert.Contains("profile name", vm.Error, StringComparison.Ordinal);
        vm.NewKeyPlatform = vm.KeyPlatforms.Single(p => p.Id == "panos");
        Assert.True(vm.AddCredential(Secret("zzzqaKey4567")));
        Assert.Equal(("panos", "PAN-OS (API key)"), (vm.Credentials[^1].Profile.UserName, vm.Credentials[^1].Purpose));
        // UniFi: the same profile type, the purpose follows from the platform (Wi-Fi controller, not firewall).
        vm.NewKeyPlatform = vm.KeyPlatforms.Single(p => p.Id == "unifi");
        Assert.True(vm.AddCredential(Secret("zzzqaKey8901")));
        Assert.Equal((CredentialPurpose.Wlan, "unifi", "UniFi Network (API key)"),
            (vm.Credentials[^1].Profile.Purpose, vm.Credentials[^1].Profile.UserName, vm.Credentials[^1].Purpose));
        // Omada: client ID:secret in the same profile type; a client ID with special characters is rejected (counter-check).
        vm.NewKeyPlatform = vm.KeyPlatforms.Single(p => p.Id == "omada");
        Assert.False(vm.AddCredential(Secret("zzzqa/client:secret")));
        Assert.Contains("client ID", vm.Error, StringComparison.Ordinal);
        Assert.True(vm.AddCredential(Secret("zzzqaclient:zzzqaSecret")));
        Assert.Equal((CredentialPurpose.Wlan, "omada"), (vm.Credentials[^1].Profile.Purpose, vm.Credentials[^1].Profile.UserName));

        // Sophos: user and password with purpose "Firewalls only"; the password must be printable ASCII.
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.UserPassword);
        vm.NewUserName = "zzzqa-api";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Firewall);
        Assert.False(vm.AddCredential(Secret("password€")));
        Assert.True(vm.AddCredential(Secret("password!")));
        Assert.Equal(CredentialPurpose.Firewall, vm.Credentials[^1].Profile.Purpose);

        // UniFi read account: the password goes masked in the JSON body, umlauts are allowed; control characters are not.
        vm.NewProfileName = "ZZZ QA UniFi";
        vm.NewUserName = "zzzqa-reader";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Wlan);
        Assert.False(vm.AddCredential(Secret("pass\tword")));
        Assert.Contains("control character", vm.Error, StringComparison.Ordinal);
        Assert.True(vm.AddCredential(Secret("kennwört€"))); // umlaut on purpose: allowed here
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
        Assert.Contains("already entered", vm.Error, StringComparison.Ordinal);
        // Counter-check: Proxmox is case-sensitive, a different token name works.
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
        Assert.Equal("User (DOMAIN\\name)", vm.NewUserLabel);

        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiToken);

        Assert.True(vm.NewIsToken);
        Assert.False(vm.NewIsPassword);
        Assert.Contains("Token ID", vm.NewUserLabel, StringComparison.Ordinal);
        Assert.Equal("Secret (UUID)", vm.NewSecretLabel);
        Assert.Contains(nameof(WizardViewModel.NewUserLabel), changed);
        Assert.Contains(nameof(WizardViewModel.NewSecretLabel), changed);

        // A different purpose in the selection does not apply to tokens.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);
        vm.NewUserName = " itdoku@pve!zzzqa ";
        Assert.True(vm.AddCredential(Secret(ZzzqaTokenSecret)));

        var item = Assert.Single(vm.Credentials);
        Assert.Equal(CredentialKind.ApiToken, item.Profile.Kind);
        Assert.Equal(CredentialPurpose.Virtualization, item.Profile.Purpose);
        Assert.Equal("itdoku@pve!zzzqa", item.Profile.UserName);
        Assert.Equal("Proxmox (API token)", item.Purpose);
        Assert.Equal(ZzzqaTokenSecret, item.Profile.RevealSecret());
        Assert.Null(vm.Error);

        // Counter-check: back to password, then the chosen purpose applies again and the label is the old one.
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.UserPassword);
        Assert.Equal("Password", vm.NewSecretLabel);
        vm.NewUserName = @"ZZZQA\admin";
        Assert.True(vm.AddCredential(Secret("secret-zzz")));
        Assert.Equal(CredentialPurpose.Windows, vm.Credentials[1].Profile.Purpose);
        Assert.Equal(CredentialKind.UserPassword, vm.Credentials[1].Profile.Kind);
        Assert.Equal(CredentialPurposes.Label(CredentialPurpose.Windows), vm.Credentials[1].Purpose);
    }

    [Theory]
    [InlineData("itdoku@pve!zzzqa", "zzzqa-no-uuid", "The token secret is a UUID (36 characters, e.g. 01234567-89ab-cdef-0123-456789abcdef).")]
    [InlineData("itdoku@pve!zzzqa", "{" + ZzzqaTokenSecret + "}", "The token secret is a UUID (36 characters, e.g. 01234567-89ab-cdef-0123-456789abcdef).")]
    [InlineData("itdoku@pve!zzzqa", "", "Secret is missing.")]
    [InlineData("", ZzzqaTokenSecret, "Token ID is missing (e.g. " + ProxmoxTokens.Example + ").")]
    [InlineData("itdoku@pve", ZzzqaTokenSecret, "Enter the token ID as user@realm!tokenname (e.g. " + ProxmoxTokens.Example + ").")]
    public void Invalid_proxmox_token_is_refused(string id, string secret, string error)
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiToken);
        vm.NewUserName = id;

        Assert.False(vm.AddCredential(Secret(secret)));
        Assert.Equal(error, vm.Error);
        Assert.Empty(vm.Credentials);

        // Counter-check: with valid ID and UUID accepted in the same state, the error disappears.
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
        vm.AddCredential(Secret("secret-zzz"));
        var profile = vm.Credentials.Single().Profile;
        vm.RemoveCredentialCommand.Execute(vm.Credentials.Single());
        Assert.Empty(vm.Credentials);
        Assert.Throws<ObjectDisposedException>(() => profile.Secret!.Length);
    }

    // ---------- SNMP profiles ----------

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
        Assert.Equal("SNMPv3 user", vm.NewUserLabel);
        Assert.Equal("Auth passphrase", vm.NewSecretLabel);
        Assert.Equal(SnmpProfiles.DefaultAuth, vm.NewSnmpAuth.Value);
        Assert.Equal(SnmpProfiles.DefaultPriv, vm.NewSnmpPriv.Value);

        vm.NewSnmpAuth = SnmpAuthOption.Options.Single(o => o.Value == SnmpAuthProtocol.Sha512);
        vm.NewSnmpPriv = SnmpPrivOption.Options.Single(o => o.Value == SnmpPrivProtocol.Aes256);
        // A different purpose in the selection does not apply to SNMP.
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Bmc);
        vm.NewUserName = " zzzqa-doc ";
        var auth = Secret(ZzzqaAuth);
        var priv = Secret(ZzzqaPriv);
        Assert.True(vm.AddCredential(auth, priv));
        Assert.Null(vm.Error);

        var item = Assert.Single(vm.Credentials);
        var p = item.Profile;
        Assert.Equal(("zzzqa-doc", "zzzqa-doc", CredentialKind.SnmpV3, CredentialPurpose.All), (p.Name, p.UserName, p.Kind, p.Purpose));
        Assert.Equal((SnmpAuthProtocol.Sha512, SnmpPrivProtocol.Aes256), (p.SnmpAuth, p.SnmpPriv));
        Assert.Equal("Network devices (SNMPv3)", item.Purpose);
        Assert.True(p.Secret!.IsReadOnly());
        Assert.True(p.PrivacySecret!.IsReadOnly());
        // The PasswordBoxes release their copies; the profile keeps its own.
        auth.Dispose();
        priv.Dispose();
        Assert.Equal(ZzzqaAuth, p.RevealSecret());
        Assert.Equal(ZzzqaPriv, p.RevealPrivacySecret());
        Assert.Equal("", vm.NewUserName);
    }

    [Theory]
    [InlineData("zzzqa-doc", ZzzqaAuth, null, "Privacy passphrase is missing.")]
    [InlineData("zzzqa-doc", ZzzqaAuth, "", "Privacy passphrase is missing.")]
    [InlineData("zzzqa-doc", ZzzqaAuth, "zzzqa-7", "SNMPv3 passphrases need at least 8 characters.")]
    [InlineData("zzzqa-doc", "zzzqa-7", ZzzqaPriv, "SNMPv3 passphrases need at least 8 characters.")]
    [InlineData("zzzqa-doc", "", ZzzqaPriv, "Auth passphrase is missing.")]
    [InlineData("", ZzzqaAuth, ZzzqaPriv, "SNMPv3 user is missing.")]
    [InlineData("zzzqa\tdoc", ZzzqaAuth, ZzzqaPriv, "SNMPv3 user: 1 to 32 characters (letters, digits, punctuation), without leading or trailing spaces.")]
    public void Invalid_snmp_v3_profile_is_refused(string user, string auth, string? priv, string error)
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        vm.NewUserName = user;

        Assert.False(vm.AddCredential(Secret(auth), priv is null ? null : Secret(priv)));
        Assert.Equal(error, vm.Error);
        Assert.Empty(vm.Credentials);

        // Counter-check: accepted as valid in the same state, the error disappears.
        vm.NewUserName = "zzzqa-doc";
        Assert.True(vm.AddCredential(Secret(ZzzqaAuth), Secret(ZzzqaPriv)));
        Assert.Null(vm.Error);
        Assert.Single(vm.Credentials);
    }

    [Fact]
    public void Snmp_v3_accepts_exactly_eight_characters()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        vm.NewUserName = "zzzqa-doc";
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
        Assert.Equal("Community is missing.", vm.Error);

        // A leftover user name does not go into the profile.
        vm.NewUserName = "zzzqa-rest";
        var community = Secret("zzzqa-community");
        Assert.True(vm.AddCredential(community));
        var item = Assert.Single(vm.Credentials);
        Assert.Equal(("SNMP community", null, CredentialKind.SnmpCommunity, CredentialPurpose.All), (item.Profile.Name, item.Profile.UserName, item.Profile.Kind, item.Profile.Purpose));
        Assert.Equal((SnmpAuthProtocol.None, SnmpPrivProtocol.None), (item.Profile.SnmpAuth, item.Profile.SnmpPriv));
        Assert.Null(item.Profile.PrivacySecret);
        Assert.Equal("Network devices (SNMPv2c, unencrypted)", item.Purpose);
        community.Dispose();
        Assert.Equal("zzzqa-community", item.Profile.RevealSecret());

        // Second community without a name: duplicate name with a hint at the profile name.
        Assert.False(vm.AddCredential(Secret("zzzqa-community-2")));
        Assert.Equal("A profile 'SNMP community' already exists. Enter a profile name.", vm.Error);
        Assert.Single(vm.Credentials);
        // The community itself as a profile name would appear in log, raw data and document: rejected.
        vm.NewProfileName = "zzzqa-community-2";
        Assert.False(vm.AddCredential(Secret("zzzqa-community-2")));
        Assert.Equal("The profile name is the same as the community. Choose a different name.", vm.Error);
        Assert.Single(vm.Credentials);
        // Counter-check: with its own name it works.
        vm.NewProfileName = "ZZZ QA Community 2";
        Assert.True(vm.AddCredential(Secret("zzzqa-community-2")));
        Assert.Equal(2, vm.Credentials.Count);
    }

    [Fact]
    public void Removing_a_snmp_v3_profile_disposes_both_secrets()
    {
        var (vm, _, _) = Create();
        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SnmpV3);
        vm.NewUserName = "zzzqa-doc";
        Assert.True(vm.AddCredential(Secret(ZzzqaAuth), Secret(ZzzqaPriv)));
        var profile = vm.Credentials.Single().Profile;
        vm.RemoveCredentialCommand.Execute(vm.Credentials.Single());
        Assert.Throws<ObjectDisposedException>(() => profile.Secret!.Length);
        Assert.Throws<ObjectDisposedException>(() => profile.PrivacySecret!.Length);
    }

    private static async Task GoToTargets(WizardViewModel vm)
    {
        await vm.NextCommand.ExecuteAsync(null); // → preflight check
        await vm.NextCommand.ExecuteAsync(null); // → devices (discovery, credentials)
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
        vm.ManualTargetsText = "srv-manual";
        await GoToTargets(vm);

        Assert.Equal(3, vm.Targets.Count);
        Assert.True(vm.Targets.Single(t => t.Address == "10.0.0.10").Selected);
        Assert.False(vm.Targets.Single(t => t.Address == "10.0.0.20").Selected); // is not (yet) read
        Assert.True(vm.Targets.Single(t => t.Address == "srv-manual").Selected);
    }

    private static Target WindowsServer(string address, string? host = null) => new() { Address = address, HostName = host, OpenPorts = [135, 445, 5985], Kind = TargetKind.Windows };

    private static Target LinuxServer(string address)
    {
        var t = new Target { Address = address, OpenPorts = [22], Kind = TargetKind.Linux };
        t.Fingerprints["ssh.banner"] = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13";
        return t;
    }

    [Fact]
    public async Task Discovery_hits_appear_while_searching_sorted_and_update_existing_rows()
    {
        var (vm, engine, _) = Create();
        engine.ReportLive = false; // The fake reports itself to check the state in the middle of discovery.
        vm.ManualTargetsText = "10.0.0.31";
        var duringSearch = new List<string>();
        engine.Discover = _ =>
        {
            var found = engine.LastRun!.Found!;
            found.Report(WindowsServer("10.0.0.100"));
            found.Report(WindowsServer("10.0.0.9"));
            found.Report(WindowsServer("10.0.0.31", "srv31.zzzqa.example.invalid"));
            duringSearch.AddRange(vm.Targets.Select(t => t.Address));
            return Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.100"), WindowsServer("10.0.0.9", "srv09.zzzqa.example.invalid"), WindowsServer("10.0.0.31")]);
        };

        await GoToTargets(vm);

        // In the list before discovery ends, sorted numerically (as text 10.0.0.100 would come before 10.0.0.31).
        Assert.Equal(["10.0.0.9", "10.0.0.31", "10.0.0.100"], duringSearch);
        Assert.Equal(["10.0.0.9", "10.0.0.31", "10.0.0.100"], vm.Targets.Select(t => t.Address));
        // The manually entered server is supplemented instead of listed twice and stays selected.
        var manual = vm.Targets.Single(t => t.Address == "10.0.0.31");
        Assert.True(manual.Selected);
        Assert.True(manual.FromDiscovery);
        Assert.Equal("srv09.zzzqa.example.invalid", vm.Targets[0].HostName); // final result updates the row
        Assert.Equal(3, vm.ReadableCount);
        Assert.Equal(0, vm.MissingAccessCount);

        // Counter-check: reports of a closed run do not end up in the list.
        var oldFound = engine.LastRun!.Found!;
        vm.BackCommand.Execute(null);
        vm.BackCommand.Execute(null);
        oldFound.Report(WindowsServer("10.0.0.77"));
        Assert.Empty(vm.Targets);
    }

    [Fact]
    public async Task Rows_without_access_show_the_setup_from_the_catalog()
    {
        var (vm, engine, _) = Create();
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([LinuxServer("10.0.0.20")]);
        await GoToTargets(vm);
        var row = vm.Targets.Single();
        var linux = AccessCatalog.ByKey("linux")!;
        Assert.Equal(AccessCatalog.Need(linux), row.Needs);
        Assert.Equal($"{linux.Title}: {AccessCatalog.PlainSetup(linux)}", row.Setup);
        Assert.DoesNotContain("`", row.Setup, StringComparison.Ordinal);
        Assert.DoesNotContain("**", row.Setup, StringComparison.Ordinal);

        // Counter-check: with access, no setup guide any more.
        vm.NewUserName = "zzzqa-ssh";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Linux);
        Assert.True(vm.AddCredential(Secret("x")));
        Assert.Equal("", row.Setup);
    }

    [Fact]
    public void Profile_hints_follow_kind_purpose_and_platform()
    {
        var (vm, _, _) = Create();
        var changed = new List<string?>();
        vm.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.UserPassword);
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Storage);
        Assert.Contains(nameof(vm.NewHints), changed);
        Assert.Contains(vm.NewHints, h => h.StartsWith(AccessCatalog.ByKey("ontap")!.Title + ":", StringComparison.Ordinal));
        Assert.DoesNotContain(vm.NewHints, h => h.StartsWith("Windows:", StringComparison.Ordinal));

        vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.ApiKey);
        changed.Clear();
        vm.NewKeyPlatform = ApiKeyPlatforms.All.Single(p => p.Id == "omada");
        Assert.Contains(nameof(vm.NewHints), changed);
        // For the key, the whole guide (where it is generated), only for the chosen platform.
        Assert.Contains(vm.NewHints, h => h.Contains("client ID:client secret", StringComparison.Ordinal));
        Assert.DoesNotContain(vm.NewHints, h => h.StartsWith(AccessCatalog.ByKey("fortigate")!.Title + ":", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Untouched_rows_follow_the_profiles_and_touched_rows_stay()
    {
        var (vm, engine, _) = Create();
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>(
        [
            LinuxServer("10.0.0.20"),
            LinuxServer("10.0.0.21"),
        ]);
        await GoToTargets(vm);
        var (a, b) = (vm.Targets[0], vm.Targets[1]);
        Assert.Equal(("missing", false), (a.Access, a.Selected));
        Assert.Contains("SSH", a.Needs, StringComparison.Ordinal);
        Assert.Equal(2, vm.MissingAccessCount);
        b.Selected = true;
        b.Selected = false; // deliberately deselected

        vm.NewUserName = "zzzqa-ssh";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Linux);
        Assert.True(vm.AddCredential(Secret("x")));

        Assert.Equal(("zzzqa-ssh", true, true), (a.Access, a.Supported, a.Selected));
        Assert.Equal((true, false), (b.Supported, b.Selected)); // the technician's decision stays
        Assert.Equal((2, 0, 1), (vm.ReadableCount, vm.MissingAccessCount, vm.SelectedCount));

        // Counter-check: profile removed again, the untouched row follows back.
        vm.RemoveCredentialCommand.Execute(vm.Credentials.Single());
        Assert.Equal(("missing", false), (a.Access, a.Selected));
        Assert.Equal(0, vm.SelectedCount);
    }

    [Fact]
    public async Task Platform_chosen_in_the_row_changes_access_and_reaches_the_run()
    {
        var (vm, engine, _) = Create();
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>(
        [
            new Target { Address = "10.0.0.40", OpenPorts = [22] },
            new Target { Address = "10.0.0.41", OpenPorts = [22] },
        ]);
        vm.NewUserName = "zzzqa-net";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Network);
        Assert.True(vm.AddCredential(Secret("x")));
        await GoToTargets(vm);
        var row = vm.Targets.Single(t => t.Address == "10.0.0.40");
        Assert.Equal((false, "Not recognized", 8), (row.Supported, row.Group, row.GroupOrder));
        Assert.True(row.PlatformEditable);

        row.Platform = PlatformOption.Options.Single(o => o.Id == "aruba-cx");

        Assert.Equal((true, true, "Network device", "Network devices and firewalls", 6), (row.Supported, row.Selected, row.Kind, row.Group, row.GroupOrder));
        Assert.Equal("zzzqa-net", row.Access);
        await vm.NextCommand.ExecuteAsync(null);
        var run = engine.LastRun!;
        Assert.Equal([new NetworkDeviceEntry("10.0.0.40", "aruba-cx")], run.Devices!);
        // Counter-check: the row without a platform is neither read nor written into the device list.
        Assert.Equal(["10.0.0.40"], run.CollectedTargets!.Select(t => t.Address));
    }

    [Fact]
    public async Task Platform_from_the_advanced_list_is_shown_and_locked()
    {
        var (vm, engine, _) = Create();
        vm.NetworkDevicesText = "10.0.0.50=aruba-cx"; // Discovery on but finds nothing: the row comes from the list
        await GoToTargets(vm);
        var row = Assert.Single(vm.Targets);
        Assert.Equal(("aruba-cx", false, "Network device"), (row.ListedPlatform, row.PlatformEditable, row.Kind));
        Assert.True(row.Selected); // entered as if by hand

        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal([new NetworkDeviceEntry("10.0.0.50", "aruba-cx")], engine.LastRun!.Devices!);
    }

    [Fact]
    public async Task Profile_only_for_marked_devices_reaches_the_engine_restricted()
    {
        var (vm, engine, _) = Create();
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.10"), WindowsServer("10.0.0.11")]);
        await GoToTargets(vm);
        vm.NewOnlyMarked = true;
        vm.NewProfileName = "ZZZ QA only 11";
        vm.NewUserName = @"ZZZQA\admin11";

        Assert.False(vm.AddCredential(Secret("x")));
        Assert.Contains("No devices marked", vm.Error, StringComparison.Ordinal);

        vm.Targets[1].IsMarked = true;
        Assert.Equal(1, vm.MarkedCount);
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Bmc);
        vm.NewUserName = "root";
        Assert.False(vm.AddCredential(Secret("x"))); // BMC account on a Windows server: say what is needed there
        Assert.Contains("does not fit any of the marked devices", vm.Error, StringComparison.Ordinal);
        Assert.Contains("WMI", vm.Error, StringComparison.Ordinal);
        Assert.Empty(vm.Credentials);

        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);
        vm.NewUserName = @"ZZZQA\admin11";
        Assert.True(vm.AddCredential(Secret("x")));
        Assert.Equal("10.0.0.11", vm.Credentials.Single().Scope);
        Assert.Contains("ZZZ QA only 11", vm.Targets[1].Access, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZ QA only 11", vm.Targets[0].Access, StringComparison.Ordinal);

        // Counter-check: without "marked only" the profile applies to all matching devices as before.
        vm.NewOnlyMarked = false;
        vm.NewProfileName = "ZZZ QA all";
        vm.NewUserName = @"ZZZQA\admin";
        Assert.True(vm.AddCredential(Secret("x")));
        Assert.Equal("all matching devices", vm.Credentials[1].Scope);
        Assert.Contains("ZZZ QA all", vm.Targets[0].Access, StringComparison.Ordinal);
        Assert.DoesNotContain("ZZZ QA all", vm.Targets[1].Access, StringComparison.Ordinal); // the exclusion applies there

        await vm.NextCommand.ExecuteAsync(null);
        var profiles = engine.LastRun!.CollectedProfiles!;
        Assert.Equal(["10.0.0.11"], profiles.Single(p => p.Name == "ZZZ QA only 11").RestrictTo!);
        Assert.Null(profiles.Single(p => p.Name == "ZZZ QA all").RestrictTo);
    }

    [Fact]
    public async Task Going_back_to_the_project_drops_device_exceptions_but_keeps_general_profiles()
    {
        var (vm, engine, _) = Create();
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.11")]);
        await GoToTargets(vm);
        vm.NewProfileName = "ZZZ QA general";
        vm.NewUserName = @"ZZZQA\admin";
        Assert.True(vm.AddCredential(Secret("x")));
        vm.Targets[0].IsMarked = true;
        vm.NewOnlyMarked = true;
        vm.NewProfileName = "ZZZ QA only 11";
        vm.NewUserName = @"ZZZQA\admin11";
        Assert.True(vm.AddCredential(Secret("y")));
        var exception = vm.Credentials[1].Profile;

        vm.BackCommand.Execute(null); // Preflight: everything stays
        Assert.Equal(2, vm.Credentials.Count);
        vm.BackCommand.Execute(null); // Project: ranges or customer can change

        // The exclusion was tied to an address of the old list: gone and released. Positive control: the general profile stays.
        Assert.Equal(["ZZZ QA general"], vm.Credentials.Select(c => c.Profile.Name));
        Assert.Throws<ObjectDisposedException>(() => exception.Secret!.Length);
    }

    [Fact]
    public async Task Advanced_list_and_row_platforms_reach_the_run_without_duplicates()
    {
        var (vm, engine, _) = Create();
        vm.NetworkDevicesText = "10.0.0.50=aruba-cx";
        // Discovery also finds the entered device: stays one row, locked and selected.
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>(
            [new Target { Address = "10.0.0.50", OpenPorts = [22] }, new Target { Address = "10.0.0.51", OpenPorts = [22] }]);
        await GoToTargets(vm);
        var listed = vm.Targets.Single(t => t.Address == "10.0.0.50");
        Assert.Equal((false, true, true), (listed.PlatformEditable, listed.Selected, listed.FromDiscovery));
        Assert.Equal(2, vm.Targets.Count);

        // Counter-check: a platform on the locked row (set by code) creates no second entry.
        listed.Platform = PlatformOption.Options.Single(o => o.Id == "dell-os10");
        vm.Targets.Single(t => t.Address == "10.0.0.51").Platform = PlatformOption.Options.Single(o => o.Id == "aruba-cx");
        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal([new NetworkDeviceEntry("10.0.0.50", "aruba-cx"), new NetworkDeviceEntry("10.0.0.51", "aruba-cx")], engine.LastRun!.Devices!);
    }

    [Fact]
    public async Task Cancelled_search_keeps_the_hits_found_so_far()
    {
        var (vm, engine, _) = CreateManual();
        await GoToTargets(vm);
        engine.ReportLive = false;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        engine.Discover = async ct =>
        {
            engine.LastRun!.Found!.Report(WindowsServer("10.0.0.12"));
            started.SetResult();
            await Task.Delay(Timeout.Infinite, ct);
            return [];
        };
        var running = vm.DiscoverCommand.ExecuteAsync(null);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        vm.CancelCommand.Execute(null);
        await running.WaitAsync(TimeSpan.FromSeconds(10), Ct);

        Assert.Contains(vm.Targets, t => t.Address == "10.0.0.12");
        Assert.Contains("is in the list", vm.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_marked_is_reset_after_adding_and_for_a_new_run()
    {
        var (vm, engine, _) = Create();
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.11")]);
        await GoToTargets(vm);
        vm.Targets[0].IsMarked = true;
        vm.NewOnlyMarked = true;
        vm.NewUserName = @"ZZZQA\a";
        Assert.True(vm.AddCredential(Secret("x")));
        Assert.False(vm.NewOnlyMarked); // the next profile applies to all matching devices again
        vm.NewUserName = @"ZZZQA\b";
        Assert.True(vm.AddCredential(Secret("x")));
        Assert.Null(vm.Credentials[1].Profile.RestrictTo);

        vm.NewOnlyMarked = true;
        vm.NewRunCommand.Execute(null);
        Assert.False(vm.NewOnlyMarked);
    }

    [Fact]
    public async Task Marked_devices_where_the_profile_does_not_fit_are_left_out_and_named()
    {
        var (vm, engine, _) = Create();
        var bmc = new Target { Address = "10.0.0.100", OpenPorts = [443], Kind = TargetKind.Bmc };
        bmc.Fingerprints["redfish.version"] = "1.15.0";
        engine.Discover = _ => Task.FromResult<IReadOnlyList<Target>>([WindowsServer("10.0.0.11"), WindowsServer("10.0.0.9"), bmc]);
        await GoToTargets(vm);
        foreach (var t in vm.Targets) t.IsMarked = true;
        vm.NewOnlyMarked = true;
        vm.NewProfileName = "ZZZ QA Windows";
        vm.NewUserName = @"ZZZQA\admin";
        vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);

        Assert.True(vm.AddCredential(Secret("x")));

        var profile = vm.Credentials.Single().Profile;
        Assert.Equal(["10.0.0.11", "10.0.0.9"], profile.RestrictTo!.Order());
        Assert.Equal("10.0.0.9, 10.0.0.11", vm.Credentials.Single().Scope); // sorted numerically
        Assert.Contains("10.0.0.100", vm.Error, StringComparison.Ordinal); // the BMC is named
    }

    [Fact]
    public void Platform_never_becomes_null()
    {
        var item = new TargetItem(WindowsServer("10.0.0.5"), fromDiscovery: true);
        item.Platform = null!;
        Assert.Same(PlatformOption.Automatic, item.Platform);
        // Positive control: a real choice stays.
        item.Platform = PlatformOption.Options[1];
        Assert.Same(PlatformOption.Options[1], item.Platform);
    }

    [Fact]
    public void Platform_options_have_no_duplicates()
    {
        Assert.Equal(PlatformOption.Options.Count, PlatformOption.Options.Select(o => o.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void Access_needs_have_a_text_for_every_kind()
    {
        foreach (var kind in Enum.GetValues<TargetKind>())
            Assert.False(string.IsNullOrWhiteSpace(AccessNeeds.For(new Target { Address = "192.0.2.1", Kind = kind })));
        // Counter-check: not the same default text everywhere.
        Assert.NotEqual(AccessNeeds.For(new Target { Address = "192.0.2.1", Kind = TargetKind.Windows }),
            AccessNeeds.For(new Target { Address = "192.0.2.1" }));
    }

    [Theory]
    [InlineData("10.0.0.9", "10.0.0.10", -1)]
    [InlineData("10.0.0.100", "10.0.0.31", 1)]
    [InlineData("10.0.0.5", "2001:db8::1", -1)]
    [InlineData("2001:db8::1", "srv01", -1)]
    [InlineData("SRV01", " srv01 ", 0)]
    public void Target_order_is_numeric_then_ipv6_then_names(string a, string b, int sign)
    {
        Assert.Equal(sign, Math.Sign(AddressSort.Compare(a, b)));
        Assert.Equal(-sign, Math.Sign(AddressSort.Compare(b, a)));
        // The UI sorts by the key as text: same order.
        Assert.Equal(sign, Math.Sign(string.CompareOrdinal(AddressSort.SortKey(a), AddressSort.SortKey(b))));
    }

    [Fact]
    public async Task Run_collects_selected_targets_with_profiles_and_writes_report()
    {
        var (vm, engine, shell) = Create();
        vm.ManualTargetsText = "10.0.0.5 10.0.0.6";
        vm.UseDiscovery = false;
        vm.NewUserName = @"ZZZQA\admin";
        await GoToTargets(vm);
        vm.AddCredential(Secret("secret-zzz"));
        vm.Targets.Single(t => t.Address == "10.0.0.6").Selected = false;

        await vm.NextCommand.ExecuteAsync(null);

        var run = engine.LastRun!;
        Assert.Equal(["10.0.0.5"], run.CollectedTargets!.Select(t => t.Address));
        Assert.Equal(["10.0.0.6"], run.Deselected!); // so that the network device list does not bring it back
        Assert.Single(run.CollectedProfiles!);
        Assert.True(run.ReportWritten);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.Contains("1 complete", vm.Summary);
        Assert.False(vm.IsBusy);

        vm.OpenWordCommand.Execute(null);
        Assert.Equal([@"X:\Output\ZZZ QA\run\a.docx"], shell.Opened);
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
            // Counter-check: without export and without range the wizard stays.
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
        Assert.Contains("canceled", vm.Summary);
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

        vm.BackCommand.Execute(null); // → preflight check: run stays
        Assert.False(first.Disposed);
        vm.BackCommand.Execute(null); // → project: ranges can change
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
            progress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, $"Step {i}", Completed: 3, Total: 7));
        Assert.Equal(WizardViewModel.MaxEvents, vm.Events.Count);
        Assert.Equal("Step 50", vm.Events[0].Message);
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
        vm.AddCredential(Secret("secret-zzz"));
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
        // Configurable values: default exactly as before (ProjectDefinition)
        var (vm, _, _) = Create();
        var defaults = new ProjectDefinition();
        Assert.Equal(defaults.Parallelism, vm.Parallelism);
        Assert.Equal(defaults.ConnectionTimeoutSeconds, vm.ConnectionTimeoutSeconds);
        Assert.Equal(defaults.CollectorTimeoutMinutes, vm.CollectorTimeoutMinutes);
        // UPS thresholds: default exactly the agreed values.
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

        // Counter-check: an implausible value keeps the wizard on the project page.
        var (bad, _, _) = CreateManual();
        bad.UplinkMacs = 1;
        await bad.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, bad.Step);
        Assert.Contains("uplink threshold", bad.Error);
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

        // Counter-check: an implausible value keeps the wizard on the project page.
        var (bad, badEngine, _) = CreateManual();
        bad.UpsLoadPercent = 0;
        await bad.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, bad.Step);
        Assert.Contains("UPS load", bad.Error);
        Assert.Equal(0, badEngine.Starts);
    }

    // ---------- Review findings ----------

    private static (WizardViewModel Vm, FakeEngine Engine, FakeShell Shell) CreateManual()
    {
        var c = Create();
        c.Vm.UseDiscovery = false;
        c.Vm.ManualTargetsText = "10.0.0.5";
        return c;
    }

    [Fact]
    public async Task Result_lists_fixes_and_a_new_run_clears_them()
    {
        var (vm, engine, _) = CreateManual();
        engine.Collect = (_, _, _) => Task.FromResult<IReadOnlyList<CollectorOutput>>(
        [
            new() { Collector = "redfish", Target = "10.0.0.9", Status = CollectStatus.Failed, Problem = CollectProblem.Rejected, AccessGuide = "bmc" },
            // Counter-check: a successful query gives no remedy.
            new() { Collector = "windows", Target = "10.0.0.10", Status = CollectStatus.Ok },
        ]);
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(WizardStep.Result, vm.Step);
        var fix = Assert.Single(vm.Fixes);
        Assert.Equal(AccessCatalog.Fix(CollectProblem.Rejected, AccessCatalog.ByKey("bmc")), fix.Text);
        Assert.Equal("10.0.0.9 (redfish)", fix.Affected);
        Assert.True(vm.HasFixes);

        vm.NewRunCommand.Execute(null);
        Assert.Empty(vm.Fixes);
        Assert.False(vm.HasFixes);
    }

    [Theory]
    [InlineData(typeof(InvalidOperationException))]
    [InlineData(typeof(IOException))]
    public async Task Unexpected_collect_failure_still_ends_on_result_with_report(Type failure)
    {
        var (vm, engine, _) = CreateManual();
        engine.Collect = (_, _, _) => throw (Exception)Activator.CreateInstance(failure, "stick removed")!;
        await GoToTargets(vm);

        await vm.NextCommand.ExecuteAsync(null);

        Assert.False(vm.IsBusy);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.True(engine.LastRun!.ReportWritten);
        Assert.Contains("stick removed", vm.Summary);
        Assert.DoesNotContain("0 complete", vm.Summary);
        Assert.True(vm.NewRunCommand.CanExecute(null));
    }

    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(InvalidOperationException))]
    public async Task Report_failure_still_ends_on_result(Type failure)
    {
        var (vm, engine, _) = CreateManual();
        engine.ReportFailure = (Exception)Activator.CreateInstance(failure, "no space left")!;
        await GoToTargets(vm);

        await vm.NextCommand.ExecuteAsync(null);

        Assert.False(vm.IsBusy);
        Assert.Equal(WizardStep.Result, vm.Step);
        Assert.Null(vm.Report);
        Assert.Contains("could not be written", vm.Summary);
        Assert.Contains("no space left", vm.Summary);
        Assert.NotNull(vm.RunDirectory); // raw data stays reachable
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

        Assert.Contains("canceled", vm.Summary);
        Assert.DoesNotContain("0 complete", vm.Summary);
    }

    [Fact]
    public async Task Rediscover_is_available_on_targets_step_without_initial_discovery()
    {
        var (vm, _, _) = CreateManual(); // range 10.0.0.0/24 present, discovery off
        await vm.NextCommand.ExecuteAsync(null);
        Assert.False(vm.DiscoverCommand.CanExecute(null)); // Counter-check: not in the preflight check
        await vm.NextCommand.ExecuteAsync(null);
        Assert.True(vm.DiscoverCommand.CanExecute(null));
    }

    [Fact]
    public async Task Discovery_failure_and_cancel_leave_wizard_usable()
    {
        var (vm, engine, _) = CreateManual();
        await GoToTargets(vm);

        engine.Discover = _ => throw new IOException("stick removed");
        await vm.DiscoverCommand.ExecuteAsync(null);
        Assert.False(vm.IsBusy);
        Assert.Contains("stick removed", vm.Error);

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
        Assert.Equal("Discovery canceled. What had been found up to then is in the list.", vm.Error);
        Assert.True(vm.NextCommand.CanExecute(null));
    }

    [Fact]
    public async Task Discovery_progress_does_not_leak_into_run_progress()
    {
        var (vm, engine, _) = Create();
        await GoToTargets(vm);
        var progress = engine.LastRun!.Progress;
        progress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, "Device discovery", Completed: 254, Total: 256));
        Assert.Equal(254, vm.Completed);

        engine.Collect = (t, _, _) => Task.FromResult<IReadOnlyList<CollectorOutput>>([]);
        vm.ManualTargetsText = "";
        vm.AddTargetText = "10.0.0.7";
        vm.AddTargetCommand.Execute(null);
        await vm.NextCommand.ExecuteAsync(null);

        Assert.Equal(0, vm.Completed);
        Assert.Equal(0, vm.Total);
        Assert.DoesNotContain(vm.Events, e => e.Message == "Device discovery");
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
        Assert.False(run.Disposed); // released only on closing (Dispose)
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
            await release.Task; // ignores the cancellation, like a hanging synchronous call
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

        vm.AddTargetText = "srv01.company.local";
        vm.AddTargetCommand.Execute(null);
        Assert.Single(vm.Targets);
        Assert.NotNull(vm.Error);

        // Counter-check: with a range, discovery runs and a further target is accepted
        var (vm2, engine2, _) = Create();
        await GoToTargets(vm2);
        Assert.Equal(1, engine2.LastRun!.DiscoverCalls);
        vm2.AddTargetText = "srv01.company.local";
        vm2.AddTargetCommand.Execute(null);
        Assert.Single(vm2.Targets);
        Assert.Null(vm2.Error);
    }

    [Fact]
    public async Task Preflight_exception_blocks_like_an_error()
    {
        var (vm, engine, _) = Create();
        engine.PreflightFailure = new InvalidOperationException("WMI broken");
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Contains(vm.PreflightResults, r => r.Status == CheckStatus.Error && r.Message.Contains("WMI broken"));
        await vm.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Preflight, vm.Step);
    }

    [Fact]
    public async Task Failure_to_create_run_is_shown()
    {
        var (vm, engine, _) = CreateManual();
        engine.StartFailure = new IOException("folder locked");
        await vm.NextCommand.ExecuteAsync(null);
        await vm.NextCommand.ExecuteAsync(null); // Devices: the run is created here
        Assert.Contains("folder locked", vm.Error);
        Assert.Empty(vm.Targets);
        Assert.False(vm.IsBusy);
        Assert.True(vm.BackCommand.CanExecute(null));
    }

    [Fact]
    public async Task Only_documents_inside_the_run_folder_are_opened()
    {
        var (vm, engine, shell) = CreateManual();
        engine.ReportDirectory = @"X:\Output\ZZZ QA\run-other"; // same prefix, foreign folder
        await GoToTargets(vm);
        await vm.NextCommand.ExecuteAsync(null);

        vm.OpenWordCommand.Execute(null);
        vm.OpenHtmlCommand.Execute(null);
        Assert.Empty(shell.Opened);

        vm.OpenFolderCommand.Execute(null); // Counter-check: the run folder itself
        Assert.Equal([@"X:\Output\ZZZ QA\run"], shell.Opened);
    }

    [Fact]
    public async Task Late_events_of_a_closed_run_are_ignored()
    {
        var (vm, engine, _) = CreateManual();
        await GoToTargets(vm);
        var oldProgress = engine.LastRun!.Progress;
        vm.BackCommand.Execute(null);
        vm.BackCommand.Execute(null); // Project: run closed

        oldProgress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, "old", Completed: 9, Total: 9));
        Assert.Empty(vm.Events);

        await GoToTargets(vm);
        engine.LastRun!.Progress.Report(new RunEvent(DateTimeOffset.Now, RunEventLevel.Step, "new"));
        Assert.Single(vm.Events); // Counter-check: the new run reports
    }

    [Fact]
    public void Ssh_key_profile_is_linux_only_and_needs_user_and_file()
    {
        var key = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(key, "zzzqa not a real key");
        try
        {
            var (vm, _, _) = Create();
            vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SshKey);
            Assert.True(vm.NewIsSshKey);
            Assert.Equal(("SSH user", "Passphrase (empty if none)"), (vm.NewUserLabel, vm.NewSecretLabel));

            // Counter-checks: without user, without file.
            vm.NewKeyFile = key;
            Assert.False(vm.AddCredential(Secret("")));
            Assert.Equal("SSH user is missing.", vm.Error);
            vm.NewUserName = "zzzqa-doc";
            vm.NewKeyFile = key + ".missing";
            Assert.False(vm.AddCredential(Secret("")));
            Assert.Contains("not found", vm.Error, StringComparison.Ordinal);

            // Path with quotes (copied from Explorer), empty passphrase.
            vm.NewKeyFile = $"\"{key}\"";
            Assert.True(vm.AddCredential(Secret("")));
            var profile = Assert.Single(vm.Credentials).Profile;
            Assert.Equal((CredentialKind.SshKey, CredentialPurpose.Linux, key, "zzzqa-doc"), (profile.Kind, profile.Purpose, profile.KeyFile, profile.UserName));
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
        File.WriteAllText(key, "zzzqa not a real key");
        try
        {
            var (vm, _, _) = Create();
            Assert.False(vm.NewShowsEnable); // default: user and password for all systems
            vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Network);
            Assert.True(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-net";
            Assert.True(vm.AddCredential(Secret("zzzqa"), null, Secret("zzzqa-en")));
            var withEnable = vm.Credentials.Last().Profile;
            Assert.Equal((CredentialPurpose.Network, true, "zzzqa-en"), (withEnable.Purpose, withEnable.HasEnableSecret, withEnable.RevealEnableSecret()));
            Assert.Contains("enable", vm.Credentials.Last().Purpose, StringComparison.Ordinal);

            // Counter-check: a Windows profile gets no enable password, even if one is passed.
            vm.NewPurpose = PurposeOption.Options.Single(o => o.Value == CredentialPurpose.Windows);
            Assert.False(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-win";
            Assert.True(vm.AddCredential(Secret("zzzqa"), null, Secret("zzzqa-en")));
            Assert.False(vm.Credentials.Last().Profile.HasEnableSecret);

            // SSH key: Linux remains default, network devices selectable.
            vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SshKey);
            Assert.Equal(CredentialPurpose.Linux, vm.NewSshPurpose.Value);
            vm.NewSshPurpose = PurposeOption.SshOptions.Single(o => o.Value == CredentialPurpose.Network);
            Assert.True(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-netkey";
            vm.NewKeyFile = key;
            Assert.True(vm.AddCredential(Secret("")));
            Assert.Equal((CredentialKind.SshKey, CredentialPurpose.Network), (vm.Credentials.Last().Profile.Kind, vm.Credentials.Last().Profile.Purpose));
            Assert.Equal("Network devices (SSH key)", vm.Credentials.Last().Purpose);

            // Storage systems: key yes, enable no (only Cisco IOS knows it).
            vm.NewKind = KindOption.Options.Single(o => o.Value == CredentialKind.SshKey);
            vm.NewSshPurpose = PurposeOption.SshOptions.Single(o => o.Value == CredentialPurpose.Storage);
            Assert.False(vm.NewShowsEnable);
            vm.NewUserName = "zzzqa-storagekey";
            vm.NewKeyFile = key;
            Assert.True(vm.AddCredential(Secret("")));
            Assert.Equal((CredentialKind.SshKey, CredentialPurpose.Storage), (vm.Credentials.Last().Profile.Kind, vm.Credentials.Last().Profile.Purpose));
            Assert.Equal("Storage systems (SSH key)", vm.Credentials.Last().Purpose);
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

        // Counter-check: an unknown platform stops the wizard.
        var (vm2, engine2, _) = Create();
        vm2.UseDiscovery = false;
        vm2.ManualTargetsText = "10.0.0.5";
        vm2.NetworkDevicesText = "10.0.0.2=juniper";
        await vm2.NextCommand.ExecuteAsync(null);
        Assert.Equal(WizardStep.Project, vm2.Step);
        Assert.Contains("Unknown platform", vm2.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Linux_sudo_reaches_the_project_and_is_off_again_for_a_new_run()
    {
        var (vm, engine, _) = Create();
        Assert.False(vm.LinuxSudo); // default off, as before (no sudo)
        Assert.False(new ProjectDefinition().LinuxSudo);
        vm.UseDiscovery = false;
        vm.ManualTargetsText = "10.0.0.5";
        vm.LinuxSudo = true;
        await GoToTargets(vm);
        Assert.True(engine.LastRun!.Project.LinuxSudo);
        await vm.NextCommand.ExecuteAsync(null);

        vm.NewRunCommand.Execute(null);

        Assert.False(vm.LinuxSudo);
        // Counter-check: without the checkbox no sudo goes into the project.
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

            // Counter-check: "No" in the confirmation leaves everything.
            shell.ConfirmAnswer = false;
            vm.ForgetKnownPeersCommand.Execute(null);
            Assert.Equal(2, ItDoku.Transports.TofuStore.ReadEntries(file).Count);
            Assert.Contains("192.0.2.1:443", Assert.Single(shell.Confirmations), StringComparison.Ordinal);

            shell.ConfirmAnswer = true;
            vm.ForgetKnownPeersCommand.Execute(null);
            Assert.Equal("192.0.2.2:443", Assert.Single(ItDoku.Transports.TofuStore.ReadEntries(file)).Key);
            Assert.Equal("192.0.2.2:443", Assert.Single(vm.KnownPeerItems).Peer.Key);
            Assert.StartsWith("1 forgotten", vm.KnownPeersStatus, StringComparison.Ordinal);
            Assert.Contains("ZZZ QA Customer", shell.Confirmations[^1], StringComparison.Ordinal);

            // Different customer: the old selection must not forget anything there.
            vm.KnownPeerItems.Single().IsSelected = true;
            vm.Customer = "ZZZ QA Other";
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
        Assert.Equal("Nothing selected.", vm.KnownPeersStatus);
    }

    /// <summary>Small run folder for the comparison: run.json and one Windows query.</summary>
    private static string CompareRun(string root, string folder, DateTimeOffset start, string build)
    {
        var dir = Path.Combine(root, folder);
        Directory.CreateDirectory(dir);
        using var store = RunStore.Open(dir);
        store.WriteJson("run.json", new RunInfo("ZZZ QA Customer", start));
        store.WriteJson("project.json", new ProjectDefinition { Customer = "ZZZ QA Customer", Ranges = ["192.0.2.0/24"] });
        store.WriteRaw(new CollectorOutput
        {
            Collector = "windows", Target = "192.0.2.10",
            Data = new System.Text.Json.Nodes.JsonObject { ["os"] = new System.Text.Json.Nodes.JsonObject { ["Caption"] = "ZZZQA OS", ["BuildNumber"] = build } },
        });
        return dir;
    }

    [Fact]
    public async Task Compare_with_earlier_run_writes_report_inside_run_folder()
    {
        var root = Path.Combine(Path.GetTempPath(), "itdoku-vmcompare-" + Guid.NewGuid().ToString("N"));
        try
        {
            // The window shows local time: created in the time zone of the computer, which is UTC on the build server.
            static DateTimeOffset Local(int day) => new(new DateTime(2026, 4, day, 9, 0, 0, DateTimeKind.Local));
            var old = CompareRun(root, "2026-04-01_090000", Local(1), "100");
            var current = CompareRun(root, "2026-04-08_090000", Local(8), "101");
            var (vm, _, shell) = Create();
            vm.RunDirectory = current;
            // Without a selected earlier run nothing works.
            Assert.False(vm.CompareCommand.CanExecute(null));
            Assert.False(vm.OpenChangesWordCommand.CanExecute(null));

            vm.SelectedEarlierRun = new ItDoku.Report.Compare.EarlierRun(old, Local(1));
            await vm.CompareCommand.ExecuteAsync(null);
            Assert.NotNull(vm.Changes);
            Assert.StartsWith("Compared with the run of 2026-04-01 09:00", vm.CompareSummary);
            Assert.Contains(": 1 change, 0 not comparable.", vm.CompareSummary);

            vm.OpenChangesWordCommand.Execute(null);
            vm.OpenChangesHtmlCommand.Execute(null);
            Assert.Equal([vm.Changes!.Word, vm.Changes.Html], shell.Opened);
            Assert.All(shell.Opened, f => Assert.StartsWith(current + Path.DirectorySeparatorChar, f));

            // Counter-check: comparing in the wrong direction reports the error instead of a report.
            vm.RunDirectory = old;
            vm.SelectedEarlierRun = new ItDoku.Report.Compare.EarlierRun(current, DateTimeOffset.Now);
            await vm.CompareCommand.ExecuteAsync(null);
            Assert.Null(vm.Changes);
            Assert.StartsWith("Comparison not possible:", vm.CompareSummary);

            vm.NewRunCommand.Execute(null);
            Assert.Empty(vm.EarlierRuns);
            Assert.Null(vm.SelectedEarlierRun);
            Assert.Equal("", vm.CompareSummary);
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }
}
