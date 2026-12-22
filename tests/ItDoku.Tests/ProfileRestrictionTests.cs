using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;

namespace ItDoku.Tests;

/// <summary>
/// Profiles that in the wizard apply only to marked devices (<see cref="CredentialProfile.RestrictTo"/>): they go only to these
/// addresses, never widen anything (kind and purpose still apply) and replace the general profiles on the marked device.
/// </summary>
public sealed class ProfileRestrictionTests
{
    private static Target Server(string address) => new() { Address = address, OpenPorts = [135, 445, 5985] };

    private static Target Bmc(string address)
    {
        var t = new Target { Address = address, OpenPorts = [443] };
        t.Fingerprints["redfish.version"] = "1.15.0";
        return t;
    }

    private static CredentialProfile Profile(string name, CredentialPurpose purpose = CredentialPurpose.All, params string[]? restrictTo) => new()
    {
        Name = name, Kind = CredentialKind.UserPassword, UserName = @"ZZZQA\" + name, Secret = CredentialProfile.ToSecure("x"), Purpose = purpose,
        RestrictTo = restrictTo is { Length: > 0 } ? restrictTo.ToHashSet() : null,
    };

    private static IReadOnlyList<CredentialProfile?> WindowsCredentials(IEnumerable<CollectJob> jobs, Target target) =>
        jobs.Single(j => j.Collector.Name == "windows" && j.Target == target).Credentials;

    [Fact]
    public void Restricted_profile_goes_only_to_the_marked_address()
    {
        var a = Server("192.0.2.10");
        var b = Server("192.0.2.11");
        var onlyA = Profile("nur-a", CredentialPurpose.Windows, "192.0.2.10");

        var jobs = CollectorCatalog.Plan([a, b], [onlyA]);

        Assert.Equal([onlyA], WindowsCredentials(jobs, a));
        // Counter-check: not on the other server, there the signed-in account as without a profile.
        Assert.Equal([null], WindowsCredentials(jobs, b));
        // Positive control: without the restriction the same profile would go to both.
        var unrestricted = Profile("alle", CredentialPurpose.Windows);
        var both = CollectorCatalog.Plan([a, b], [unrestricted]);
        Assert.Equal([unrestricted], WindowsCredentials(both, a));
        Assert.Equal([unrestricted], WindowsCredentials(both, b));
    }

    [Fact]
    public void Address_comparison_ignores_case_and_surrounding_space()
    {
        var host = Server("SRV01.zzzqa.example.invalid");
        var profile = Profile("p", CredentialPurpose.Windows, "  srv01.ZZZQA.example.invalid ");
        Assert.True(profile.AppliesTo(" srv01.zzzqa.example.invalid"));
        Assert.Equal([profile], WindowsCredentials(CollectorCatalog.Plan([host], [profile]), host));
        Assert.False(profile.AppliesTo("srv02.zzzqa.example.invalid"));
    }

    [Fact]
    public void Restriction_never_widens_purpose_or_kind()
    {
        var bmc = Bmc("192.0.2.20");
        // A Windows profile restricted to the BMC: still does not go to the BMC.
        var windowsAtBmc = Profile("w", CredentialPurpose.Windows, "192.0.2.20");
        Assert.DoesNotContain(CollectorCatalog.Plan([bmc], [windowsAtBmc]), j => j.Collector.Name == "redfish");
        // Positive control: a local BMC account with the same restriction does go there.
        var root = new CredentialProfile
        {
            Name = "root", Kind = CredentialKind.UserPassword, UserName = "root", Secret = CredentialProfile.ToSecure("x"),
            Purpose = CredentialPurpose.Bmc, RestrictTo = new HashSet<string> { "192.0.2.20" },
        };
        Assert.Equal([root], CollectorCatalog.Plan([bmc], [root]).Single(j => j.Collector.Name == "redfish").Credentials);
    }

    [Fact]
    public void Device_exception_replaces_general_profiles_only_on_that_device()
    {
        var special = Server("192.0.2.30");
        var normal = Server("192.0.2.31");
        var general = Profile("allgemein", CredentialPurpose.Windows);
        var exception = Profile("ausnahme", CredentialPurpose.Windows, "192.0.2.30");

        var jobs = CollectorCatalog.Plan([special, normal], [general, exception]);

        // On the marked device only the exception: the general password should not be rejected there and disable the profile.
        Assert.Equal([exception], WindowsCredentials(jobs, special));
        // Positive control: on the other device still the general profile.
        Assert.Equal([general], WindowsCredentials(jobs, normal));
    }

    [Fact]
    public void Exception_for_one_collector_leaves_other_collectors_alone()
    {
        // A domain controller server: Windows and AD read the same target. An exception only for SSH (Linux purpose) does not
        // fit there at all and must not displace the general Windows profile.
        var server = Server("192.0.2.40");
        var general = Profile("allgemein", CredentialPurpose.Windows);
        var sshOnly = Profile("linux", CredentialPurpose.Linux, "192.0.2.40");

        Assert.Equal([general], WindowsCredentials(CollectorCatalog.Plan([server], [general, sshOnly]), server));
    }

    [Fact]
    public void Profile_keeps_its_own_copy_of_the_addresses()
    {
        var addresses = new HashSet<string> { "192.0.2.50" };
        var profile = Profile("p", CredentialPurpose.Windows) is var p
            ? new CredentialProfile { Name = p.Name, Kind = p.Kind, UserName = p.UserName, Secret = p.Secret, Purpose = p.Purpose, RestrictTo = addresses }
            : null!;
        addresses.Add("192.0.2.51");
        Assert.False(profile.AppliesTo("192.0.2.51"));
        Assert.True(profile.AppliesTo("192.0.2.50"));
    }
}
