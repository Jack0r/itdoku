using System.Text.Json;
using ItDoku.Collectors.Engine;
using ItDoku.Core.Model;
using ItDoku.Transports.Http;
using ItDoku.Transports.Ssh;

namespace ItDoku.Tests;

/// <summary>
/// Gespeicherte Zertifikate und Host-Schlüssel anzeigen und vergessen (Oberfläche und CLI über <see cref="KnownPeers"/>):
/// Vergessen trifft genau die gewählten Einträge, alles andere bleibt stehen (Gegenprobe je Test).
/// </summary>
public sealed class KnownPeersTests : IDisposable
{
    private const string Customer = "ZZZ QA Kunde";
    private readonly string _root = Path.Combine(Path.GetTempPath(), "itdoku-peers-" + Guid.NewGuid().ToString("N"));

    public KnownPeersTests()
    {
        var dir = RunStore.CustomerDirectory(_root, Customer);
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, TlsCertificateStore.FileName), JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["192.0.2.1:443"] = "SPKI SHA256:aaa",
            ["192.0.2.1:4444"] = "SPKI SHA256:bbb",
            ["192.0.2.10:443"] = "SPKI SHA256:ccc",
            ["[2001:db8::1]:443"] = "SPKI SHA256:ddd",
        }));
        File.WriteAllText(Path.Combine(dir, SshHostKeyStore.FileName), JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["192.0.2.1"] = "ssh-ed25519 SHA256:eee",
            ["192.0.2.10"] = "ssh-ed25519 SHA256:fff",
            ["2001:db8::1"] = "ssh-ed25519 SHA256:ggg",
        }));
    }

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }

    private IReadOnlyList<KnownPeer> All() => KnownPeers.List(_root, Customer);

    [Fact]
    public void Lists_certificates_and_host_keys_of_the_customer()
    {
        Assert.Equal(7, All().Count);
        Assert.Equal(4, All().Count(p => p.Kind == KnownPeer.Tls));
        // Gegenprobe: anderer Kunde, nichts gespeichert.
        Assert.Empty(KnownPeers.List(_root, "ZZZ QA Anderer"));
    }

    [Theory]
    [InlineData("192.0.2.1:4444", new[] { "192.0.2.1:4444" })]
    [InlineData("192.0.2.1", new[] { "192.0.2.1:443", "192.0.2.1:4444", "192.0.2.1" })]
    [InlineData("192.0.2.10", new[] { "192.0.2.10:443", "192.0.2.10" })]
    [InlineData("2001:db8::1", new[] { "[2001:db8::1]:443", "2001:db8::1" })]
    [InlineData("[2001:DB8::1]", new[] { "[2001:db8::1]:443", "2001:db8::1" })]
    [InlineData("[2001:db8::1]:443", new[] { "[2001:db8::1]:443" })]
    [InlineData("  192.0.2.1:443 ", new[] { "192.0.2.1:443" })]
    [InlineData("192.0.2.1:80", new string[0])]
    [InlineData("192.0.2.2", new string[0])]
    public void Cli_target_matches_exactly_the_expected_entries(string target, string[] expected) =>
        Assert.Equal(expected.Order(StringComparer.Ordinal), KnownPeers.Matching(All(), target).Select(p => p.Key).Order(StringComparer.Ordinal));

    [Fact]
    public void Forget_removes_only_the_chosen_entries()
    {
        var chosen = KnownPeers.Matching(All(), "192.0.2.1");

        Assert.Equal(3, KnownPeers.Forget(_root, Customer, chosen));

        var left = All().Select(p => p.Key).Order(StringComparer.Ordinal).ToArray();
        Assert.Equal(["192.0.2.10", "192.0.2.10:443", "2001:db8::1", "[2001:db8::1]:443"], left);
    }
}
