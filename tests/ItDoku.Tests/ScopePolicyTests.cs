using System.Net;
using ItDoku.Core;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Tests;

public class ScopePolicyTests
{
    [Theory]
    [InlineData("10.0.0.0/24", "10.0.0.17", true)]
    [InlineData("10.0.0.0/24", "10.0.1.1", false)]
    [InlineData("10.0.0.5-10.0.0.9", "10.0.0.9", true)]
    [InlineData("10.0.0.5-10.0.0.9", "10.0.0.10", false)]
    [InlineData("192.168.1.10", "192.168.1.10", true)]
    [InlineData("fd00::/64", "fd00::1", true)]
    [InlineData("10.0.0.0/24", "::ffff:10.0.0.3", true)]
    public void IpRange_contains(string range, string ip, bool expected) =>
        Assert.Equal(expected, IpRange.Parse(range).Contains(IPAddress.Parse(ip)));

    [Fact]
    public void Cidr_enumeration_skips_network_and_broadcast()
    {
        var hosts = IpRange.Parse("10.1.2.0/30").EnumerateHosts().Select(i => i.ToString()).ToArray();
        Assert.Equal(["10.1.2.1", "10.1.2.2"], hosts);
    }

    [Theory]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.9-10.0.0.1")]
    [InlineData("not-an-ip")]
    public void Invalid_ranges_are_rejected(string text) => Assert.False(IpRange.TryParse(text, out _));

    [Fact]
    public void Public_address_is_blocked_even_if_included()
    {
        var scope = ScopePolicy.Parse(["0.0.0.0/0"]);
        Assert.False(scope.Check(IPAddress.Parse("8.8.8.8")).Allowed);
        // Counter-check: private address in the same range is allowed
        Assert.True(scope.Check(IPAddress.Parse("192.168.10.1")).Allowed);
    }

    [Fact]
    public void Public_address_allowed_only_with_explicit_switch()
    {
        var scope = ScopePolicy.Parse(["203.0.113.0/24"], allowPublic: true);
        Assert.True(scope.Check(IPAddress.Parse("203.0.113.5")).Allowed);
        Assert.False(scope.Check(IPAddress.Parse("203.0.114.5")).Allowed);
    }

    [Fact]
    public void Exclusion_wins_over_inclusion()
    {
        var scope = ScopePolicy.Parse(["10.0.0.0/24"], ["10.0.0.50"]);
        Assert.False(scope.Check(IPAddress.Parse("10.0.0.50")).Allowed);
        Assert.True(scope.Check(IPAddress.Parse("10.0.0.51")).Allowed);
    }

    [Fact]
    public async Task Resolver_refuses_address_outside_scope()
    {
        var scope = ScopePolicy.Parse(["10.0.0.0/8"]);
        await Assert.ThrowsAsync<ScopeViolationException>(() => ScopedResolver.ResolveAllowedAsync("127.0.0.1", scope, TestContext.Current.CancellationToken));
        var ok = await ScopedResolver.ResolveAllowedAsync("10.2.3.4", scope, TestContext.Current.CancellationToken);
        Assert.Equal("10.2.3.4", ok.ToString());
    }
}
