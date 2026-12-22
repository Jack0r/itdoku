using System.Net;
using System.Net.Sockets;
using ItDoku.Collectors.Discovery;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;

namespace ItDoku.Tests;

public class DiscoveryTests
{
    private static DiscoveryService Service(MemoryAuditSink audit, string range = "127.0.0.1") =>
        new(new TransportSettings(ScopePolicy.Parse([range]), audit), new SyncProgress<RunEvent>(_ => { }));

    [Fact]
    public async Task Finds_host_with_open_port_and_skips_closed()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var open = ((IPEndPoint)listener.LocalEndpoint).Port;
            var audit = new MemoryAuditSink();
            var options = new DiscoveryOptions { TcpPorts = [open], UsePing = false, ReverseDns = false };

            var live = new List<Target>();
            var found = await Service(audit).DiscoverAsync([IpRange.Parse("127.0.0.1")], options, TestContext.Current.CancellationToken,
                new SyncProgress<Target>(live.Add));
            var t = Assert.Single(found);
            Assert.Contains(open, t.OpenPorts);
            Assert.Same(t, Assert.Single(live)); // already reported during discovery (the wizard uses this to fill the list)

            // Counter-check: without an open port and without ping nothing is found and nothing reported
            listener.Stop();
            live.Clear();
            var none = await Service(audit).DiscoverAsync([IpRange.Parse("127.0.0.1")], options, TestContext.Current.CancellationToken,
                new SyncProgress<Target>(live.Add));
            Assert.Empty(none);
            Assert.Empty(live);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Hosts_outside_scope_are_never_probed()
    {
        var audit = new MemoryAuditSink();
        var options = new DiscoveryOptions { TcpPorts = [445], UsePing = true, ReverseDns = false };
        // Range requested, but the scope allows only 10.x: no probe may take place
        var found = await Service(audit, "10.0.0.0/8").DiscoverAsync([IpRange.Parse("127.0.0.0/30")], options, TestContext.Current.CancellationToken);
        Assert.Empty(found);
        Assert.Empty(audit.Entries);
    }

    [Fact]
    public async Task Oversized_range_is_refused()
    {
        var options = new DiscoveryOptions { MaxHosts = 100 };
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Service(new MemoryAuditSink(), "10.0.0.0/8").DiscoverAsync([IpRange.Parse("10.0.0.0/16")], options, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(new[] { 5985 }, null, TargetKind.Windows)]
    [InlineData(new[] { 135, 445 }, null, TargetKind.Windows)]
    [InlineData(new[] { 22 }, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", TargetKind.Linux)]
    [InlineData(new[] { 22 }, "SSH-2.0-Cisco-1.25", TargetKind.NetworkDevice)]
    [InlineData(new[] { 8006, 22 }, "SSH-2.0-OpenSSH_9.2p1 Debian", TargetKind.Hypervisor)]
    [InlineData(new[] { 80 }, null, TargetKind.Unknown)]
    public void Classification(int[] ports, string? banner, TargetKind expected)
    {
        var t = new Target { Address = "10.0.0.1" };
        foreach (var p in ports) t.OpenPorts.Add(p);
        if (banner is not null) t.Fingerprints["ssh.banner"] = banner;
        Assert.Equal(expected, DiscoveryService.Classify(t));
    }
}
