using ItDoku.Collectors.Engine;
using ItDoku.Collectors.NetCli;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Transports.Ssh;
using static ItDoku.Tests.NetCliFixtures;

namespace ItDoku.Tests;

/// <summary>
/// Flow of the SSH CLI collector after logon against a replayed Cisco device: enable only on trusted devices, at most a few
/// rejected enable attempts per profile, read the same device only once.
/// </summary>
public sealed class NetCliCollectorTests
{
    private const string Secret = "zzzqa-enable";
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly NetPlatform Cisco = NetPlatforms.Find(NetPlatforms.CiscoIos)!;

    private static readonly Dictionary<string, string> Answers = new(StringComparer.Ordinal)
    {
        ["terminal length 0"] = "", ["terminal width 0"] = "",
        ["show version"] = CiscoVersion, ["show inventory"] = CiscoInventory, ["show interfaces status"] = CiscoInterfaces,
        ["show ip interface brief"] = CiscoIpBrief, ["show vlan brief"] = CiscoVlans, ["show lldp neighbors detail"] = CiscoLldp,
        ["show cdp neighbors detail"] = CiscoCdp, ["show running-config"] = CiscoConfig,
    };

    /// <summary>A Cisco device at level 1; with the correct enable password level 15, only there is the configuration
    /// readable.</summary>
    private sealed class Device
    {
        public List<DeviceShellTests.FakeDevice> Sessions { get; } = [];
        public bool AcceptEnable { get; init; } = true;
        public IEnumerable<string> Received => Sessions.SelectMany(s => s.Received);

        public Task<DeviceShell> OpenAsync(CancellationToken ct)
        {
            var fake = new DeviceShellTests.FakeDevice();
            var privileged = false;
            string Prompt() => privileged ? "zzzqa-sw01#" : "zzzqa-sw01>";
            var askedPassword = false;
            fake.Respond = line =>
            {
                if (line == "enable" && !privileged)
                {
                    askedPassword = true;
                    return "enable\r\nPassword: ";
                }
                if (askedPassword)
                {
                    askedPassword = false;
                    if (AcceptEnable && line == Secret) privileged = true;
                    return privileged ? "\r\n" + Prompt() : "\r\n% Access denied\r\n\r\nPassword: ";
                }
                if (Answers.TryGetValue(line, out var text))
                {
                    if (line == "show running-config" && !privileged) text = "% Invalid input detected at '^' marker.";
                    return line + "\r\n" + text.Replace("\n", "\r\n", StringComparison.Ordinal) + "\r\n" + Prompt();
                }
                return null;
            };
            Sessions.Add(fake);
            fake.Emit(Prompt());
            var shell = new DeviceShell(fake, new MemoryAuditSink(), "192.0.2.10", SshCommandPolicy.Compile(Cisco.AllowPatterns), TimeSpan.FromSeconds(5))
            {
                SettleTime = TimeSpan.FromMilliseconds(30),
            };
            return StartAsync(shell, ct);
        }

        private static async Task<DeviceShell> StartAsync(DeviceShell shell, CancellationToken ct)
        {
            await shell.StartAsync(ct);
            return shell;
        }
    }

    private static CredentialProfile Profile(string name = "ZZZ QA Network") => new()
    {
        Name = name, Kind = CredentialKind.UserPassword, Purpose = CredentialPurpose.Network, UserName = "zzzqa",
        Secret = CredentialProfile.ToSecure("zzzqa"), EnableSecret = CredentialProfile.ToSecure(Secret),
    };

    private static (CollectContext Ctx, CollectorOutput Output) Context(string address, RunShared shared)
    {
        var output = new CollectorOutput { Collector = "netcli", Target = address, Category = CollectorCategory.Network };
        return (new CollectContext(new Target { Address = address }, Profile(), SnmpCollectorTests.Transport(), output, _ => { }, Ct, shared: shared), output);
    }

    private static Task Read(CollectContext ctx, Device device, bool trusted, string hostKey = "ssh-ed25519 SHA256:zzzqa1") =>
        NetCliCollector.ReadAsync(ctx, Cisco, "SSH banner", ctx.Credential!, trusted, hostKey, device.OpenAsync, Ct);

    [Fact]
    public async Task Enable_goes_only_to_listed_devices_or_known_host_keys()
    {
        // Detected only by banner, host key new: no enable, configuration missing, the note names the way.
        var untrusted = new Device();
        var (ctx, output) = Context("192.0.2.10", new RunShared());
        await Read(ctx, untrusted, trusted: false);
        Assert.DoesNotContain("enable", untrusted.Received);
        Assert.DoesNotContain(Secret, untrusted.Received);
        Assert.Equal("not sent", output.Data["netcli"]!["enable"]!.GetValue<string>());
        Assert.Null(output.Data["netcli"]!["config"]);
        Assert.Contains(output.Warnings, w => w.Contains("Add the device to the list", StringComparison.Ordinal));

        // Counter-check: entered or known → enable exactly once, configuration present and redacted.
        var trusted = new Device();
        var (ctx2, output2) = Context("192.0.2.10", new RunShared());
        await Read(ctx2, trusted, trusted: true);
        Assert.Equal(1, trusted.Received.Count(l => l == Secret));
        Assert.Equal("ok", output2.Data["netcli"]!["enable"]!.GetValue<string>());
        var config = output2.Data["netcli"]!["config"]!["text"]!.GetValue<string>();
        Assert.Contains("hostname zzzqa-sw01", config, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, config, StringComparison.Ordinal);
    }

    [Fact]
    public async Task After_two_rejected_enable_secrets_the_profile_stops_trying()
    {
        var shared = new RunShared();
        var devices = Enumerable.Range(0, 3).Select(_ => new Device { AcceptEnable = false }).ToList();
        for (var i = 0; i < devices.Count; i++)
        {
            var (ctx, output) = Context($"192.0.2.{10 + i}", shared);
            await Read(ctx, devices[i], trusted: true, hostKey: $"ssh-ed25519 SHA256:zzzqa{i}");
            Assert.Equal(i < NetCliCollector.MaxEnableRejections ? "rejected" : "not attempted", output.Data["netcli"]!["enable"]!.GetValue<string>());
        }

        // At most one password per device; the third gets none at all.
        Assert.Equal([1, 1, 0], devices.Select(d => d.Received.Count(l => l == Secret)));
        // After the rejection it continues in a new session without enable.
        Assert.Equal(2, devices[0].Sessions.Count);
        Assert.Contains("show version", devices[0].Sessions[1].Received);
    }

    [Fact]
    public async Task A_second_address_of_the_same_device_is_covered_but_a_lookalike_is_read()
    {
        var shared = new RunShared();
        var first = new Device();
        var (ctx1, out1) = Context("192.0.2.10", shared);
        await Read(ctx1, first, trusted: true);
        Assert.NotNull(out1.Data["netcli"]);

        // Same serial number and same host key: same device, do not read the configuration again.
        var second = new Device();
        var (ctx2, out2) = Context("192.0.2.11", shared);
        await Read(ctx2, second, trusted: true);
        Assert.Equal(CollectStatus.Covered, out2.Status);
        Assert.DoesNotContain("show running-config", second.Received);

        // Counter-check: same serial number, different host key (imitated device) → is read and documented itself.
        var lookalike = new Device();
        var (ctx3, out3) = Context("192.0.2.12", shared);
        await Read(ctx3, lookalike, trusted: true, hostKey: "ssh-ed25519 SHA256:zzzqa-other");
        Assert.NotEqual(CollectStatus.Covered, out3.Status);
        Assert.Contains("show running-config", lookalike.Received);
    }

    [Fact]
    public async Task Unreadable_config_is_a_hint_not_data()
    {
        var device = new Device { AcceptEnable = false };
        var (ctx, output) = Context("192.0.2.10", new RunShared());
        await Read(ctx, device, trusted: true);
        Assert.Null(output.Data["netcli"]!["config"]);
        Assert.Contains(output.Warnings, w => w.Contains("Configuration not readable", StringComparison.Ordinal));
        // Counter-check: the other details are still in it.
        Assert.Equal("FOC2233ZZZQ", output.Data["netcli"]!["system"]!["serial"]!.GetValue<string>());
    }
}
