using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Windows basics via CIM (WinRM, fallback DCOM): system, hardware key data, disks, network, updates, services, software
/// (registry), shares, local administrators, antivirus (Defender), firewall profiles, pending reboot, server roles.
/// </summary>
public sealed class WindowsCollector : ICollector
{
    private const string Cimv2 = @"root\cimv2";

    public string Name => "windows";
    public string DisplayName => Tr("Windows basics");
    public CollectorCategory Category => CollectorCategory.Windows;
    public CredentialPurpose Purpose => CredentialPurpose.Windows;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.CurrentUser, CredentialKind.UserPassword };

    public bool AppliesTo(Target target) =>
        target.Kind == TargetKind.Windows
        || target.OpenPorts.Contains(5985) || target.OpenPorts.Contains(5986)
        || target.OpenPorts.Contains(135) && target.OpenPorts.Contains(445);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.UserPassword } ? ctx.Credential : null;
        ctx.Step(Tr("Connect"));
        using var cim = await ConnectAsync(ctx, credential, ct).ConfigureAwait(false);
        var data = ctx.Output.Data;
        // Unknown (null) if "Read system" fails: then rather skip than enumerate the domain on a DC.
        uint? domainRole = null;
        uint? productType = null; // 1 = workstation, 2 = domain controller, 3 = server

        await ctx.SectionAsync(Tr("Read system"), () =>
        {
            var os = cim.Query(Cimv2, "SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, SystemDrive, TotalVisibleMemorySize, FreePhysicalMemory, ProductType, OSLanguage, Organization, RegisteredUser FROM Win32_OperatingSystem");
            var cs = cim.Query(Cimv2, "SELECT Name, DNSHostName, Domain, PartOfDomain, DomainRole, Manufacturer, Model, TotalPhysicalMemory, NumberOfProcessors, NumberOfLogicalProcessors, HypervisorPresent FROM Win32_ComputerSystem");
            var bios = cim.Query(Cimv2, "SELECT Manufacturer, SMBIOSBIOSVersion, SerialNumber, ReleaseDate FROM Win32_BIOS");
            var product = cim.Query(Cimv2, "SELECT UUID, IdentifyingNumber, Vendor, Name FROM Win32_ComputerSystemProduct");
            data["os"] = os.Count > 0 ? JsonConvert.ToObject(os[0]) : null;
            data["computerSystem"] = cs.Count > 0 ? JsonConvert.ToObject(cs[0]) : null;
            data["bios"] = bios.Count > 0 ? JsonConvert.ToObject(bios[0]) : null;
            data["product"] = product.Count > 0 ? JsonConvert.ToObject(product[0]) : null;
            if (cs.Count > 0 && cs[0].TryGetValue("DomainRole", out var role) && role is not null)
                domainRole = Convert.ToUInt32(role);
            if (os.Count > 0 && os[0].TryGetValue("ProductType", out var pt) && pt is not null)
                productType = Convert.ToUInt32(pt);
            // The profile is only confirmed after a real query: the connection test could run without a logon. The local
            // computer never counts (credentials are not checked locally).
            if (os.Count > 0 && !ScopedResolver.IsLocalName(ctx.Target.ConnectName))
                ctx.MarkAuthenticated();
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read processors and memory"), () =>
        {
            data["processors"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, SocketDesignation FROM Win32_Processor"));
            data["memoryModules"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Capacity, Speed, Manufacturer, PartNumber, DeviceLocator FROM Win32_PhysicalMemory"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read disks"), () =>
        {
            data["volumes"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3"));
            data["disks"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Model, Size, InterfaceType, MediaType, SerialNumber, Partitions FROM Win32_DiskDrive"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read network"), () =>
        {
            data["networkAdapters"] = JsonConvert.ToArray(cim.Query(Cimv2,
                "SELECT Description, MACAddress, IPAddress, IPSubnet, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled, DNSDomain FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read updates"), () =>
        {
            data["hotfixes"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT HotFixID, Description, InstalledOn, InstalledBy FROM Win32_QuickFixEngineering"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read services"), () =>
        {
            data["services"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Name, DisplayName, State, StartMode, StartName, DelayedAutoStart FROM Win32_Service"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read shares"), () =>
        {
            data["shares"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Name, Path, Description, Type FROM Win32_Share"));
        }).ConfigureAwait(false);

        // On domain controllers (DomainRole 4/5) this would enumerate the whole domain.
        if (domainRole is < 4)
        {
            await ctx.SectionAsync(Tr("Read local administrators"), () => data["localAdministrators"] = ReadLocalAdmins(cim)).ConfigureAwait(false);
        }
        else if (domainRole is null)
        {
            ctx.Output.Warnings.Add(Tr("Local administrators not read: system role unknown (on a domain controller this would be the "
                                       + "whole domain)"));
        }

        await ctx.SectionAsync(Tr("Read installed software"), () =>
        {
            var warnings = new List<string>();
            data["software"] = ReadSoftware(cim, warnings);
            if (warnings.Count == 0) return;
            // Incomplete list: mark it like a section error.
            ctx.Output.Warnings.AddRange(warnings);
            ctx.Output.Status = CollectStatus.Partial;
        }).ConfigureAwait(false);

        // Win32_ServerFeature only exists on Windows Server; on clients "Invalid class" would be a misleading message.
        if (productType is not null and not 1)
        {
            await ctx.SectionAsync(Tr("Read server roles"), () =>
                data["serverFeatures"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT ID, ParentID, Name FROM Win32_ServerFeature"))).ConfigureAwait(false);
        }

        await ctx.SectionAsync(Tr("Read antivirus"), () => data["antivirus"] = ReadAntivirus(cim)).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read firewall"), () =>
        {
            data["firewallProfiles"] = JsonConvert.ToArray(cim.Query(@"root\StandardCimv2",
                "SELECT Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogFileName FROM MSFT_NetFirewallProfile"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Check pending restart"), () => data["pendingReboot"] = ReadPendingReboot(cim)).ConfigureAwait(false);
        await ReadDetailsAsync(ctx, cim, productType, DateTimeOffset.Now).ConfigureAwait(false);
    }

    /// <summary>
    /// Sections from stage 1a. Separate method on <see cref="ICimReader"/> so that it can be tested with sample data.
    /// </summary>
    internal static async Task ReadDetailsAsync(CollectContext ctx, ICimReader cim, uint? productType, DateTimeOffset now)
    {
        var data = ctx.Output.Data;
        await ctx.SectionAsync(Tr("Read scheduled tasks"), () => data["scheduledTasks"] = WindowsDetails.ReadScheduledTasks(cim)).ConfigureAwait(false);
        await ctx.SectionAsync(Tr("Read certificates"), () => data["certificates"] = WindowsDetails.ReadCertificates(cim)).ConfigureAwait(false);
        await ctx.SectionAsync(Tr("Read errors of the last 7 days"), () => data["events"] = WindowsDetails.ReadEvents(cim, now)).ConfigureAwait(false);
        await ctx.SectionAsync(Tr("Read BitLocker"), () => data["bitlocker"] = WindowsDetails.ReadBitLocker(cim)).ConfigureAwait(false);
        await ctx.SectionAsync(Tr("Read SMB settings"), () => data["smbServer"] = WindowsDetails.ReadSmbServer(cim)).ConfigureAwait(false);
        // Three separate sections: an unreadable SCHANNEL key should not take RDP and update source down with it.
        var security = new JsonObject();
        data["security"] = security;
        await ctx.SectionAsync(Tr("Read TLS/SSL settings"), () => security["schannel"] = WindowsDetails.ReadSchannel(cim)).ConfigureAwait(false);
        await ctx.SectionAsync(Tr("Read Remote Desktop settings"), () => security["rdp"] = WindowsDetails.ReadRdp(cim)).ConfigureAwait(false);
        await ctx.SectionAsync(Tr("Read update source"), () => security["updateSource"] = WindowsDetails.ReadUpdateSource(cim)).ConfigureAwait(false);

        // Roles only on servers; the services (read before) show which exist. Without a service list, no failed attempts.
        // A separate section per role: if e.g. the permission for the DNS namespace is missing, SQL and CA are kept.
        if (productType is not null and not 1 && data["services"] is JsonArray services)
        {
            var names = services.Select(s => (s?["Name"] as JsonValue)?.TryGetValue<string>(out var n) == true ? n : null)
                .OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            var roles = new JsonObject { ["notCollected"] = WindowsDetails.NotCollectedRoles(names) };
            data["roles"] = roles;
            if (WindowsDetails.HasDns(names))
                await ctx.SectionAsync(Tr("Read DNS server"), () =>
                {
                    var (zones, forwarders) = WindowsDetails.ReadDns(cim);
                    roles["dnsZones"] = zones;
                    roles["dnsForwarders"] = forwarders;
                }).ConfigureAwait(false);
            if (WindowsDetails.HasSql(names))
                await ctx.SectionAsync(Tr("Read SQL Server instances"), () => roles["sqlInstances"] = WindowsDetails.ReadSql(cim)).ConfigureAwait(false);
            if (WindowsDetails.HasCa(names))
                await ctx.SectionAsync(Tr("Read certification authority"), () => roles["certificateAuthority"] = WindowsDetails.ReadCertificateAuthority(cim)).ConfigureAwait(false);
            if (WindowsDetails.HasWsus(names))
                await ctx.SectionAsync(Tr("Read WSUS"), () => roles["wsus"] = WindowsDetails.ReadWsus(cim)).ConfigureAwait(false);
        }

        await ctx.SectionAsync(Tr("Read Hyper-V"), () =>
        {
            if (HyperVReader.IsInstalled(cim)) data["hyperV"] = HyperVReader.Read(cim);
        }).ConfigureAwait(false);

        await ctx.SectionAsync(Tr("Read failover cluster"), async () =>
        {
            if (!ClusterReader.IsInstalled(cim) || ClusterReader.ReadName(cim) is not { Length: > 0 } name) return;
            // Every node shows the same cluster: read it once per run; if that fails, the next node makes up for it.
            data["clusterName"] = name;
            await ctx.OnceAsync("cluster:" + name, async () =>
            {
                data["cluster"] = await ClusterReader.ReadAsync(cim, ctx).ConfigureAwait(false);
                return true;
            }).ConfigureAwait(false);
        }).ConfigureAwait(false);
    }

    private static async Task<SafeCim> ConnectAsync(CollectContext ctx, CredentialProfile? credential, CancellationToken ct)
    {
        var name = ctx.Target.ConnectName;
        CimRuntime.EnsurePresent(); // otherwise the message would blame WinRM and try DCOM
        if (ScopedResolver.IsLocalName(name))
            return await SafeCim.ConnectAsync(ctx.Transport, name, CimProtocol.Dcom, credential, ct).ConfigureAwait(false);
        try
        {
            return await SafeCim.ConnectAsync(ctx.Transport, name, CimProtocol.WsMan, credential, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (!CollectContext.IsFatal(ex))
        {
            ctx.Output.Warnings.Add(Tr($"WinRM not reachable ({ex.Message}); falling back to DCOM"));
            ctx.Step(Tr("falling back to DCOM"));
            return await SafeCim.ConnectAsync(ctx.Transport, name, CimProtocol.Dcom, credential, ct).ConfigureAwait(false);
        }
    }

    private static JsonArray ReadLocalAdmins(ICimReader cim)
    {
        // The group name depends on the language ("Administratoren"), hence via the well-known SID.
        var group = cim.Query(Cimv2, "SELECT Name, Domain FROM Win32_Group WHERE LocalAccount = TRUE AND SID = 'S-1-5-32-544'");
        if (group.Count == 0) return [];
        var gName = Escape((string?)group[0]["Name"]);
        var gDomain = Escape((string?)group[0]["Domain"]);
        var members = cim.Query(Cimv2, $"SELECT PartComponent FROM Win32_GroupUser WHERE GroupComponent = \"Win32_Group.Domain='{gDomain}',Name='{gName}'\"");
        return new JsonArray(members.Select(m => (JsonNode?)JsonValue.Create(DescribeMember(m["PartComponent"]))).ToArray());
    }

    private static string DescribeMember(object? part) => part switch
    {
        IReadOnlyDictionary<string, object?> d => $"{d.GetValueOrDefault("Domain")}\\{d.GetValueOrDefault("Name")}",
        _ => part?.ToString() ?? "",
    };

    // WQL string in '…' that itself sits inside "…" (GroupComponent): escape all three special characters.
    private static string Escape(string? s) => (s ?? "").Replace("\\", "\\\\").Replace("'", "\\'").Replace("\"", "\\\"");

    /// <summary>
    /// Installed software from the uninstall keys. An unreadable entry only costs itself; how many are missing is given as a
    /// note in <paramref name="warnings"/> so that the list does not look complete.
    /// </summary>
    internal static JsonArray ReadSoftware(ICimReader cim, ICollection<string> warnings)
    {
        var result = new JsonArray();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var failed = 0;
        string? firstError = null;
        foreach (var root in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" })
        {
            // A missing key (no WOW6432Node) is not an error; "access denied", however, throws, otherwise the report would say
            // "no software".
            foreach (var sub in CimRegistry.SubKeys(cim, root) ?? [])
            {
                var path = $@"{root}\{sub}";
                try
                {
                    var name = String(cim, path, "DisplayName");
                    if (string.IsNullOrWhiteSpace(name)) continue;
                    if (Dword(cim, path, "SystemComponent") == 1) continue;
                    var version = String(cim, path, "DisplayVersion");
                    if (!seen.Add($"{name}|{version}")) continue;
                    result.Add(new JsonObject
                    {
                        ["name"] = name,
                        ["version"] = version,
                        ["publisher"] = String(cim, path, "Publisher"),
                        ["installDate"] = String(cim, path, "InstallDate"),
                        ["architecture"] = root.Contains("WOW6432Node", StringComparison.Ordinal) ? "x86" : "x64",
                    });
                }
                catch (Exception ex) when (!CollectContext.IsFatal(ex))
                {
                    failed++;
                    firstError ??= ex.Message;
                }
            }
        }
        if (failed > 0) warnings.Add(Tr($"Installed software: {failed} entries not readable ({firstError})"));
        return result;
    }

    internal static JsonObject ReadPendingReboot(ICimReader cim)
    {
        var cbs = CimRegistry.KeyExists(cim, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
        var wu = CimRegistry.KeyExists(cim, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
        var pfro = CimRegistry.MultiString(cim, @"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations") is { Count: > 0 };
        return new JsonObject
        {
            ["pending"] = cbs || wu || pfro,
            ["componentBasedServicing"] = cbs,
            ["windowsUpdate"] = wu,
            ["pendingFileRename"] = pfro,
        };
    }

    private static JsonObject ReadAntivirus(ICimReader cim)
    {
        var result = new JsonObject();
        try
        {
            var mp = cim.Query(@"root\Microsoft\Windows\Defender",
                "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, AntivirusSignatureVersion, AMProductVersion, AMRunningMode, IsTamperProtected FROM MSFT_MpComputerStatus");
            result["defender"] = mp.Count > 0 ? JsonConvert.ToObject(mp[0]) : null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result["defenderError"] = ex.Message;
        }
        try
        {
            // SecurityCenter2 only exists on client Windows; on servers its absence is normal.
            result["securityCenter"] = JsonConvert.ToArray(cim.Query(@"root\SecurityCenter2", "SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result["securityCenter"] = null;
        }
        return result;
    }

    private static string? String(ICimReader cim, string key, string value) => CimRegistry.String(cim, key, value);

    private static uint? Dword(ICimReader cim, string key, string value) => CimRegistry.Dword(cim, key, value);
}
