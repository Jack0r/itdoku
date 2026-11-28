using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Core.Scope;
using ItDoku.Transports;
using ItDoku.Transports.Windows;

namespace ItDoku.Collectors.Windows;

/// <summary>
/// Windows-Basis über CIM (WinRM, Rückfall DCOM): System, Hardware-Eckdaten, Datenträger,
/// Netzwerk, Updates, Dienste, Software (Registry), Freigaben, lokale Administratoren,
/// Virenschutz (Defender), Firewall-Profile, ausstehender Neustart, Serverrollen.
/// </summary>
public sealed class WindowsCollector : ICollector
{
    private const string Cimv2 = @"root\cimv2";
    private const uint Hklm = 0x80000002;

    public string Name => "windows";
    public string DisplayName => "Windows-Basis";
    public CollectorCategory Category => CollectorCategory.Windows;
    public IReadOnlySet<CredentialKind> CredentialKinds { get; } = new HashSet<CredentialKind> { CredentialKind.CurrentUser, CredentialKind.UserPassword };

    public bool AppliesTo(Target target) =>
        target.Kind == TargetKind.Windows
        || target.OpenPorts.Contains(5985) || target.OpenPorts.Contains(5986)
        || target.OpenPorts.Contains(135) && target.OpenPorts.Contains(445);

    public async Task CollectAsync(CollectContext ctx, CancellationToken ct)
    {
        var credential = ctx.Credential is { Kind: CredentialKind.UserPassword } ? ctx.Credential : null;
        ctx.Step("Verbindung aufbauen");
        using var cim = await ConnectAsync(ctx, credential, ct).ConfigureAwait(false);
        var data = ctx.Output.Data;
        // Unbekannt (null), wenn "System lesen" scheitert: dann lieber auslassen als auf einem DC die Domäne aufzählen.
        uint? domainRole = null;
        uint? productType = null; // 1 = Arbeitsstation, 2 = Domänencontroller, 3 = Server

        await ctx.SectionAsync("System lesen", () =>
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
            // Bestätigt ist das Profil erst nach einer echten Abfrage: Der Verbindungstest könnte ohne
            // Anmeldung laufen. Der eigene Rechner zählt nie (lokal werden Zugangsdaten nicht geprüft).
            if (os.Count > 0 && !ScopedResolver.IsLocalName(ctx.Target.ConnectName))
                ctx.MarkAuthenticated();
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Prozessoren und Arbeitsspeicher lesen", () =>
        {
            data["processors"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed, SocketDesignation FROM Win32_Processor"));
            data["memoryModules"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Capacity, Speed, Manufacturer, PartNumber, DeviceLocator FROM Win32_PhysicalMemory"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Datenträger lesen", () =>
        {
            data["volumes"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT DeviceID, VolumeName, FileSystem, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3"));
            data["disks"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Model, Size, InterfaceType, MediaType, SerialNumber, Partitions FROM Win32_DiskDrive"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Netzwerk lesen", () =>
        {
            data["networkAdapters"] = JsonConvert.ToArray(cim.Query(Cimv2,
                "SELECT Description, MACAddress, IPAddress, IPSubnet, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled, DNSDomain FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = TRUE"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Updates lesen", () =>
        {
            data["hotfixes"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT HotFixID, Description, InstalledOn, InstalledBy FROM Win32_QuickFixEngineering"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Dienste lesen", () =>
        {
            data["services"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Name, DisplayName, State, StartMode, StartName, DelayedAutoStart FROM Win32_Service"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Freigaben lesen", () =>
        {
            data["shares"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT Name, Path, Description, Type FROM Win32_Share"));
        }).ConfigureAwait(false);

        // Auf Domänencontrollern (DomainRole 4/5) würde das die ganze Domäne aufzählen.
        if (domainRole is < 4)
        {
            await ctx.SectionAsync("Lokale Administratoren lesen", () => data["localAdministrators"] = ReadLocalAdmins(cim)).ConfigureAwait(false);
        }
        else if (domainRole is null)
        {
            ctx.Output.Warnings.Add("Lokale Administratoren nicht gelesen: Rolle des Systems unbekannt (auf einem Domänencontroller wäre das die ganze Domäne)");
        }

        await ctx.SectionAsync("Installierte Software lesen", () => data["software"] = ReadSoftware(cim)).ConfigureAwait(false);

        // Win32_ServerFeature gibt es nur auf Windows Server; auf Clients wäre "Ungültige Klasse" ein Fehlhinweis.
        if (productType is not null and not 1)
        {
            await ctx.SectionAsync("Serverrollen lesen", () =>
                data["serverFeatures"] = JsonConvert.ToArray(cim.Query(Cimv2, "SELECT ID, ParentID, Name FROM Win32_ServerFeature"))).ConfigureAwait(false);
        }

        await ctx.SectionAsync("Virenschutz lesen", () => data["antivirus"] = ReadAntivirus(cim)).ConfigureAwait(false);

        await ctx.SectionAsync("Firewall lesen", () =>
        {
            data["firewallProfiles"] = JsonConvert.ToArray(cim.Query(@"root\StandardCimv2",
                "SELECT Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogFileName FROM MSFT_NetFirewallProfile"));
        }).ConfigureAwait(false);

        await ctx.SectionAsync("Ausstehenden Neustart prüfen", () => data["pendingReboot"] = ReadPendingReboot(cim)).ConfigureAwait(false);
    }

    private static async Task<SafeCim> ConnectAsync(CollectContext ctx, CredentialProfile? credential, CancellationToken ct)
    {
        var name = ctx.Target.ConnectName;
        if (ScopedResolver.IsLocalName(name))
            return await SafeCim.ConnectAsync(ctx.Transport, name, CimProtocol.Dcom, credential, ct).ConfigureAwait(false);
        try
        {
            return await SafeCim.ConnectAsync(ctx.Transport, name, CimProtocol.WsMan, credential, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not (AuthenticationFailedException or OperationCanceledException or ScopeViolationException))
        {
            ctx.Output.Warnings.Add($"WinRM nicht erreichbar ({ex.Message}); Rückfall auf DCOM");
            ctx.Step("Rückfall auf DCOM");
            return await SafeCim.ConnectAsync(ctx.Transport, name, CimProtocol.Dcom, credential, ct).ConfigureAwait(false);
        }
    }

    private static JsonArray ReadLocalAdmins(SafeCim cim)
    {
        // Gruppenname ist sprachabhängig ("Administratoren"), daher über die bekannte SID.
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

    private static string Escape(string? s) => (s ?? "").Replace("\\", "\\\\").Replace("'", "\\'");

    private static JsonArray ReadSoftware(SafeCim cim)
    {
        var result = new JsonArray();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" })
        {
            var keys = Registry(cim, "EnumKey", root, null);
            // 2 = Schlüssel fehlt (z. B. kein WOW6432Node); alles andere ist ein echter Fehler, sonst stünde "keine Software" im Bericht.
            var rc = Convert.ToUInt32(keys.GetValueOrDefault("ReturnValue") ?? 0u);
            if (rc == 2) continue;
            if (rc != 0) throw new InvalidOperationException($"Registry {root} nicht lesbar (Fehler {rc})");
            if (keys.GetValueOrDefault("sNames") is not object?[] names) continue;
            foreach (var sub in names.OfType<string>())
            {
                var path = $@"{root}\{sub}";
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
        }
        return result;
    }

    private static JsonObject ReadPendingReboot(SafeCim cim)
    {
        static bool KeyExists(SafeCim c, string path) =>
            Convert.ToUInt32(Registry(c, "EnumKey", path, null).GetValueOrDefault("ReturnValue") ?? 1u) == 0;

        var cbs = KeyExists(cim, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
        var wu = KeyExists(cim, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
        var pfro = Registry(cim, "GetMultiStringValue", @"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations")
            .GetValueOrDefault("sValue") is object?[] { Length: > 0 };
        return new JsonObject
        {
            ["pending"] = cbs || wu || pfro,
            ["componentBasedServicing"] = cbs,
            ["windowsUpdate"] = wu,
            ["pendingFileRename"] = pfro,
        };
    }

    private static JsonObject ReadAntivirus(SafeCim cim)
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
            // SecurityCenter2 gibt es nur auf Client-Windows; auf Servern ist das Fehlen normal.
            result["securityCenter"] = JsonConvert.ToArray(cim.Query(@"root\SecurityCenter2", "SELECT displayName, productState, pathToSignedProductExe FROM AntiVirusProduct"));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result["securityCenter"] = null;
        }
        return result;
    }

    private static IReadOnlyDictionary<string, object?> Registry(SafeCim cim, string method, string key, string? value)
    {
        var args = new Dictionary<string, object> { ["hDefKey"] = Hklm, ["sSubKeyName"] = key };
        if (value is not null) args["sValueName"] = value;
        return cim.InvokeReadMethod(@"root\default", "StdRegProv", method, args);
    }

    private static string? String(SafeCim cim, string key, string value) =>
        Registry(cim, "GetStringValue", key, value).GetValueOrDefault("sValue") as string;

    private static uint? Dword(SafeCim cim, string key, string value) =>
        Registry(cim, "GetDWORDValue", key, value).GetValueOrDefault("uValue") is { } v ? Convert.ToUInt32(v) : null;
}
