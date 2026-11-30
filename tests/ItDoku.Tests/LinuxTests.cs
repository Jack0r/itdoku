using System.Text.Json.Nodes;
using ItDoku.Collectors.Engine;
using ItDoku.Collectors.Linux;
using ItDoku.Collectors.Proxmox;
using ItDoku.Collectors.Vsphere;
using ItDoku.Core;
using ItDoku.Core.Model;
using ItDoku.Report;
using ItDoku.Transports.Ssh;

namespace ItDoku.Tests;

/// <summary>
/// Linux (Etappe 4a) ohne Server: Auswertung der Skriptausgabe (erfundene Ausgabe im Format der Befehle, zzzqa-Namen,
/// Dokumentations-Adressen), Planung und Zweck der Profile, Kapitel im Dokument und die Karten. Nicht prüfbar hier: die
/// SSH-Verbindung selbst, Host-Schlüssel im Lauf, das Skript auf einem echten Linux.
/// </summary>
public sealed class LinuxTests
{
    private static readonly DateTimeOffset Now = new(2026, 3, 15, 10, 0, 0, TimeSpan.FromHours(1));

    /// <summary>Ein Debian-artiges System, gelesen ohne sudo; ein Cronjob trägt ein Kennwort als Argument.</summary>
    internal const string Output = """

        @@itdoku meta
        version=1
        sudo=
        uid=1001

        @@itdoku os-release
        PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
        NAME="Debian GNU/Linux"
        VERSION_ID="12"
        ID=debian

        @@itdoku uname
        Linux 6.1.0-28-amd64 x86_64

        @@itdoku hostname
        zzzqa-lx1
        zzzqa-lx1.zzzqa.example

        @@itdoku uptime
        86400.50 170000.00

        @@itdoku timezone
        /usr/share/zoneinfo/Europe/Berlin

        @@itdoku time-sync
        NTP=yes
        NTPSynchronized=yes

        @@itdoku virt
        none

        @@itdoku dmi
        sys_vendor=zzzqa Hardware
        product_name=ZQ-1000
        bios_vendor=zzzqa BIOS
        bios_version=1.2.3
        bios_date=01/02/2025
        chassis_type=23

        @@itdoku cpu
        model name	: zzzqa CPU @ 2.10GHz
        cpus=8

        @@itdoku memory
        MemTotal:       16384000 kB
        SwapTotal:       2097148 kB

        @@itdoku filesystems
        Filesystem     Type 1024-blocks     Used Available Capacity Mounted on
        /dev/sda1      ext4    30832548 29000000    500000      99% /
        /dev/sdb1      xfs    104857600 10000000  94857600      10% /srv/zzzqa daten

        @@itdoku disks
        NAME="sda" TYPE="disk" SIZE="32212254720" MODEL="zzzqa SSD " ROTA="0"
        NAME="sdb" TYPE="disk" SIZE="107374182400" MODEL="zzzqa HDD" ROTA="1"
        NAME="sr0" TYPE="rom" SIZE="1073741312" MODEL="zzzqa DVD" ROTA="1"

        @@itdoku mdstat
        Personalities : [raid1]
        md0 : active raid1 sdc1[1] sdd1[0]
              1046528 blocks super 1.2 [2/1] [U_]
        unused devices: <none>

        @@itdoku lvm

        @@itdoku links
        1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
        2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP mode DEFAULT group default qlen 1000\    link/ether 02:00:5E:EE:00:0A brd ff:ff:ff:ff:ff:ff
        3: docker0: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN mode DEFAULT group default \    link/ether 02:42:ac:11:00:01 brd ff:ff:ff:ff:ff:ff

        @@itdoku addresses
        1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
        2: eth0    inet 192.0.2.70/24 brd 192.0.2.255 scope global eth0\       valid_lft forever preferred_lft forever
        2: eth0    inet6 2001:db8::70/64 scope global \       valid_lft forever preferred_lft forever
        2: eth0    inet6 fe80::5eff:feee:a/64 scope link \       valid_lft forever preferred_lft forever
        3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\       valid_lft forever preferred_lft forever

        @@itdoku routes
        default via 192.0.2.1 dev eth0 proto static
        172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
        192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.70

        @@itdoku dns
        nameserver 192.0.2.53
        search zzzqa.example

        @@itdoku listening
        tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
        tcp   LISTEN 0      128             [::]:22           [::]:*
        tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
        udp   UNCONN 0      0      127.0.0.1:323       0.0.0.0:*

        @@itdoku services-running
        cron.service loaded active running Regular background program processing daemon
        ssh.service  loaded active running OpenBSD Secure Shell server

        @@itdoku services-failed
        * zzzqa-backup.service loaded failed failed zzzqa Sicherung

        @@itdoku services-enabled
        cron.service enabled enabled
        ssh.service  enabled enabled

        @@itdoku timers
        Sun 2026-03-15 11:00:00 CET 59min Sun 2026-03-15 10:00:00 CET 1min ago apt-daily.timer apt-daily.service

        @@itdoku packages
        dpkg=512
        reboot-required=ja

        @@itdoku updates-apt
        Listing...
        openssl/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]
        zzzqa-tool/stable 2.0 amd64 [upgradable from: 1.0]

        @@itdoku updates-dnf

        @@itdoku firewall
        firewalld=inactive
        ufw=active
        nftables=inactive

        @@itdoku firewall-rules

        @@itdoku security
        apparmor=Y
        PermitRootLogin yes
        PasswordAuthentication no
        PermitRootLogin no

        @@itdoku cron
        /etc/crontab	17 * * * * root cd / && run-parts --report /etc/cron.hourly
        /etc/cron.d/zzzqa	30 2 * * * root /usr/bin/mysqldump -uroot -pzzzqa-geheim zzzqa
        /etc/cron.d/zzzqa	@reboot zzzqa-dienst /opt/zzzqa/start --token zzzqa-token
        /etc/cron.d/zzzqa	0 3 * * * root PGPASSWORD=zzzqa-pg pg_dump zzzqa
        /etc/cron.d/zzzqa	0 4 * * * mysqldump -pzzzqa-ohnebenutzer zzzqa
        /etc/cron.d/zzzqa	0 5 * * * root /usr/bin/mysql%zzzqa-stdin

        @@itdoku cron-periodic
        /etc/cron.daily	logrotate

        @@itdoku cron-users
        /var/spool/cron/crontabs:
        zzzqa-admin

        /var/spool/cron:
        atjobs/
        crontabs/

        @@itdoku users
        root:0:/root:/bin/bash
        daemon:1:/usr/sbin:/usr/sbin/nologin
        zzzqa-admin:1000:/home/zzzqa-admin:/bin/bash

        @@itdoku admin-groups
        sudo:x:27:zzzqa-admin

        @@itdoku containers
        docker	zzzqa-web|zzzqa/web:1.0|Up 3 days

        @@itdoku lldp
        lldp.eth0.chassis.name=zzzqa-sw1
        lldp.eth0.chassis.mac=02:00:5e:10:00:01
        lldp.eth0.port.ifname=Gi1/0/4
        lldp.eth0.port.local=4
        lldp.eth0.port.descr=zzzqa Server

        @@itdoku meta
        sudo=an
        uid=0

        @@itdoku end
        """;

    /// <summary>Die Ausgabe mit LF, unabhängig davon, wie Git die Quelldatei auscheckt (Ersetzungen über Zeilen hinweg).</summary>
    private static readonly string Lf = Output.Replace("\r\n", "\n", StringComparison.Ordinal);

    private static JsonObject Parse(string output = Output) => LinuxParser.Parse(output, Now);

    private static CollectorOutput LinuxOutput(string target, JsonObject data) =>
        new() { Collector = "linux", Target = target, Category = CollectorCategory.Linux, Data = new JsonObject { ["linux"] = data } };

    // ---------- Auswertung ----------

    [Fact]
    public void Parses_the_script_output()
    {
        var l = Parse();
        Assert.Equal(false, (bool?)l["sudo"]);
        Assert.Equal(false, (bool?)l["root"]);
        Assert.Equal(("Debian GNU/Linux 12 (bookworm)", "6.1.0-28-amd64", "x86_64"),
            ((string?)l["os"]!["name"], (string?)l["os"]!["kernel"], (string?)l["os"]!["arch"]));
        Assert.Equal(("zzzqa-lx1", "zzzqa-lx1.zzzqa.example", "Europe/Berlin", true), ((string?)l["host"]!["hostname"],
            (string?)l["host"]!["fqdn"], (string?)l["host"]!["timezone"], (bool?)l["host"]!["ntpSynchronized"]));
        Assert.Null(l["host"]!["virtualization"]); // „none“ = physisch
        Assert.Equal(true, (bool?)l["host"]!["physical"]);
        Assert.Equal(true, (bool?)l["security"]!["sshdConfigReadable"]);
        Assert.Equal(Now.AddSeconds(-86400.5), DateTimeOffset.Parse((string)l["host"]!["bootTime"]!, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal(("zzzqa CPU @ 2.10GHz", 8, 16384000L * 1024), ((string?)l["hardware"]!["cpuModel"], (int?)l["hardware"]!["cpus"], (long?)l["hardware"]!["memoryBytes"]));
        Assert.Null(l["hardware"]!["serial"]); // ohne sudo

        var fs = l["filesystems"]!.AsArray();
        Assert.Equal(["/", "/srv/zzzqa daten"], fs.Select(f => (string?)f!["mount"]));
        Assert.Equal(500000L * 1024, (long?)fs[0]!["freeBytes"]);
        Assert.Equal(["sda", "sdb"], l["disks"]!.AsArray().Select(d => (string?)d!["name"])); // ohne Laufwerk (rom)
        Assert.Equal("zzzqa SSD", (string?)l["disks"]![0]!["model"]);
        var md = Assert.Single(l["raid"]!.AsArray());
        Assert.Equal(("md0", "raid1", true), ((string?)md!["name"], (string?)md["level"], (bool?)md["degraded"]));

        // Schnittstellen ohne lo; Adressen ohne Loopback und Link-lokales IPv6.
        Assert.Equal(["eth0", "docker0"], l["interfaces"]!.AsArray().Select(i => (string?)i!["name"]));
        var eth0 = l["interfaces"]![0]!;
        Assert.Equal(("02:00:5e:ee:00:0a", 1500), ((string?)eth0["mac"], (int?)eth0["mtu"]));
        Assert.Equal(["192.0.2.70/24", "2001:db8::70/64"], eth0["addresses"]!.AsArray().Select(a => (string?)a));
        var route = l["routes"]![0]!;
        Assert.Equal(("default", "192.0.2.1", "eth0"), ((string?)route["destination"], (string?)route["gateway"], (string?)route["device"]));
        Assert.Equal(["192.0.2.53"], l["dns"]!["servers"]!.AsArray().Select(s => (string?)s));

        // Doppelte Zeilen (gleiche Adresse zweimal) nur einmal; IPv6 ohne Klammern.
        Assert.Equal(["tcp|0.0.0.0|22", "tcp|::|22", "udp|127.0.0.1|323"],
            l["listening"]!.AsArray().Select(p => $"{p!["protocol"]}|{p["address"]}|{p["port"]}"));
        Assert.Equal(["cron.service", "ssh.service"], l["services"]!["running"]!.AsArray().Select(u => (string?)u!["unit"]));
        Assert.Equal("zzzqa Sicherung", (string?)l["services"]!["failed"]![0]!["description"]);
        Assert.Equal(2, l["services"]!["enabled"]!.AsArray().Count);
        Assert.Equal(("apt-daily.timer", "apt-daily.service"), ((string?)l["timers"]![0]!["timer"], (string?)l["timers"]![0]!["activates"]));

        var packages = l["packages"]!;
        Assert.Equal(("dpkg", 512, true), ((string?)packages["manager"], (int?)packages["count"], (bool?)packages["rebootRequired"]));
        Assert.Equal(["openssl|True", "zzzqa-tool|False"], packages["updates"]!.AsArray().Select(u => $"{u!["name"]}|{(bool)u["security"]!}"));
        Assert.Equal(["ufw"], l["firewall"]!["active"]!.AsArray().Select(a => (string?)a));
        // sshd: die erste Angabe gilt, wie bei sshd selbst.
        Assert.Equal(("yes", "no", true), ((string?)l["security"]!["permitRootLogin"], (string?)l["security"]!["passwordAuthentication"], (bool?)l["security"]!["apparmor"]));

        Assert.Equal(["root", "zzzqa-admin"], l["users"]!.AsArray().Select(u => (string?)u!["name"])); // ohne nologin
        Assert.Equal(["zzzqa-admin"], l["admins"]![0]!["members"]!.AsArray().Select(m => (string?)m));
        var container = Assert.Single(l["containers"]!.AsArray());
        Assert.Equal(("docker", "zzzqa-web", "zzzqa/web:1.0", "Up 3 days"),
            ((string?)container!["runtime"], (string?)container["name"], (string?)container["image"], (string?)container["status"]));
        var lldp = Assert.Single(l["lldp"]!.AsArray());
        Assert.Equal(("eth0", "zzzqa-sw1", "Gi1/0/4", "zzzqa Server"),
            ((string?)lldp!["interface"], (string?)lldp["name"], (string?)lldp["port"], (string?)lldp["portDescription"]));
    }

    [Fact]
    public void Cron_keeps_schedule_and_program_but_never_arguments()
    {
        // Gegenprobe: Die Geheimnisse stehen wirklich in der Ausgabe.
        Assert.Contains("zzzqa-geheim", Output, StringComparison.Ordinal);
        Assert.Contains("zzzqa-token", Output, StringComparison.Ordinal);
        foreach (var secret in (string[])["zzzqa-pg", "zzzqa-ohnebenutzer", "zzzqa-stdin"]) Assert.Contains(secret, Output, StringComparison.Ordinal);

        var l = Parse();
        var cron = l["cron"]!.AsArray().Select(c => $"{c!["source"]}|{c["schedule"]}|{c["user"]}|{c["program"]}").ToList();
        Assert.Equal(
        [
            "/etc/crontab|17 * * * *|root|cd",
            "/etc/cron.d/zzzqa|30 2 * * *|root|/usr/bin/mysqldump",
            "/etc/cron.d/zzzqa|@reboot|zzzqa-dienst|/opt/zzzqa/start",
            // Umgebung vor dem Befehl, Zeile ohne Benutzerfeld: nichts übernommen; „%“ (stdin) abgeschnitten.
            "/etc/cron.d/zzzqa|0 3 * * *|root|(nicht übernommen)",
            "/etc/cron.d/zzzqa|0 4 * * *|mysqldump|(nicht übernommen)",
            "/etc/cron.d/zzzqa|0 5 * * *|root|/usr/bin/mysql",
            "/etc/cron.daily|täglich|root|logrotate",
            // Benutzer-Crontabs: nur Namen, Ordner (atjobs/, crontabs/) und Überschriften nicht.
            "Crontab des Benutzers||zzzqa-admin|",
        ], cron);
        var json = l.ToJsonString();
        foreach (var secret in (string[])["zzzqa-geheim", "zzzqa-token", "zzzqa-pg", "zzzqa-ohnebenutzer", "zzzqa-stdin"])
            Assert.DoesNotContain(secret, json, StringComparison.Ordinal);
    }

    [Fact]
    public void A_section_counts_only_once()
    {
        // Das zweite „meta“ (sudo=an, uid=0) am Ende könnte aus der Ausgabe eines Befehls stammen: Es zählt nicht.
        var l = Parse();
        Assert.Equal((false, false), ((bool)l["sudo"]!, (bool)l["root"]!));
        // Gegenprobe: Als einziges „meta“ wird es gelesen.
        var withoutFirst = Lf.Replace("@@itdoku meta\nversion=1\nsudo=\nuid=1001\n", "", StringComparison.Ordinal);
        Assert.NotEqual(Lf, withoutFirst);
        var only = Parse(withoutFirst);
        Assert.Equal((true, true), ((bool)only["sudo"]!, (bool)only["root"]!));
    }

    [Fact]
    public void Incomplete_output_is_detected()
    {
        Assert.True(LinuxParser.IsComplete(Output));
        var cut = Output[..Output.IndexOf("@@itdoku cron", StringComparison.Ordinal)];
        Assert.False(LinuxParser.IsComplete(cut));
        // Was da ist, wird trotzdem ausgewertet.
        Assert.Equal("zzzqa-lx1", (string?)LinuxParser.Parse(cut, Now)["host"]!["hostname"]);
        Assert.Empty(LinuxParser.Parse(cut, Now)["cron"]!.AsArray());
    }

    [Fact]
    public void Text_is_cleaned_and_shortened()
    {
        Assert.Equal("ab", LinuxParser.Clean("a\u001b\u0007b"));
        Assert.Null(LinuxParser.Clean(" \t "));
        var longText = LinuxParser.Clean(new string('x', 1000))!;
        Assert.Equal(301, longText.Length);
        Assert.EndsWith("…", longText, StringComparison.Ordinal);
        // Gegenprobe: normaler Text bleibt.
        Assert.Equal("Debian GNU/Linux 12", LinuxParser.Clean("Debian GNU/Linux 12"));
    }

    // ---------- Planung und Profile ----------

    private static Target Target(string banner, TargetKind kind = TargetKind.Unknown)
    {
        var t = new Target { Address = "192.0.2.70", Kind = kind, OpenPorts = [22] };
        t.Fingerprints["ssh.banner"] = banner;
        return t;
    }

    [Theory]
    [InlineData("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", TargetKind.Unknown, true)]
    [InlineData("SSH-2.0-dropbear_2022.83", TargetKind.Unknown, false)] // meist Router/NAS, siehe IsLinuxBanner
    [InlineData("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", TargetKind.Linux, true)]
    [InlineData("SSH-2.0-OpenSSH_for_Windows_9.5", TargetKind.Unknown, false)]
    [InlineData("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", TargetKind.Windows, false)]
    [InlineData("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", TargetKind.Bmc, false)]
    [InlineData("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", TargetKind.NetworkDevice, false)]
    [InlineData("SSH-2.0-Cisco-1.25", TargetKind.Unknown, false)]
    [InlineData("", TargetKind.Unknown, false)]
    public void Applies_only_to_linux_ssh_banners(string banner, TargetKind kind, bool expected) =>
        Assert.Equal(expected, new LinuxCollector().AppliesTo(Target(banner, kind)));

    [Fact]
    public void Esxi_with_openssh_is_left_to_vsphere()
    {
        var esxi = Target("SSH-2.0-OpenSSH_8.8");
        Assert.True(new LinuxCollector().AppliesTo(esxi)); // Gegenprobe: ohne vSphere-Merkmal wäre es Linux
        esxi.Fingerprints[VsphereFingerprints.ApiType] = "HostAgent";
        Assert.False(new LinuxCollector().AppliesTo(esxi));
        // Proxmox-Knoten beschreibt der Proxmox-Collector.
        var pve = Target("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3");
        Assert.True(new LinuxCollector().AppliesTo(pve));
        pve.Fingerprints[ProxmoxFingerprints.Server] = "pve-api-daemon/3.0";
        Assert.False(new LinuxCollector().AppliesTo(pve));
        // Ohne Banner (feste Ziele, keine Suche) kein Linux.
        Assert.False(new LinuxCollector().AppliesTo(new Target { Address = "192.0.2.70" }));
    }

    private static CredentialProfile Profile(CredentialPurpose purpose, CredentialKind kind = CredentialKind.UserPassword, string? keyFile = null) => new()
    {
        Name = "ZZZ QA " + purpose + kind, Kind = kind, UserName = "zzzqa-doku", Secret = CredentialProfile.ToSecure("zzzqa"), Purpose = purpose, KeyFile = keyFile,
    };

    [Fact]
    public void Only_linux_profiles_go_to_linux_and_nowhere_else()
    {
        var users = CredentialPurposes.Values.Select(p => Profile(p)).ToList();
        var linux = users.Single(u => u.Purpose == CredentialPurpose.Linux);

        var jobs = CollectorCatalog.Plan([Target("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3")], users);

        Assert.Equal([linux], Assert.Single(jobs, j => j.Collector.Name == "linux").Credentials);
        // „Alle Systeme“ geht nie an Linux (das Windows-Kennwort erreichte sonst jeden Rechner mit Port 22).
        Assert.False(CollectorCatalog.Fits(new LinuxCollector(), users.Single(u => u.Purpose == CredentialPurpose.All)));
        Assert.Equal(["linux"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, linux)).Select(c => c.Name));
        // Ein SSH-Schlüssel ebenso nur an Linux.
        Assert.Equal(["linux"], CollectorCatalog.All.Where(c => CollectorCatalog.Fits(c, Profile(CredentialPurpose.Linux, CredentialKind.SshKey))).Select(c => c.Name));
        // Gegenprobe: Ein Windows-Ziel mit OpenSSH für Windows bekommt keinen Linux-Auftrag.
        Assert.DoesNotContain(CollectorCatalog.Plan([Target("SSH-2.0-OpenSSH_for_Windows_9.5")], users), j => j.Collector.Name == "linux");
    }

    [Fact]
    public void Ssh_key_profile_problems()
    {
        var key = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(key, "zzzqa kein echter Schlüssel");
        try
        {
            Assert.Null(CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.Linux, CredentialKind.SshKey, key)));
            Assert.Contains("nur an Linux", CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.All, CredentialKind.SshKey, key)), StringComparison.Ordinal);
            Assert.Contains("nicht gefunden", CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.Linux, CredentialKind.SshKey, key + ".fehlt")), StringComparison.Ordinal);
            // Freigaben werden gar nicht erst angefasst (keine Anmeldung am Dateiserver).
            Assert.Contains("im Netzwerk", CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.Linux, CredentialKind.SshKey, @"\\zzzqa-nas.invalid\keys\id_ed25519")), StringComparison.Ordinal);
            var noUser = new CredentialProfile { Name = "ZZZ QA ohne Benutzer", Kind = CredentialKind.SshKey, Purpose = CredentialPurpose.Linux, KeyFile = key };
            Assert.Contains("Benutzer", CollectorCatalog.ProfileProblem(noUser), StringComparison.Ordinal);
            // Kennwortprofil für Linux ist ebenfalls zulässig.
            Assert.Null(CollectorCatalog.ProfileProblem(Profile(CredentialPurpose.Linux)));
        }
        finally
        {
            File.Delete(key);
        }
    }

    [Theory]
    [InlineData("linux", CredentialPurpose.Linux)]
    [InlineData(" SSH ", CredentialPurpose.Linux)]
    [InlineData("linuxx", null)]
    public void Purpose_linux_on_the_command_line(string text, CredentialPurpose? expected) =>
        Assert.Equal(expected, CredentialPurposes.Parse(text));

    [Fact]
    public void Purpose_labels_say_that_all_excludes_linux()
    {
        // Seit Etappe 4b ohne Netzwerkgeräte, seit 4c ohne Speichersysteme (SSH-CLI): bewusst geänderter Text.
        Assert.Equal("Alle Systeme außer SSH, Firewalls und WLAN-Controller", CredentialPurposes.Label(CredentialPurpose.All));
        Assert.Equal("Nur Linux (SSH)", CredentialPurposes.Label(CredentialPurpose.Linux));
        Assert.Contains(CredentialPurpose.Linux, CredentialPurposes.Values);
    }

    [Theory]
    [InlineData("Password: ", false, true)]
    [InlineData("zzzqa-doku@zzzqa-lx1's password: ", false, true)]
    [InlineData("Kennwort:", false, true)]
    [InlineData("Password: ", true, false)] // sichtbar: keine Kennwort-Abfrage
    [InlineData("Verification code: ", false, false)]
    [InlineData("New password: ", false, false)]
    [InlineData("Retype new password: ", false, false)]
    [InlineData("Neues Kennwort: ", false, false)]
    [InlineData("You are required to change your password immediately (password expired)", false, false)]
    [InlineData("neumann@zzzqa-srv's password: ", false, true)] // Wörter in Benutzer/Host zählen nicht
    [InlineData("zzzqa@exchange01's password: ", false, true)]
    [InlineData("zzzqa@srv-neu's Password:", false, true)]
    [InlineData("(current) UNIX password: ", false, false)] // Kennwortwechsel
    [InlineData("Current password: ", false, false)]
    [InlineData("Re-enter password: ", false, false)]
    [InlineData("Passwordless: ", false, false)]
    [InlineData(null, false, false)]
    public void Keyboard_interactive_answers_only_the_login_password_prompt(string? request, bool echoed, bool expected) =>
        Assert.Equal(expected, SafeSsh.IsPasswordPrompt(request, echoed));

    // ---------- Dokument ----------

    private static IEnumerable<Section> All(IEnumerable<Section> sections) => sections.SelectMany(s => All(s.Subsections).Prepend(s));

    private static IEnumerable<string> Texts(Section s) => All([s]).SelectMany(x => x.Blocks).SelectMany(b => b switch
    {
        ParagraphBlock p => [p.Text],
        TableBlock t => (t.Header ?? []).Concat(t.Rows.SelectMany(r => r)),
        _ => [],
    });

    [Fact]
    public void Document_has_a_linux_chapter_with_hints()
    {
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", Parse())], Now);
        var chapter = Assert.Single(doc.Sections, s => s.Title == "Linux-Systeme");
        var server = Assert.Single(chapter.Subsections, s => s.Title == "zzzqa-lx1.zzzqa.example");
        Assert.Equal("linux:192.0.2.70", server.Key);
        var texts = Texts(chapter).ToList();
        var note = Assert.Single(server.Blocks.OfType<ParagraphBlock>(), p => p.IsNote).Text;
        Assert.Contains("1 fehlgeschlagene Dienste", note, StringComparison.Ordinal);
        Assert.Contains("1 ausstehende Sicherheitsupdates", note, StringComparison.Ordinal);
        Assert.Contains("Neustart ausstehend", note, StringComparison.Ordinal);
        Assert.Contains("wenig Platz auf /", note, StringComparison.Ordinal);
        Assert.Contains("Software-RAID md0 beeinträchtigt", note, StringComparison.Ordinal);
        Assert.Contains("Anmeldung als root", note, StringComparison.Ordinal);
        Assert.Contains("2 (1)", texts); // Updates (davon Sicherheit) in der Übersicht
        Assert.Contains("zzzqa-backup.service", texts);
        Assert.Contains("/usr/bin/mysqldump", texts);
        Assert.DoesNotContain(texts, t => t.Contains("zzzqa-geheim", StringComparison.Ordinal));
        Assert.Contains("nur mit sudo lesbar", texts); // Seriennummer

        // Gegenprobe: ein unauffälliges System hat keinen Hinweis.
        var quiet = Parse(Output.Replace("zzzqa-backup.service loaded failed failed zzzqa Sicherung", "", StringComparison.Ordinal)
            .Replace("openssl/stable-security", "openssl/stable", StringComparison.Ordinal).Replace("reboot-required=ja", "", StringComparison.Ordinal)
            .Replace("29000000    500000", "10000000  20000000", StringComparison.Ordinal).Replace("[2/1] [U_]", "[2/2] [UU]", StringComparison.Ordinal)
            .Replace("PermitRootLogin yes", "PermitRootLogin no", StringComparison.Ordinal));
        var quietDoc = DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", quiet)], Now);
        var quietServer = quietDoc.Sections.Single(s => s.Title == "Linux-Systeme").Subsections.Single(s => s.Title == "zzzqa-lx1.zzzqa.example");
        Assert.DoesNotContain(quietServer.Blocks.OfType<ParagraphBlock>(), p => p.IsNote);
    }

    [Fact]
    public void Document_without_linux_has_no_chapter_and_failed_reads_are_listed()
    {
        Assert.DoesNotContain(DocumentBuilder.Build("ZZZ QA Kunde", [], Now).Sections, s => s.Title == "Linux-Systeme");
        var failed = new CollectorOutput { Collector = "linux", Target = "192.0.2.71", Category = CollectorCategory.Linux, Status = CollectStatus.Failed };
        failed.Errors.Add("zzzqa abgelehnt");
        var chapter = DocumentBuilder.Build("ZZZ QA Kunde", [failed], Now).Sections.Single(s => s.Title == "Linux-Systeme");
        Assert.Contains("zzzqa abgelehnt", Texts(chapter));
        Assert.DoesNotContain(chapter.Subsections, s => s.Key is not null);
    }

    // ---------- Karten ----------

    [Fact]
    public void Physical_linux_is_on_the_map_and_virtual_linux_is_not()
    {
        var physical = LinuxOutput("192.0.2.70", Parse());
        var virtualData = Parse(Lf.Replace("@@itdoku virt\nnone", "@@itdoku virt\nkvm", StringComparison.Ordinal)
            .Replace("zzzqa-lx1", "zzzqa-lxvm", StringComparison.Ordinal).Replace("02:00:5E:EE:00:0A", "02:00:5E:EE:00:0B", StringComparison.Ordinal));
        Assert.Equal("kvm", (string?)virtualData["host"]!["virtualization"]); // Gegenprobe: die Ersetzung hat gewirkt
        var outputs = NetworkMapTests.Scenario();
        outputs.Add(physical);
        outputs.Add(LinuxOutput("192.0.2.71", virtualData));

        var g = NetworkMap.Build(outputs);

        var node = Assert.Single(g.Nodes, n => n.Label == "zzzqa-lx1.zzzqa.example");
        Assert.Equal((MapNodeKind.Server, "linux:192.0.2.70"), (node.Kind, node.Key));
        // Am Core-Port mit seiner MAC (02:00:5E:EE:00:0A) angeschlossen.
        Assert.Contains(g.Links, l => l.A == node.Id || l.B == node.Id);
        Assert.DoesNotContain(g.Nodes, n => n.Label.StartsWith("zzzqa-lxvm", StringComparison.Ordinal));
        // Gegenprobe: ohne die Linux-Ausgabe kein solcher Knoten.
        Assert.DoesNotContain(NetworkMap.Build(NetworkMapTests.Scenario()).Nodes, n => n.Label == "zzzqa-lx1.zzzqa.example");
    }

    [Fact]
    public void Logical_map_takes_linux_addresses_without_container_bridges()
    {
        var r = LogicalMap.Build([LinuxOutput("192.0.2.70", Parse()), LinuxOutput("198.51.100.70", Parse(Output
            .Replace("192.0.2.", "198.51.100.", StringComparison.Ordinal).Replace("zzzqa-lx1", "zzzqa-lx2", StringComparison.Ordinal)))]);

        Assert.Equal(["192.0.2.0/24", "198.51.100.0/24"], r.Subnets.Select(s => s.Cidr));
        Assert.Equal(["192.0.2.1 (kein gelesener Router)"], r.Subnets[0].ReportedGateways); // Standardroute über eth0
        Assert.Contains(r.Subnets[0].Systems, s => s.StartsWith("zzzqa-lx1", StringComparison.Ordinal));
        // Gegenprobe: dieselbe Brücke unter einem gewöhnlichen Namen erscheint als Subnetz.
        var renamed = LogicalMap.Build([LinuxOutput("192.0.2.70", Parse(Output.Replace("docker0", "eth1", StringComparison.Ordinal)))]);
        Assert.Contains(renamed.Subnets, s => s.Cidr == "172.17.0.0/16");
    }

    // ---------- Review-Befunde ----------

    [Theory]
    [InlineData("/usr/bin/mysqldump", "/usr/bin/mysqldump")]
    [InlineData("run-parts", "run-parts")]
    [InlineData("PGPASSWORD=zzzqa", "(nicht übernommen)")]
    [InlineData("-pzzzqa", "(nicht übernommen)")]
    [InlineData("/usr/bin/mysql%zzzqa", "/usr/bin/mysql")]
    [InlineData("%zzzqa", "(nicht übernommen)")]
    [InlineData("$(cat", "(nicht übernommen)")]
    public void Cron_program_is_only_taken_when_it_looks_like_one(string word, string expected) =>
        Assert.Equal(expected, LinuxParser.CronProgram(word));

    [Fact]
    public void Virtualization_falls_back_to_dmi_and_otherwise_stays_unknown()
    {
        var withoutVirt = Lf.Replace("@@itdoku virt\nnone\n", "@@itdoku virt\n", StringComparison.Ordinal);
        Assert.NotEqual(Lf, withoutVirt);
        var unknown = Parse(withoutVirt);
        Assert.Null((bool?)unknown["host"]!["physical"]);
        Assert.Null(unknown["host"]!["virtualization"]);
        var doc = DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", unknown)], Now);
        Assert.Contains("unbekannt", Texts(doc.Sections.Single(x => x.Title == "Linux-Systeme")));

        // Ohne systemd-detect-virt, aber mit KVM im Modell: virtuell (dieselbe Regel wie bei Windows).
        var kvm = Parse(withoutVirt.Replace("product_name=ZQ-1000", "product_name=Standard PC (Q35 + ICH9, 2009)", StringComparison.Ordinal));
        Assert.Equal((false, "Standard PC (Q35 + ICH9, 2009)"), ((bool?)kvm["host"]!["physical"], (string?)kvm["host"]!["virtualization"]));
    }

    [Fact]
    public void Unreadable_sshd_config_is_not_reported_as_default()
    {
        var l = Parse(Lf.Replace("PermitRootLogin yes\nPasswordAuthentication no\nPermitRootLogin no\n", "sshd_config=unlesbar\n", StringComparison.Ordinal));
        Assert.Equal(false, (bool?)l["security"]!["sshdConfigReadable"]);
        var texts = Texts(DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", l)], Now).Sections.Single(x => x.Title == "Linux-Systeme")).ToList();
        Assert.Contains("nicht lesbar (nur mit sudo)", texts);
        // Gegenprobe: lesbar, aber nicht gesetzt.
        var unset = Parse(Lf.Replace("PermitRootLogin yes\nPasswordAuthentication no\nPermitRootLogin no\n", "", StringComparison.Ordinal));
        Assert.Contains("nicht gesetzt (Standard der Distribution)",
            Texts(DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", unset)], Now).Sections.Single(x => x.Title == "Linux-Systeme")));
    }

    [Fact]
    public void Root_login_hint_names_key_only_when_passwords_are_off()
    {
        var note = (string text) => Assert.Single(DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", Parse(text))], Now)
            .Sections.Single(x => x.Title == "Linux-Systeme").Subsections[0].Blocks.OfType<ParagraphBlock>(), p => p.IsNote).Text;
        Assert.Contains("Anmeldung als root (nur mit Schlüssel)", note(Lf), StringComparison.Ordinal);
        Assert.DoesNotContain("nur mit Schlüssel", note(Lf.Replace("PasswordAuthentication no", "PasswordAuthentication yes", StringComparison.Ordinal)), StringComparison.Ordinal);
    }

    [Fact]
    public void Rpm_updates_with_wrapped_lines_and_unknown_security()
    {
        var rpm = Lf.Replace("dpkg=512", "rpm=700", StringComparison.Ordinal).Replace("sudo=\nuid=1001", "sudo=an\nuid=1001", StringComparison.Ordinal)
            .Replace("@@itdoku updates-dnf\n", "@@itdoku updates-dnf\nzzzqa-sehr-langer-paketname-fuer-den-umbruch.x86_64\n        1.2-3.el9    appstream\nkernel.x86_64 5.14.0-503.el9 baseos\n", StringComparison.Ordinal)
            .Replace("@@itdoku updates-apt\nListing...\nopenssl/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]\nzzzqa-tool/stable 2.0 amd64 [upgradable from: 1.0]\n", "@@itdoku updates-apt\n", StringComparison.Ordinal);
        var l = Parse(rpm);
        Assert.Equal(["zzzqa-sehr-langer-paketname-fuer-den-umbruch|1.2-3.el9|appstream", "kernel|5.14.0-503.el9|baseos"],
            l["packages"]!["updates"]!.AsArray().Select(u => $"{u!["name"]}|{u["version"]}|{u["source"]}"));
        var texts = Texts(DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", l)], Now).Sections.Single(x => x.Title == "Linux-Systeme"));
        Assert.Contains("2 (Sicherheit unbekannt)", texts);
        // Gegenprobe: ohne sudo bleibt es bei rpm unbekannt, nicht „keine“.
        var withoutSudo = Parse(rpm.Replace("sudo=an\nuid=1001", "sudo=\nuid=1001", StringComparison.Ordinal)
            .Replace("@@itdoku updates-dnf\nzzzqa-sehr-langer-paketname-fuer-den-umbruch.x86_64\n        1.2-3.el9    appstream\nkernel.x86_64 5.14.0-503.el9 baseos\n", "@@itdoku updates-dnf\n", StringComparison.Ordinal));
        Assert.Contains("unbekannt (nur mit sudo)", Texts(DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", withoutSudo)], Now).Sections.Single(x => x.Title == "Linux-Systeme")));
    }

    [Fact]
    public void Sections_are_capped_and_format_characters_removed()
    {
        var flood = "@@itdoku users\n" + string.Concat(Enumerable.Range(0, 5000).Select(i => $"zzzqa{i}:{1000 + i}:/home/z:/bin/sh\n")) + "@@itdoku end\n";
        Assert.Equal(LinuxParser.MaxLinesPerSection, Parse(flood)["users"]!.AsArray().Count);
        // Richtungswechsel und Null-Breite verschwinden, sichtbarer Text bleibt.
        Assert.Equal("zzzqaevil.sh", LinuxParser.Clean("zzzqa\u202Eevil\u200B.sh"));
    }

    [Fact]
    public async Task Script_output_is_read_with_a_hard_limit()
    {
        var ct = TestContext.Current.CancellationToken;
        var sink = new MemoryStream();
        await SafeSsh.CopyLimitedAsync(new MemoryStream(new byte[1000]), sink, 1000, ct);
        Assert.Equal(1000, sink.Length);
        await Assert.ThrowsAsync<InvalidDataException>(() => SafeSsh.CopyLimitedAsync(new MemoryStream(new byte[1001]), new MemoryStream(), 1000, ct));
        // Verwerfen (Fehlerausgabe) zählt trotzdem mit.
        await Assert.ThrowsAsync<InvalidDataException>(() => SafeSsh.CopyLimitedAsync(new MemoryStream(new byte[1001]), null, 1000, ct));
    }

    [Fact]
    public async Task First_failure_ends_the_wait()
    {
        var never = new TaskCompletionSource().Task;
        var failing = Task.FromException(new InvalidDataException("zu groß"));
        // Ohne das Verhalten hinge der Test (never endet nie); xUnit bricht ihn sonst über das Zeitlimit ab.
        await Assert.ThrowsAsync<InvalidDataException>(() => SafeSsh.FirstFailureAsync([never, failing]).WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
        await SafeSsh.FirstFailureAsync([Task.CompletedTask, Task.CompletedTask]);
    }

    [Fact]
    public void Host_key_store_trusts_only_keys_known_before_the_run()
    {
        var dir = Path.Combine(Path.GetTempPath(), "itdoku-test-" + Guid.NewGuid().ToString("N"));
        var file = Path.Combine(dir, SshHostKeyStore.FileName);
        try
        {
            var first = new SshHostKeyStore(file);
            Assert.True(first.Verify("192.0.2.70", "ssh-ed25519 SHA256:zzzqa1"));
            // Im selben Lauf eben gespeichert: nicht bestätigt (nächstes Profil am selben Host).
            Assert.False(first.KnownBeforeRun("192.0.2.70"));
            Assert.False(first.Verify("192.0.2.70", "ssh-ed25519 SHA256:zzzqa2"));

            var next = new SshHostKeyStore(file);
            Assert.True(next.KnownBeforeRun("192.0.2.70"));
            Assert.True(next.Verify("192.0.2.70", "ssh-ed25519 SHA256:zzzqa1"));
            // Abweichender Schlüssel oder anderer Typ: Abbruch.
            Assert.False(next.Verify("192.0.2.70", "ssh-ed25519 SHA256:zzzqa2"));
            Assert.False(next.Verify("192.0.2.70", "ecdsa-sha2-nistp256 SHA256:zzzqa1"));
            Assert.False(File.Exists(file + ".neu"));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Ssh_keys_are_tried_before_passwords_and_rejection_stops_at_the_system()
    {
        var password = Profile(CredentialPurpose.Linux);
        var key = Profile(CredentialPurpose.Linux, CredentialKind.SshKey);
        var collector = new LinuxCollector();
        Assert.Equal([key, password], collector.Order([password, key]));
        Assert.True(((ICollector)collector).StopAfterRejection);
    }

    [Fact]
    public void Container_bridges_are_left_out_of_the_interface_table()
    {
        var texts = Texts(DocumentBuilder.Build("ZZZ QA Kunde", [LinuxOutput("192.0.2.70", Parse())], Now).Sections.Single(x => x.Title == "Linux-Systeme")).ToList();
        Assert.Contains("eth0", texts);
        Assert.DoesNotContain("docker0", texts);
        Assert.Contains(texts, t => t.StartsWith("Dazu 1 interne Schnittstellen", StringComparison.Ordinal));
    }
}
