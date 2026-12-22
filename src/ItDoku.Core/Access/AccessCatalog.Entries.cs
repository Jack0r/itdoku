// Generated from the table "Accounts and permissions" of the data sheet; the test Data_sheet_access_table_matches_the_catalog keeps
// the two identical.
using ItDoku.Core;

namespace ItDoku.Core.Access;

public static partial class AccessCatalog
{
    /// <summary>All entries in the order of the data sheet.</summary>
    public static IReadOnlyList<AccessGuide> All => AllByLanguage.Value;

    private static readonly PerLanguage<IReadOnlyList<AccessGuide>> AllByLanguage = new(() => [
        new(
            Key: "windows",
            Title: "Windows",
            Account: Tr("Account with read permissions via WMI (domain account or local administrator); without a profile the "
                        + "signed-in account"),
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["windows"],
            Ports: Tr("5985/5986 (WinRM) or 135 and 49152–65535 (DCOM/RPC)"),
            Rejected: null,
            Denied: Tr("Services, software and local administrators can usually only be read with local administrator permissions: "
                       + "add the account to the local group \"Administrators\"."),
            Setup: Tr("Signed-in domain account (Kerberos) or an entered account (on domain controllers only domain accounts, see "
                      + "Active Directory). Services, software and local administrators can usually only be read remotely with local "
                      + "administrator permissions.")),
        new(
            Key: "activedirectory",
            Title: "Active Directory",
            Account: Tr("Domain account (DOMAIN\\name or name@domain); local accounts are never sent to domain controllers"),
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["activedirectory"],
            Ports: "389 (LDAP)",
            Rejected: Tr("Only domain accounts are accepted on the domain controller: enter a profile with a domain (DOMAIN\\name)."),
            Denied: Tr("Any domain account reads most of it; for fine-grained password policies delegate read permission on the "
                       + "\"Password Settings Container\"."),
            Setup: Tr("Domain accounts only (`DOMAIN\\name` or `name@domain`); local profiles (`.\\name` or without a domain) are "
                      + "not even tried on domain controllers, neither for AD (LDAP) nor for the Windows query (CIM), because a DC has "
                      + "no local accounts and a wrong password would count as a failed attempt of the domain account of the same "
                      + "name. If there is no domain profile, the signed-in account is used on the DC. A system with open ports 88 and "
                      + "389 counts as a DC; with discovery turned off the ports are unknown and this protection does not apply (then "
                      + "enter domain controllers only with domain profiles or the signed-in account). Any domain account reads most "
                      + "of it. Fine-grained password policies are usually not visible without domain admin permissions (the document "
                      + "points this out); an account with delegated read permission on the \"Password Settings Container\" is also "
                      + "sufficient for that.")),
        new(
            Key: "bmc",
            Title: "iDRAC / iLO / iRMC / XCC",
            Account: Tr("local account of the management board with a read-only role (iDRAC \"Read Only\", iLO \"Login\", iRMC "
                        + "\"User\", XCC \"Read Only\")"),
            Purpose: CredentialPurpose.Bmc,
            Kinds: [CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["redfish"],
            Ports: "443 (HTTPS)",
            Rejected: Tr("Use an account of the management board itself (without a domain) with the purpose \"Management boards "
                         + "only\"; some boards block the address after failed attempts."),
            Denied: null,
            Setup: Tr("dedicated local user with read permission (iDRAC \"Read Only\", iLO only \"Login\", iRMC \"User\", XCC \"Read "
                      + "Only\"), as a profile with user and password without a domain and the purpose \"Management boards only\" "
                      + "(command line: `--purpose bmc`). One shared account for all BMCs is enough; several profiles are tried one "
                      + "after another.")),
        new(
            Key: "vcenter",
            Title: "vCenter",
            Account: Tr("vSphere account with domain (e.g. itdoku@vsphere.local) and the \"Read-only\" role at the top level"),
            Purpose: CredentialPurpose.Virtualization,
            Kinds: [CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["vcenter"],
            Ports: "443 (HTTPS)",
            Rejected: Tr("Use an account with a domain (e.g. itdoku@vsphere.local) and the purpose \"Virtualization only\"."),
            OnlyOwnPurpose: true,
            Denied: Tr("Assign the \"Read-only\" role at the top level and propagate it to child objects; for licenses additionally "
                       + "\"Global.Licenses\"."),
            Setup: Tr("dedicated SSO account (e.g. `itdoku@vsphere.local`) or an AD account, with the \"Read-only\" role at the top "
                      + "level (vCenter), propagated to child objects. For the licenses additionally the privilege \"Global.Licenses\" "
                      + "(without it only the licenses are missing). As a profile with user and password with domain and the purpose "
                      + "\"Virtualization only\" (command line: `--purpose virtualization`); a profile with another purpose is never "
                      + "sent to the vCenter. Without such a profile a discovered vCenter is not queried (like a BMC without a "
                      + "matching profile); it is then missing from the document without a separate note.")),
        new(
            Key: "esxi",
            Title: Tr("ESXi (without vCenter)"),
            Account: Tr("local user without a domain with the \"Read-only\" role on the host (not root)"),
            Purpose: CredentialPurpose.Virtualization,
            Kinds: [CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["esxi"],
            Ports: "443 (HTTPS)",
            Rejected: Tr("Use a local user of the host without a domain with the purpose \"Virtualization only\"."),
            Denied: Tr("Give the user the \"Read-only\" role on the host."),
            Setup: Tr("local user with the \"Read-only\" role on the host (not `root`), as a profile without a domain with the "
                      + "purpose \"Virtualization only\".")),
        new(
            Key: "proxmox",
            Title: "Proxmox",
            Account: Tr("API token with the PVEAuditor role (type \"API token (Proxmox)\")"),
            Purpose: null,
            Kinds: [CredentialKind.ApiToken],
            Platforms: [],
            Collectors: ["proxmox"],
            Ports: "8006 (HTTPS)",
            Rejected: Tr("Check the token ID (user@realm!name) and secret; the token must not have expired."),
            Denied: Tr("With privilege separation the token needs the role itself: pveum acl modify / -token 'itdoku@pve!doku' -role "
                       + "PVEAuditor."),
            Setup: Tr("dedicated user (e.g. `itdoku@pve`) with the `PVEAuditor` role on `/`, plus an API token (`pveum user token "
                      + "add itdoku@pve doku`). New tokens have \"Privilege Separation\" by default: the token then needs the role "
                      + "itself as well (`pveum acl modify / -token 'itdoku@pve!doku' -role PVEAuditor`). Without `Sys.Audit` "
                      + "(included in `PVEAuditor`) cluster state, node data and backup jobs are missing. One token per cluster; "
                      + "several tokens are tried one after another. After the run the customer can delete the token.")),
        new(
            Key: "veeam",
            Title: "Veeam",
            Account: Tr("Veeam role \"Backup Viewer\" and remoting permission on the VBR server (Remote Management Users)"),
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: ["veeam"],
            Ports: Tr("5985 (remoting) or 9419 (REST)"),
            Rejected: null,
            Denied: Tr("Add the account to \"Remote Management Users\" and give it the \"Backup Viewer\" role in Veeam."),
            Setup: Tr("PowerShell remoting (first): remoting permission on the VBR server (member of \"Remote Management Users\" or "
                      + "administrator) and the Veeam role \"Backup Viewer\"; the signed-in domain account is sufficient. REST "
                      + "fallback: entered account with \"Backup Viewer\" (password profile; the API does not support Kerberos). If "
                      + "Veeam rejects an account that has already logged on in the same run, it is not disabled (\"no permissions "
                      + "here\"). If a \"signed-in account\" profile comes before a password profile and remoting fails, the password "
                      + "profile is no longer tried on this server: to use REST, enter the password profile first. Whether \"Backup "
                      + "Viewer\" may read all parts via the REST API (in particular the configuration backup) has not yet been "
                      + "verified on a real server; missing parts are shown in the document as \"not read\".")),
        new(
            Key: "failover-cluster",
            Title: Tr("Failover cluster"),
            Account: Tr("like Windows, with local administrator permissions on the node"),
            Purpose: CredentialPurpose.Windows,
            Kinds: [CredentialKind.CurrentUser, CredentialKind.UserPassword],
            Platforms: [],
            Collectors: [],
            Ports: Tr("5985/5986 (WinRM) or 135 and 49152–65535 (DCOM/RPC)"),
            Rejected: null,
            Denied: Tr("Reading root\\MSCluster requires local administrator permissions on the node."),
            Setup: Tr("like Windows; reading `root\\MSCluster` usually requires local administrator permissions on the node.")),
        new(
            Key: "snmp",
            Title: Tr("Network"),
            Account: Tr("SNMPv3 user with read permissions (authPriv) or read community"),
            Purpose: null,
            Kinds: [CredentialKind.SnmpV3, CredentialKind.SnmpCommunity],
            Platforms: [],
            Collectors: ["snmp"],
            Ports: "161/UDP (SNMP)",
            Rejected: Tr("Check the SNMPv3 user, passwords and algorithms (auth/priv) on the device; for v2c the community."),
            Denied: Tr("Give the user a read view on the required MIB trees (see data sheet)."),
            Setup: Tr("SNMPv3 user with authPriv and a read view (at least the MIB trees named in the data sheet under \"Network "
                      + "devices\", for UPSs additionally UPS-MIB 1.3.6.1.2.1.33 and the vendor trees 1.3.6.1.4.1.318.1.1.1 or "
                      + "1.3.6.1.4.1.534.1, for Cisco AireOS controllers 1.3.6.1.4.1.14179 and 1.3.6.1.4.1.9.9.512, .513 and .521; "
                      + "without a write view), alternatively a read-only community (v2c, unencrypted). For SSH see \"Network devices "
                      + "(SSH CLI)\".")),
        new(
            Key: "linux",
            Title: "Linux",
            Account: Tr("SSH account without special permissions (preferably with a key)"),
            Purpose: CredentialPurpose.Linux,
            Kinds: [CredentialKind.UserPassword, CredentialKind.SshKey],
            Platforms: [],
            Collectors: ["linux"],
            Ports: "22 (SSH)",
            Rejected: null,
            Denied: Tr("For serial number, LVM, firewall and containers create the sudoers entry from the data sheet (exactly these "
                       + "commands only)."),
            Setup: Tr("dedicated user without special permissions (preferably with an SSH key), profile with the purpose \"Linux "
                      + "only (SSH)\". Without sudo the serial number, LVM, firewall rules, users' crontabs, podman and, on rpm "
                      + "systems, the updates are missing. With sudo (per run): an entry in sudoers with `NOPASSWD` only for exactly "
                      + "these commands with exactly these arguments, **without wildcards** (with `*` or without arguments, `docker`, "
                      + "`podman` and `firewall-cmd` would be equivalent to root): `/usr/bin/cat /sys/class/dmi/id/product_serial`, "
                      + "`/usr/sbin/lvs --noheadings --units b --nosuffix --separator | -o vg_name,lv_name,lv_size`, `/usr/sbin/ufw "
                      + "status`, `/usr/bin/firewall-cmd --list-all`, `/usr/bin/ls -1p /var/spool/cron/crontabs /var/spool/cron/tabs "
                      + "/var/spool/cron`, `/usr/bin/docker ps -a --format {{.Names}}|{{.Image}}|{{.Status}}`, `/usr/bin/podman ps -a "
                      + "--format {{.Names}}|{{.Image}}|{{.Status}}`, `/usr/sbin/lldpctl -f keyvalue`, `/usr/bin/dnf -C -q "
                      + "check-update` (check the paths per distribution; protect `|` in sudoers with `\\` if necessary). Without the "
                      + "entry `sudo -n` fails and is logged.")),
        new(
            Key: "netcli",
            Title: Tr("Network devices (SSH CLI)"),
            Account: Tr("SSH account with read permissions that may read the configuration"),
            Purpose: CredentialPurpose.Network,
            Kinds: [CredentialKind.UserPassword, CredentialKind.SshKey],
            Platforms: ["cisco-ios", "aruba-cx", "hpe-procurve", "hpe-comware", "dell-os10", "cisco-9800-cli"],
            Collectors: ["netcli"],
            Ports: "22 (SSH)",
            Rejected: null,
            Denied: Tr("Allow the role to read the running configuration (e.g. privilege 15 or a read-only role with show "
                       + "running-config) or enter an enable password."),
            Setup: Tr("dedicated user with read permissions that may also read the running configuration, as a profile with the "
                      + "purpose \"Network devices only (SSH)\". Cisco IOS: preferably an account that may only run the named show "
                      + "commands via TACACS+ authorization or `privilege exec level`; otherwise a level 1 account plus enable "
                      + "password (without enable the configuration is then missing). On the other platforms check the role on the "
                      + "device beforehand: many pure read-only roles do not show the configuration; then only the configuration is "
                      + "missing from the document (note \"Configuration not readable\"). ProCurve: ITDoku does not support an enable "
                      + "with a user name.")),
        new(
            Key: "storagecli",
            Title: Tr("Storage systems (SSH CLI)"),
            Account: Tr("account with a pure read-only role (MSA/ME \"monitor\", Nimble \"guest\", ETERNUS \"Monitor\")"),
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword, CredentialKind.SshKey],
            Platforms: ["hpe-msa", "dell-me", "hpe-nimble", "fujitsu-eternus"],
            Collectors: ["storagecli"],
            Ports: "22 (SSH)",
            Rejected: null,
            Denied: null,
            Setup: Tr("dedicated user with a pure read-only role as a profile with the purpose \"Storage systems only (SSH, API)\": "
                      + "MSA/ME role `monitor` (interface CLI), Nimble/Alletra 6000 role `guest` (does not see everything, otherwise "
                      + "`operator`), ETERNUS role `Monitor`. A command the role is not allowed to run appears as a note in the "
                      + "document; the others are read.")),
        new(
            Key: "powerstore",
            Title: "Dell PowerStore (API)",
            Account: Tr("local user with the Operator role"),
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["dell-powerstore"],
            Collectors: ["storageapi"],
            Ports: "443 (HTTPS)",
            Rejected: null,
            Denied: null,
            Setup: Tr("dedicated local user with the **Operator** role (according to Dell monitoring only, full read access), as "
                      + "\"User and password\" with the purpose \"Storage systems only (SSH, API)\". Whether Operator may see every "
                      + "area that is read is not documented; a section without permission appears as a note in the document.")),
        new(
            Key: "unity",
            Title: "Dell Unity (API)",
            Account: Tr("local user with the Operator role"),
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["dell-unity"],
            Collectors: ["storageapi"],
            Ports: "443 (HTTPS)",
            Rejected: null,
            Denied: null,
            Setup: Tr("dedicated local user with the **Operator** role (read only), as \"User and password\" with the purpose "
                      + "\"Storage systems only (SSH, API)\". Whether Operator may see every area that is read is not documented; a "
                      + "section without permission appears as a note in the document.")),
        new(
            Key: "hpe-wsapi",
            Title: "HPE 3PAR / Primera / Alletra (API)",
            Account: Tr("local user with the browse role in the all domain"),
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["hpe-3par", "hpe-alletra"],
            Collectors: ["storageapi"],
            Ports: Tr("8080 (3PAR) or 443 (HTTPS)"),
            Rejected: null,
            Denied: null,
            Setup: Tr("dedicated local user with the **browse** role (read only) in the `all` domain, as \"User and password\" with "
                      + "the purpose \"Storage systems only (SSH, API)\". WSAPI must be running on the system (`showwsapi`, otherwise "
                      + "`startwsapi`, on 3PAR additionally `setwsapi -https enable`). That browse may see every area that is read "
                      + "(accounts, events, Remote Copy) is only supported by third-party sources; a section without permission "
                      + "appears as a note in the document. Every query occupies a session, ITDoku releases it at the end.")),
        new(
            Key: "santricity",
            Title: "NetApp E-Series / Lenovo DE (API)",
            Account: Tr("User \"monitor\" (set the password in System Manager)"),
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["netapp-eseries", "lenovo-de"],
            Collectors: ["storageapi"],
            Ports: "8443 (HTTPS)",
            Rejected: null,
            Denied: null,
            Setup: Tr("the built-in user **monitor** (read only; set the password in System Manager under Access Management) or an "
                      + "LDAP account with only the Monitor role, as \"User and password\" with the purpose \"Storage systems only "
                      + "(SSH, API)\". Whether monitor may read hardware inventory and failures is not documented (a section without "
                      + "permission appears as a note in the document, then without \"OK\"). With SAML, Basic authentication does not "
                      + "work.")),
        new(
            Key: "synology",
            Title: "Synology DSM (API)",
            Account: Tr("local account in \"administrators\" without two-factor logon"),
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["synology-dsm"],
            Collectors: ["storageapi"],
            Ports: "5001 (HTTPS)",
            Rejected: Tr("Turn off two-factor logon on the account; if the NAS has blocked the address (Auto Block), release it "
                         + "there."),
            Denied: null,
            Setup: Tr("dedicated local user in the **administrators** group, without two-factor logon, as \"User and password\" with "
                      + "the purpose \"Storage systems only (SSH, API)\". DSM has no pure read-only role for system settings; whether "
                      + "delegated administration (DSM 7.2) is sufficient via the API is not documented. ITDoku only sends read calls "
                      + "(guard), but the account could do more: use a long password just for ITDoku and disable the account after the "
                      + "documentation. Without permissions the section is missing (code 105, note). The NAS blocks the address after "
                      + "failed attempts (Auto Block): ITDoku tries exactly once per run with this profile; if the NAS rejects the "
                      + "account (disabled, no permissions), another storage profile may follow as everywhere (limited, see "
                      + "\"Protection against account lockouts\"). As with the other storage profiles, the password must consist of "
                      + "printable ASCII characters (a profile applies to all storage systems, including those using Basic "
                      + "authentication).")),
        new(
            Key: "ontap",
            Title: "NetApp ONTAP (API)",
            Account: Tr("local user with the readonly role and the http application"),
            Purpose: CredentialPurpose.Storage,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["netapp-ontap"],
            Collectors: ["storageapi"],
            Ports: "443 (HTTPS)",
            Rejected: Tr("Without the \"http\" application, ONTAP rejects the account like a wrong password: security login create … "
                         + "-application http -authentication-method password -role readonly."),
            Denied: Tr("If readonly is denied the volumes, create a custom role with read access to /api."),
            Setup: Tr("dedicated local user with the `readonly` role and the `http` application with password (`security login "
                      + "create -user-or-group-name <name> -application http -authentication-method password -role readonly`), as "
                      + "\"User and password\" with the purpose \"Storage systems only (SSH, API)\". Without the `http` application "
                      + "ONTAP rejects the account like a wrong password; the profile is then disabled for the whole run, also for "
                      + "storage systems via SSH CLI. According to the NetApp KB the `readonly` role is denied the volumes in some "
                      + "versions (code 6); in that case create a custom role with read access to `/api`. A section without permission "
                      + "appears as a note in the document.")),
        new(
            Key: "fortigate",
            Title: "FortiGate",
            Account: Tr("REST API administrator with the super_admin_readonly profile, trusted host of this computer"),
            Purpose: CredentialPurpose.Firewall,
            Kinds: [CredentialKind.ApiKey],
            Platforms: ["fortigate"],
            Collectors: ["firewall"],
            Ports: "443 (HTTPS)",
            Rejected: Tr("Check that the REST API administrator's \"Trusted Hosts\" include this computer's address; generate a new "
                         + "key if necessary."),
            Denied: null,
            Setup: Tr("dedicated REST API administrator (System > Administrators > REST API Admin) with the `super_admin_readonly` "
                      + "profile or a custom profile with read permissions for all areas, \"Trusted Hosts\" set to the jump host's "
                      + "address, without a PKI group; enter the generated key as an \"API key (FortiGate, Palo Alto)\" profile with "
                      + "the firewall \"FortiGate\" (command line `--firewall-key fortigate`). What the profile may not read appears "
                      + "as a note in the document; the other areas are read. Whether `super_admin_readonly` for REST API "
                      + "administrators reads all areas on every FortiOS version has not been verified.")),
        new(
            Key: "panos",
            Title: "Palo Alto PAN-OS",
            Account: Tr("administrator with the superreader role, XML API \"Configuration\" and \"Operational Requests\""),
            Purpose: CredentialPurpose.Firewall,
            Kinds: [CredentialKind.ApiKey],
            Platforms: ["panos"],
            Collectors: ["firewall"],
            Ports: "443 (HTTPS)",
            Rejected: Tr("If the role lacks \"Operational Requests\", this looks like a rejected key; otherwise generate a new key."),
            Denied: null,
            Setup: Tr("dedicated administrator with the `superreader` role (superuser, read only) or an admin role with read access, "
                      + "and under \"XML API\" only \"Configuration\" and \"Operational Requests\"; generate an API key with this "
                      + "account (at the customer's site via POST so that user and password do not appear in the address and in the "
                      + "firewall's log: `curl -k -X POST -d \"type=keygen\" --data-urlencode \"user=…\" --data-urlencode "
                      + "\"password=…\" https://<firewall>/api/`; if possible with a key lifetime set in the settings) and enter it as "
                      + "an \"API key (FortiGate, Palo Alto)\" profile with the firewall \"Palo Alto\" (command line `--firewall-key "
                      + "panos`). Manage via the management interface or a management profile with HTTPS, and restrict access to the "
                      + "jump host's address. What the role may not read appears as a note in the document; the other areas are read. "
                      + "If the role lacks \"Operational Requests\", even the first query fails, and that looks like a rejected key. "
                      + "The firewall's certificate is unverified on first contact: revoke the key after use (change the API "
                      + "administrator's password or delete the account). Not tested on a real firewall.")),
        new(
            Key: "sophos",
            Title: "Sophos Firewall (SFOS)",
            Account: Tr("administrator with a read-only profile, API allowed for this computer"),
            Purpose: CredentialPurpose.Firewall,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["sophos"],
            Collectors: ["firewall"],
            Ports: "4444 (HTTPS)",
            Rejected: Tr("Under \"Backup & firmware > API\" turn on the API and allow this computer's address."),
            Denied: null,
            Setup: Tr("dedicated administrator (user type Administrator) with an administration profile with read-only access to all "
                      + "areas; at the customer's site turn on the API under \"Backup & firmware > API\" and allow only the jump "
                      + "host's address; enter user and password as a \"User and password\" profile with the purpose \"Firewalls only "
                      + "(API)\" (command line `--user` with `--purpose firewall`), default port 4444 (port of the web admin "
                      + "interface). The password goes to the firewall with every request, and its certificate is unverified on first "
                      + "contact: change it after use, or delete the account and turn the API off again. No Sophos source says whether "
                      + "the API reads all areas with a read-only profile, and this has not been verified; what the profile may not "
                      + "read appears as a note in the document, the other areas are read. For administrators the API only returns the "
                      + "list of all users (with names, email and password hash); ITDoku takes over only the logon name, profile, "
                      + "state and address restriction of the administrators. Not tested on a real firewall.")),
        new(
            Key: "unifi",
            Title: "UniFi Network",
            Account: Tr("API key of a \"View Only\" administrator or local \"View Only\" account without two-factor"),
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.ApiKey, CredentialKind.UserPassword],
            Platforms: ["unifi"],
            Collectors: ["wlan"],
            Ports: Tr("443 or 8443 (HTTPS)"),
            Rejected: Tr("Use a local account without two-factor (not a UI/cloud account), or generate a new key."),
            Denied: null,
            Setup: Tr("from UniFi Network 10 preferably an API key (generate it under \"Integrations\" on the controller; the "
                      + "permissions follow the administrator who creates it, so use an administrator with the \"View Only\" or a "
                      + "read-only role), \"API key\" profile with platform UniFi (command line `--wlan-key unifi`). For older "
                      + "controllers or for the list of administrators a local account with the \"View Only\" or a read-only role, "
                      + "without two-factor logon and not a UI/cloud account, as \"User and password\" with the purpose \"WLAN "
                      + "controllers only (API)\" (command line `--user` with `--purpose wlan`); only a super administrator can see "
                      + "the administrator list. Default port 443 (UniFi OS), a self-hosted Network Application usually 8443 "
                      + "(`10.0.0.5=unifi:8443`). Delete the key or account after use. Not tested on a real controller.")),
        new(
            Key: "omada",
            Title: "TP-Link Omada",
            Account: Tr("API key with the \"View\" permission or client application with a read-only role"),
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.ApiKey],
            Platforms: ["omada"],
            Collectors: ["wlan"],
            Ports: Tr("8043 or 443 (HTTPS)"),
            Rejected: Tr("Check the key or \"client ID:client secret\"; the application needs access to all sites."),
            Denied: null,
            Setup: Tr("under Settings > Platform Integration > Open API: from controller 6.4 an API key with the \"View\" permission "
                      + "(read only), otherwise (from 5.12) an application in client mode with a role that may only read, and access "
                      + "to all sites; as an \"API key\" profile with platform Omada, key = API key or \"client ID:client secret\" "
                      + "(command line `--wlan-key omada`). Read permissions for devices and site settings (networks, WLAN, profiles) "
                      + "are required; for the name and version of the controller \"Global Other Setting View Only\". Default port "
                      + "8043, hardware controllers (OC200/OC300) usually 443. Delete the key or application after use. Not tested on "
                      + "a real controller.")),
        new(
            Key: "aruba",
            Title: "HPE Aruba (AOS 8, Instant)",
            Account: Tr("local account with the \"read-only\" role (Instant: turn on the REST API)"),
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["aruba-os8", "aruba-instant"],
            Collectors: ["wlan"],
            Ports: "4343 (HTTPS)",
            Rejected: Tr("On Instant turn on the REST API (allow-rest-api, commit apply)."),
            Denied: null,
            Setup: Tr("a local management account with the \"read-only\" role as \"User and password\" with the purpose \"WLAN "
                      + "controllers only (API)\" (command line `--user` with `--purpose wlan`); AOS 8 on the Mobility Conductor or "
                      + "controller (`mgmt-user <Name> read-only`), Instant on the virtual controller. On Instant additionally turn on "
                      + "the REST API (`allow-rest-api`, then `commit apply`) and enter the IPv4 address of the conductor AP. Default "
                      + "port 4343. After use delete the account and on Instant turn the REST API off again. Not tested on a real "
                      + "device.")),
        new(
            Key: "cisco-9800",
            Title: "Cisco Catalyst 9800",
            Account: Tr("local privilege 1 account with NACM read rules (from IOS-XE 17.5)"),
            Purpose: CredentialPurpose.Wlan,
            Kinds: [CredentialKind.UserPassword],
            Platforms: ["cisco-9800"],
            Collectors: ["wlan"],
            Ports: Tr("443 (HTTPS) or 22 (SSH)"),
            Rejected: Tr("Turn on RESTCONF (restconf, ip http secure-server); user and password with ASCII characters only."),
            Denied: Tr("Load the NACM read rules: request platform software yang-management nacm populate-read-rules privilege 1."),
            Setup: Tr("from IOS-XE 17.5 a local account with privilege 1 and the vendor's NACM read rules (`request platform "
                      + "software yang-management nacm populate-read-rules privilege 1`), as \"User and password\" with the purpose "
                      + "\"WLAN controllers only (API)\" (command line `--user` with `--purpose wlan`), user and password with ASCII "
                      + "characters only (no umlauts), user without a colon and without leading or trailing spaces (otherwise the 9800 "
                      + "does not get the profile; the command line points this out for the user). Before 17.5 RESTCONF requires "
                      + "privilege 15, i.e. an account with write permissions (ITDoku still sends only GET; residual risk). RESTCONF "
                      + "must be turned on (`restconf`, `ip http secure-server`). Default port 443. Via SSH CLI: profile \"Network "
                      + "devices only (SSH)\"; which show commands work with a lower privilege has not been verified (rejected "
                      + "commands appear as a note in the result); the configuration (and with it security, VLANs and RADIUS) needs "
                      + "privilege 15 or an enable password, i.e. write permissions (ITDoku still sends only the fixed show commands; "
                      + "residual risk). Delete the account after use. Not tested on a real device.")),
    ]);
}
