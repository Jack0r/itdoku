# Architecture

How ITDoku is built, why it is built that way, and what is still missing. What exactly is read, with which accounts and over which
ports, is described in the [data sheet](data-sheet.md).

## Requirements and their consequences

| Requirement | Consequence |
|---|---|
| Read, never change | Enforced technically in the transport layer, not just by convention |
| No data to the internet | No telemetry, no update check, no online resources; connections only to the entered address ranges |
| Portable, no installation | A folder with an EXE, no admin rights needed to start, leaves no files or settings of its own outside its folder (Windows itself notes started programs, see the data sheet) |
| Used on a jump host at the customer | Kerberos with the signed-in domain account, suited to AppLocker, results stay on the USB stick |
| Many vendors | Standards first (Redfish, SNMP, CIM/WinRM, SSH); vendor knowledge in declarative device profiles and small readers |
| Visible progress | Stream of events "[12/48] srv-dc01 · Windows · reading services …" in the window and in the log |
| Editable result | Editing inside the program plus a Word document; the PDF is saved from Word |

## Projects

```
src/
  ItDoku.Core/         data model, texts and languages, customer profile, vault, scope, access catalog
  ItDoku.Transports/   SafeHttp, SafeSnmp, SafeSsh, SafeCim, SafePsRemoting, SafeLdap, DNS client, audit log
  ItDoku.Collectors/   discovery and one folder per family (Windows, ActiveDirectory, Redfish, Snmp, Firewall, …), run engine
    Scripts/           remote scripts (embedded, SHA256 checked before use)
    Snmp/Profiles/     device profiles as JSON
  ItDoku.Report/       document model, chapters, findings, comparison, network map; Word, HTML, Excel, draw.io
  ItDoku.ViewModels/   the wizard without a window (testable)
  ItDoku.App/          WPF user interface
  ItDoku.Cli/          command line on the same core
tests/ItDoku.Tests/    xUnit v3, fake servers and fixtures
build/                 package, trace tests, screenshots, data updates
```

Dependencies point in one direction: App/Cli → ViewModels → Report/Collectors → Transports → Core.

## A run

1. **Project:** customer, address ranges, exclusions, output folder; optionally loaded from the customer profile.
2. **Preflight:** Windows version, domain, AppLocker state, write access.
3. **Discovery:** ping and port check, rate-limited; fingerprints without logging on; names over the customer's DNS servers. The list can be
   corrected by hand.
4. **Credentials:** the signed-in account (Kerberos) or profiles. Every profile has a purpose, every collector states its own, and the planning
   (`CollectorCatalog.Fits`) only brings matching ones together. A password for switches never reaches a firewall.
5. **Reading:** in parallel, with time limits. An error affects only its own query. The result of each query is stored as JSON in `raw/`.
6. **Report:** `DocumentBuilder` turns the raw data into a document model; Word, HTML, Excel and draw.io are only renderers of it. So a
   document can be improved later without another visit to the customer (`itdoku-cli report`).

## The transport layer

Collectors never open a connection themselves; an architecture test checks this in the compiled code. Everything goes through a few classes:

- **SafeHttp** allows `GET`. Each vendor API has its own guard with a literal list of methods, paths, parameters and, for the few logon and
  logoff calls, bodies. It refuses before anything is sent.
- **SafeSnmp** has no `SET` and reads only below allowed OIDs; subtrees with secrets are blocked even inside an allowed tree.
- **SafeSsh** runs literal commands from a list. On network devices it works in the interactive shell and stops at a configuration prompt.
  Linux gets one fixed script whose SHA256 is pinned; `sudo` is off by default and only used as `sudo -n`.
- **SafeCim / SafePsRemoting** only query. A test parses every remote script and rejects commands that are not on the list.
- **Scope:** the target range is checked when the connection is opened, after name resolution. Public addresses are blocked by default.
- **Identity:** SSH host keys and TLS certificates are remembered per customer on first contact. If one changes, ITDoku stops in the handshake,
  before credentials are sent.
- **Account lockout:** a rejected profile is disabled for the rest of the run. Only for accounts local to a device (e.g. management boards) the
  next device may still be tried, with one attempt per profile and device and a limit in a row.
- **Audit log:** target, operation and result of every query, also of the refused ones.

## Design decisions

- **.NET and WPF instead of a PowerShell tool.** On locked-down jump hosts PowerShell runs in Constrained Language Mode; SNMP, SSH, HTTP and LDAP
  as normal .NET code are not affected. For the parts only PowerShell can do, the SDK is embedded and opens remote runspaces.
- **No web interface.** It would open a port that other users on a terminal server could reach.
- **A self-contained folder, not a single file.** A single file unpacks libraries to `%TEMP%`, which leaves traces.
- **PowerShell before REST for Veeam.** The REST API would send the password to a self-signed certificate that is unchecked at first contact.
- **SOAP for vSphere.** Snapshots, hardware and licenses are not available over the REST API. Six methods, with blocked properties.
- **Raw data are written in the language of the run.** Therefore each run has one language, and only runs in the same language are compared.
- **Findings are suggestions.** They get into the document only when accepted. A decision is stored under a stable key of rule, device and object,
  so what was dismissed stays dismissed – but a worsening (e.g. "expires soon" → "expired") has a key of its own.
- **"Not read" is never "none".** This applies to the document as well as to the comparison, where anything unread is "not comparable".
- **No PDF renderer.** Suitable libraries are under AGPL or a commercial license; Word saves the PDF after the last corrections.

## Device profiles

An SNMP device is recognized by its `sysObjectID`. A JSON profile names the vendor objects for model, serial number, firmware, sensors and so on,
with units and states. Its roots are added to the allow list of SafeSnmp by `build/snmp-profile-roots.py`, and a test keeps both in step.
Unknown devices still deliver the standard MIBs. An SNMP capture (off by default, chosen per run) stores the values read, pseudonymized, as raw
material for new profiles; it stays with the user.

## Tests without devices

- Fake servers for HTTP, SNMP, SSH and DNS inside the test process, the DMTF example servers for Redfish, recorded responses of vcsim for vSphere.
- Every "must be refused" test has a positive control, every check a counter-check.
- `build/test-traces.ps1` compares files and registry before and after a start; `build/ui-shots.ps1` drives the real window.
- `build/readme-shots.ps1` creates the pictures of the README from `DemoData.cs`.
- Not testable this way: Kerberos, remote runspaces, AppLocker, and above all real devices.

## Out of scope

- Agents on target systems and any action that changes something
- Internet queries: warranty portals, Entra ID/Microsoft 365, cloud controllers (Meraki, Aruba Central, UniFi Site Manager, Sophos Central).
  Devices managed there usually still answer SNMP and LLDP.

## Known gaps

Help is welcome, especially from people with access to the devices.

| Area | Gap |
|---|---|
| Code signing | There is no certificate; AppLocker/WDAC environments need a rule for the hash |
| Network CLI | NX-OS, Juniper, LANCOM, MikroTik and others are read over SNMP only |
| Firewalls | FortiGate only the management VDOM, PAN-OS only vsys1, no Panorama or FortiManager; pfSense and WatchGuard over SNMP only |
| OPNsense | The API does not return the classic rules; the configuration download contains secrets and would have to be filtered first |
| PAN-OS | No routes from `logical-router`, no VPN state, no check for management access from the WAN, no IPv6 addresses |
| Sophos | No model, serial number, license, HA state, hit counters or IKE version; response formats are rebuilt from documentation |
| API keys | Bound to a platform, not to one address: with several firewalls of a platform a key is tried on each of the entered ones |
| QNAP | SNMP only; there is no documented read API |
| Synology | No permissions of shared folders or group members; needs an account in `administrators`; no 2FA, no DSM 6 |
| Veeam | Over PowerShell the time of the last configuration backup is not available, only over the REST API |
| Comparison | Storage, virtual machines and firewall NAT are not compared yet |
