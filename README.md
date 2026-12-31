# ITDoku

[![CI](https://github.com/Jack0r/itdoku/actions/workflows/ci.yml/badge.svg)](https://github.com/Jack0r/itdoku/actions/workflows/ci.yml)
[![License: GPL v3 or later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

ITDoku reads the configuration of an IT environment and turns it into documentation: Word, HTML with a network map, Excel and
draw.io. It is a portable Windows program for IT service providers and administrators. It needs no installation and no agents,
**it only reads**, and it never connects to the internet.

![Network map of an example company, opened in draw.io: core switch, access switches, firewall, servers, storage and UPS with their connections](docs/images/network-map-drawio.png)

*A network map as ITDoku creates it, opened in draw.io. All pictures on this page show an invented company.*

> **Status: early.** ITDoku is developed with simulators, vendor documentation and recorded responses. Most device readers have
> **not been tested on real hardware yet**. What exactly is untested is listed in the
> [data sheet](docs/data-sheet.md#what-is-not-tested). Reports from real devices are very welcome, see
> [CONTRIBUTING](CONTRIBUTING.md).

## What you get

**One HTML file** with all chapters; your introduction, the contacts and the findings you accepted come first. It opens in any browser,
without a server:

![HTML document with table of contents, contacts, and a table of findings with priority and recommendation](docs/images/html-report.png)

**Network maps**, one physical (above) and one logical with the subnets and the devices that route between them. Both are in the
documents and in the draw.io file, where you can edit them:

![Logical network map: a core switch and a firewall connect eight subnets](docs/images/network-map-logical.png)

**A Word document** to hand over, with your company details, table of contents and page numbers:

![Three pages of the Word document: cover, findings, network map with the list of connections](docs/images/word-document.png)

**An Excel workbook** (on request) with all tables, for filtering and sorting. Matching tables of all devices are on one sheet:

![Sheet with the switch ports: description, status, speed, VLANs, PoE and neighbor](docs/images/excel-workbook.png)

**A wizard** leads from the address range to the finished document. In the last step you add what no device can tell: introduction,
contacts, assessments and your decision on each finding. The next run of the same customer takes it over.

![Editing step of the wizard with introduction and contacts](docs/images/app-editing.png)

## What it reads

| Area | Systems |
|---|---|
| Windows | Windows Server (roles, updates, services, shares, certificates, scheduled tasks …), Active Directory, failover cluster, Hyper-V |
| Linux | over SSH with one fixed, read-only script |
| Hardware | Dell iDRAC, HPE iLO, Fujitsu iRMC, Lenovo XCC and other Redfish management boards; UPSs over SNMP |
| Virtualization | VMware vCenter and ESXi, RVTools exports, Proxmox VE |
| Backup | Veeam Backup & Replication |
| Network | SNMP (standard MIBs plus profiles for about 20 vendors); SSH CLI for Cisco IOS/IOS-XE, Aruba CX and ProCurve, HPE Comware, Dell OS10 |
| Firewalls | FortiGate, Palo Alto PAN-OS, Sophos Firewall |
| WLAN | UniFi, TP-Link Omada, HPE Aruba (AOS 8, Instant), Cisco Catalyst 9800 and AireOS |
| Storage | NetApp ONTAP and E-Series, Dell PowerStore, Unity and PowerVault ME, HPE 3PAR/Primera/Alletra, MSA and Nimble, Fujitsu ETERNUS, Lenovo DE, Synology; QNAP over SNMP |

From this data ITDoku creates one document with chapters per area, a physical and a logical network map, and suggestions for
findings (expired certificates, old snapshots, weak batteries …) that you accept or dismiss. Two runs of the same customer can be
compared. The [data sheet](docs/data-sheet.md) lists in detail what is read.

## Read-only, and how that is enforced

Read-only is not a promise in a manual, it is built into the layer through which every connection goes:

- **HTTP:** only `GET`, plus a short list of logon and logoff calls per vendor with fixed content. For device APIs every path and
  parameter is on a list; anything else is refused before a request leaves the computer.
- **SNMP:** the program contains no `SET`. It reads only below an allow list of OIDs; subtrees with secrets are blocked.
- **SSH:** only the exact commands of a list; ITDoku disconnects if a device shows a configuration prompt.
- **Windows:** queries only. A test parses every remote script and rejects commands that change something.
- **Target ranges:** connections go only to the address ranges you enter. Public addresses are blocked by default. There is no
  telemetry, no update check and no proxy.
- **Audit log:** every run records each query with target, operation and result.

Passwords stay in memory unless you use the optional encrypted vault. Secrets in device configurations are redacted before
anything is written.

Even so, the results describe a complete infrastructure. Store them encrypted, and never attach them to an issue here.

## Getting started

1. Download the ZIP file from the [releases](https://github.com/Jack0r/itdoku/releases) and unpack it, for example to an encrypted
   USB stick. It runs on any 64-bit Windows computer without .NET installed.
2. Run `get-microsoft-files.cmd` in the folder once **on your own computer**. It fetches three files directly from Microsoft's package
   on nuget.org that this project may not pass on (see [license](#license)), and checks them. Without them ITDoku cannot read Windows
   systems; everything else works. This script is the only part that uses the internet, ITDoku itself never does.
3. Start one of the two programs:

   - `ITDoku.exe` – the wizard: enter the customer and the address ranges, check the devices found, add credentials, read.
   - `itdoku-cli.exe` – the command line; without arguments it shows its help.

The program and the documents are available in **English** and **German**. Choose the language in the first step of the wizard or
with `--lang de`.

Which account each system needs, with the least permissions possible, is described in the
[data sheet](docs/data-sheet.md#accounts-and-permissions). Only read environments you are authorized to read, and announce the run
if the network is monitored: the discovery is a rate-limited port check and may raise an alarm.

### Checking a download

The programs are not signed with a certificate, so Windows SmartScreen may warn at the first start. Instead, every release has a signed
[attestation](https://github.com/Jack0r/itdoku/attestations): it proves that GitHub Actions built the ZIP file from the source code in
this repository (and the NuGet and .NET packages it uses) and that nobody changed it afterwards. Check the ZIP file before you unpack it,
with the [GitHub CLI](https://cli.github.com/) (sign in once with `gh auth login`):

```powershell
gh attestation verify ITDoku-0.1.1-win-x64.zip --repo Jack0r/itdoku --signer-workflow Jack0r/itdoku/.github/workflows/release.yml --source-ref refs/heads/main
```

The attestation does not remove the warning of Windows. `SHA256SUMS.txt` in the folder lists the checksums of all files as delivered.

### Building it yourself

With the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0):

```powershell
git clone https://github.com/Jack0r/itdoku.git
cd itdoku
powershell -File build/publish.ps1
```

The folder `publish\ITDoku` then contains the program including the files of Microsoft. Such a package is for your own use: do not
pass it on.

## Documentation

- [Data sheet](docs/data-sheet.md) – what is read and what is not, ports, accounts, storage of the results; made to be handed to customers
- [Architecture](docs/architecture.md) – structure of the code, design decisions, known gaps
- [Dependencies and licenses](docs/dependencies.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## License

Copyright (C) 2026 Robin Hielscher

ITDoku is free software under the [GNU General Public License](LICENSE), version 3 or (at your option) any later version, with an
additional permission for the Microsoft components it runs on (see [NOTICE](NOTICE.md)). It comes without any warranty.

One of those components (the CIM runtime `Microsoft.Management.Infrastructure.Runtime.Win`) may not be redistributed, which is why the
download comes without it.

All product names are trademarks of their owners and are used only to name the systems ITDoku can read.
