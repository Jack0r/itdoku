# ITDoku

[![CI](https://github.com/Jack0r/itdoku/actions/workflows/ci.yml/badge.svg)](https://github.com/Jack0r/itdoku/actions/workflows/ci.yml)
[![License: GPL v3 or later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

ITDoku reads the configuration of an IT environment and turns it into documentation: Word, HTML with a network map, Excel and
draw.io. It is a portable Windows program for IT service providers and administrators. It needs no installation and no agents,
**it only reads**, and it never connects to the internet.

![Devices step of the wizard](docs/images/devices.png)

> **Status: early.** ITDoku is developed with simulators, vendor documentation and recorded responses. Most device readers have
> **not been tested on real hardware yet**. What exactly is untested is listed in the
> [data sheet](docs/data-sheet.md#what-is-not-tested). Reports from real devices are very welcome, see
> [CONTRIBUTING](CONTRIBUTING.md).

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

There are no ready-made downloads at the moment (see [license](#license)), so you build the package yourself on a computer with
Windows and the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0):

```powershell
git clone https://github.com/Jack0r/itdoku.git
cd itdoku
powershell -File build/publish.ps1
```

The folder `publish\ITDoku` then runs on any 64-bit Windows computer without .NET installed, for example from an encrypted USB
stick:

- `ITDoku.exe` – the wizard: enter the customer and the address ranges, check the devices found, add credentials, read.
- `itdoku-cli.exe` – the command line; without arguments it shows its help.

The program and the documents are available in **English** and **German**. Choose the language in the first step of the wizard or
with `--lang de`.

Which account each system needs, with the least permissions possible, is described in the
[data sheet](docs/data-sheet.md#accounts-and-permissions). Only read environments you are authorized to read, and announce the run
if the network is monitored: the discovery is a rate-limited port check and may raise an alarm.

## Documentation

- [Data sheet](docs/data-sheet.md) – what is read and what is not, ports, accounts, storage of the results; made to be handed to customers
- [Architecture](docs/architecture.md) – structure of the code, design decisions, known gaps
- [Dependencies and licenses](docs/dependencies.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## License

Copyright (C) 2026 Robin Hielscher

ITDoku is free software under the [GNU General Public License](LICENSE), version 3 or (at your option) any later version, with an
additional permission for the Microsoft components it runs on (see [NOTICE](NOTICE.md)). It comes without any warranty.

One of those components may not be redistributed, which is why this repository offers source code only.

All product names are trademarks of their owners and are used only to name the systems ITDoku can read.
