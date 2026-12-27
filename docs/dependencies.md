# Dependencies and licenses

All versions are set centrally in `Directory.Packages.props` and pinned by the `packages.lock.json` files. Dependabot does not update
the lock files of dependent projects: if its pull request fails at the restore, run `dotnet restore ItDoku.slnx --force-evaluate` and commit
all lock files.

| Package | Version | License | Purpose |
|---|---|---|---|
| Microsoft.PowerShell.SDK | 7.6.11 | MIT, see below | Embedded PowerShell (remote runspaces, CIM); line 7.6 = .NET 10, 7.7 needs .NET 11 |
| Lextm.SharpSnmpLib | 12.5.11 | MIT | SNMP v2c/v3 (SHA-2 and AES-256 confirmed by a test) |
| SSH.NET | 2026.0.1 | MIT | SSH to Linux, network devices and storage |
| System.DirectoryServices.Protocols | 10.0.16 | MIT | LDAP to domain controllers (SafeLdap); also comes with Microsoft.PowerShell.SDK |
| DocumentFormat.OpenXml | 3.5.1 | MIT | Word documents and Excel tables without Office; reading RVTools exports (xlsx) |
| CommunityToolkit.Mvvm | 8.4.2 | MIT | WPF user interface (MVVM) |
| PresentationFramework.Fluent (part of the WPF runtime, not a NuGet package) | 10.0 | MIT | Fluent dark theme as the basis of the design |
| xunit.v3 | 4.0.4 | Apache-2.0 | Tests only |
| Microsoft.CodeAnalysis.CSharp | 5.0.0 | MIT | Tests only: checks the texts in the source code; the same version comes with Microsoft.PowerShell.SDK |

Packages that come along with these are under MIT, except:

| Package | License | Note |
|---|---|---|
| Microsoft.Management.Infrastructure.Runtime.Win | Microsoft software license terms | CIM runtime of the PowerShell SDK; **may not be redistributed**: not in the downloads, `get-microsoft-files.cmd` fetches it, see [NOTICE](../NOTICE.md) |
| runtime.native.System.Data.SqlClient.sni | Microsoft .NET Library license | Comes with the PowerShell SDK; ITDoku does not use it, not in the downloads |
| Markdig.Signed | BSD-2-Clause | Comes with the PowerShell SDK; ITDoku does not use it |

Embedded data:

| Data | Source | License | Purpose |
|---|---|---|---|
| Vendor list for MAC addresses `src/ItDoku.Core/Net/mac-vendors.tsv` | IEEE Registration Authority, public lists MA-L, MA-M, MA-S and IAB (standards-oui.ieee.org); only prefix and company name, date in the first line; renew with `build/update-oui.ps1` (development computer only) | no license stated by IEEE; public, free to download and included in many tools (e.g. Wireshark, nmap) | Vendor of the network card in the device list and the document; read only from the program file, no download at the customer |

Test data (test project only):

| Data | Source | License | Purpose |
|---|---|---|---|
| Redfish example servers `public-localstorage`, `public-rackmount1` (parts) | DMTF, github.com/DMTF/Redfish-Publications (`mockups/`) | BSD-3-Clause, notice in `tests/ItDoku.Tests/Fixtures/Redfish/LICENSE.md` and in every file (`@Redfish.Copyright`) | Responses of a management board |
| vSphere responses `Fixtures/Vsphere/vcenter` and `/esxi` | recorded once from the simulator vcsim of govmomi (github.com/vmware/govmomi), default inventory as vCenter and as ESXi, plus a note and two snapshots with the prefix "ZZZ QA"; the simulator itself is not in the repository | Apache-2.0 (vcsim); the responses describe an invented environment (DC0, DC0_C0_H0 …), session cookie anonymized | Responses of vCenter and ESXi (`VsphereTests`; record again with `Record_fixtures_from_vcsim`) |

Deliberately not used:

- **PDFsharp/MigraDoc from 6.5.0** (AGPL-3.0). PDFs are saved from Word.
- **QuestPDF** (commercial license above a revenue limit).
