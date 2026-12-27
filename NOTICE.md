# Notices

ITDoku – read-only IT documentation
Copyright (C) 2026 Robin Hielscher

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as
published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [GNU General Public License](LICENSE) for more details.

## Additional permission under GNU GPL version 3 section 7

If you modify this program, or any covered work, by linking or combining it with the Microsoft .NET runtime, the Windows Desktop
runtime, Microsoft PowerShell or the libraries these bring with them (or modified versions of those libraries), containing parts
covered by the terms of their licenses, the licensors of this program grant you additional permission to convey the resulting work.

This permission covers only the license of ITDoku. It gives no rights to the Microsoft components themselves:
`Microsoft.Management.Infrastructure.Runtime.Win` (part of the PowerShell SDK, needed for CIM) comes under Microsoft software
license terms that do not allow passing it on. The downloads of this project therefore do not contain it; everyone fetches it from
nuget.org with `get-microsoft-files.cmd` and accepts the terms of Microsoft. A package built with `build/publish.ps1` without
`-Release` does contain it: do not give such a package to others.

## Third-party material in this repository

- **Redfish mockups** in `tests/ItDoku.Tests/Fixtures/Redfish`: DMTF, BSD 3-Clause, see the
  [license text](tests/ItDoku.Tests/Fixtures/Redfish/LICENSE.md) there. Used by the tests only.
- **vSphere responses** in `tests/ItDoku.Tests/Fixtures/Vsphere`: recorded from the simulator vcsim of
  [govmomi](https://github.com/vmware/govmomi) (Apache License 2.0); they describe an invented environment. Used by the tests only.
- **MAC address prefixes** in `src/ItDoku.Core/Net/mac-vendors.tsv`: prefix and company name from the public lists of the IEEE
  Registration Authority.
- **SNMP profiles** in `src/ItDoku.Collectors/Snmp/Profiles`: written for ITDoku. Object names and OIDs come from the MIBs of the
  vendors, most of them looked up in the collection of [LibreNMS](https://github.com/librenms/librenms); no MIB file is included.

The NuGet packages and their licenses are listed in [docs/dependencies.md](docs/dependencies.md).
