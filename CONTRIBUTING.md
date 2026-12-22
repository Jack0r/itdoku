# Contributing

Thank you for helping. Reports from real devices are the most valuable contribution, because most readers have only been tested against
simulators and documentation.

## Never post customer data

Issues, pull requests and their attachments are public and stay public. Do not post documents, run folders, `raw` files, logs, captures,
screenshots or configurations from a real environment. SNMP captures are only *pseudonymized*: whoever knows the network can still
recognize much of it. Shorten a message to the part that matters and replace names, addresses, serial numbers and domains with examples
(`192.0.2.10`, `sw1.example.com`).

## Reporting a problem or a missing device

Use the forms under *Issues*. For security problems see [SECURITY](SECURITY.md).

## Changing the code

You need Windows and the .NET 10 SDK (version in `global.json`).

```powershell
dotnet build ItDoku.slnx
dotnet test --solution ItDoku.slnx
```

The tests need no network and no devices. A few start Windows PowerShell or query the local computer over CIM.

Before you start on something larger, open an issue so that we can agree on the approach. Some rules are fixed:

1. **Read only.** ITDoku never changes a target system. Collectors use only the classes in `ItDoku.Transports`; a new call, command or
   OID has to be added to the allow list there, with the source (vendor documentation) and a test that a similar changing call is refused.
2. **No internet**, no telemetry; the program leaves no files or settings of its own on the computer.
3. **Secrets never leave the collector:** take over named fields only, never whole responses, and test that a secret does not appear in the
   output.
4. **What was not read is shown as "not read"**, never as "none" or "OK".
5. **English** in code, comments, tests and commit messages. Texts for users go through `Tr(…)` and need a German entry in
   `src/ItDoku.Core/Languages/de.json`; if you do not speak German, say so in the pull request.
6. **Tests with a counter-check:** a test that something is refused also shows that the allowed case works.
7. New packages only if they are really needed; add the license to [docs/dependencies.md](docs/dependencies.md).

An SNMP device profile is often just one JSON file in `src/ItDoku.Collectors/Snmp/Profiles`; that is a good place to start.

The [architecture](docs/architecture.md) explains the structure. By contributing you agree that your contribution is published under the
license of the project, GPL-3.0-or-later including the additional permission in [NOTICE](NOTICE.md).
