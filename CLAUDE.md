# ItDoku – project rules

Portable, strictly read-only IT documentation. Architecture and known gaps: [docs/architecture.md](docs/architecture.md).

**Language: English** for everything in the repository – code, comments, tests, documents, commit messages, issues and pull requests.
German exists only as the second language of the program, in `src/ItDoku.Core/Languages/de.json` and `src/ItDoku.Cli/Help/de.txt`.

## Commands
- Build: `dotnet build ItDoku.slnx`
- Test: `dotnet test --solution ItDoku.slnx` (Microsoft Testing Platform, xUnit v3)
- Package: `powershell -File build/publish.ps1` → `publish/ITDoku` (self-contained folder with `SHA256SUMS.txt`)
- Release: raise `<Version>` in `Directory.Build.props`, add the section to `CHANGELOG.md`, then start the workflow "Release" on `main`; it
  creates a draft. Locally: `powershell -File build/publish.ps1 -Release`, then `powershell -File build/test-release.ps1`
- Trace test (after changes to startup or PowerShell hosting): `powershell -File build/test-traces.ps1`; do not start it from pwsh (use cmd,
  Git Bash or Windows PowerShell). The counter-checks `-SelfTest` (file) and `-SelfTestRegistry` (registry) must exit with 1
- Traces of the file dialogs (needs a person at the screen, after building the package): `powershell -File build/test-dialog-traces.ps1`;
  counter-check `-SelfTest` must exit with 1
- User interface (after changes to views or the wizard): `powershell -File build/ui-shots.ps1 -Run -Compare` (after a Release build, reads localhost)
- Pictures of the README (after visible changes to the documents, the maps or the Editing step): `powershell -File build/readme-shots.ps1` (after a
  Release build; invented data from `DemoData.cs`; needs Edge, Word, Excel and, for draw.io only, the internet). Look at every picture
- Repeat run of the command line (after changes to `run --profile`): `powershell -File build/test-cli-customer.ps1` (after a Release build, reads
  localhost)

## Non-negotiable
- **Read only.** Network access goes only through `ItDoku.Transports` (SafeHttp, SafeSnmp, SafeSsh, SafeCim, SafePsRemoting, SafeLdap). Collectors
  never use `HttpClient`, sockets, SSH.NET, SharpSnmpLib, CIM or PowerShell directly; an architecture test checks this.
- **No internet.** Every connection passes the target range check (scope) when it is opened; no proxy, no redirects, no telemetry.
- **Leaves nothing behind** on the customer's computer (no files or settings outside its own folder): `ProcessHardening.Apply` comes first in every `Main`.
- Remote scripts (`src/ItDoku.Collectors/Scripts`) only read and run in Windows PowerShell 5.1; the AST test checks the allowed commands.
- Customer data (results of runs, captures) never goes into the repository; test data is invented or anonymized.
- New NuGet packages only in `Directory.Packages.props`, with their license in `docs/dependencies.md`; commit the lock files. PDFsharp from 6.5 is
  AGPL: do not use it.

## Texts
- Every text a user can see goes through `Tr("…")` or `Tr($"… {value} …")`; the English text is the key in `de.json`. Tests fail if a German entry
  is missing, unused or has other placeholders.
- No texts in constants or static fields (they would freeze the first language); tables with texts use `PerLanguage<T>`.
- A run has one language, stored in `run.json`. Logic never depends on a translated text.

## Test environment
The tests need no network and no devices. Testable locally: CIM over DCOM against localhost, the read-only and scope guards against fake
servers. Not testable locally: Kerberos, remote runspaces, AppLocker/CLM, real hardware. Always say so in reports.

## "Very large change" (run the full test suite)
Changes to the transport layer, the scope guard, `ProcessHardening` or package versions.
