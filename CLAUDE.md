# ItDoku – Projektregeln

Portable, rein lesende IT-Dokumentation für Kundenumgebungen. Architektur und Etappen: [PLAN.md](PLAN.md). Sprache: Deutsch.

## Befehle
- Bauen: `dotnet build ItDoku.slnx`
- Tests: `dotnet test --solution ItDoku.slnx` (Microsoft Testing Platform, xUnit v3)
- Paket bauen: `powershell -File build/publish.ps1` → `publish/ITDoku` (self-contained, Ordner, mit `SHA256SUMS.txt`)
- Spurentest (nach Änderungen an Start/PowerShell-Hosting): `powershell -File build/test-traces.ps1` nicht aus pwsh starten (cmd, Git Bash oder Windows PowerShell); Gegenproben `-SelfTest` (Datei) und `-SelfTestRegistry` (Registry) müssen Exit 1 liefern
- Spuren der Dateiauswahl (nur mit Bedienung, nach dem Paketbau): `powershell -File build/test-dialog-traces.ps1`; Gegenprobe `-SelfTest` muss Exit 1 liefern
- Vorabprüfung: `itdoku-cli preflight [Ausgabeordner]`
- Kundenlauf der Befehlszeile (nach Änderungen an `run --kunde`): `powershell -File build/test-cli-kunde.ps1` (nach `dotnet build -c Release`, liest localhost)

## Unverhandelbare Regeln
- **Nur lesen.** Netzwerkzugriffe ausschließlich über `ItDoku.Transports` (SafeHttp, SafeSnmp, SafeSsh, SafeCim, SafePsRemoting). Collectors greifen nie direkt auf `HttpClient`, Sockets, SSH.NET, SharpSnmpLib, CIM oder PowerShell zu; ein Architekturtest prüft das.
- **Kein Internet.** Jede Verbindung geht durch die Zielbereich-Prüfung (Scope) beim Verbindungsaufbau; kein Proxy, keine Redirects, keine Telemetrie.
- **Keine Spuren** auf dem Kundenrechner: `ProcessHardening.Apply` als Erstes in jedem `Main`.
- Remote-Skripte (`src/ItDoku.Collectors/Scripts/*.ps1`) nur lesend, kompatibel zu Windows PowerShell 5.1; der AST-Test prüft erlaubte Befehle.
- Kundendaten (Laufergebnisse, Mitschnitte) nie ins Repository; Testdaten nur anonymisiert.
- Neue NuGet-Pakete nur zentral in `Directory.Packages.props`, mit Lizenz in `docs/Abhaengigkeiten.md`; Lock-Dateien committen. PDFsharp ab 6.5 ist AGPL: nicht verwenden.

## Testumgebung
Der Entwicklungsrechner ist nicht in einer Domäne und hat keine Server. Lokal testbar: CIM über DCOM gegen localhost, Read-only-/Scope-Wächter mit Fake-Handlern. Nicht lokal testbar: Kerberos, Remote-Runspaces, AppLocker/CLM, echte Hardware. Das im Bericht immer ausdrücklich nennen.

## „Sehr große Änderung“ (voller Testlauf)
Änderungen an der Transport-Schicht, am Scope-Wächter, an `ProcessHardening` oder an Paketversionen.
