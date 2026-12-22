# Security policy

ITDoku runs in customer networks with real credentials, so security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Use *Security → Report a vulnerability* in this repository (private vulnerability reporting).
Describe the affected version or commit, the steps and the possible effect. Remove real addresses, names and credentials.

This is a project maintained in spare time: expect a first answer within about two weeks. Fixes go into the `main` branch; older states
are not maintained.

## What counts as a vulnerability

- ITDoku changes something on a target system, or can be made to do so
- a connection to an address outside the entered target ranges, or to the internet
- credentials sent to the wrong device, written to disk in plain text, to a log or into a document
- secrets that remain readable in documents, raw data, captures or configuration files
- a manipulated device, file or import (RVTools export, customer profile, logo) that makes ITDoku run code, write outside its folder
  or show hidden content
- weaknesses in the encryption of the vault

## Known limits

The [data sheet](docs/data-sheet.md) describes them openly, for example that a certificate is trusted on first contact, that SNMPv2c is
unencrypted, and which traces Windows itself records.
