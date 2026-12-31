# Changelog

## 0.1.1

Corrects how the documents look. What ITDoku reads has not changed. For an existing run, create the documents again:

- "Save and regenerate" in the last step rewrites Word, HTML and an existing Excel file. An existing draw.io file stays as it is.
- `itdoku-cli report --run <run folder>` also rewrites the draw.io file.

Both replace what you changed by hand in the rewritten files, so keep a copy of those first.

Corrected:

- Word: the table of contents starts on its own page with a heading. Before, it moved to the cover page when Word updated it and
  left an empty page behind.
- draw.io: lines connect the boxes at the same points as in the document and no longer cross the boxes next to them.
- Excel: the introduction of the sheet "Content" is no longer cut off; links and dates are at the top of the row like the texts.
- Switch ports: the column "Speed (Mbit/s)" is now called "Speed", because its values carry their unit.

**Please note:** after unpacking, run `get-microsoft-files.cmd` once on your own computer, as with 0.1.0. Without the three files of
Microsoft that it fetches, Windows systems cannot be read.

## 0.1.0

First public version.

- Reads Windows, Active Directory, Hyper-V, failover clusters, Linux, server hardware, VMware, Proxmox VE, Veeam, network devices,
  firewalls, WLAN controllers and storage systems, strictly read-only.
- Writes Word, HTML with a network map, Excel and draw.io, in English or German.
- Compares two runs of the same customer and suggests findings.

**Please note:**

- After unpacking, run `get-microsoft-files.cmd` once on your own computer. It fetches three files of Microsoft that the download
  may not contain; without them Windows systems cannot be read.
- Most device readers have not been tested on real hardware yet, see the
  [data sheet](https://github.com/Jack0r/itdoku/blob/main/docs/data-sheet.md#what-is-not-tested).
- The program is not signed with a certificate, so Windows may warn at the first start.
  [Checking a download](https://github.com/Jack0r/itdoku#checking-a-download) explains how to verify that GitHub built it from this
  source code.
