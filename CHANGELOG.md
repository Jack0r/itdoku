# Changelog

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
