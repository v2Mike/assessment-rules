# Rules changelog

Changes to assessment rule packs. Each pack version is R<year>.<month>.<day>.<n>.
The app shows this file on its What's new page, next to the app's own release notes.

## R2027.01.02.1 - 2027-01-02
### New
- **Zerto live-state checks** for Zerto collector bundles (the ZVM API); VPG List reports carry none of this data. They need application 27.1.005 or later.
  - High: VPGs with no failover test on record (`zerto-never-tested`) and VPGs not meeting their RPO or journal history SLA (`zerto-sla-not-met`).
  - Medium: VPGs last failover-tested more than 12 months ago (`zerto-test-overdue`) and open, undismissed ZVM alerts (`zerto-open-alerts`).

## R2027.01.01.2 - 2027-01-01
### New
- **Certificate and post-quantum checks** for collector bundles (vCenter, ESXi, Zerto Virtual Manager, and Hyper-V hosts). They need application 27.1.002 or later and the collectors from that release; RVTools exports carry no TLS data, and older applications ignore them.
  - High: expired certificates on management endpoints (`tls-cert-expired`) and certificates with RSA keys under 2048 bits, elliptic-curve keys under 256 bits, or SHA-1/MD5 signatures (`tls-cert-weak`).
  - Medium: certificates expiring within 60 days (`tls-cert-expiring`) and endpoints that still accept TLS 1.0 or 1.1 (`tls-legacy-protocol`).
  - Low: self-signed certificates (`tls-cert-self-signed`) and post-quantum readiness (`tls-pq-readiness`): endpoints that don't negotiate hybrid ML-KEM key exchange (X25519MLKEM768) and certificates with RSA or elliptic-curve keys, which NIST IR 8547 (final, October 2026) deprecates after 2030 and disallows after 2035.
- **VMware patch advisories**, all with a CVE in the CISA Known Exploited Vulnerabilities catalog for vCenter:
  - VMSA-2026-0009 (vCenter Directory Service authentication bypass, CVE-2026-123890): fixed in vCenter 8.0 Update 3m, 9.0.2.0200, and 9.1.1.0200.
  - VMSA-2026-0011 (vCenter authentication bypass CVE-2026-123903 and six more; ESX I/O filter remote code execution and XHCI escape): vCenter 8.0 Update 3m, 9.0.2.0300, 9.1.2.0; ESXi 8.0 Update 3m, ESX 9.0.2.0200, 9.1.2.0.
  - VMSA-2026-0012 (vCenter command injection and SSRF, CVE-2026-149566 exploited since December 30; ESX SVGA escape): vCenter 8.0 Update 3n, 9.0.2.0400, 9.1.2.0100; ESX builds as for VMSA-2026-0011.
  - VMSA-2024-0012 (vCenter DCERPC heap overflow CVE-2024-37079, exploited since January 2026): vCenter 8.0 Update 2d, 8.0 Update 1e, 7.0 Update 3r.
- **vSphere 9 end of general support:** 9.0 on 2027-09-17 (three and a half weeks before 8.0) and 9.1 on 2028-08-12.
- **Guest OS lifecycle:** RHEL 10, Oracle Linux 9 and 10, CentOS Stream 9 (ends 2027-05-31) and 10, Rocky Linux and AlmaLinux 8 to 10, Ubuntu 26.04, SLES 16, and Debian 13.
### Changed
- VMSA-2026-0006 (vCenter and ESXi) is now marked exploited: CVE-2026-59310 (vCenter Syslog path traversal, used by ransomware) and CVE-2026-41709 (ESX) are in the CISA catalog.
- Windows Server 2016 reaches end of support on 2027-01-12 as already listed; paid Extended Security Updates through Azure Arc run to 2030-01-08.


## R2027.01.01.1 - 2027-01-01
### New
- **Virtual disks on IDE controllers** (`hyperv-ide-disk`, Medium, Storage). Counts virtual disks attached to IDE instead of SCSI and separates Generation 1 boot disks, which have to stay on IDE until the VM moves to Generation 2, from disks that can move to SCSI now. Needs application 27.1.001 or later.
### Changed
- `hyperv-standalone` is now High and reported per host: each standalone Hyper-V host is a single point of failure for the VMs it runs. With two or more standalone hosts it recommends joining them into a failover cluster. Needs application 27.1.001 or later; older applications keep reporting it as before.

## R2026.12.18.3 - 2026-12-18
### New
- **Hyper-V checks** for the new Hyper-V assessment type, which reads bundles from the Greyson Hyper-V collector (`Collect-HyperV.ps1`). They need application 26.12.003 or later and don't affect RVTools or Zerto assessments. Older applications ignore them.
  - High: hosts on an unsupported Windows Server release (`hyperv-host-os-eol`), VMs on end-of-life operating systems (`hyperv-guest-eol`), clusters that can't restart every running VM after losing a node (`hyperv-n-plus-1`), CPU overcommit of 8:1 or more (`hyperv-cpu-overcommit-high`), volumes with less than 10% free (`hyperv-volume-full`), and checkpoints older than 30 days (`hyperv-checkpoint-old`).
  - Medium: hosts within 13 months of Windows Server end of support (`hyperv-host-os-eol-soon`), hosts not rebooted in a year (`hyperv-host-uptime`), VMs on cluster nodes that aren't cluster roles (`hyperv-not-clustered`), running VMs on standalone hosts (`hyperv-standalone`), paused or down cluster nodes (`hyperv-node-down`), degraded Hyper-V Replica (`hyperv-replica-health`), CPU overcommit of 4:1 or more (`hyperv-cpu-overcommit`), hosts above the memory or CPU thresholds (`hyperv-host-hot`), volumes with less than 20% free (`hyperv-volume-low`), checkpoints older than 3 days (`hyperv-checkpoint`), VMs running on differencing disks without checkpoints (`hyperv-orphan-avhdx`), integration services that need an update (`hyperv-is-outdated`), and external virtual switches with one physical uplink (`hyperv-single-uplink`).
  - Low: guest OS end of support within 13 months (`hyperv-guest-eol-soon`), VMs below the host's default configuration version (`hyperv-vm-version`), Generation 1 VMs (`hyperv-gen1`), Generation 2 VMs without Secure Boot (`hyperv-secure-boot`), legacy network adapters (`hyperv-legacy-nic`), VHD-format disks (`hyperv-vhd-format`), pass-through disks (`hyperv-pass-through`), shutdown, heartbeat, data exchange, or backup integration services turned off (`hyperv-is-disabled`), powered-off VMs (`hyperv-powered-off`), VM adapters not connected to a switch (`hyperv-nic-disconnected`), MAC address spoofing (`hyperv-mac-spoofing`), virtual switches on LBFO teams (`hyperv-lbfo`), and 1 Gb/s virtual switch uplinks (`hyperv-nic-1g`).
  - Info: running VMs whose guest OS Hyper-V didn't report (`hyperv-guest-unknown`).

## R2026.12.18.2 - 2026-12-18
### New
- **Configured re-IP can't be applied** (`zerto-reip-blocked`, High, Disaster Recovery). NICs set to change IP address at failover on VMs where the customer's RVTools data shows VMware Tools not installed or not running, or a guest OS that VMware guest customization doesn't support. Needs application 26.12.002 or later and an RVTools assessment for the same customer.
- **Failover tests keep the production IP address** (`zerto-test-ip-unset`, Medium, Disaster Recovery). NICs that change IP address in a real failover but keep their production address in a failover test.
### Changed
- `zerto-keep-ip` explains, from the customer's RVTools data, why each NIC keeps its IP (VMware Tools missing, stopped, or out of date, or an unsupported guest OS). When no VM in the report changes IP address, it's reported as Info: recovery relies on stretched or relocated subnets.
- `zerto-test-on-live-network` (High) now calls out reachability back to production and name conflicts.

## R2026.12.18.1 - 2026-12-18
### New
- **Zerto VPG checks** for the new Zerto assessment type, which reads Zerto Virtual Manager VPG List reports (CSV). They need application 26.12.001 or later and don't affect RVTools assessments. Older applications ignore them.
  - High: VMs that share a failover IP address (`zerto-dup-failover-ip`), NICs with no failover network (`zerto-failover-network-unset`), and failover tests that use the live recovery network (`zerto-test-on-live-network`).
  - Medium: NICs with no test network (`zerto-test-network-unset`), static re-IP with no IP, mask, gateway, or DNS server (`zerto-reip-incomplete`), VM journals with no hard limit (`zerto-journal-unlimited`), and RPO objectives longer than 15 minutes (`zerto-rpo-high`).
  - Low: NICs that keep their production IP after failover (`zerto-keep-ip`), WAN compression turned off (`zerto-compression-off`), VPGs with no recovery folder (`zerto-no-recovery-folder`), every VPG at the same priority (`zerto-uniform-priority`), multi-VM VPGs that recover onto one host (`zerto-single-recovery-host`), and thick-provisioned recovery disks (`zerto-thick-recovery`).
  - Info: no VPG keeps long-term retention copies (`zerto-no-ltr`).

## R2026.11.12.1 - 2026-11-12
### New
- **ESXi hosts missing critical security patches** (`esxi-patch`, Critical, Security & Configuration). Compares each host's ESXi build with the first fixed build in these VMware advisories:
  - VMSA-2025-0004: CVE-2025-22224, CVE-2025-22225, CVE-2025-22226. Exploited in the wild and used in ransomware attacks.
  - VMSA-2025-0013: CVE-2025-41236, CVE-2025-41237, CVE-2025-41238. VM escape, CVSS 9.3.
  - VMSA-2026-0006: CVE-2026-47876 (VMXNET3 VM escape, CVSS 9.3), CVE-2026-41703, and CVE-2026-41709. Fixed in ESXi 8.0 U3k, ESXi 8.0 U2f, ESX 9.0.2.0100, and ESX 9.1.0.0200. ESXi 7.0 has no public fix.
- **vCenter Server missing critical security patches** (`vcenter-patch`, Critical, Security & Configuration). Compares each vCenter build with:
  - VMSA-2024-0019: CVE-2024-38812 and CVE-2024-38813. Exploited in the wild.
  - VMSA-2026-0006: CVE-2026-59309, an authentication bypass, and CVE-2026-59310, a Syslog directory traversal, both CVSS 9.8. Fixed in vCenter 8.0 U3k, 8.0 U2f, 9.0.2.0100, and 9.1.0.0300. vCenter 7.0 has no public fix.
- Both checks need application 26.11.001 or later. Older applications ignore them.
- **Firmware advisories:** a host is flagged when its BIOS predates disclosure.
  - EntrySign, AMD microcode signature verification (CVE-2024-56161, CVE-2024-36347): EPYC Naples through Turin.
  - Indirect Target Selection (CVE-2024-28956): Xeon Cascade Lake, Cooper Lake, and Ice Lake.
  - Transient Scheduler Attacks (CVE-2024-36350, CVE-2024-36357): EPYC Milan and Genoa.
  - Intel 2026.3 IPU, INTEL-SA-01442 (CVE-2026-20713, CVE-2026-20901): 4th and 5th Gen Xeon Scalable and Xeon 6.
  - Intel 2026.3 IPU, INTEL-SA-01443 (CVE-2026-20707): 3rd Gen Xeon Scalable.
- **Guest OS lifecycle:** adds Windows Server 2022 and 2025, RHEL 8 and 9, Oracle Linux 8, Ubuntu 22.04 and 24.04, SLES 15, and Debian 11 and 12. Debian 11 LTS ended August 31, 2026, so Debian 11 VMs are now reported as end of life. Ubuntu 22.04 standard support ends May 2027, so those VMs are reported as approaching end of support.

## R2026.10.06.2 - 2026-10-06
### New
- **Network adapters that won't reconnect after a power cycle** (`vm-nic-start-disconnected`, Medium, Availability & Resiliency). Flags powered-on VMs whose network adapter is connected now but has "Connect At Power On" turned off, so the VM loses its network after the next power-on or HA restart. Requires application 26.10.004 or later, which reads the RVTools "Starts Connected" column. Older applications ignore this rule.

## R2026.10.06.1 - 2026-10-06
### New
- First published rule pack. It holds the reference data and rule settings that were compiled into the app through 26.9.009, with identical results: vSphere and guest OS lifecycle dates, CPU generations and vSphere CPU support, 10 firmware advisories, analysis thresholds, and the catalog of 87 rules.
