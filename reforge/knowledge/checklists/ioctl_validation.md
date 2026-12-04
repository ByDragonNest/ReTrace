---
key: ioctl_validation
title: Driver IOCTL input trusted
family: native
scoring: intrinsic
cwe: [CWE-781, CWE-782, CWE-822, CWE-823]
aliases: [ioctl, driver, driver_ioctl, device_control, kernel]
severity: HIGH
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
    when: "a bug check (a crash) is all you showed"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    when: "you showed kernel memory corrupted or an exposed primitive used"
cvss_basis:
  "PR": "L when a standard user can open the device; H when only an administrator can"
  "C/I/A": "H for privilege escalation; A:H alone for a bug check"
---
# ioctl_validation: driver IOCTL input trusted (CWE-781, CWE-782)
- Where: the IRP_MJ_DEVICE_CONTROL dispatch routine (MajorFunction[14] set in DriverEntry) and the device from IoCreateDevice/IoCreateDeviceSecure with its symbolic link.
- Access: who can open the device (no SDDL, FILE_DEVICE_SECURE_OPEN missing: any user, CWE-782); METHOD_NEITHER codes (low two bits 3) hand raw user pointers to the driver (CWE-781).
- Per IOCTL code: InputBufferLength/OutputBufferLength not checked against the structure size; pointers or lengths taken from the buffer and used without ProbeForRead/ProbeForWrite inside a try block (CWE-822).
- Primitives exposed to users: physical memory or MSR access, port I/O, process handles, arbitrary kernel read or write.
- Static proof: the IOCTL code, its handler, the missing check, and the device's access rights.
- Runtime needs a kernel debugger in a VM: usually a HYPOTHESIS naming the IOCTL and buffer that would confirm it.
