# Credits & provenance

This project builds on a lot of prior work. All credit for the foundations:

## Upstream components

| Component | Author(s) | Notes |
|---|---|---|
| **CVE-2015-1805** | — (Linux kernel bug, fixed 4.3.4) | pipe `readv`/`writev` race |
| **PoC** for CVE-2015-1805 | idler1984 — <https://github.com/idl3r/testcode> | |
| **iovyroot** | xz0O0 / dosomder — <https://github.com/dosomder/iovyroot> | the exploit base used here (32-bit path: `ptmx_fops.fsync` hijack → `addr_limit = -1` → pipe R/W) |
| **samsung_unlock_n4(-fix)** | beaups | eMMC CID backdoor bootloader unlock; XDA thread *Note 4 Verizon Bootloader Unlock* (ryanbg) — binary distributed in that thread, **not** included in this repository |
| **TWRP** | Team Win Recovery Project | <https://twrp.me> |
| **SuperSU** | Chainfire | |
| Samsung RKP / DFI research | Keen Team (Di Shen, BH-US-2017 *Defeating Samsung KNOX with Zero Privilege*), idhyt, Impalabs, x82 (*KNOX Kernel Mitigation Bypasses*) | background on `security_integrity_current`, RO cred pool, `CONFIG_ALWAYS_ENFORCE` |

## Additions in this repository

The parts specific to this device and firmware:

* **RO cred pool section flip** — clearing the APX bit of the 1 MB section
  descriptor to make `cred_jar_ro` writable in place (instead of a cred-pointer
  swap, which the DFI check rejects).
* **ASID-rollover TLB flush** (fork storm) after each page-table change.
* **In-place cred patch** — uid/euid/fsuid + full capability sets including
  `cap_bset`.
* **SEC_RESTRICT_FORK bypass** — `.rodata` section flip + patching the
  `"/data/"` deny string.
* **SELinux bypass** — `avc_denied()` kernel-text patch to `mov r0,#0; bx lr`
  for `CONFIG_ALWAYS_ENFORCE` builds.
* The SM-N910V / BPA1 offsets entry and the root command interface
  (`./iovy "cmd"` / `./iovy` interactive shell).

## Licence notes

* iovyroot (upstream) carries **no explicit licence** in its repository — it is
  included here as the historical basis of this work, with attribution.
* `samsung_unlock_n4-fix` is distributed by its author on XDA; it is not
  included here — download it from its thread.
* Original additions in this repository: **MIT** (see [LICENSE](LICENSE)).
