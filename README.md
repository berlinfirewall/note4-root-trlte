# note4-root-trlte

**Root toolkit for the Verizon Samsung Galaxy Note 4 (SM-N910V) on Android 5.1.1 — build N910VVRU2BPA1, kernel 3.10.40-6482667.**

> **Disclaimer: This permanently voids your Knox warranty and can brick your phone. Make sure you have everything important backed up and acknowledge the risks. I am not responsible for what you choose to do with this software. **

> This is based off CVE-2015-1805 and Iovyroot [iovyroot](https://github.com/dosomder/iovyroot).
> Only for the exact firmware listed above. Kernel addresses are hardcoded.
> The firmware must be BPA1. I was able to downgrade my device from N910VVRU2CPJ2 to N910VVRU2BPA1 firmware over odin. The firmware is not included in this repository.
> This repository also includes instructions for bootloader unlocking.

---

## Some comments/notes from my tests

- Expect it to take a several attempts before it gets root.
- Expect your phone to freeze up when the exploit runs the race. 
- Recommended to temporarily disable gvfsd/gvfs-mtp if you are on linux, as sometimes this can interfere with the adb bridge.
- If you are bootloader unlocking in order to flash, do not flash stock Marshmallow after unlocking as it re-locks the bootloader.
- Take the SD card out after the device shuts off when unlocking the bootloader, as it tends to cause a boot loop if you leave it in there. 

## Prerequisites

### For Linux
- `adb`
- `make`
- `gcc-arm-linux-gnueabihf`
- `odin4` - for downgrading firmware and flashing TWRP later if you want

### On the phone
- **Disable Reactivation Locks**


### Not in the repo (link instead):

| File | Where |
|---|---|
| `samsung_unlock_n4-fix` (unlock tool) | XDA *Note 4 Verizon Bootloader Unlock* thread (`[samsung_unlock_n4-fix.zip](https://xdaforums.com/t/stabilized-process-used-to-unlock-bootloader.3375527/)`) |
| TWRP for trlte | [twrp.me](https://twrp.me/samsung/samsunggalaxynote4qualcomm.html) — use **3.2.3** on 5.1.1 |
| Stock BPA1 firmware for downgrade | N910V: [N910VVRU2BPA1_N910VVZW2BPA1_VZW.zip](https://www.androidfilehost.com/?fid=24411628330026105) |


## FULL GUIDE (with instructions for obtaining root shell and bootloader unlock):

### Phase 0: Downgrade to 5.1.1 BPA1

If your firmware is NOT BPA1, download the firmware from the link above and do the following:

```
1. Power off phone
2. Boot to Download Mode: Hold HOME + VOL DOWN + POWER
3. Connect USB cable
4. Verify odin4 detects it:
   odin4 -l
5. Extract the BPA1 firmware zip - it contains:
   - AP_*.tar.md5
   - BL_*.tar.md5
   - CP_*.tar.md5
   - CSC_*.tar.md5 (use CSC, NOT HOME_CSC - this wipes data, which is fine)
6. Flash:
   odin4 -b BL_*.tar.md5 -a AP_*.tar.md5 -c CP_*.tar.md5 -s CSC_*.tar.md5 --reboot
```

### Phase 1: Obtain Root

```bash

# build the exploit (or use a prebuilt iovy)
make -C src                          # -> src/iovy

adb push src/iovy /data/local/tmp/iovy
adb shell chmod 755 /data/local/tmp/iovy

# This is if you want to unlock the bootloader
adb push <path>/samsung_unlock_n4-fix /data/local/tmp/samsung_unlock_n4-fix
adb shell "chmod 777 /data/local/tmp/samsung_unlock_n4-fix; chown root.root /data/local/tmp/samsung_unlock_n4-fix"
adb shell sync

# RUN THE EXPLOIT (it will try a few times)
 adb shell -t 'cd /data/local/tmp && ./iovy'

* `[-] race timeout` → the CVE race was lost — **rerun**. A lost attempt may
  reboot the phone; wait for a full boot and try again.
* `got root uid=0 euid=0` then a `#` prompt → you're in.
```

Test to make sure you have root.

```sh
id            # uid=0(root)
getenforce    # Permissive (cosmetic; the real bypass is the avc_denied patch)
```

### Phase 2: Unlock Bootloader

**Part 1 — set the eMMC CID to the developer CID.** From the root shell:

```sh
cd /data/local/tmp
./samsung_unlock_n4-fix
# type  Yes  at the (Yes/No) prompt
```
Expected:

```
[+] CID at boot time is/was: 150100523231384d4100032ddab91200
[+] device not yet dev CID, now changing to dev CID
[+] programming new CID 150100523231384d4100657e54fc1200
[+] success! powering off device, power back on and verify CID
```

The phone powers off. Power it on normally, then insert the microSD card.

**Part 2 — loader backup to the SD card + aboot dev signature.** Get the root
shell again (fresh boot → the exploit runs again) and:

```sh
cd /data/local/tmp
./samsung_unlock_n4-fix
# type  Yes
```

Expected:

```
[+] CID at boot time is/was: 150100523231384d4100657e54fc1200
[+] dev CID matching, proceding to unlock
[+] backing up loaders, this will take a few minutes
[+] loaders successfully backed up
[+] success! powering off device, hopefully its not bricked!
```

Wait for the power-off, then remove the SD card. Keep it safe (it is your
brick-recovery backup; its filesystem will look corrupt because the raw backup
sits at its start). Only remove it after the success line.

### Phase 3: flash TWRP

1. Power off → **Download Mode**: hold **HOME + VOL DOWN + POWER**, then
   **VOL UP** at the warning.
2. Host:

```bash
odin4 -l            # should list the device
odin4 -a twrp-3.2.3-0-trlte.img.tar     # no --reboot: stay in Download Mode
```

3. Boot straight into recovery: hold **VOL DOWN + POWER** ~10 s until the screen
   blanks, then immediately hold **HOME + VOL UP + POWER**.
   (Or: pull the battery, hold **HOME + VOL UP + POWER**, reinsert battery.)
4. You should land in **TWRP**.

If odin4 reports a signature/bootloader error → the unlock didn't take (redo
step 2). From here you can do what you like, such as installing SuperSu or LineageOS. 

## How it works

A more in-depth technical write-up is in **[docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md)**.

| # | Stage | What happens |
|---|-------|--------------|
| 0 | **CVE-2015-1805** (iovyroot) | pipe `readv`/`writev` race → one kernel write-what-where → `ptmx_fops.fsync` hijack → `addr_limit = 0xffffffff` → arbitrary kernel read/write via pipes |
| 1 | **Samsung RKP RO-cred** | clear APX in the 1 MB section descriptor that maps the read-only `cred_jar_ro` pool → pool becomes writable in place (a cred-pointer swap would trip the DFI check and panic) |
| 2 | **TLB flush** | fork storm → ASID rollover (256 ASIDs) → `local_flush_tlb_all()` |
| 3 | **cred patch** | uid/euid/fsuid = 0, caps permitted/effective/bounding = all ones |
| 4 | **SEC_RESTRICT_FORK** | flip `.rodata` section, patch the `"/data/"` deny string |
| 5 | **SELinux** (`CONFIG_ALWAYS_ENFORCE`) | patch `avc_denied()` in kernel text to `mov r0,#0; bx lr` |
| 6 | **root shell** | `execl("/system/bin/sh")` as uid 0 |
| 7 | **unlock** | `samsung_unlock_n4-fix` (beaups eMMC backdoor): dev CID → loader backup to microSD → aboot dev signature → flash TWRP |

## Credits

See [CREDITS.md](CREDITS.md). In short: iovyroot by xz0O0/dosomder (PoC by
idler1984), `samsung_unlock_n4` by beaups (thread by ryanbg), TWRP by Team Win,
SuperSU by Chainfire, and the APX-section / TLB-storm / string-patch /
`avc_denied`-patch work from this repository.

## License

The original work in this repository is released under the MIT License
(see [LICENSE](LICENSE)). Upstream components keep their own terms — see
[CREDITS.md](CREDITS.md).
