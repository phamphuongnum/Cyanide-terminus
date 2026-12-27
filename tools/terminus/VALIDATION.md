# Terminus validation

The Terminus backend in Cyanide is gated by exact machine/build rows in
`Cyanide/kexploit/terminus_backend.m`. It currently admits:

| Device | iOS | Build | Status |
| --- | --- | --- | --- |
| iPhone 11 / 11 Pro / SE (2nd gen) | 27.2.1 | `24B156` | iPhone 11 Pro: Terminus KRW, kernel-header read, bulk session, and fast SpringBoard lookup validated. RemoteCall init is being ported to the Terminus H12 max/exact carriers; the latest build is awaiting a clean on-device run. `iPhone12,1` / `iPhone12,8` use the same A13 offsets and have allproc anchors, but have not been run in Cyanide. |
| iPhone 17 Pro Max (`iPhone18,2`) | 27.0.1 | `24A446` | Candidate, not yet runtime-validated in Cyanide |
| iPhone 15 Pro / 15 Pro Max (`iPhone16,1` / `iPhone16,2`) | 27.0.1 | `24A446` | Experimental fork addition. `iPhone16,1` (D73AP) has the same 24A446 kernelcache as `iPhone16,2` (SHA-256 `71d3232a...feea6f243`) and uses the A17 Pro term from upstream Terminus PR #33 (primitive + Demo overlay validated on a physical iPhone 15 Pro) and PR #15 (iPhone 15 Pro Max primitive). Cyanide's offsets.m branch and PID-hash SpringBoard lookup mirror those records, but the full Cyanide chain has not been run on a 15 Pro yet. |
| iPhone 12 (`iPhone13,2`) | 27.0.1 | `24A446` | H13 Terminus KRW profile and carriers; Cyanide KRW self-test passed on a physical iPhone 12. The integration branch adds the generated lara-f2 A14 offsets/allproc/PID-hash and RemoteCall wiring; process-viewer/tweaks are not validated yet. |

## Build

```sh
cd Cyanide
CONFIG=Release ARCHS=arm64e ./build.sh
```

The IPA is written to `build/Cyanide-<version>.ipa`.

## iPhone 11 Pro (27.2.1, `24B156`)

1. Install the IPA and open Cyanide. The first run needs network access: the
   Terminus KASLR resolver downloads the exact `24B156` kernelcache from the
   Apple firmware CDN. Later runs reuse the cached image and slide.
2. Tap **Run** and watch the log. A successful startup includes:
   - `[TERMINUS] starting profile=iphone12,3-24B156`
   - `[TERMINUS] ... KASLR ...`
   - `[TERMINUS] KRW_API INIT ready slide=... base=...`
   - `[TERMINUS] KRW_API bulk_session_begin PASS`
   - `[TERMINUS] kernel header probe com.apple.kernel ... magic=0x100000cfeedfacf`
   - `[+] Terminus kernel_base:  ...`
   The `iPhone12,3` target is an ANE per-operation profile, not a socket-carrier
   target. Cyanide opens Terminus's acknowledged bulk `host_statistics64`
   session for reads. Do not expect a `SOCKET_CARRIER` line.
3. The first process lookup used to walk allproc and exceed the 12-second
   RemoteCall init watchdog. The iPhone12,3 profile now resolves SpringBoard
   from `kernproc` (`0xfffffff007c82d90` + slide): `kernproc->le_prev` is
   launchd, and SpringBoard is normally one hop away. The boot anchor found
   `kernproc=0xffffffe20e21a410`, `tail=launchd`, then SpringBoard
   `proc=0xffffffe20e902c30 pid=37` in about 0.5 s.
4. Our own proc still uses the allproc head (`0xfffffff00ad68200` + slide).
   `task_self()` now lazily calls the Terminus `proc_self()` path; without
   that, RemoteCall failed with `invalid self task task=0`.
5. The `proc_find` PID hash descriptor for `24B156` is
   `0xfffffff00ada7058`; the bucket link is `proc+0xa0` and the pid sits at
   `link-0x40`. The separate table at `0xfffffff00ada7068` is a `struct pid`
   hash, not the `proc` hash; do not substitute it for `proc_find`.

## RemoteCall on A13/H12

The RemoteCall init is now past the proc lookup and self-task check. The
remaining work is carrier-specific:

- The H12 max carrier needs both 32-bit lanes of the target qword nonzero. A
  32-bit exact store for the JOP bit at `thread+0x100` is rejected, leaving the
  target unchanged and tripping the 12 s init watchdog.
- The target's `TH_IN_MACH_EXCEPTION` bit at `thread+0xc8` must be cleared with
  `krw_kwrite64_exact(...,0)` and restored with
  `krw_kmax64(...,(1ULL<<32)|options)`, matching the Terminus demo.
- The TRO-dance helper's options, mutex and saved TRO slot must use the max /
  exact / write-buffer carriers rather than raw 16/32-bit writes.

The latest build ports those writes from the Terminus demo into
`Thread.m`, `kutils.m` and `RemoteCall.m`. The next clean on-device run should
retry the `-TerminusSelfTest YES -TerminusRemoteCallSelfTest YES` probe.

## Bulk-session lease (important)

`Documents/bulk_session.open` is written before `krw_kread_bulk_session_begin`
and removed only after `krw_kread_bulk_session_end` succeeds. A clean SIGTERM
shutdown removes it. If Cyanide is killed while a run or the kernel session is
still active, the marker remains and the next launch refuses to initialize
Terminus until the device is rebooted. This guard is deliberate: a stale bulk
host_statistics64 session left by a killed run caused the next `krw_init` to
panic during exact-scratch setup.

## Recommended first SpringBoard test

Use **SBCustomizer** (Settings → Home Screen → SBCustomizer):

- Set **Home columns** to `5` for a five-column Home Screen. Set **Dock icons**
  to `5` (4–7) for a five-icon Dock.
- SBCustomizer is RemoteCall-only and verifies each setter, so a renamed iOS 27
  SpringBoard class or selector fails in the log instead of writing blindly.
- StatBar, NSBar, NiceBarLite, AxonLite, Themer, Live Wallpaper and GravityLite
  depend more heavily on SpringBoard view classes; test them only after the
  basic RemoteCall arm and SBCustomizer layout change work.

The first arm is now fast (the SpringBoard tail lookup is a few reads), but the
H12 carrier writes still need the clean run above. If Cyanide goes to the
background, the arm is refused by design.

## iPhone 17 Pro Max (27.0.1, `24A446`) — candidate

Use the same steps. The expected profile is `iphone18,2-24A446`. The kernel
addresses, bulk cache slots and H18 carrier geometry were derived from the
exact `24A446` kernelcache and the device's native H18 models; the HWX CPU
subtype is 10. The profile has **not** been run on hardware yet.

If the ANE model admission fails, the log will stop before any kernel write.
The candidate should remain disabled in `terminus_backend.m` until the
on-device read/write/proof and cleanup pass.

## iPhone 12 (27.0.1, `24A446`) - kernel R/W self-test only

The profile is `iphone13,2-24A446`. Its kernel addresses, H13 carriers
(`read_h13_template` / `zero_h13_template`), HWX subtype 4 and kernel I/O
geometry were validated on a physical iPhone 12 with the Terminus H13 fork on
2026-12-27: KASLR PASS, `write64_exact` PASS, KBULK PROBE PASS and KRW_API
PROBE PASS, capabilities `0xbff`. The derivation record is
`device_profiles/iphone13,2-24a446.json`.

Cyanide's A14 RemoteCall, process-viewer and tweak offsets are not ported, so
`terminus_backend_target_supported()` admits this row only when
`TerminusSelfTest` is enabled. Launch Cyanide with `-TerminusSelfTest YES`
(without `-TerminusRemoteCallSelfTest`); the automatic diagnostic should log
`[TERMINUS] starting profile=iphone13,2-24A446`, complete `krw_init`, open the
bulk read session, and report `self-test: ... magic=0x100000cfeedfacf PASS`.
The `TerminusPidHashSelfTest` and `TerminusVMDump` launch flags still contain
offset constants for other builds; do not use them on this device.

**Cyanide 2.0.0 self-test, 2026-12-27:** the H13 row was run on the same
physical iPhone 12 through a test build whose only change was defaulting
`TerminusSelfTest` so a sideloaded launch could reach the diagnostic. The run
passed: `profile=iphone13,2-24A446`, KASLR slide `0x34470000`, base
`0xfffffff03b47c000`, `KRW_API INIT ready ... capabilities=0xbff` in 25.8 s,
`write64_exact PASS`, `bulk_session_begin PASS`, and
`self-test: ... magic=0x100000cfeedfacf PASS` in 28.7 s. This validates the
H13 profile, both H13 carriers, the compiler-clone transport, KASLR download
and the KRW diagnostic inside Cyanide. It does not validate Cyanide's normal
process-viewer, RemoteCall or tweak paths: after the diagnostic returns they
still report `KSAFE kernel proc not found` / `SpringBoard proc=0` because the
A14 offsets, allproc anchor and A14 RemoteCall path are not ported.

## What is not yet ported

- Terminus persistence across app launches. Cyanide re-exploits on every
  launch on iOS 27; the old launchd-anchored socket recovery is disabled.
- Cyanide offsets outside the RemoteCall/primitive set. Tweak-specific
  structures still inherit nearby iOS 26 values where no iOS 27 measurement is
  available, so individual tweaks need validation separately.
- The other Terminus profiles (`iPad16,1`, `iPhone19,2`, `iPhone19,4`) are not
  admitted by Cyanide until their Cyanide offsets are ported.
