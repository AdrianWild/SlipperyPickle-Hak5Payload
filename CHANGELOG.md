# Changelog

All notable changes to this project are documented here. Versions use a date-stamped scheme:
`vYYYYMMDD`, with `-rcN` for release candidates.

## v20261208-rc2 — 2026-12-08

### Changed (clean-up — about 165 fewer lines, 1,701 → 1,536)
- **Header comment** cut from 136 lines to about 30; the detail lives in README / docs.
- **Tracker-tag byte rules exist once.** The copy inside the collector is gone; both awk programs
  load one shared decoder file.
- **Device details** use the snapshot decoder for the OS family instead of a second vendor→OS table,
  and no longer request a 200-client JSON dump from PineAP. The "Likely" line now reads
  `Likely OS: iOS/macOS` (etc.), "Seen via" shows the latest radio, and the **packet count is no
  longer shown**; band and probed SSIDs still are.
- Small helpers replace repeated code (`spinStart`/`spinStop`, `radioFlag`); unused leftovers removed
  (`scanloopPid`, three `killall`s for tools the payload no longer runs); shorter cross-radio note in
  the report.
- Tests: 105 checks (12 new ones cover the details screen).

## v20261208-rc1 — 2026-12-08

### Added
- **Error log.** The payload's stderr now goes to `loot/slipperypickle/error.log` (rolling, last few
  hundred lines) instead of being discarded by the Pineapple.
- **Mark one device as known** from its details, via a new per-device action menu that also carries
  the tag tools and (in active mode) Probe. "Back" is always pre-selected.
- **Raw-MAC known entries expire** after `knownMacDays` (default 14); the known file is de-duplicated
  and tidied at launch and after every learn.
- **Live tracker alert** — red radar line + vibration the first time a tag reporting "separated from
  its owner" appears (`tagAlert`).
- **Auto snapshot** (menu item / `autoSnapMins`) and **snapshot labels** (`snapLabels`); Compare lists
  each snapshot's time, label and device count.
- **CSV report** written next to every Compare text report.
- **Passive decodes:** DULT tags are marked `[separated]` from the near-owner bit; AirPods-family
  adverts show the model and approximate battery in device details (unverified against live AirPods).
- **`tests/run_tests.sh`** — 93 checks of the awk programs, live list, known list, compare (report,
  CSV, history) and menu flow; runs on the Pineapple or a desktop.

### Changed (speed)
- **Radar refresh does one pass instead of two** over the live feed (0.30 s for 70 devices on-device).
- **Device details open faster**: only the lookups for that device's radio run (Bluetooth device:
  3.8 s → 0.7 s measured; Wi-Fi device: 3.6 s → 2.9 s).
- **Startup:** the database health check runs in the background; the radar says it is waiting for
  devices instead of showing an empty list.

## v20261128-rc5 — 2026-11-28

### Changed (speed / feedback — results unchanged)
- **Snapshots ~3× faster** (measured 8.6 s → 2.7 s on-device). The probed-SSID and access-point
  lookups now read only the devices currently in view instead of the whole recon history (~7,600 and
  ~10,500 rows → a few dozen). Verified byte-identical snapshot records against the old version.
- **Progress spinners** for Probe, Read info, Take snapshot, Learn known here and Compare, using the
  device's built-in spinner, so long operations no longer look stuck.
- **Compare returns to the menu faster:** removed a fixed 1-second pause after the report and read
  the result counts in one pass instead of ten helper processes.

### Documentation
- **README now lists every implemented research technique up front** ("Research implemented"
  table: technique, paper, venue, where it is used), linking to `docs/PAPERS.md` for the partial /
  not-feasible / background material. Fixed a malformed row in `docs/PAPERS.md`'s implemented table.

## v20261128-rc4 — 2026-11-28

### Changed
- **Probe BT device moved from the main menu to the device-detail view.** While active mode is on,
  opening a Bluetooth device's details (a `B` row in the radar) is followed by a small menu —
  **Probe (ACTIVE - connects)** / **Back**, with Back pre-selected so a quick press never starts a
  connection. With active mode off nothing extra appears. Tags keep their own menu (Find / Ring /
  Read info); Wi-Fi rows have no probe. The main menu now holds only the core items.

## v20261128-rc3 — 2026-11-28

### Changed
- **Tag tools removed from the main menu.** Tag actions (Find / Ring / Read info) now live only on a
  tracker tag's device-detail view (radar → select → pick a `T` row), where they apply to the tag
  you're looking at. The main menu is back to its core items.

## v20261128-rc2 — 2026-11-28

### Added
- **Tag tools from the device-detail view.** Opening the details of a tracker tag (`T`) in the radar
  now leads straight into its tag actions — Find (proximity), Ring, Read info — with Back returning
  to the device list. Non-tag devices are unchanged. The per-tag action menu is now one shared
  function used by both this view and the main-menu Tag tools.

### Fixed
- **"ACTIVE mode is OFF" could appear even with active mode on.** The tag action menu used
  `test && action || message`, so a Ring/Read info attempt that failed also showed the off message.
  Replaced with a proper if/else.

## v20261128-rc1 — 2026-11-28

### Changed
- **Learned known devices are now hidden from the live view too**, not just from Compare: the live
  radar list, device picker, Probe and Tag tools all skip them, and the radar header shows
  `(N known hidden)`. Controlled by the new `hideKnownLive` setting (default `true`).
- **Learn known here now captures every present device**, including randomized-MAC devices with no
  name: alongside the stable tokens (hostname / BLE name / non-random MAC) it records each device's
  raw MAC (`R:`). Such a device stays hidden until it rotates to a new MAC. Compare honours `R:`
  entries as well, so the live view and the report agree.

### Fixed
- **Learn known here printed the whole known list to the screen and never de-duplicated it.** The
  dedupe used `sort -o`, which this busybox `sort` ignores (it printed instead of writing). Now
  sorts to a temp file and moves it into place; re-learning adds no duplicates.

## v20261127-rc1 — 2026-11-27

### Changed (polish — no behavioural change)
- **Faster cold start.** The collector's one-time OUI vendor-table load (~40k lines) now splits on
  a fixed tab field instead of a per-line regex — measured ~30% faster on-device (same 40,555
  entries, byte-identical vendor values verified). This is the delay before devices first appear.
- **`makeBar` input guard hardened.** Now accepts only a signed integer (`^-?[0-9]+$`); previously an
  all-dashes string could slip past the guard into the arithmetic. (Unreachable in practice — callers
  only pass numeric RSSI — but now correct regardless.)
- **Correlation engine readability.** Every distinctive variable/array/function in the `cmpAwk`
  correlator was renamed to a descriptive name (`par`→`parent`, `uni`→`union`, `ev_*`→`key*`,
  `R_*`→`dev*`, `warr/barr`→`wifiRoots/btRoots`, `cnt`→`rootSnaps`, …); idiomatic short loop indices
  are kept. Output protocol and logic unchanged — verified by the 41-assertion QA suite on-device.

## v20261126-rc2 — 2026-11-26

### Added — tag interaction suite ("Tag tools")
The menu's tracker actions are consolidated into one **Tag tools** item: pick a tag in view, then
act on it. Three actions:

- **Find (proximity)** — *passive.* A getting-warmer/colder RSSI meter for one tag, read from the
  existing passive collector feed (no connection). Helps you physically walk down a tag — and works
  even on a tag whose speaker has been disabled, where ringing can't help. Always available.
- **Ring (ACTIVE)** — now covers more families. AirTag (one-byte `0xAF`, no handshake) is as before;
  **DULT**, third-party **Find My** and **Pebblebee** tags are now attempted via their non-owner
  sound characteristic using an indication handshake (`gatttool -I` driven over stdin). *Experimental
  and untested against those families* (none were available to validate); gated behind `activeFp`.
- **Read info (ACTIVE)** — reads the tag's GATT Device Information (manufacturer / model / firmware)
  and, experimentally, DULT non-owner accessory info (model / accessory category / battery) via the
  opcode+indication handshake. Gated behind `activeFp`.

### Notes
- **Serial number is intentionally not read.** As a non-owner it is not obtainable over BLE: the
  Apple/Google DULT spec gates the identifier behind a physical ~10 s button hold on the tag and
  returns only an *encrypted* identifier. Documented in `docs/PAPERS.md`.
- Ringing remains impossible for Tile, Chipolo and Samsung SmartTag — they expose no non-owner
  sound service (per the AirGuard analysis).

## v20261126-rc1 — 2026-11-26

### Added
- **Tracker tags shown live on the radar.** The live list now decodes tracker adverts in the
  collector and marks a tag with a **`T`** radio flag (instead of `B`), labelled with the tag
  type (`AirTag`, `SmartTag`, …). Non-tag Bluetooth devices stay `B`. The decode reuses the
  same AirGuard byte rules as Compare, run once per collector pass (not per frame) so the radar
  stays responsive.
- **Ring / page a tracker tag** (active, opt-in) — a new **Ring a tag (ACTIVE!)** menu item
  (visible only when `activeFp=true`) lists the tags currently in view and, for an AirTag,
  connects and triggers its non-owner "play sound" characteristic so a planted/following tag
  chirps and you can physically find it. Sound-write sequence follows the AirGuard app
  (service `7DFC9000-…`, characteristic `7DFC9001-…`, write byte `0xAF`). Only tags **separated
  from their owner** are connectable to a non-owner, so only those can be rung. Third-party
  Find My / DULT / Pebblebee tags are recognised but use a notify-handshake sound protocol not
  yet wired up. Like the GATT probe, this is intrusive and gated behind `activeFp`.

### Documentation
- **PAPERS.md — Find My / Offline Finding exploit literature.** Added a section citing the
  foundational OF reverse-engineering (*Who Can Find My Devices?*, PoPETs 2021 + OpenHaystack), the
  AirTag firmware/hardware exploit (*AirTag of the Clones*, WOOT 2022 — the firmware basis for the
  ring feature), safety-alert evasion (*Track You*, PoPETs 2023), the evasion arms race (PRIVACYSHIELD,
  USENIX '26 pre-print; cross-brand study arXiv:2312.07157), and the Find My covert channel (*Send My*).

## v20261124-rc1 — 2026-11-24

First public release candidate.

### Added
- **Three-stage identity architecture** (passive database enrichment, passive 802.11 fingerprint,
  opt-in active GATT probe). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **PNL (probed-SSID) correlation** — links rotated MACs that share an uncommon SSID set
  (Martin et al., 2017).
- **802.11 IE fingerprint** via passive `tcpdump` on the live monitor interface
  (Vanhoef et al., 2016; Martin et al., 2017).
- **802.11 sequence-number capture**, surfaced in the device-detail view for manual rotation
  analysis (Vanhoef et al., 2016).
- **BLE enrichment** — randomized-address flag (`le_random`) and device-type decoding from
  manufacturer/service data: Apple Continuity, Samsung, Huawei, Xiaomi/Mi (MIoT), Google Fast Pair
  (Becker et al., 2019; Martin et al., 2019; Celosia & Cunche, 2020; Zuo et al., 2019).
- **Expanded BLE company-ID vendor labels** — in addition to the above, devices are now labelled by
  Bluetooth SIG company ID for OnePlus, Oppo, vivo, Realme, Nubia (RedMagic), ZTE, Honor, Meizu,
  Lenovo/Motorola and Transsion (Tecno/Infinix/itel); plus HMD/Nokia, Nothing, LG, HTC, TCL, Alcatel,
  Fairphone, Asus, BlackBerry, Vertu, Yota, Gigaset and a second Google ID — all mapped to Android
  (Jolla → Sailfish). (Redmi = Xiaomi; RedMagic = Nubia.)
- **Active Stage 3 GATT probe** (opt-in) — reads Device Information and enumerates service UUIDs
  (Celosia & Cunche, 2019).
- **Cross-radio Wi-Fi↔BT co-presence** pairing, reported as ranked low-confidence candidates
  (Longo et al., 2018).
- **Master `activeFp` switch** — passive by default; one flag unlocks all active techniques. Startup
  banner shows the current mode.
- Full documentation set: README, architecture, usage, and a research/papers table.

- **Tracker-tag detection** — AirTag, Find My accessories, Samsung SmartTag, Tile, Chipolo,
  Pebblebee, Google Find My Device tags and DULT-standard tags (`0xFCB2`) are recognised from their
  adverts (byte rules from AirGuard, Heinrich et al., arXiv:2202.11813). Compare has a tracker section,
  separated-from-owner tags first, and the alert prioritises them. Service data is now parsed as
  advertising structures instead of substring-matched, and advertised service UUIDs (`svc16`) are used.

- **Dwell time** — the recurring-identities report shows how long each identity was present this
  session (first-seen to last-seen).
- **Known-devices filtering (ignore-list)** — **Learn known here** captures everything currently
  around you (no MAC typing) into `known.txt`; those identities are hidden from Compare. Matching
  is on identity tokens (hostname / BLE name / stable MAC), so it survives MAC rotation.
- **Cross-session history** — identities are remembered across runs in `history.txt` (token +
  first/last seen + session count), shown as the `HIST` column, and auto-expired after `histDays`.
  **Clear saved data** wipes the history or the known list.

- **Single-instance guard** — a lock file prevents a second copy from starting and colliding with
  the running one's shared `/tmp` state; a stale lock from a crashed run is taken over. Cleanup is
  gated so a refused copy can never tear down the running instance.
- **Startup recon.db health check** — a one-time `PRAGMA quick_check` warns if the Wi-Fi database is
  corrupt (its index has been seen damaged), so empty/partial results aren't mistaken for "all clear".

### Fixed
- **AP beacons no longer counted as probed-SSID lists.** Only probe requests feed the PNL, so
  access points with the same SSID (mesh nodes, guest networks) are no longer merged.
- **Access points are labelled `AP …` and excluded from Wi-Fi↔BT pairing** (an AP cannot be the
  Wi-Fi radio of a phone).
- **IE fingerprint is no longer a strong merge key.** It links identities only when rare
  (`fpCommon`), so same-model phones are not merged.
- **Database read failures are no longer silent.** Reads wait for locks, and a failed read is
  shown on screen and listed at the top of the Compare report.

### Notes
- Passive by default; active techniques never run unless `activeFp=true`.
- Sequence numbers are captured and displayed but intentionally **not** auto-merged into the
  correlation engine (single-channel capture would cause false merges). See
  [docs/PAPERS.md](docs/PAPERS.md).
- Techniques requiring an SDR or specialized sniffers (BLE physical-layer fingerprinting,
  AWDL/AirDrop) are documented as out of scope for this hardware in
  [docs/PAPERS.md](docs/PAPERS.md).
