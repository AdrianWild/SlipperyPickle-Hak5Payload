# SlipperyPickle

**Multi-protocol device-identity snapshot & correlation for the Hak5 WiFi Pineapple.**

SlipperyPickle watches the Wi-Fi and Bluetooth device identities around you, lets you snapshot 
the current set on demand, and then finds which *devices* recur across snapshots — keying on 
stable identity that survives MAC randomization, **not** on raw MAC addresses. A device that 
rotates its MAC still collapses to a single identity.

It is **passive by default**: it reads the data the Pineapple's own recon daemons already
collect and passively sniffs the air. It does not transmit to or connect to any nearby
device unless you explicitly enable active mode (see [Passive vs. active](#passive-vs-active)).
It takes up to 10 seconds to start populating identifiers.

> **Version:** `v20261211-rc9` (release candidate) — soak-tested for an hour on a WiFi Pineapple Pager
> against live recon data (see the [CHANGELOG](CHANGELOG.md)).

---

## Relationship to AntiHunter

SlipperyPickle is a **research and validation bench** for the open-source ESP32-S3 
perimeter-defense [AntiHunter](https://github.com/lukeswitz/AntiHunter) firmware (Wi-Fi/BLE
scanning, device fingerprinting across MAC randomization, rogue device detection, LoRa mesh).

The WiFi Pineapple is a convenient platform to prototype and measure these techniques
against live radio data before porting them to constrained ESP32 firmware. Each signal here —
PNL (probed-SSID) linking, 802.11 IE fingerprinting, BLE vendor/service decoding, cross-radio
co-presence — is a functional capability being exercised and tuned here so a proven version can
be implemented in the AntiHunter software. Findings and parameter choices from this bench feed
back into that project.

---

## Purpose & scope

SlipperyPickle is built for **research** into which identity signals survive MAC randomization, 
as groundwork for AntiHunter.

- **Passive by default.** Stages 1–2 only read databases and listen; they emit nothing.
- **Active mode is intrusive and off by default.** When enabled, Stage 3 connects to and
  transmits at a nearby device, is noticeable, may alert that device, and contends with the
  Bluetooth daemon. It stays behind the `activeFp` switch for that reason.

---

## What it does

- **Live radar** — a continuously refreshing list of nearby Wi-Fi + Bluetooth devices with signal
  strength, drawn from the Pineapple's recon databases (no extra scanning of its own).
- **Snapshot** — freezes the current set and enriches every device with stable-identity signals
  (probed-SSID lists, BLE device type, 802.11 fingerprints, …), then clears the list.
- **Compare** — correlates identities across all snapshots and flags the devices that keep
  reappearing (the same device recurring across snapshots), plus low-confidence cross-radio (Wi-Fi↔BT) pairings.
- **Tracker tags** — recognises AirTags, Find My accessories, Samsung SmartTags, Tile, Chipolo,
  Pebblebee, Google Find My Device tags and any tag using the Apple/Google tracker standard. They
  are flagged live on the radar with a **`T`** (instead of `B`) and labelled with the tag type, and
  Compare lists the ones that recur across snapshots (tags away from their owner first). Rules follow
  the AirGuard research app. A tag changes address about every 15 minutes near its owner, so Compare
  counts recurring tag *addresses* and also says how many tags were in view at once.
- **Tracker alert** — the radar vibrates and prints a red line the first time a tag that reports
  "separated from its owner" appears.
- **Tag tools** — open a tracker tag's details in the radar (a `T` row) and act on it:
  - **Find (passive)** — a getting-warmer/colder RSSI meter to physically walk a tag
    down; works even on a tag whose speaker has been disabled, where ringing can't help.
  - **Ring (ACTIVE)** *(opt-in)* — for a tag **separated from its owner**, connect and trigger its
    non-owner "play sound" so it chirps, as the AirGuard app does. AirTags are supported; DULT / third-party Find My / Pebblebee are attempted
    experimentally. (Tile, Chipolo and SmartTag expose no non-owner sound and can't be rung.)
  - **Read info (ACTIVE)** *(opt-in)* — reads the tag's GATT device info (and, experimentally, DULT
    accessory info). The **serial number is not obtainable** as a non-owner — DULT gates it behind a
    physical button hold and returns only an encrypted identifier.
  The active actions are intrusive and stay behind the `activeFp` switch.
- **Dwell & history** — Compare shows how long each identity was present this session (dwell) and
  how many sessions it has been seen across (cross-session memory, auto-expiring after `histDays`).
- **Known-device filtering** — mark your own/authorised devices (one menu press captures everything
  currently around you, or mark a single device from its details) so they are hidden from the live
  radar, device picker and Compare, leaving only the unknowns. The radar header shows how many are
  hidden; raw-MAC entries expire on their own.
- **Auto snapshots, labels and CSV** — snapshots can be taken on a timer and labelled with where they
  were taken; Compare writes a CSV next to its text report.
- **Device detail** — per-device identifiers for manual analysis, including the 802.11 sequence
  number for confirming a MAC rotation by eye.
- **Ignores itself** — the Pineapple's own Wi-Fi and Bluetooth addresses are read at launch (so it
  works on any unit) and never listed, snapshotted or compared.

Every correlation signal is drawn from published academic research — see
[Research implemented](#research-implemented) below.

---

## Screenshots

Captured from a WiFi Pineapple Pager with `tools/screenshot.sh`. Device addresses are blacked out.

| | |
|---|---|
| ![Main menu](docs/img/menu.png)<br>**Main menu** | ![Live radar](docs/img/radar.png)<br>**Live radar** - signal bars, `W` / `B` / `T` flags, and a live alert for a tracker tag away from its owner |
| ![Device list](docs/img/device-list.png)<br>**Device list** (GREEN from the radar) | ![Device details](docs/img/device-details.png)<br>**Device details** - here a Samsung SmartTag |
| ![Device actions](docs/img/device-actions.png)<br>**Per-device actions** for a tracker tag | ![Snapshot label](docs/img/snapshot-label.png)<br>**Labelling a snapshot** |
| ![Compare report](docs/img/compare-report.png)<br>**Compare report** - the summary pop-up after comparing snapshots (captured on an earlier build; the tag line now counts tag addresses) | |

---

## Research implemented

Each technique below is implemented in `payload.sh` and grounded in the cited work. *Stage* refers to
the [three-stage architecture](#how-it-works-three-stages): 1 = passive database enrichment,
2 = passive 802.11 sniff, 3 = active and opt-in (behind `activeFp`).

| # | Technique | Paper | Venue | Where SlipperyPickle uses it |
|--:|-----------|-------|-------|------------------------------|
| 1 | Probed-SSID (PNL) linking | Martin et al., *A Study of MAC Address Randomization in Mobile Devices and When It Fails* | PoPETs 2017 · [arXiv:1703.02874](https://arxiv.org/abs/1703.02874) | Stage 1 + Compare — devices probing the same *uncommon* SSID set are linked across rotated MACs |
| 2 | 802.11 Information-Element fingerprint | Vanhoef et al., *Why MAC Address Randomization is not Enough* | ACM AsiaCCS 2016 | Stage 2 — per-device fingerprint from probe-request IEs, stable across MAC rotation |
| 3 | 802.11 sequence number | Vanhoef et al. (as above) | ACM AsiaCCS 2016 | Stage 2 — captured and shown in device detail for manual rotation confirmation (not auto-merged) |
| 4 | IE-fingerprint rarity rule | Probe-request fingerprinting studies | arXiv:2412.10548, 2408.01578, 2507.02478 (2024–25) | Compare — a fingerprint links identities only when rare (`fpCommon`), since same-model phones share IEs |
| 5 | BLE randomized-address flag / stable-MAC identity | Becker et al., *Tracking Anonymized Bluetooth Devices* | PoPETs 2019 | Stage 1 — public/static Bluetooth addresses are treated as stable identities |
| 6 | Apple Continuity decoding | Martin et al., *Handoff All Your Privacy – A Review of Apple's BLE Continuity Protocol* | PoPETs 2019 | Stage 1 — Find My / Nearby / AirPods / Handoff / AirDrop / iBeacon → device type + OS family |
| 7 | Extended Continuity artifacts *(partial)* | Celosia & Cunche, *Discontinued Privacy: Personal Data Leaks in Apple BLE Continuity Protocols* | PoPETs 2020 | Stage 1 — informs the Continuity type decoding |
| 8 | Advertised service-UUID identification | Zuo, Wen, Lin & Zhang, *Automatic Fingerprinting of Vulnerable BLE IoT Devices with Static UUIDs from Mobile Apps* | ACM CCS 2019 · DOI 10.1145/3319535.3354240 | Stage 1 — service UUIDs identify device types without connecting (e.g. Xiaomi MIoT `0xFE95`) |
| 9 | Vendor / OS identification | Bluetooth SIG Assigned Numbers; IEEE OUI registry; Huawei CloudCampus & HarmonyOS docs | — | Stage 1 — company IDs / OUIs label devices and gate correlation (never a match key) |
| 10 | Tracker-tag detection | Heinrich, Bittner & Hollick, *AirGuard – Protecting Android Users From Stalking Attacks By Apple Find My Devices* | [arXiv:2202.11813](https://arxiv.org/abs/2202.11813) (2022) · [code](https://github.com/seemoo-lab/AirGuard) | Stage 1 + radar `T` + Compare — AirTag / Find My / SmartTag / Tile / Chipolo / Pebblebee / Google FMDN byte rules, incl. "separated from owner" |
| 11 | Standard tracker advertisement (DULT) | Ledvina, Lazarov, Detwiler & Polatkan (Apple & Google), *Detecting Unwanted Location Trackers Accessory Protocol* | IETF DULT working-group draft · [draft-ietf-dult-accessory-protocol-01](https://datatracker.ietf.org/doc/html/draft-ietf-dult-accessory-protocol-01) (Oct 2026; supersedes draft-ledvina-…-03) | Stage 1 — tags advertising service data `0xFCB2` are labelled `DULT-tag`, with "separated" read from the near-owner bit |
| 12 | Persistence-based tag detection | Briggs & Geeng, *BLE-Doubt: Smartphone-Based Detection of Malicious Bluetooth Trackers* | IEEE SafeThings 2022 | Compare — flags tags / devices that persist across separated snapshots |
| 13 | Cross-radio Wi-Fi ↔ Bluetooth co-presence | Longo, Redondi & Cesana, *Pairing Wi-Fi and Bluetooth MAC Addresses Through Passive Packet Capture* | Med-Hoc-Net 2018 | Compare — low-confidence pairing of one device's two radios by RSSI co-presence |
| 14 | GATT service-UUID fingerprint | Celosia & Cunche, *Fingerprinting BLE Devices Based on the Generic Attribute Profile* | ACM IoT S&P 2019 · DOI 10.1145/3338507.3358617 | Stage 3 — **Probe** on a Bluetooth device's detail view |
| 15 | Non-owner "play sound" (ring a tag) | AirGuard (as #10); Roth, Freyer, Hollick & Classen, *AirTag of the Clones: Shenanigans with Liberated Item Finders*; DULT draft (as #11) | WOOT 2022 | Stage 3 — **Ring** on a tag's detail view, for tags separated from their owner |

**Further reading** in [docs/PAPERS.md](docs/PAPERS.md): techniques that are only partially used or
deliberately constrained, techniques that are not feasible on this hardware (and why), Find My /
Offline Finding security research, and related background.

---

## How it works (three stages)

| Stage | Mode | What it does |
|------:|------|--------------|
| **1** | passive, zero-contention | Reads the Pineapple's `recon.db` (Wi-Fi) and `blue5.db` (Bluetooth) and enriches each device: probed-SSID list (PNL), BLE randomized-address flag, device type decoded from manufacturer/service data, DHCP hostname. |
| **2** | passive sniff | A background `tcpdump` on the live monitor interface builds a per-MAC **802.11 Information-Element fingerprint** (stable across MAC rotation) and records the **802.11 sequence number**. |
| **3** | **active, opt-in (off by default)** | From a Bluetooth device's detail view, connects to that device and reads its GATT Device Information + enumerates its service UUIDs (a GATT-profile fingerprint). Intrusive — see below. |

Full design details: **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Radios, bands & protocols

SlipperyPickle is dual-radio. It does not tune or sweep frequencies itself — it reads whatever
**PineAP Recon** captures and classifies each device by the frequency recon reports, plus (Stage 2)
a passive monitor-mode sniff.

| Radio / protocol | Bands | What SlipperyPickle uses |
|------------------|-------|--------------------------|
| **Wi-Fi — IEEE 802.11** | 2.4 GHz, 5 GHz, 6 GHz | From `recon.db`: client MAC, RSSI, frequency/band, and **probed-SSID lists (PNL)**. Stage 2 passively sniffs **probe-request** management frames for the **802.11 Information-Element fingerprint** and **sequence number**. |
| **Bluetooth Low Energy (BLE)** | 2.4 GHz (advertising ch. 37/38/39) | From `blue5.db`: **company ID → vendor** (Apple, Samsung, Google, Microsoft, Huawei, Xiaomi, OnePlus, Oppo, vivo, Realme, Nubia/RedMagic, ZTE, Honor, Meizu, Lenovo/Motorola, Transsion, HMD/Nokia, Nothing, LG, HTC, TCL, Alcatel, Fairphone, Asus, BlackBerry, …), device name, **randomized-vs-public address** flag (`le_random`), **manufacturer-data device types** (Apple Continuity, Samsung, Huawei, Xiaomi/MIoT, Google Fast Pair) and **service UUIDs**. Stage 3 (opt-in) connects over **GATT**. |
| **Bluetooth Classic (BR/EDR)** | 2.4 GHz | From `blue5.db`: device presence, company and name as recorded by the `blue5` daemon. |

The live-radar header shows a per-band breakdown of what's currently in view (e.g. `2.4:60% 5:30%
6:0% BT:10%`). Notes:

- **Band coverage depends on the radios PineAP Recon drives.** The tool recognises and labels
  2.4 / 5 / 6 GHz Wi-Fi, but whether 5/6 GHz devices actually appear depends on the WiFi Pineapple's
  radios and firmware.
- **Stage 2 is single-channel.** The monitor interface is parked on the access-point channel and
  does not hop, so the 802.11 fingerprint/sequence-number capture accrues on one channel over time.
- SlipperyPickle **does not do cellular, Zigbee, LoRa, or sub-GHz** — only Wi-Fi and Bluetooth.

---

## Passive vs. active

A single master switch, `activeFp`, governs everything. Set it in config for the launch default,
or toggle it at runtime from the menu's **Active mode: OFF / ON** item (it asks to confirm and
applies immediately):

```sh
activeFp=false   # default: PASSIVE fingerprinting only
```

- `activeFp=false` (default): Stages 1–2 only. The tool only reads databases and passively
  listens. It does not transmit to or connect to any device; no Probe / Ring / Read info runs.
- `activeFp=true`: unlocks active techniques (today: the Stage 3 GATT probe, and a tag's **Ring**
  and **Read info**; the same flag gates any future active module). Active techniques connect to /
  transmit at a nearby device, may alert it, and contend with the Bluetooth daemon. (A tag's
  **Find** proximity meter is passive and works without active mode.)

The launch banner shows the mode you start in, and the menu's `Active mode:` item shows the
current state.

---

## Requirements

- Hak5 **WiFi Pineapple** with **PineAP Recon running** (this is what populates the Wi-Fi and
  Bluetooth databases SlipperyPickle reads).
- A monitor-mode Wi-Fi interface that is **up** (for the Stage 2 fingerprint; auto-detected).
- Standard on-device tools: `sqlite3`, `awk` (busybox), `tcpdump`, `iw`. For the optional Stage 3:
  `gatttool`. All ship on the Pineapple firmware.

No `gawk`, `python3`, `tshark`, or similar are required — everything runs in busybox + bash.

---

## Install

Copy `payload.sh` to the payload directory on the WiFi Pineapple:

```
/root/payloads/user/reconnaissance/SlipperyPickle/payload.sh
```

You can do this with the Pineapple's web UI file manager, or over SSH to the device's management
address (set your own credentials — none are shipped in this repo). Then launch it from the
payload menu on the device.

See **[docs/USAGE.md](docs/USAGE.md)** for a step-by-step guide and how to read the output.

---

## Quick usage

1. Launch the payload. It comes up **passive-only** and starts the live radar feed.
2. Take a snapshot at a few separated points (different places or times), or turn on
   **Auto snapshot** in the menu.
3. Run **Compare**. Devices seen in ≥ N snapshots are flagged as recurring identities — the
   high-confidence recurring-identity result. Cross-radio pairings are shown separately as
   low-confidence leads.
4. Use **device detail** (green on a device) to inspect one device's identifiers, including its
   probed-SSID list and 802.11 sequence number.

---

## Configuration

All knobs live at the top of `payload.sh` with inline comments. The ones you are most likely to
touch:

| Key | Default | Meaning |
|-----|---------|---------|
| `activeFp` | `false` | Master passive/active switch (see above). |
| `matchThreshold` | `2` | Flag an identity seen in ≥ this many snapshots. |
| `stale` | `120` | Seconds a device stays on the live list. |
| `pnlCommon` | `6` | A probed SSID seen for more than this many identities is treated as "public" and ignored as an identity key. |
| `fpCommon` | `4` | An 802.11 IE fingerprint shared by more than this many identities is treated as a common phone model/OS build and does not merge them. |
| `rssiTol` | `10` | dBm tolerance for cross-radio co-presence. |
| `liveIe` | `true` | Enable the Stage 2 passive 802.11 fingerprint sniff. |
| `histDays` | `14` | Cross-session history forgets an identity not seen for this many days (auto-expiry). |
| `knownMacDays` | `14` | A learned raw MAC is forgotten after this many days (`0` = never). |
| `tagHoldMins` | `20` | A rotating-address tag that keeps one address this long is flagged `[persistent]` and alerted like a separated tag (`0` = off). |
| `rotationLog` | `true` | Log vanished randomized Bluetooth addresses and their possible successors (measurement only; totals appear in the Compare report). |
| `tagAlert` | `true` | Vibrate + red radar line when a separated tracker tag first appears. |
| `autoSnapMins` | `0` | Snapshot every N minutes (`0` = off; also set from the menu). A manual snapshot restarts the timer. |
| `snapLabels` | `Home Work Car …` | Labels offered after a manual snapshot (empty = never ask). |
| `hideKnownLive` | `true` | Also hide learned known devices from the live radar, device picker and tag actions (Compare always hides them). `false` shows everything live. |

The **known-devices list** and **cross-session history** persist in `loot/slipperypickle/known.txt`
and `history.txt`. Populate the known list with **Learn known here**; wipe either store with
**Clear saved data**. Neither needs a MAC typed by hand.

---

## Limitations (honest)

- **Single-channel Stage 2.** The monitor interface is parked on the access-point channel and does
  not hop, so 802.11 fingerprints and sequence numbers accrue slowly and single-channel.
- **Sequence numbers are shown, not auto-merged.** Single-channel capture leaves gaps in the
  counter, so automatic linking on sequence numbers would cause false merges. They are surfaced in
  the detail view for an operator to confirm a rotation manually.
- **Cross-radio pairing is low-confidence.** Signal strength alone cannot separate two devices
  standing next to each other; cross-radio results are ranked leads, not proof.
- **Fully randomized, silent phones can't be tracked passively** — by design. They correctly stay
  as singletons rather than being force-merged.
- **Hostname / OS-version** are not in the recon databases; they only appear for devices that join
  *your* access point (DHCP).

---

## Documentation

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — data sources, the three stages, and the
  correlation engine in depth.
- **[docs/USAGE.md](docs/USAGE.md)** — install, run, and interpret the report.
- **[docs/PAPERS.md](docs/PAPERS.md)** — the research behind every signal, with a table of what is
  implemented and what is not feasible on this hardware (and why).
- **[CHANGELOG.md](CHANGELOG.md)** — version history.

---

## Contributing

Run `bash tests/run_tests.sh` before sending a change (bash + awk only; no radio needed).
See [`CONTRIBUTING.md`](CONTRIBUTING.md). Bug reports, new vendor/OUI mappings, and additional
(responsibly-scoped) fingerprint signals are welcome.

## License

[MIT](LICENSE).
