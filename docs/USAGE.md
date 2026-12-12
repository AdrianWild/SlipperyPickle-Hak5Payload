# Usage

## Prerequisites

- A Hak5 **WiFi Pineapple** with **PineAP Recon enabled and running**. SlipperyPickle reads
  the Wi-Fi and Bluetooth databases that recon populates; with recon off, there is no data to read.
- A monitor-mode Wi-Fi interface that is **up** (for the Stage 2 802.11 fingerprint). It is
  auto-detected; if none is up, Stages 1 and the rest still work and Stage 2 is simply skipped.

## Install

Place `payload.sh` at:

```
/root/payloads/user/reconnaissance/SlipperyPickle/payload.sh
```

Options:

- **Web UI** — use the Pineapple's file manager to upload `payload.sh` into that folder.
- **SSH / SCP** — copy it to the device's management address using the credentials *you* have set on
  your unit. (No credentials or addresses are shipped in this repository.)

Then start it from the payload menu on the device.

## Modes

SlipperyPickle launches **passive-only** (`activeFp=false`). The banner on startup states the mode:

- `MODE: passive only` — reads databases and sniffs passively; does not transmit to any device.
- `MODE: ACTIVE fingerprinting ON` — only when you have set `activeFp=true` in the config.

To enable active mode for one session, use the menu's **Active mode** item (it asks to confirm). To
start in active mode every time, set `activeFp=true` in the config block at the top of `payload.sh`.

## The menu

The menu is a single scrollable list titled **Main Menu**. If the list is taller than the screen,
**scroll down** to reach the lower items.

| Item | Action |
|------|--------|
| Start scan | Open the live radar (continuously refreshing device list). |
| Take snapshot | Freeze and enrich the current device set, then clear the list. |
| Compare snapshots | Correlate identities across all snapshots and produce the report. |
| Learn known here | Add every device currently around you to the known/authorised list, so they are hidden from the live radar, device picker, tag actions and Compare. No MAC typing. Devices with a randomized MAC and no name stay hidden until they rotate to a new MAC. |
| Clear saved data | Wipe the cross-session history or the known-devices list (pick which). |
| Stop & exit | Clean up and quit. |
| Auto snapshot: OFF / N min | Take a snapshot automatically every 5, 15 or 30 minutes while the payload runs (labelled `auto` in the report). A manual snapshot restarts the timer, so the two never land seconds apart. |
| Active mode: OFF / ON | Toggle active (Stage 3) fingerprinting for this session. The label shows the current state; enabling it asks for confirmation. |

In the live radar: the back control returns to the menu; the select control opens the **device
detail** view for a highlighted device. Each row's radio flag is **`W`** (Wi-Fi), **`B`**
(Bluetooth), or **`T`** (a Bluetooth tracker tag — AirTag, SmartTag, …), with the tag type shown
as its label. Closing a device's details opens a short **action menu** for that device (**Back** is
always pre-selected): every device offers **Mark as known (hide)**; a **`T`** device also offers its
tag tools (Find / Ring / Read info); and, with active mode on, a **`B`** device offers Probe.

The first time a tracker tag that reports it is **separated from its owner** appears, the radar
prints a red line and vibrates (once per tag per session; `tagAlert=false` turns this off).

The Pineapple's own addresses (its Wi-Fi interfaces, including its link to your network, and its
Bluetooth adapter) are read at launch and never listed, so the unit does not show up as a device.

## A typical run

1. **Launch** the payload and let the radar populate for a few seconds.
2. **Snapshot** at your current location/time.
3. **Move** — change location, or wait a meaningful interval.
4. **Snapshot** again. Repeat for several separated snapshots (more snapshots = stronger signal).
   Spacing matters: phones change their Bluetooth address every 7-20 minutes, so snapshots more
   than ~20 minutes apart can only re-match a phone through a stable identity (name, hostname,
   probed networks, fingerprint) - never through its random Bluetooth address alone.
5. **Compare.** Read the report.

## Reading the report

The recurring-identities table has two extra columns: **DWELL** (how long the device was present
this session) and **HIST** (`new` = first time ever, `x2`/`x3`… = also seen in that many prior
sessions). A line near the top reports how many **known/authorised** devices were hidden. To build
that known list, stand where your own devices are and press **Learn known here**; to reset the
stored data, use **Clear saved data**.

- **Tracker tags** (first section) — location-tracker tags (AirTag, SmartTag, Tile, …) seen in at
  least `matchThreshold` snapshots. `[separated]` means the tag reports it is away from its owner; a
  separated tag that recurs across snapshots taken at different places is what tracker-detection apps
  such as AirGuard alert on. Open its device detail to watch its live signal and locate it. Tags near
  their owner (for example, other people's keys nearby) are normal. A tag changes address about every
  15 minutes near its owner, so one tag can appear as several addresses over a session: the report
  and the alert give the number of recurring **tag addresses** and the most **tags in view at once**
  (the better estimate of how many physical tags there were).
- **Recurring identities** — the main result. Each line is a device that appeared in at least
  `matchThreshold` of your snapshots, with its best identity label (hostname, BLE name, device type,
  vendor, or a probed-SSID), its OS family, radio, and a representative MAC. A device that recurs
  across several separated snapshots is exactly what this list surfaces.
- **Cross-radio candidates** — low-confidence pairings of a Wi-Fi identity and a Bluetooth identity
  that behaved like two radios of one device (co-present at matching signal). Treat these as leads to
  investigate, not conclusions.

## The device-detail view

Select a device in the radar to see its identifiers:

- vendor / likely OS
- BLE company + name, decoded device type, and whether its address is stable or rotating
- Wi-Fi IE fingerprint
- **Wi-Fi sequence number** — if you see two different MACs with the same IE fingerprint and
  adjacent sequence numbers, that is strong manual evidence they are one device that rotated its MAC
- probed-SSID list (PNL)
- DHCP hostname (if the device is on your access point)

## Tag tools

In the radar, press the select control, pick a tracker tag (a **`T`** row) and close its details;
its action menu includes these tag tools:

- **Find (passive)** — *always available.* Shows a live getting-warmer/colder RSSI meter
  for that one tag, read from the passive feed (no connection). Walk around: `<<< WARMER` means you
  are getting closer, `>>> colder` farther. This works **even on a tag whose speaker was disabled**,
  where ringing it would do nothing. Press the back control to stop.
- **Ring (ACTIVE)** — *needs active mode.* For a tag **separated from its owner**, connects and
  triggers its non-owner "play sound" so it chirps. Only separated tags are connectable to a
  non-owner, so a tag near its owner (or out of range) will not ring. AirTags are supported; **DULT,
  third-party Find My and Pebblebee are attempted but experimental/untested**; Tile, Chipolo and
  Samsung SmartTag cannot be rung (no non-owner sound service).
- **Read info (ACTIVE)** — *needs active mode.* Reads the tag's GATT device info (manufacturer /
  model / firmware) and, experimentally, DULT non-owner accessory info (model / category / battery).
  The **serial number is not obtainable** as a non-owner — DULT requires a physical ~10-second button
  hold on the tag and returns only an encrypted identifier.

## Stage 3 (active) — the GATT probe

With active mode on, the action menu after a Bluetooth device's details (a **`B`** row) gains
**Probe (ACTIVE)**. Probe connects to that device and reads its GATT device information
and service UUIDs. With active mode off the item is not shown.

Active actions (the probe, and a tag's Ring / Read info) are intrusive: they open a connection to
the device, may be noticeable to it, and contend with the Bluetooth daemon. That is why they stay off
behind the `activeFp` switch. A tag's **Find** is passive and needs no active mode.

## Tuning

See the configuration table in the [README](../README.md#configuration) and the inline comments at
the top of `payload.sh`.

## Snapshots, labels and reports

After a manual **Take snapshot** you are asked to label it (`(no label)` is pre-selected; the choices
come from `snapLabels`). Compare lists each snapshot with its time, label and device count, and
writes two files in the session folder: `identities_HHMMSS.txt` (the report shown on screen) and
`identities_HHMMSS.csv` (the same results, one row per tracker / recurring device / cross-radio pair).

## Tags that hold their address

A tag near its owner changes address about every 15 minutes. A rotating-address tag (AirTag, Find
My, DULT, Google) that keeps the **same** address for `tagHoldMins` (20) is shown as `[persistent]`
and alerted like a separated tag, even if its status still says "near owner". Tile, Chipolo and
SmartTag are not included in this rule.

## Rotation experiment

With `rotationLog=true` the session folder gets `rotation.log`, and Compare prints how many
randomized Bluetooth addresses vanished and how many had exactly one possible successor. It is a
measurement to judge whether address-rotation linking would be reliable where you are; nothing is
linked on it.

## Known devices

- **Learn known here** adds everything currently in view **except tracker tags** - a tag is only
  ever hidden deliberately, from its own details screen. The result screen says how many tags it
  left out.
- A Bluetooth name is stored as an identity only when one device in view carries it. Two identical
  TVs or speakers are each hidden by address instead, so marking one never hides the other.
- **Mark as known (hide)** in a device's action menu adds just that device.
- Entries based on a raw MAC are forgotten `knownMacDays` after they were **last seen** (a device
  that keeps one randomized MAC, like your phone on your own Wi-Fi, stays hidden; addresses that
  have gone away expire); hostname, BLE-name and fixed-MAC entries are kept until you clear the list.

## Troubleshooting

The Pineapple discards a payload's error output, so SlipperyPickle keeps its own in
`loot/slipperypickle/error.log` (the last few hundred lines). If a menu or action silently does
nothing, that file says why.

## Screenshots

`tools/screenshot.sh out.png [host]` (run on your computer, needs `ssh` and `python3`) saves the
Pineapple's current screen as a 480x222 PNG. Check an image before sharing it: screens show real
MAC addresses, hostnames and network names.

## Tests

`bash tests/run_tests.sh` checks the embedded awk programs and the list / known-device / compare
logic against fixed inputs. It needs only bash and awk, touches no radio, and runs on the Pineapple
(`bash run_tests.sh /path/to/payload.sh`) or on a desktop.

Each release candidate is also run on a Pager against live recon data. The rc8 soak test drove every
menu option for an hour: no database read failed (about 6% met PineAP's lock and were served by the
lock-free fallback), no warning appeared on screen, memory stayed flat and Stop & exit left nothing
running.

## Cleanup

"Stop & exit" terminates the background processes and removes the tool's temporary files. Snapshots
and the correlation report for the session are retained under the loot directory so you can review
them later.
