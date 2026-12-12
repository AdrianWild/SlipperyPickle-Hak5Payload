#!/bin/bash
# Title: SlipperyPickle
# Author: SlipperyPickle contributors
# Version: 20261211-rc9
# Category: reconnaissance/fingerprinting
# Platform: WiFi Pineapple
#
# Watches nearby Wi-Fi + Bluetooth devices on a live radar, snapshots the current set on demand,
# then finds which DEVICES recur across snapshots - keyed on identity that survives MAC
# randomization, not on raw MACs. Research/validation bench for the AntiHunter ESP32-S3
# perimeter-defense firmware (github.com/lukeswitz/AntiHunter).
#
# DATA (read-only; this payload never scans - PineAP Recon must be running)
#   Wi-Fi  recon.db  wifi_device + ssid   (pineapd)  MAC, RSSI, frequency, probed SSIDs (PNL)
#   BT     blue5.db  bt_device            (blue5)    MAC, RSSI, company, name, le_random, mfr, svcd
#   A resident awk co-process loads the OUI table once and decodes both feeds into $obs.
#
# STAGES   1 = passive database enrichment   2 = passive 802.11 probe-request sniff (liveIe)
#          3 = ACTIVE, opt-in: connects to one chosen device (Probe / Ring / Read info). Off unless
#              activeFp=true (config, or the menu's "Active mode" item).
#
# CONTROLS
#   Main menu: Start scan | Take snapshot | Compare snapshots | Learn known here | Clear saved data |
#              Stop & exit | Active mode | Auto snapshot
#   Radar: RED = menu, GREEN = device list -> details -> that device's actions (Mark as known;
#          tag: Find / Ring / Read info; Bluetooth in active mode: Probe)
#   LED: blue idle, amber working, green done, red recurring device / tracker / error
#
# FILES  loot/slipperypickle/: known.txt, history.txt, error.log (this payload's stderr);
#        per session: snap_NN.raw, labels.txt, identities_*.txt + .csv
#
# DOCS   README.md (overview + research table), docs/ARCHITECTURE.md (how correlation works),
#        docs/USAGE.md, docs/PAPERS.md (every technique -> its source paper). tests/run_tests.sh.

# ============================================================
# CONFIG
# ============================================================
version="20261211-rc9"               # shown on the radar's top line so you can see which build is live
baseDir="/root/loot/slipperypickle"
# --- Live radar (read recon.db + blue5.db) ---
liveWifi=true              # include WiFi devices from recon.db (needs PineAP Recon running)
liveBle=true               # include BT/BLE from blue5.db (PineAP's BT daemon; we never scan)
scanEvery=2                # seconds between background DB-read passes
renderEvery=2              # loop tick: how often the radar re-checks the live set (seconds)
heartbeat=4                # force a refresh at least this often even if nothing changed, so the
                           #   view keeps auto-scrolling (higher=less log growth, raise if it
                           #   ever gets sluggish over a long session; the payload log is append-only)
stale=120                   # keep a device shown for 2 min (longer than one scan pass)
maxRows=12                  # device rows shown
# --- Compare / correlation (used by "Compare snapshots") ---
matchThreshold=2           # flag identities seen in >= N snapshots
rssiTol=10                 # dBm: max signal gap to call a WiFi & BT device "co-located"
xcorrMin=2                 # min shared snapshots for a WiFi+BT pairing to be flagged
pnlCommon=6                # PNL: an SSID probed by > this many identities is "public" (not an identity key)
fpCommon=4                 # IE fingerprint: one shared by > this many identities is a common phone
                           #   model/OS build, not one device, so it does not merge them. Raise it
                           #   to link heavy MAC-rotators more; lower it to avoid merging look-alikes.
xcorrCap=8                 # max cross-radio candidate pairs reported (ranked tightest-RSSI first)
hideKnownLive=true         # also hide learned known/authorised devices from the live radar list,
                           #   device picker and tag actions (Compare always hides them). false = show all.
knownMacDays=14            # known list: a learned raw MAC (randomized devices rotate theirs) is forgotten
                           #   after this many days so stale entries do not pile up. 0 = keep forever.
tagHoldMins=20             # a rotating-address tag (AirTag / Find My / DULT / Google) changes address every
                           #   ~15 min near its owner, so one that keeps the SAME address this long is
                           #   behaving as separated whatever its status bit says -> shown "[persistent]"
                           #   and alerted like a separated tag (DULT accessory draft, sec. 3.5.1). 0 = off.
rotationLog=true           # experiment (CrossLink, CCS 2026): log each randomized Bluetooth address that
                           #   disappears and how many new addresses could be its successor. Measurement
                           #   only - Compare prints the totals; nothing is linked on it.
tagAlert=true              # live radar: vibrate + red line the first time a tracker tag that is
                           #   SEPARATED from its owner shows up (once per tag per session)
autoSnapMins=0             # take a snapshot automatically every N minutes (0 = off). Also set from
                           #   the menu's "Auto snapshot" item.
snapLabels="Home Work Car Transit Shop Outdoors"   # labels offered after a manual snapshot so the
                           #   report says where each was taken ("" = never ask)
histDays=14                # cross-session history: forget an identity not seen for this many days
                           #   (auto-expiry keeps the store bounded + old bystander data from lingering)
liveIe=true                # Stage 2: passive 802.11 IE fingerprint from the live monitor iface (anti-randomization)
# --- MASTER passive/active switch ---------------------------------------------------
# activeFp=false  => PASSIVE fingerprinting ONLY (default). We only READ PineAP's DBs +
#                    passively sniff; we do not transmit to or connect to any nearby device.
# activeFp=true   => ALLOW ACTIVE fingerprinting. Unlocks every active technique (today:
#                    the Stage 3 GATT probe; any future LL-version / SDP / 802.11 active
#                    probe gates on THIS SAME flag). Active = connects to / transmits at a
#                    nearby device, is noticeable, may alert it, and contends with blue5 -
#                    which is why it is off by default.
activeFp=false             # <-- flip to true to enable ACTIVE fingerprinting (default: passive only)

# ============================================================
# ENV / PATHS
# ============================================================
sessionTs="$(date +%Y%m%d-%H%M%S)"
sessionDir="$baseDir/session_$sessionTs"
snapCount=0
mkdir -p "$sessionDir"

# The Pineapple runs payloads with stdout/stderr discarded, so a failing command is invisible.
# Keep stderr in a small rolling log in loot instead (last ~200 lines survive each launch).
errLog="$baseDir/error.log"
if [ -f "$errLog" ] && [ "$(wc -l < "$errLog")" -gt 400 ]; then
    tail -n 200 "$errLog" > "$errLog.tmp" && mv "$errLog.tmp" "$errLog"
fi
exec 2>>"$errLog"
echo "=== $(date '+%F %T') SlipperyPickle v$version started (pid $$) ===" >&2

# Snapshots taken so far this session (counted from the files, so the menu and the background
# auto-snapshot loop always agree).
countSnaps() { ls "$sessionDir"/snap_*.raw 2>/dev/null | wc -l | tr -d ' '; }

ouiFile="/lib/hak5/oui.txt"; [ -f "$ouiFile" ] || ouiFile="/rom/lib/hak5/oui.txt"

isRandomMac() { printf '%s' "$1" | grep -qiE '^[0-9A-F][2367ABEF]:'; }

# Read-only sqlite query: dbQuery <db> <sql>. PineAP's recon daemons write these databases live
# and hold them locked for several seconds at a time (measured: about 1 read in 10 hits "database
# is locked", in runs). So: try a normal read, waiting 1.5 s for the lock; if that fails, read the
# file WITHOUT locking (immutable=1) - it returns the last committed data and neither waits for
# nor delays the daemon. Non-zero only when both attempts fail, i.e. the database really cannot
# be read (missing, or PineAP Recon not running).
dbQuery() {
    timeout 10 sqlite3 -cmd ".timeout 1500" -separator '|' "$1" "$2" 2>/dev/null \
      || timeout 10 sqlite3 -separator '|' "file:$1?immutable=1" "$2" 2>/dev/null
}

# recon.db query with one retry. Output is buffered, so a failed attempt never leaks partial rows.
reconQuery() {
    local out
    out=$(dbQuery "$reconDb" "$1") || { sleep 1; out=$(dbQuery "$reconDb" "$1") || return 1; }
    [ -n "$out" ] && printf '%s\n' "$out"
    return 0
}

vibrate() { local n="${1:-1}" i=0; while [ "$i" -lt "$n" ]; do
    echo 1 >/sys/class/gpio/vibrator/value 2>/dev/null; sleep 0.15
    echo 0 >/sys/class/gpio/vibrator/value 2>/dev/null; sleep 0.1; i=$((i+1)); done; }

# Stop the Stage-2 sniffer this payload started - and only that one. (This used to be
# "killall tcpdump", which also killed any capture the operator or another payload was running.)
killOurSniffer() {
    local pid
    for pid in $(ps w 2>/dev/null | awk '/[t]cpdump/ && /-e -xx -s 0 -l/ && /probe-req/ {print $1}'); do kill "$pid" 2>/dev/null; done
}

cleanup() {
    # Only tear down if WE own the lock. A second copy that refused to start must not kill the
    # running instance's tcpdump/etc or clear its state when its own EXIT trap fires.
    [ "$weOwnLock" = 1 ] || return 0
    killOurSniffer
    echo 0 >/sys/class/gpio/vibrator/value 2>/dev/null
    LED OFF
}
trap cleanup EXIT
trap 'exit 130' INT       # a signal must end the payload (the EXIT trap then cleans up); without
trap 'exit 143' TERM      # the exit it used to clean up and then carry on running, half-dead

# The device's "working..." indicator around a slow step: spinStart "text" ... spinStop
spinId=""
spinStart() { spinId=$(START_SPINNER "$1" 2>/dev/null); }
spinStop()  { [ -n "$spinId" ] && STOP_SPINNER "$spinId" 2>/dev/null; spinId=""; }

# Radar row flag for a source: sets $tag to W (Wi-Fi), B (Bluetooth), T (tracker tag) or ?.
# Sets a variable rather than printing, so the per-row radar loop never forks for it.
radioFlag() { case "$1" in WIFI*|PINEAP*) tag=W;; TAG*) tag=T;; BLE*|BTC*) tag=B;; *) tag="?";; esac; }

# RSSI (dBm) -> 10-char signal bar, like the RECON view. -30=strong .. -90=weak
makeBar() {
    local sig=$1 fill empty
    # accept only a signed integer (rejects "", "-", "--", non-numeric), else a flat bar
    [[ "$sig" =~ ^-?[0-9]+$ ]] || { echo "----------"; return; }
    fill=$(( (sig + 90) / 6 )); [ "$fill" -lt 1 ] && fill=1; [ "$fill" -gt 10 ] && fill=10
    empty=$((10 - fill))                 # fill = filled '#' segments, empty = trailing '.' segments
    # width 0 still prints one '0', so only emit each segment when its count > 0
    [ "$fill" -gt 0 ]  && printf '%0*d' "$fill" 0  | tr '0' '#'
    [ "$empty" -gt 0 ] && printf '%0*d' "$empty" 0 | tr '0' '.'
}

# ============================================================
# LIVE RADAR  (continuous scan + auto-refreshing device list)
# ============================================================
obs="/tmp/slipperypickle_obs"        # EPOCH|MAC|RSSI|SRC|VENDOR|BLECO|BLENAME|FREQ
# Bluetooth source: PineAP's blue5 daemon owns the radio and writes decoded devices
# (mac/rssi/company/name) here. We READ it - never scan - so there is no adapter contention.
blue5Db="/mmc/root/recon/blue5.db"
[ -f "$blue5Db" ] || blue5Db="/root/recon/blue5.db"
pause="/tmp/slipperypickle_pause"
reconDb="/mmc/root/recon/recon.db"; [ -f "$reconDb" ] || reconDb="/root/recon/recon.db"  # pineapd's WiFi results
trackerAwk="/tmp/slipperypickle_tracker.awk"       # shared tracker-tag byte rules (see below)
collectorAwk="/tmp/slipperypickle_collector.awk"   # OUI-resident transform (written at startup)
fpcapAwk="/tmp/slipperypickle_fp.awk"              # 802.11 IE-fingerprint parser (Stage 2)
snapAwk="/tmp/slipperypickle_snap.awk"             # snapshot enrichment merge (PNL/le_random/mfr/host/fp)
cmpAwk="/tmp/slipperypickle_cmp.awk"               # identity correlation (union-find + PNL + cross-radio)
iefp="/tmp/slipperypickle_iefp"                     # MAC|FP accumulated from the live monitor iface
seqf="/tmp/slipperypickle_seq"                      # MAC|seqno (802.11 sequence number, Stage 2 / Vanhoef'16)
leases="/tmp/dhcp.leases"                           # DHCP hostnames (devices on OUR AP only)
knownFile="$baseDir/known.txt"                      # identity tokens of YOUR own/authorized devices (persist)
histFile="$baseDir/history.txt"                     # token<TAB>firstSeen<TAB>lastSeen<TAB>sessions (persist)
alertedTags="/tmp/slipperypickle_alerted"           # MACs of separated tags already alerted this session
snapLockDir="/tmp/slipperypickle_snaplock"          # held while a snapshot / learn builds its records
autoSnapPid=""                                      # background auto-snapshot loop (if enabled)
rotLogFile=""                                       # set at launch when rotationLog=true (session folder)
lockFile="/tmp/slipperypickle.lock"                 # single-instance guard (holds our PID)
weOwnLock=""                                        # set to 1 once we acquire the lock; gates cleanup
ieIface=""                                         # chosen at startup: the monitor iface that is UP
colPid=""; renPid=""; fpcapPid=""
ownMacs=""                                          # this Pager's own addresses (set at launch, never listed)
# The Pineapple can stop a payload with a hard kill, which runs no clean-up. Each background loop
# therefore checks that the main process ($mainPid) is still alive and ends itself if not -
# otherwise an old collector keeps running, feeding the next run's list and printing on its screen.
mainPid=$$
parentGone() { ! kill -0 "$mainPid" 2>/dev/null; }

# Background: feed WiFi (recon.db) + BT (blue5.db) observations into $obs.
# Both radios are read from the two recon daemons' own sqlite DBs - we never scan.
# A naive shell OUI lookup (grep a 40k-line file per device, every pass) was far too slow on
# the WiFi Pineapple CPU. Instead a single PERSISTENT awk coprocess loads the OUI table into
# memory ONCE, then transforms each pass's sqlite rows from its stdin in-memory (no per-device
# forks). We just pipe "W|time|mac|signal|freq" and "B|last_seen|mac|rssi|company|name" lines
# to it and it appends decoded rows to $obs. See $collectorAwk (written at startup).
bgCollector() {
    local now cut w b wfail=0 bfail=0
    coproc awkCo { awk -v OUIFILE="$ouiFile" -v OBS="$obs" -v HOLD="$(( ${tagHoldMins:-0} * 60 ))" -v ROTLOG="$rotLogFile" -v OWN="$ownMacs" -f "$trackerAwk" -f "$collectorAwk"; }
    while :; do
        parentGone && exit 0
        now=$(date +%s); cut=$((now - stale)); w=""; b=""
        # dbQuery already rides out the daemon's lock bursts. Only if a database stays unreadable
        # for 30 passes in a row (about a minute) is something really wrong - say so once then.
        # The counter resets on the next good read.
        if [ "$liveWifi" = true ]; then
            if w=$(dbQuery "$reconDb" "SELECT 'W', max(time), mac, signal, freq FROM wifi_device WHERE time>=$cut GROUP BY mac;"); then wfail=0
            else wfail=$((wfail+1)); [ "$wfail" -eq 30 ] && LOG yellow "Wi-Fi database unreadable for a minute - is PineAP Recon still running?"; fi
        fi
        if [ "$liveBle" = true ] && [ -f "$blue5Db" ]; then
            if b=$(dbQuery "$blue5Db" "SELECT 'B', max(last_seen), mac, rssi, company, replace(replace(replace(CAST(name AS TEXT),char(10),' '),char(13),' '),'|','/'), hex(mfr), hex(svcd), ifnull(svc16,''), max(le_random) FROM bt_device WHERE last_seen>=$cut GROUP BY mac;"); then bfail=0
            else bfail=$((bfail+1)); [ "$bfail" -eq 30 ] && LOG yellow "Bluetooth database unreadable for a minute - is PineAP Recon still running?"; fi
        fi
        {
          [ -n "$w" ] && printf '%s\n' "$w"
          [ -n "$b" ] && printf '%s\n' "$b"
          echo "FLUSH|$now"
        } >&"${awkCo[1]}"
        sleep "$scanEvery"
    done
}

# Background (Stage 2): passively sniff probe-request 802.11 Information Elements on the
# already-live monitor interface (wlan0mon) and accumulate a per-MAC IE fingerprint in $iefp.
# The fingerprint (ordered tag list + HT/VHT/HE/ext/rates/vendor cap bytes) reflects the
# chipset/driver/OS stack, so it stays constant even when the device rotates its MAC
# (Vanhoef 2016 / Martin 2017). Passive monitor capture is non-exclusive - it does NOT contend
# with pineapd. Single-channel (the iface is parked on the AP channel), so it accrues over time.
# The parser ALSO writes the 802.11 sequence number per MAC to $seqf (passed as -v SEQF): the
# counter keeps running across a MAC flip, so it corroborates a rotation for the operator in the
# device detail view (Vanhoef 2016). Not auto-merged (single-channel gaps -> false-merge risk).
bgFpcap() {
    [ "$liveIe" = true ] || return
    [ -n "$ieIface" ] || return
    command -v tcpdump >/dev/null 2>&1 || return
    ( while ! parentGone; do sleep 5; done; killOurSniffer ) &     # stop the sniffer if the payload is hard-killed
    tcpdump -i "$ieIface" -e -xx -s 0 -l 'type mgt subtype probe-req' 2>/dev/null \
      | awk -v SEQF="$seqf" -f "$fpcapAwk" >> "$iefp" 2>/dev/null
}

# Current live set: latest per MAC within stale secs, strongest first -> RSSI|MAC|LABEL
# Current live set: the latest observation per MAC within `stale` seconds, with known/authorised
# devices removed when hideKnownLive=true. Prints full obs rows, then ONE trailer line
# "#HIDDEN|<count>". Shared by the radar list, the header stats and every device picker, so they
# all agree on what is hidden. A device is "known" if ANY of its identifiers is in $knownFile:
#   R:<mac>  raw MAC captured by "Learn known here" (covers randomized-MAC devices until they rotate)
#   M:<mac>  stable (non-random) MAC        B:<company>:<name>  BLE company + advertised name
#   H:<host> DHCP hostname (looked up from the leases file by MAC)
liveLatest() {
    local now cutoff; now=$(date +%s); cutoff=$((now - stale))
    awk -F'|' -v cut="$cutoff" '$1+0 >= cut && $2!="" {print}' "$obs" \
      | sort -t'|' -k2,2 -k1,1nr \
      | awk -F'|' -v knownList="$knownFile" -v leaseFile="$leases" -v hideKnown="$hideKnownLive" '
          BEGIN{
            if(hideKnown=="true"){
              # one entry per line; raw-MAC entries carry "<TAB>learned-epoch" (see pruneKnown)
              while((getline line < knownList) > 0){ split(line, knownField, "\t"); if(knownField[1]!="") known[knownField[1]]=1 }
              close(knownList)
              # leases: "<expiry> <mac> <ip> <hostname> ..." -> hostname by (uppercase) MAC
              while((getline line < leaseFile) > 0){
                nf=split(line, lease, " ")
                if(nf>=4 && lease[4]!="*") hostOf[toupper(lease[2])]=tolower(lease[4])
              }
              close(leaseFile)
            }
          }
          !seen[$2]++ {
            if(hideKnown=="true"){
              mac=$2
              if((("R:" mac) in known) || (("M:" mac) in known) ||
                 ($6!="" && $7!="" && (("B:" $6 ":" tolower($7)) in known)) ||
                 ((mac in hostOf) && (("H:" hostOf[mac]) in known))){ hidden++; next }
            }
            print
          }
          END{ print "#HIDDEN|" hidden+0 }'
}

# ONE pass over the live set for both the header stats and the sorted device rows (the radar used
# to run the whole filter twice per refresh). Output: line 1 = "#STATS|<header text>", then one
# "RSSI|MAC|SRC|LABEL" row per device, strongest first. SRC is WIFI / BLE / BTC, or TAG for a
# tracker tag (label = tag type). A fixed-width sort key keeps plain bytewise 'sort -r' numeric
# (busybox 'sort -n' mis-orders negative numbers); "~STATS" sorts above every digit key.
liveFrame() {
    liveLatest | awk -F'|' '
        /^#HIDDEN/ { hidden=$2+0; next }
        { src=$4; freq=$8+0; total++
          if(src=="BLE"||src=="BTC") bt++; else if(freq>=5925) g6++; else if(freq>=5000) g5++; else g24++
          rssi=$3; if(rssi !~ /^-[0-9]+$/) rssi=-120
          sortKey=200+rssi; if(sortKey<0)sortKey=0; if(sortKey>200)sortKey=200
          label=$5; if($6!="")label=$6; if($7!="")label=$7; if(label==""||label=="?")label="Unknown"
          if($9!=""){ src="TAG"; label=$9 }      # obs field 9 = tracker-tag type
          printf "%03d|%s|%s|%s|%s\n", sortKey, rssi, $2, src, label }
        END{ if(total==0) stats="0 dev"
             else stats=sprintf("%d dev 2.4:%d%% 5:%d%% 6:%d%% BT:%d%%", total, g24*100/total, g5*100/total, g6*100/total, bt*100/total)
             if(hidden>0) stats=stats sprintf(" +%d known", hidden)      # known devices hidden from the list
             print "~STATS|" stats }' \
      | LC_ALL=C sort -r \
      | awk -F'|' 'NR==1 && /^~STATS/ { print "#STATS|" substr($0,8); next } { print $2"|"$3"|"$4"|"$5 }'
}
bandStats()        { liveFrame | sed -n '1s/^#STATS|//p'; }   # header text only

liveSnapshotRows() { liveFrame | sed 1d; }                   # device rows only

# Live alert: the first time a tracker tag that reports "separated from its owner" appears, say so.
checkTagAlerts() {   # rows ("RSSI|MAC|SRC|LABEL" lines)
    local sig mac src lbl why
    while IFS='|' read -r sig mac src lbl; do
        [ "$src" = "TAG" ] || continue
        case "$lbl" in
            *separated*)  why="away from its owner" ;;
            *persistent*) why="same address ${tagHoldMins}+ min (acts separated)" ;;
            *) continue ;;
        esac
        grep -qx "$mac" "$alertedTags" 2>/dev/null && continue
        echo "$mac" >> "$alertedTags"
        LOG red "!! TRACKER TAG $why: ${lbl} ${mac: -8} (${sig} dBm)"
        LOG red "   GREEN > pick its T row > Find to walk it down."
        vibrate 3
    done <<ALERTEOF
$1
ALERTEOF
}

# Background: redraw the list every renderEvery seconds
bgRenderer() {
    local frame stats allRows rows sig mac src lbl bar disp tag rb sigkey lastSig="__init__" lastEmit=0 now
    while :; do
        parentGone && exit 0
        if [ -f "$pause" ]; then sleep 0.4; continue; fi
        frame=$(liveFrame)                                  # one pass: header stats + sorted rows
        stats=${frame%%$'\n'*}; stats=${stats#'#STATS|'}
        case "$frame" in *$'\n'*) allRows=${frame#*$'\n'} ;; *) allRows="" ;; esac
        rows=$(printf '%s\n' "$allRows" | head -n "$maxRows")
        if [ "$tagAlert" = true ]; then
            case "$allRows" in *"|TAG|"*separated*|*"|TAG|"*persistent*) checkTagAlerts "$allRows" ;; esac
        fi
        # The payload LOG is an append-only log with NO screen-clear, and every LOG call forks
        # hak5cmd, so repainting a full frame every tick floods the log and pins the CPU (that is
        # what made it go sluggish over time). We repaint when the VISIBLE list changes OR once per
        # heartbeat (so the view keeps auto-scrolling when idle). The change-signature buckets RSSI
        # to ~10 dB (integer divide, no subprocess) so ordinary signal jitter is not a change.
        sigkey=""
        while IFS='|' read -r sig mac src lbl; do
            [ -z "$mac" ] && continue
            if [ "$sig" -gt -200 ] 2>/dev/null; then rb=$(( sig / 10 )); else rb="x"; fi
            radioFlag "$src"
            sigkey="$sigkey$rb$tag${mac: -8}${lbl:0:10};"
        done <<RENDEREOF
$rows
RENDEREOF
        now=$(date +%s)
        if [ "$sigkey" = "$lastSig" ] && [ $(( now - lastEmit )) -lt "$heartbeat" ]; then
            sleep "$renderEvery"; continue
        fi
        lastSig="$sigkey"; lastEmit="$now"
        # Emit one compact frame: header (delimits frames) + rows, NO blank-line padding
        # (padding only adds lines to an append-only log, it clears nothing).
        # Header must fit the 52-character screen on ONE line, so it carries only the build tag
        # (the part after the date, e.g. "rc5"); the full version is in the launch banner.
        LOG cyan "${version##*-} $stats"
        [ -z "$allRows" ] && [ ! -s "$obs" ] && LOG "   waiting for devices (the first ones take ~10 s)..."
        while IFS='|' read -r sig mac src lbl; do
            [ -z "$mac" ] && continue
            if [ "$sig" -gt -200 ] 2>/dev/null; then bar=$(makeBar "$sig"); disp="$sig"; else bar="----------"; disp="--"; fi
            radioFlag "$src"
            LOG "$(printf '%4s %s %s %s %s' "$disp" "$bar" "$tag" "${mac: -8}" "${lbl:0:10}")"
        done <<RENDEREOF2
$rows
RENDEREOF2
        sleep "$renderEvery"
    done
}

# GREEN: save current live set as an ENRICHED snapshot, then wipe the list.
# Record = SRC|MAC|RND|VENDOR|FP|PROBES|BLECO|BLENAME|MODEL|HOST|OS|RSSI|AP|FIRSTSEEN|LASTSEEN
# Enrichment (all best-effort, snapshot-time only - never in the hot radar loop):
#   PROBES = probed-SSID set (PNL) joined from recon.db  -> survives WiFi MAC rotation
#   RND    = randomized? (WiFi: locally-administered bit; BT: blue5 le_random flag)
#   MODEL  = device type decoded from blue5 mfr/svcd (Apple Continuity type, FastPair, ...)
#   HOST   = DHCP hostname (only devices on OUR AP)
#   FP     = 802.11 IE fingerprint from $iefp (WiFi, Stage 2)
# Build enriched records for the current live set into $1. Sets GLOBAL `warn` to any enrichment
# reads that failed. Shared by snapshotAndClear and learnKnown (does not clear obs or snapCount).
buildRecords() {
    local out="$1" now cutoff base pnl bt lease ie
    now=$(date +%s); cutoff=$((now - stale)); warn=""
    base="/tmp/sp_b.$$"; pnl="/tmp/sp_p.$$"; bt="/tmp/sp_t.$$"; lease="/tmp/sp_l.$$"; ie="/tmp/sp_i.$$"
    : > "$pnl"; : > "$bt"; : > "$lease"; : > "$ie"
    # base: live set per mac -> tagged "D". Keeps the strongest-RSSI row's fields, and also the
    # first/last observation epoch per mac (obs field 1) so Compare can compute dwell time.
    awk -F'|' -v cut="$cutoff" '$1+0>=cut && $2!="" {
        e=$1+0; m=$2; r=$3+0
        if(!(m in f) || e<f[m]) f[m]=e
        if(!(m in l) || e>l[m]) l[m]=e
        if(!(m in rs) || r>rs[m]){ rs[m]=r; src[m]=$4; ven[m]=$5; co[m]=$6; nm[m]=$7 }
      } END{ for(m in rs){ k=toupper(m); gsub(/:/,"",k)
        print "D\t" k "\t" src[m] "\t" m "\t" rs[m] "\t" ven[m] "\t" co[m] "\t" nm[m] "\t" f[m] "\t" l[m] } }' "$obs" > "$base"
    # PNL (probed-SSID set per client MAC) and the AP list, from recon.db.
    # ssid.type: 4/5 = probe request (a client asking for a network), 8 = beacon (an AP
    # announcing its own). Only PROBES are a PNL - counting beacons made every AP look like a
    # client "probing" its own SSID and merged same-SSID APs (mesh / guest nets) into one device.
    # A MAC that beacons is emitted as "A" (access point) so Compare can label it and keep it
    # out of the WiFi<->BT pairing. The AP list reads ssid.bssid directly (no join).
    # Each enrichment read can fail (DB locked / damaged). A failure is recorded in $warn, shown
    # on screen and written to warnings.txt so the Compare report can say what was missing.
    local q
    if [ "$liveWifi" = true ]; then
        if q=$(reconQuery "SELECT upper(w.mac), replace(group_concat(DISTINCT CAST(s.ssid AS TEXT)),'|','/') FROM ssid s CROSS JOIN wifi_device w ON s.wifi_device=w.hash WHERE s.type IN (4,5) AND CAST(s.ssid AS TEXT)<>'' AND w.mac IN (SELECT mac FROM wifi_device WHERE time>=$cutoff) GROUP BY w.mac;"); then
            printf '%s\n' "$q" | awk -F'|' '{k=toupper($1); gsub(/:/,"",k); g=$2; gsub(/,/,";",g); if(g!="") print "P\t" k "\t" g}' > "$pnl"
        else warn="$warn probed-SSID lists;"; fi
        if q=$(reconQuery "SELECT DISTINCT upper(replace(bssid,':','')) FROM ssid WHERE type=8 AND bssid IS NOT NULL AND bssid<>'' AND upper(bssid) IN (SELECT upper(mac) FROM wifi_device WHERE time>=$cutoff);"); then
            printf '%s\n' "$q" | awk '$1!=""{print "A\t" $1}' >> "$pnl"
        else warn="$warn access-point flags;"; fi
    fi
    # BT enrich (le_random + raw mfr/svcd) from blue5.db
    if [ "$liveBle" = true ] && [ -f "$blue5Db" ]; then
        if q=$(dbQuery "$blue5Db" "SELECT upper(mac), max(le_random), hex(mfr), hex(svcd), ifnull(svc16,'') FROM bt_device WHERE last_seen>=$cutoff GROUP BY mac;"); then
            printf '%s\n' "$q" | awk -F'|' '{k=$1; gsub(/:/,"",k); if(k!="") print "B\t" toupper(k) "\t" $2 "\t" $3 "\t" $4 "\t" $5}' > "$bt"
        else warn="$warn Bluetooth device types;"; fi
    fi
    # DHCP hostnames (devices that joined our AP)
    [ -f "$leases" ] && awk '{m=$2; gsub(/:/,"",m); h=$4; if(h=="*")h=""; if(m!="")print "H\t" toupper(m) "\t" h}' "$leases" > "$lease"
    # IE fingerprints (dedup latest per mac)
    [ -f "$iefp" ] && awk -F'|' '{fp[$1]=$2} END{for(m in fp) print "F\t" m "\t" fp[m]}' "$iefp" > "$ie"
    # merge: maps first (fill arrays), then "D" rows emit the full record
    cat "$pnl" "$bt" "$lease" "$ie" "$base" | awk -f "$trackerAwk" -f "$snapAwk" > "$out"
    rm -f "$base" "$pnl" "$bt" "$lease" "$ie"
}

# Only one snapshot / learn may build records at a time (the menu and the auto-snapshot loop share
# the temp files). Waits up to ~15 s for the other one to finish.
snapLock()   { local tries=0; while ! mkdir "$snapLockDir" 2>/dev/null; do tries=$((tries+1)); [ "$tries" -ge 30 ] && return 1; sleep 0.5; done; }
snapUnlock() { rmdir "$snapLockDir" 2>/dev/null; }

# Ask where a manual snapshot was taken (one press; "(no label)" is pre-selected). Prints the label.
pickSnapLabel() {
    [ -n "$snapLabels" ] || return 0
    local label
    # shellcheck disable=SC2086  # snapLabels is a deliberate space-separated list
    label=$(LIST_PICKER "Label this snapshot" "(no label)" $snapLabels "(no label)") || return 0
    [ "$label" = "(no label)" ] || printf '%s' "$label"
}

snapshotAndClear() {   # [auto]  - "auto" = called by the timer: no spinner, no label prompt
    local mode="$1" out deviceCount label
    if ! snapLock; then [ "$mode" = auto ] || LOG yellow "Busy - another snapshot is still being saved."; return; fi
    snapCount=$(( $(countSnaps) + 1 ))
    out=$(printf '%s/snap_%02d.raw' "$sessionDir" "$snapCount")
    [ "$mode" = auto ] || spinStart "Taking snapshot #$snapCount..."
    buildRecords "$out"
    spinStop
    # A manual snapshot restarts the auto-snapshot timer, so an automatic one does not follow a few
    # seconds later (near-duplicate snapshots inflate every "seen in N snapshots" count). Done while
    # we still hold the lock, so the timer loop is never stopped halfway through its own snapshot.
    [ "$mode" = auto ] || startAutoSnap
    deviceCount=$(wc -l < "$out" | tr -d ' ')
    [ "$mode" = auto ] || pruneKnown      # refresh known raw MACs still in view (before the list clears)
    : > "$obs"
    snapUnlock
    if [ "$mode" = auto ]; then label="auto"; else label=$(pickSnapLabel); fi
    echo "$snapCount|$(date +%H:%M)|$label|$deviceCount" >> "$sessionDir/labels.txt"
    LED GREEN; vibrate 1
    LOG green ">>> Snapshot #$snapCount${label:+ [$label]} saved ($deviceCount devices). List cleared."
    if [ -n "$warn" ]; then
        echo "Snapshot #$snapCount is missing:$warn (that database read failed at the time)" >> "$sessionDir/warnings.txt"
        LOG yellow "WARNING: snapshot #$snapCount is missing:$warn"
    fi
}

# Timer-driven snapshots: every <mins> minutes, if any device is in view.
bgAutoSnap() {   # mins
    local mins="$1"
    local waited
    while :; do
        waited=0          # sleep in 10 s steps so the loop notices quickly when the payload has gone
        while [ "$waited" -lt $(( mins * 60 )) ]; do parentGone && exit 0; sleep 10; waited=$((waited+10)); done
        [ -s "$obs" ] && snapshotAndClear auto
    done
}
startAutoSnap() {
    [ -n "$autoSnapPid" ] && kill "$autoSnapPid" 2>/dev/null; autoSnapPid=""
    [ "${autoSnapMins:-0}" -gt 0 ] 2>/dev/null || return 0
    bgAutoSnap "$autoSnapMins" & autoSnapPid=$!
}
setAutoSnap() {
    local choice
    choice=$(LIST_PICKER "Auto snapshot" "Off" "Every 5 min" "Every 15 min" "Every 30 min" "Off") || return
    case "$choice" in
        "Every 5 min") autoSnapMins=5 ;; "Every 15 min") autoSnapMins=15 ;; "Every 30 min") autoSnapMins=30 ;;
        *) autoSnapMins=0 ;;
    esac
    startAutoSnap
    if [ "$autoSnapMins" -gt 0 ]; then LOG green "Auto snapshot every $autoSnapMins min (keeps running in the radar)."
    else LOG green "Auto snapshot off."; fi
}

# Tidy the known-devices file: one line per entry, no duplicates, and forget raw-MAC entries
# ("R:<mac><TAB><learned-epoch>") older than knownMacDays - a randomized device has moved to a new
# MAC long before then. Stable entries (H: / B: / M:) never expire. Older files without a
# timestamp on R: lines are stamped now.
pruneKnown() {
    [ -f "$knownFile" ] || return 0
    awk -F'\t' -v NOW="$(date +%s)" -v DAYS="${knownMacDays:-0}" -v liveFeed="$obs" '
        BEGIN{ # MACs in view right now: a raw-MAC entry that is still being seen is still in use
               # (e.g. your phone keeps one randomized MAC per Wi-Fi network - RFC 9724), so its
               # date is refreshed and only addresses that have really gone away expire.
               while((getline row < liveFeed) > 0){ split(row, field, "|"); if(field[2]!="") inView["R:" field[2]]=1 }
               close(liveFeed) }
        $1=="" { next }
        $1 ~ /^R:/ { learned=$2+0; if(learned==0 || ($1 in inView)) learned=NOW
                     if(!($1 in stamp) || learned>stamp[$1]) stamp[$1]=learned; next }
        { stable[$1]=1 }
        END{ cutoff=NOW-DAYS*86400
             for(entry in stable) print entry
             for(entry in stamp) if(DAYS<=0 || stamp[entry]>=cutoff) printf "%s\t%s\n", entry, stamp[entry] }
    ' "$knownFile" | sort > "$knownFile.tmp" && mv "$knownFile.tmp" "$knownFile"
}

# Mark ONE device (picked in the device list) as known: its raw MAC plus whatever stable identity
# the live feed shows for it. Same entry format as "Learn known here".
markKnown() {   # mac
    local mac="$1"
    awk -F'|' -v M="$mac" -v NOW="$(date +%s)" -v leaseFile="$leases" '
        BEGIN{ while((getline line < leaseFile) > 0){ nf=split(line, lease, " ")
                 if(nf>=4 && toupper(lease[2])==M && lease[4]!="*") host=tolower(lease[4]) }
               close(leaseFile) }
        $2==M { if($6!="") company=$6; if($7!="") name=$7; src=$4 }
        $6!="" && $7!="" { carries[$6 ":" tolower($7) SUBSEP $2]=1 }
        END{ printf "R:%s\t%s\n", M, NOW
             # the name is only an identity if no OTHER device in view carries the same one
             sameName=0; wanted=company ":" tolower(name) SUBSEP
             for(holder in carries) if(index(holder, wanted)==1) sameName++
             if(company!="" && name!="" && sameName<=1) print "B:" company ":" tolower(name)
             if(host!="") print "H:" host
             if(src=="WIFI" && substr(M,2,1) !~ /[2367ABEF]/) print "M:" M }
    ' "$obs" >> "$knownFile"
    pruneKnown
    LOG green "Marked $mac as known - hidden from the list and from Compare."
}

# Add every currently-present device to the known-devices file so it is hidden from Compare and
# (with hideKnownLive=true) from the live radar list, device picker and tag actions. Pointer-driven -
# no MAC typing - and does NOT take a snapshot or clear the live list. Per device it records its
# stable identity tokens (H: hostname / B: BLE company+name / M: non-random MAC - these survive MAC
# rotation and match the correlation engine) plus its raw MAC (R:) so randomized-MAC devices with no
# name are hidden too, until they rotate to a new address.
learnKnown() {
    LED AMBER; LOG blue "Learning current devices as known/authorized..."
    local tmp="/tmp/sp_learn.$$" deviceCount before after tagsSkipped=0 tagNote=""
    before=$([ -f "$knownFile" ] && wc -l < "$knownFile" || echo 0)
    snapLock || { LOG yellow "Busy - a snapshot is still being saved. Try again."; LED BLUE; return; }
    spinStart "Learning devices around you..."
    buildRecords "$tmp"
    snapUnlock
    spinStop
    deviceCount=$(wc -l < "$tmp")
    # Tracker tags are never bulk-learned: an unknown tag in view would be whitelisted along with your
    # own devices. (Hide one deliberately from its details -> "Mark as known".) A Bluetooth name
    # carried by more than one device in view is not written either - it would hide them all.
    tagsSkipped=$(awk -F'|' '$9 ~ /AirTag|FindMy-tag|SmartTag|Tile|Chipolo|Pebblebee|Google-FMDN|DULT-tag/' "$tmp" | wc -l | tr -d ' ')
    awk -F'|' -v NOW="$(date +%s)" '
        { count++; mac[count]=$2; rnd[count]=$3; company[count]=$7; name[count]=$8; model[count]=$9; host[count]=$10
          if($7!="" && $8!="") holders[$7 ":" tolower($8)]++ }
        END{ for(i=1; i<=count; i++){
               if(model[i] ~ /AirTag|FindMy-tag|SmartTag|Tile|Chipolo|Pebblebee|Google-FMDN|DULT-tag/) continue
               if(host[i]!="" && host[i]!="*") print "H:" tolower(host[i])
               if(company[i]!="" && name[i]!="" && holders[company[i] ":" tolower(name[i])]==1) print "B:" company[i] ":" tolower(name[i])
               if(mac[i]!="" && rnd[i]=="0") print "M:" mac[i]
               if(mac[i]!="") printf "R:%s\t%s\n", mac[i], NOW } }' "$tmp" >> "$knownFile"
    deviceCount=$(( deviceCount - tagsSkipped ))
    rm -f "$tmp"
    pruneKnown      # dedupe + expire old raw-MAC entries (rewrites via a temp file; busybox sort has no -o)
    after=$(wc -l < "$knownFile" 2>/dev/null)
    LED GREEN; vibrate 1
    [ "${tagsSkipped:-0}" -gt 0 ] && tagNote="
$tagsSkipped tracker tag(s) in view were NOT learned - if one is yours, open its details and
choose Mark as known."
    PROMPT "Learned ${deviceCount:-0} devices as known (${before:-0} -> ${after:-0} entries).
They are now hidden from the live list and from Compare.$tagNote
(A device with a randomized MAC and no name stays hidden only until it rotates to a new MAC;
those raw-MAC entries are forgotten after $knownMacDays days.
Undo with Clear saved data -> Known-devices list.)"
}

# Clear persistent data (pointer-driven, with confirm). Covers both the cross-session history
# and the known-devices list - this is how you reset the stored data without a keyboard.
clearHistory() {
    local c
    c=$(LIST_PICKER "Clear saved data?" "Cross-session history" "Known-devices list" "Cancel" "Cancel")
    case "$c" in
        "Cross-session history") rm -f "$histFile"; LOG green "Cross-session history cleared." ;;
        "Known-devices list")    rm -f "$knownFile"; LOG green "Known-devices list cleared." ;;
        *)                       LOG green "Nothing cleared." ;;
    esac
}

doCompare() {
    snapCount=$(countSnaps)
    if [ "$snapCount" -lt 2 ]; then
        LED RED; ERROR_DIALOG "Need >=2 snapshots (have $snapCount). Move, press GREEN again."
        sleep 1; LED BLUE; return
    fi
    LED AMBER; LOG blue "Correlating identities across $snapCount snapshots..."
    spinStart "Comparing $snapCount snapshots..."
    local report="$sessionDir/identities_$(date +%H%M%S).txt"

    # Merge all snapshots, tag each record with its snapshot index.
    local master="/tmp/slipperypickle_master.$$"; : >"$master"
    local f idx
    for f in "$sessionDir"/snap_*.raw; do
        idx=$(basename "$f" | grep -oE '[0-9]+')
        sed "s/^/${idx}|/" "$f" >> "$master"
    done

    # Correlation runs in $cmpAwk (written at startup). Union-find over STRONG identity
    # tokens that survive MAC rotation: H:hostname  B:company:name
    # M:stable-MAC (WiFi global bit / BT le_random=0), plus two RARE-value unions: devices
    # that probe the same uncommon SSID set (PNL, Martin 2017) or share an uncommon IE
    # fingerprint are linked even across rotated MACs. Then a mutual-nearest-neighbour
    # cross-radio pass (Longo 2018) that skips access points. See $cmpAwk.
    awk -F'|' -v TH="$matchThreshold" -v NS="$snapCount" -v TOL="$rssiTol" \
        -v XMIN="$xcorrMin" -v CMN="$pnlCommon" -v FCM="$fpCommon" -v XCAP="$xcorrCap" \
        -v KNOWN="$knownFile" -v HIST="$histFile" -v COUNTED="$sessionDir/history_counted.txt" -v NOW="$(date +%s)" \
        -f "$cmpAwk" "$master" > "${master}.out"

    local flagged xcount tcount tsep kcount tagPeak tagWords TAB; TAB=$(printf '\t')
    # Tags change address (about every 15 min near their owner), so one tag can recur as several
    # addresses over a session. The most tags present in any single snapshot is the honest lower
    # bound on how many physical tags there are - report both numbers, never addresses as "tags".
    tagPeak=$(for f in "$sessionDir"/snap_*.raw; do awk -F'|' '$9 ~ /AirTag|FindMy-tag|SmartTag|Tile|Chipolo|Pebblebee|Google-FMDN|DULT-tag/' "$f" | wc -l; done | sort -n | tail -1 | tr -d ' ')
    read -r flagged xcount tcount tsep kcount < <(awk '$1=="FLAGGED"{f=$2} $1=="CROSS"{x=$2} $1=="TRACKERS"{t=$2; s=$3} $1=="KNOWN"{k=$2} END{print f+0, x+0, t+0, s+0, k+0}' "${master}.out")
    {
        echo "=== SlipperyPickle identity correlation ==="
        echo "Session   : $sessionDir"
        echo "Date      : $(date)"
        echo "Snapshots : $snapCount   Thresh: $matchThreshold   RSSI tol: ${rssiTol}dBm"
        [ -s "$sessionDir/labels.txt" ] && awk -F'|' '{ printf "   #%s  %s  %-9s %s devices\n", $1, $2, ($3==""?"-":$3), $4 }' "$sessionDir/labels.txt"
        if [ -s "$sessionDir/warnings.txt" ]; then
            echo
            echo "!! INCOMPLETE DATA - some links may be missing:"
            sed 's/^/   /' "$sessionDir/warnings.txt"
        fi
        [ "${kcount:-0}" -gt 0 ] && echo "Known/authorized devices hidden: $kcount  (add: 'Learn known here'; reset: 'Clear saved data')"
        echo
        echo "-- Tracker tags seen in >= $matchThreshold snapshots (AirTag/SmartTag/Tile/...) --"
        if [ "${tcount:-0}" -gt 0 ]; then
            echo "$tcount tag addresses recurred. Tags change address (~every 15 min near their owner),"
            echo "so one tag shows up as several addresses: at most ${tagPeak:-?} tag(s) were in view at once."
            printf '%-7s %-28s %s\n' "SEEN" "TAG" "MAC"
            echo "---------------------------------------------------------------------"
            grep '^t' "${master}.out" | cut -f2- | while IFS="$TAB" read -r sn tg mc; do
                printf '%-7s %-28s %s\n' "$sn" "$tg" "$mc"
            done
            echo "[separated] = the tag reports it is away from its owner. A separated tag that"
            echo "recurs across snapshots taken at different places is what AirGuard flags as"
            echo "an unwanted tracker. The device-detail view shows its live signal to locate it."
        else
            echo "(none)"
        fi
        echo
        echo "-- Recurring identities (same radio, >= $matchThreshold snaps) --"
        echo "   DWELL = time present this session; HIST = sessions seen (x2 = also a prior run)"
        printf '%-6s %-20s %-6s %-4s %-6s %-4s %s\n' "SEEN" "IDENTITY" "OS" "RAD" "DWELL" "HIST" "MAC"
        echo "---------------------------------------------------------------------"
        grep '^f' "${master}.out" | cut -f2- | while IFS="$TAB" read -r sn lbl os rd mc dw ss; do
            if [ "${dw:-0}" -lt 60 ] 2>/dev/null; then dwm="<1m"; else dwm="$(( dw / 60 ))m"; fi
            if [ "${ss:-1}" -gt 1 ] 2>/dev/null; then hist="x$ss"; else hist="new"; fi
            printf '%-6s %-20s %-6s %-4s %-6s %-4s %s\n' "$sn" "${lbl:0:20}" "${os:0:6}" "$rd" "$dwm" "$hist" "$mc"
        done
        echo
        if [ -s "$sessionDir/rotation.log" ]; then
            echo "-- Bluetooth address-rotation experiment (measurement only, nothing is linked) --"
            awk -F'|' '{ total++; if($4==1) one++; else if($4==0) none++; else many++ }
                END{ printf "   %d randomized addresses vanished: %d had exactly one possible successor,\n   %d had none, %d had several. (One = linking would be unambiguous here.)\n", total, one, none, many }' "$sessionDir/rotation.log"
            echo
        fi
        echo "-- Cross-radio candidates (WiFi+BT co-present - LOW confidence) --"
        if [ "${xcount:-0}" -gt 0 ]; then
            printf '%-7s %-5s %-18s %-18s %s\n' "CO-SEEN" "~dB" "WiFi-id" "BT-id" "MAC w / b"
            echo "---------------------------------------------------------------------"
            grep '^x' "${master}.out" | cut -f2- | while IFS="$TAB" read -r sn dl wl bl wm bm; do
                printf '%-7s %-5s %-18s %-18s %s / %s\n' "$sn" "$dl" "${wl:0:18}" "${bl:0:18}" "$wm" "$bm"
            done
        else
            echo "(none - no WiFi/BT pair was a mutual RSSI match in >= $xcorrMin snaps)"
        fi
        echo
        echo "NOTE: cross-radio pairs are ranked LEADS (same signal strength in every shared"
        echo "      snapshot), not proof. The recurring-identity list above is the reliable result."
    } > "$report"

    # Machine-readable copy of the same results (spreadsheets / feeding AntiHunter test data).
    awk -F'\t' -v NS="$snapCount" '
        function quoted(text){ gsub(/"/, "\"\"", text); return "\"" text "\"" }
        BEGIN{ print "kind,seen,snapshots,label,os,radio,mac,mac2,dwell_s,sessions,rssi_gap_db" }
        $1=="t" || $1=="f" || $1=="x" { split($2, seenOf, "/") }
        $1=="t" { print "tracker,"     seenOf[1] "," NS "," quoted($3) ",,BLE," $4 ",,,," }
        $1=="f" { print "recurring,"   seenOf[1] "," NS "," quoted($3) "," quoted($4) "," $5 "," $6 ",," $7 "," $8 "," }
        $1=="x" { print "cross_radio," seenOf[1] "," NS "," quoted($4 " + " $5) ",,MIX," $6 "," $7 ",,," $3 }
    ' "${master}.out" > "${report%.txt}.csv"

    # Fold this session's identity tokens into the cross-session history store, then expire
    # anything not seen in histDays. Store line = token<TAB>firstSeen<TAB>lastSeen<TAB>sessions.
    awk -F'\t' '$1=="k"{print $2}' "${master}.out" | sort -u > "${master}.tok"
    # Read the existing history in BEGIN (robust to an empty/missing file - the FNR==NR idiom
    # breaks when the first file is empty), fold in this session's tokens, expire old entries.
    # A token is counted once per SESSION, however many times Compare is run in it
    # ($sessionDir/history_counted.txt remembers the tokens this session has already added).
    awk -v NOW="$(date +%s)" -v DAYS="$histDays" -v HF="$histFile" -v CF="$sessionDir/history_counted.txt" '
        BEGIN{ while((getline L < HF)>0){ n=split(L,A,"\t"); if(n>=4 && A[1]!=""){
                 f[A[1]]=A[2]; l[A[1]]=A[3]; s[A[1]]=A[4] } } close(HF)
               while((getline L < CF)>0) counted[L]=1; close(CF) }
        { t=$0; if(t==""){next}
          if(t in f){ l[t]=NOW; if(!(t in counted)) s[t]=s[t]+1 }
          else { f[t]=NOW; l[t]=NOW; s[t]=1 } }
        END{ cut=NOW-DAYS*86400
          for(t in f){ if(l[t]+0>=cut) printf "%s\t%s\t%s\t%s\n", t, f[t], l[t], s[t] } }
    ' "${master}.tok" > "${histFile}.new" 2>/dev/null && mv "${histFile}.new" "$histFile"
    cat "${master}.tok" >> "$sessionDir/history_counted.txt"
    sort -u "$sessionDir/history_counted.txt" > "${master}.cnt" && mv "${master}.cnt" "$sessionDir/history_counted.txt"
    rm -f "$master" "${master}.out" "${master}.tok"

    spinStop
    tagWords="at most ${tagPeak:-?} tag(s) in view at once"
    if [ "${tsep:-0}" -gt 0 ]; then
        LED RED; vibrate 3
        ALERT "SlipperyPickle: $tsep separated-tag address(es) recurring ($tagWords)" "$(head -n 30 "$report")"
    elif [ "${tcount:-0}" -gt 0 ]; then
        LED RED; vibrate 2
        ALERT "SlipperyPickle: $tcount tag address(es) recurring ($tagWords)" "$(head -n 30 "$report")"
    elif [ -n "$flagged" ] && [ "$flagged" -gt 0 ]; then
        LED RED; vibrate 2
        ALERT "SlipperyPickle: $flagged recurring device(s)${xcount:+  (+$xcount x-radio cand.)}" "$(head -n 30 "$report")"
    elif [ "${xcount:-0}" -gt 0 ]; then
        LED AMBER; vibrate 1
        ALERT "SlipperyPickle: $xcount cross-radio candidate(s)" "$(head -n 30 "$report")"
    else
        LED GREEN; vibrate 1
        ALERT "SlipperyPickle" "Nothing recurred across $matchThreshold+ of $snapCount snapshots.
$report"
    fi
    LOG green "Report: $report (+ .csv)"
    PROMPT "$(cat "$report")"
    LED BLUE
}

# ============================================================
# DEVICE IDENTIFIERS (GREEN from radar)
# ============================================================
# Detail for one MAC, read from the live observation buffer ($obs:
#   EPOCH|MAC|RSSI|SRC|VENDOR|BLECO|BLENAME)
detailLine() { [ -n "$2" ] && details="$details
$1: $2"; }
showDeviceDetailLive() {   # mac [radio]
    local mac="$1" radio="$2" rnd vendor company name rssi src freq liveTag band details=""
    local nkey pnl2 fp2 seq2 host2 btrow lerand2 decoded dtype2 os2 battery2 wantWifi=1 wantBt=1
    # A Wi-Fi device needs no Bluetooth lookup and vice versa - skipping the other radio's database
    # scan is what makes this screen open quickly. (Unknown radio: look up both.)
    case "$radio" in WIFI*|PINEAP*) wantBt=0 ;; TAG*|BLE*|BTC*) wantWifi=0 ;; esac
    nkey=$(printf '%s' "$mac" | tr -d ':' | tr 'a-f' 'A-F')
    # what the live feed currently holds for this MAC
    IFS='|' read -r vendor company name rssi src freq liveTag <<LIVEEOF
$(awk -F'|' -v M="$mac" '$2==M { if($5!="" && $5!="?") ven=$5; if($6!="") co=$6; if($7!="") nm=$7
        if($3!="" && $3!="-99") rssi=$3; src=$4; if($8+0>0) freq=$8; tagType=$9 }
      END{ print ven "|" co "|" nm "|" rssi "|" src "|" freq "|" tagType }' "$obs")
LIVEEOF
    [ -n "$src" ] || { if [ "$wantWifi" = 0 ]; then src=BLE; else src=WIFI; fi; }
    # The "second hex digit" rule for a randomized MAC only holds for Wi-Fi. For Bluetooth the
    # address type comes from blue5 (the BT-addr line below), so no Wi-Fi-style line is shown.
    case "$src" in
        BLE*|BTC*) rnd="" ;;
        *) if isRandomMac "$mac"; then rnd="(randomized/private)"; else rnd="(global / real)"; fi ;;
    esac
    # Probed-SSID list (PNL) - the anti-randomization WiFi identity
    [ "$wantWifi" = 1 ] && pnl2=$(reconQuery "SELECT group_concat(DISTINCT CAST(ssid AS TEXT)) FROM ssid WHERE type IN (4,5) AND CAST(ssid AS TEXT)<>'' AND wifi_device IN (SELECT hash FROM wifi_device NOT INDEXED WHERE upper(replace(mac,':',''))='$nkey');")
    # BT: le_random (trackable?) + raw manufacturer / service data
    [ "$wantBt" = 1 ] && btrow=$(dbQuery "$blue5Db" "SELECT max(le_random), upper(hex(mfr)), upper(hex(svcd)), ifnull(svc16,'') FROM bt_device WHERE upper(replace(mac,':',''))='$nkey' ORDER BY last_seen DESC LIMIT 1;")
    # Same decoder as the snapshot: one optional B row + one D row in, one record out; take its
    # device type (field 9, incl. tracker tags) and OS family (field 11).
    decoded=$( { [ -n "$btrow" ] && printf '%s\n' "$btrow" | awk -F'|' -v K="$nkey" '{print "B\t" K "\t" $1 "\t" $2 "\t" $3 "\t" $4}'
                 printf 'D\t%s\t%s\t%s\t\t%s\t%s\t%s\t\t\n' "$nkey" "$src" "$mac" "$vendor" "$company" "$name"; } \
               | awk -f "$trackerAwk" -f "$snapAwk")
    dtype2=$(printf '%s' "$decoded" | cut -d'|' -f9); os2=$(printf '%s' "$decoded" | cut -d'|' -f11)
    case "$dtype2" in *separated*) dtype2="$dtype2  << tracker tag, away from its owner";; esac
    [ "$os2" = "tag" ] && os2=""
    if [ -n "$btrow" ]; then
        lerand2=$(printf '%s' "$btrow" | cut -d'|' -f1)
        # AirPods-family "proximity pairing" advert (Apple Continuity type 0x07, Celosia 2020 /
        # Martin 2019): two bud battery nibbles + a case nibble, each in 10% steps (15 = unknown).
        battery2=$(printf '%s' "$btrow" | cut -d'|' -f2 | awk '
            function level(digit,  v){ v=index("0123456789ABCDEF", digit)-1; return (v>=0 && v<=10) ? v*10 "%" : "?" }
            substr($0,1,10)=="4C00071901" && length($0)>=20 {
                printf "buds ~%s / ~%s, case ~%s (approx.)", level(substr($0,17,1)), level(substr($0,18,1)), level(substr($0,20,1)) }')
    fi
    # 802.11 IE fingerprint (stable across MAC rotation) and sequence number (Vanhoef'16)
    [ "$wantWifi" = 1 ] && [ -f "$iefp" ] && fp2=$(grep -i "^$nkey|" "$iefp" 2>/dev/null | tail -1 | cut -d'|' -f2)
    [ "$wantWifi" = 1 ] && [ -f "$seqf" ] && seq2=$(grep -i "^$nkey|" "$seqf" 2>/dev/null | tail -1 | cut -d'|' -f2)
    # DHCP hostname (only if on our AP)
    [ -f "$leases" ] && host2=$(awk -v M="$nkey" '{m=$2;gsub(/:/,"",m); if(toupper(m)==M && $4!="*" && $4!="")print $4}' "$leases" 2>/dev/null | tail -1)
    if [ "${freq:-0}" -ge 5925 ] 2>/dev/null; then band="6GHz"; elif [ "${freq:-0}" -ge 5000 ] 2>/dev/null; then band="5GHz"
    elif [ "${freq:-0}" -gt 0 ] 2>/dev/null; then band="2.4GHz"; fi
    detailLine "Vendor" "$vendor";  detailLine "Likely OS" "$os2"
    [ -n "$company$name" ] && detailLine "BLE" "$company $name"
    detailLine "Signal" "${rssi:+$rssi dBm}"; detailLine "Seen via" "$src"; detailLine "Band" "$band"
    detailLine "Type" "$dtype2";    detailLine "Battery" "$battery2"
    case "$liveTag" in *persistent*) detailLine "Address" "unchanged ${tagHoldMins}+ min - behaves like a tag away from its owner" ;; esac
    [ "$lerand2" = "0" ] && detailLine "BT-addr" "PUBLIC (stable - trackable)"
    [ "$lerand2" = "1" ] && detailLine "BT-addr" "random (rotates)"
    detailLine "Hostname" "$host2"; detailLine "WiFi-FP" "${fp2:0:46}"
    detailLine "WiFi-seq" "${seq2:+$seq2 (802.11 seqno; adjacent seq on another MAC = same device)}"
    detailLine "Probed(PNL)" "$pnl2"
    PROMPT "== Device identifiers ==
MAC: $mac${rnd:+
$rnd}$details"
}

# Device picker (pop-up list). GREEN opens identifiers, RED backs out.
deviceBrowser() {
    local rows macs srcs lbls sig mac src lbl pick tag i selMac selSrc selLbl
    while true; do
        # rebuilt each time round, so a device just marked as known drops out of the list
        rows=(); macs=(); srcs=(); lbls=()
        while IFS='|' read -r sig mac src lbl; do
            [ -z "$mac" ] && continue
            [ "$sig" -gt -200 ] 2>/dev/null || sig="--"
            radioFlag "$src"
            macs+=("$mac"); srcs+=("$src"); lbls+=("$lbl")   # full MAC + type for the detail view
            rows+=("$(printf '%4s %s %s %s' "$sig" "$tag" "${mac: -8}" "${lbl:0:7}")")   # a pop-up row shows 23 characters
        done < <(liveSnapshotRows)
        if [ ${#rows[@]} -eq 0 ]; then PROMPT "No devices in view.
Let it scan a few seconds, then try again."; return; fi
        pick=$(LIST_PICKER "Devices" "${rows[@]}" "${rows[0]}") || return
        # map the chosen compact row back to its full MAC / type / label
        selMac=""; selSrc=""; selLbl=""; i=0
        while [ $i -lt ${#rows[@]} ]; do
            [ "${rows[$i]}" = "$pick" ] && { selMac="${macs[$i]}"; selSrc="${srcs[$i]}"; selLbl="${lbls[$i]}"; break; }
            i=$((i+1))
        done
        [ -n "$selMac" ] || continue
        showDeviceDetailLive "$selMac" "$selSrc"
        deviceActions "$selMac" "$selSrc" "$selLbl"
    done
}

# ============================================================
# LIVE RADAR mode:  RED = menu,  GREEN = device identifiers
# ============================================================
radar() {
    rm -f "$pause"
    bgRenderer & renPid=$!
    local btn
    while true; do
        btn=$(WAIT_FOR_INPUT)
        case "$btn" in
            B|BACK)              # RED -> back to menu (scanning keeps running)
                kill "$renPid" 2>/dev/null; renPid=""; touch "$pause"; pruneKnown; return ;;
            A|RIGHT)             # GREEN -> view device identifiers, then resume radar
                kill "$renPid" 2>/dev/null; renPid=""; touch "$pause"
                deviceBrowser
                rm -f "$pause"; bgRenderer & renPid=$! ;;
        esac
    done
}

# ============================================================
# STAGE 3 (ACTIVE / INTRUSIVE, opt-in) - GATT model read
# ============================================================
# Connect to ONE chosen BLE device and read its GATT Device Information Service
# (manufacturer / model / firmware) AND enumerate its primary service
# UUIDs - the GATT-profile fingerprint that is stable across BLE address rotation
# (Celosia 2019, "Fingerprinting BLE Devices Based on the GATT Profile"). This is NOT
# passive: it opens a connection to a nearby device, contends with blue5 for hci0,
# and may surface a connection hint on that device. Experimental, UNTESTED against
# third parties, and only reachable when the master activeFp=true. Default off (passive only).
gattRead() {  # mac uuid16 -> ascii value (hex->printable via busybox-safe lookup)
    timeout 8 gatttool -b "$1" --char-read -u "0x$2" 2>/dev/null \
      | sed -n 's/.*value: *//p' | head -1 \
      | awk 'function hx(c){return index("0123456789abcdef",tolower(c))-1}
             {v=""; for(i=1;i<=NF;i++){c=hx(substr($i,1,1))*16+hx(substr($i,2,1)); if(c>=32&&c<127)v=v sprintf("%c",c)} print v}'
}
gattServices() {  # mac -> space-joined primary service UUIDs (GATT fingerprint, Celosia 2019)
    timeout 10 gatttool -b "$1" --primary 2>/dev/null \
      | sed -n 's/.*uuid: *//p' | tr 'A-F' 'a-f' | tr '\n' ' '
}
# Stage 3 probe of ONE Bluetooth device, opened from its device-detail view (active mode only).
probeDevice() {   # mac
    local mac="$1" name man mod fw svc
    command -v gatttool >/dev/null 2>&1 || { PROMPT "gatttool not present."; return; }
    LED AMBER; LOG yellow "ACTIVE: connecting $mac (intrusive)..."
    spinStart "Probing ${mac: -8}... (can take up to a minute)"
    name=$(gattRead "$mac" 2a00); man=$(gattRead "$mac" 2a29)
    mod=$(gattRead "$mac" 2a24);  fw=$(gattRead "$mac" 2a26)
    svc=$(gattServices "$mac")
    spinStop
    PROMPT "== GATT probe $mac ==
Name: ${name:-?}
Manufacturer: ${man:-?}
Model: ${mod:-?}
Firmware: ${fw:-?}
Services(GATT-fp): ${svc:-?}
(blank = refused connection / not readable)"
    LED BLUE
}


# ============================================================
# STAGE 3 (ACTIVE / INTRUSIVE, opt-in) - RING / PAGE a tracker tag
# ============================================================
# A location tag that is SEPARATED from its owner advertises connectable and exposes a
# non-owner GATT "play sound" path (the Apple/Google DULT standard; the AirGuard research
# app connects and triggers it the same way). We connect and write the sound trigger so a
# separated tag chirps and you can physically find it. This is ACTIVE and intrusive -
# it opens a connection, transmits, may surface a hint on the tag, and contends with blue5 for
# the radio - so it is gated on the master activeFp switch, exactly like the GATT probe.
# Only tags in the SEPARATED state are connectable to a non-owner, so only those can be rung.
# Byte rules from the AirGuard app (github.com/seemoo-lab/AirGuard):
#   AirTag : service 7DFC9000-7D1C-4951-86AA-8D9728F8D66C,
#            characteristic 7DFC9001-7D1C-4951-86AA-8D9728F8D66C, write one byte 0xAF, no handshake.
# DULT / third-party Find My / Pebblebee use a notify + timed-stop handshake that gatttool's
# one-shot mode can't drive cleanly; those are recognised but not yet wired to ring here.
ringAirTag() {   # mac -> 0 on success; discover the sound-char value handle, then write 0xAF
    local mac="$1" line vh
    # AirTags use a random advertising address; try random first, then public as a fallback.
    line=$(timeout 12 gatttool -b "$mac" -t random --characteristics 2>/dev/null \
           | grep -i '7dfc9001-7d1c-4951-86aa-8d9728f8d66c' | head -1)
    [ -n "$line" ] || line=$(timeout 12 gatttool -b "$mac" --characteristics 2>/dev/null \
           | grep -i '7dfc9001-7d1c-4951-86aa-8d9728f8d66c' | head -1)
    vh=$(printf '%s' "$line" | sed -n 's/.*char value handle = \(0x[0-9a-fA-F]*\).*/\1/p')
    [ -n "$vh" ] || return 1
    timeout 10 gatttool -b "$mac" -t random --char-write-req -a "$vh" -n af 2>/dev/null | grep -qi 'written successfully' && return 0
    timeout 10 gatttool -b "$mac" --char-write-req -a "$vh" -n af 2>/dev/null | grep -qi 'written successfully' && return 0
    return 1
}
# --- shared interactive-GATT helpers for the handshake-based tag actions --------------------
# The device has no expect/python, so we drive `gatttool -I` by feeding it timed commands on
# stdin (sleeps pace connect -> enable-indications -> write -> listen -> disconnect). This is
# inherently fragile and is UNTESTED against real DULT / third-party Find My / Pebblebee tags
# (none were in view to validate on) - experimental, and gated behind activeFp like all active work.

# Resolve a characteristic's value handle + its CCCD (0x2902) handle for a UUID (one connection).
# Prints "<valueHandle> <cccdHandle>" (cccd empty if the characteristic has none).
gattHandles() {   # mac uuid(lowercase, full 128-bit)
    timeout 15 gatttool -b "$1" -t random --char-desc 2>/dev/null | awk -v U="$2" '
        { h=""; if(match($0,/0x[0-9a-fA-F]+/)) h=substr($0,RSTART,RLENGTH)
          u=""; if(match(tolower($0),/uuid[ :=]+[0-9a-f-]+/)){ u=substr(tolower($0),RSTART,RLENGTH); sub(/.*[ :=]/,"",u) } }
        u==U && vh=="" { vh=h; found=1; next }
        found && cc=="" && u ~ /^0000?2902/ { cc=h }
        END{ print vh" "cc }'
}

# One interactive gatttool session: connect, optionally enable CCCD indications, write <value> to
# the value handle, listen for an indication/notification, disconnect. Echoes gatttool output.
gattSession() {   # mac valueHandle cccdHandle valueHex [listenSecs]
    local mac="$1" vh="$2" cc="$3" val="$4" listen="${5:-6}"
    { printf 'connect\n'; sleep 3
      [ -n "$cc" ] && { printf 'char-write-req %s 0200\n' "$cc"; sleep 1; }
      printf 'char-write-req %s %s\n' "$vh" "$val"; sleep "$listen"
      printf 'disconnect\nexit\n'
    } | timeout $((listen + 12)) gatttool -b "$mac" -t random -I 2>&1
}

# DIS read for a tag (random address). uuid16 -> printable ASCII value.
gattReadTag() {   # mac uuid16
    timeout 8 gatttool -b "$1" -t random --char-read -u "0x$2" 2>/dev/null \
      | sed -n 's/.*value: *//p' | head -1 \
      | awk 'function hx(c){return index("0123456789abcdef",tolower(c))-1}
             {v=""; for(i=1;i<=NF;i++){c=hx(substr($i,1,1))*16+hx(substr($i,2,1)); if(c>=32&&c<127)v=v sprintf("%c",c)} print v}'
}

activeOffMsg() { PROMPT "ACTIVE mode is OFF (passive-only).
Enable it from the menu (Active mode) to connect to the tag.
(ACTIVE: connects to the tag, transmits, and contends with blue5.)"; }

# #3 - ring/page the selected tag. AirTag = one-byte 0xAF (no handshake). DULT / third-party Find
# My / Pebblebee = write the start opcode to their non-owner characteristic via the indication
# handshake (experimental). Tile/Chipolo/SmartTag expose no non-owner sound service (per AirGuard).
ringSelected() {   # mac lbl
    local mac="$1" lbl="$2" char val vh cc out
    LED AMBER; LOG yellow "ACTIVE: ringing $mac ($lbl) - intrusive..."
    case "$lbl" in
        *AirTag*)
            if ringAirTag "$mac"; then
                LOG green "Sound triggered on $mac - listen for the tag."
                PROMPT "Ring sent to $mac ($lbl).
If it is separated from its owner it should be chirping now.
(Silence = owner nearby, out of range, or it refused the connection.)"
            else
                LOG red "Could not ring $mac."
                PROMPT "Couldn't ring $mac. Tags ring only while SEPARATED from their owner;
it may be near its owner, out of range, or blue5 is holding the radio."
            fi
            LED BLUE; return ;;
        *FindMy*)    char="4f860003-943b-49ef-bed4-2f730304427a"; val="010003" ;;  # AirGuard fd44 path
        *DULT*)      char="8e0c0001-1d68-fb92-bf61-48377421680e"; val="0003"   ;;  # DULT Sound_Start 0x0300 (LE)
        *Pebblebee*) char="00002c02-0000-1000-8000-00805f9b34fb"; val="01"     ;;  # AirGuard Pebblebee
        *) PROMPT "Ringing isn't available for '$lbl'.
(Tile, Chipolo and Samsung SmartTag expose no non-owner sound service.)"; LED BLUE; return ;;
    esac
    set -- $(gattHandles "$mac" "$char"); vh="$1"; cc="$2"
    if [ -z "$vh" ]; then
        PROMPT "No non-owner sound characteristic for '$lbl' found on $mac.
It may not implement that profile, or is not connectable (near its owner / out of range)."
        LED BLUE; return
    fi
    out=$(gattSession "$mac" "$vh" "$cc" "$val" 7)
    if printf '%s' "$out" | grep -qi 'written successfully\|Indication\|Notification'; then
        LOG green "Sound command sent to $mac."
        PROMPT "Sound command sent to $mac ($lbl).
EXPERIMENTAL (untested against a real $lbl). If it is separated it should chirp (~5-30 s)."
    else
        LOG red "Ring failed on $mac."
        PROMPT "Ring failed on $mac - no write/indication confirmation.
It may be near its owner, out of range, not implement non-owner sound, or blue5 holds the radio."
    fi
    LED BLUE
}

# #1 - read a tag's identity. DIS (manufacturer/model/firmware) is a plain read; the DULT
# non-owner accessory info (model/category/battery) uses the opcode+indication handshake and is
# experimental. NOTE: a non-owner CANNOT read the serial - DULT gates it behind a physical 10 s
# button hold and returns only an encrypted identifier.
readTagInfoDult() {   # mac -> decoded lines (or empty)
    local mac="$1" vh cc out
    set -- $(gattHandles "$mac" "8e0c0001-1d68-fb92-bf61-48377421680e"); vh="$1"; cc="$2"
    [ -z "$vh" ] && return 0
    out=$({ printf 'connect\n'; sleep 3
            [ -n "$cc" ] && { printf 'char-write-req %s 0200\n' "$cc"; sleep 1; }
            printf 'char-write-req %s 0500\n' "$vh"; sleep 2   # Model Name   (resp 0x0805)
            printf 'char-write-req %s 0600\n' "$vh"; sleep 2   # Accessory Cat (resp 0x0806)
            printf 'char-write-req %s 0c00\n' "$vh"; sleep 2   # Battery Level (resp 0x080c)
            printf 'disconnect\nexit\n'
          } | timeout 30 gatttool -b "$mac" -t random -I 2>&1)
    printf '%s' "$out" | awk '
      function hx(c){return index("0123456789abcdef",tolower(c))-1}
      /value:/ { line=$0; sub(/.*value: */,"",line); n=split(line,b," "); if(n<2) next
         op=b[2] b[1]; txt=""
         for(i=3;i<=n;i++){ c=hx(substr(b[i],1,1))*16+hx(substr(b[i],2,1)); if(c>=32&&c<127) txt=txt sprintf("%c",c) }
         v1=(n>=3)? hx(substr(b[3],1,1))*16+hx(substr(b[3],2,1)) : -1
         if(op=="0805") printf "Model: %s\n", txt
         else if(op=="0806") printf "Accessory category: %d\n", v1
         else if(op=="080c"){ split("Full Medium Low Critical",bn," "); printf "Battery: %s\n", (v1>=0&&v1<=3)?bn[v1+1]:v1 } }'
}
readTagInfo() {   # mac lbl
    local mac="$1" lbl="$2" name man mod fw dult info
    LED AMBER; LOG yellow "ACTIVE: reading $mac ($lbl) - intrusive..."
    spinStart "Reading $lbl... (can take up to a minute)"
    name=$(gattReadTag "$mac" 2a00); man=$(gattReadTag "$mac" 2a29)
    mod=$(gattReadTag "$mac" 2a24);  fw=$(gattReadTag "$mac" 2a26)
    info="== Tag info $mac ==
$lbl
Name: ${name:-?}
Manufacturer: ${man:-?}
Model: ${mod:-?}
Firmware: ${fw:-?}"
    dult=$(readTagInfoDult "$mac")
    [ -n "$dult" ] && info="$info
-- DULT non-owner (experimental) --
$dult"
    spinStop
    LED BLUE
    PROMPT "$info
(No serial: a non-owner can't read it - DULT needs a physical 10 s button hold and returns only
an encrypted identifier. Blank fields = tag refused the connection / not separated.)"
}

# #2 - passive proximity "hot/cold" finder for one tag. Reads the tag's latest RSSI from the
# collector's $obs feed (no connection, fully passive) and shows a getting-warmer/colder meter.
# Works even on a tag whose speaker was disabled (where Ring can't help). RED stops it.
bgFinder() {   # mac lbl
    local mac="$1" lbl="$2" r last="" bar arrow rb lastrb="__" now lastEmit=0
    while :; do
        parentGone && exit 0
        [ -f "$pause" ] && { sleep 0.4; continue; }
        r=$(awk -F'|' -v M="$mac" '$2==M && $3 ~ /^-[0-9]+$/ {v=$3} END{print v}' "$obs" 2>/dev/null)
        now=$(date +%s)
        if [ -n "$r" ]; then
            bar=$(makeBar "$r"); rb=$(( r / 5 ))
            if [ -n "$last" ]; then
                if   [ "$r" -gt "$last" ] 2>/dev/null; then arrow="<<< WARMER (closer)"
                elif [ "$r" -lt "$last" ] 2>/dev/null; then arrow=">>> colder (farther)"
                else arrow="= steady"; fi
            else arrow="(move to compare)"; fi
            # repaint only when the RSSI bucket changes or once per heartbeat (append-only log)
            if [ "$rb" != "$lastrb" ] || [ $(( now - lastEmit )) -ge "$heartbeat" ]; then
                LOG cyan "FIND $lbl  ${mac: -8}   (RED=stop)"
                LOG "$(printf '%5s dBm  %s  %s' "$r" "$bar" "$arrow")"
                lastrb="$rb"; lastEmit="$now"
            fi
            last="$r"
        else
            if [ $(( now - lastEmit )) -ge "$heartbeat" ]; then
                LOG cyan "FIND $lbl  ${mac: -8}   (RED=stop)"
                LOG "   -- no recent advert (tag silent / out of range) --"; lastEmit="$now"
            fi
        fi
        sleep 2
    done
}
findTag() {   # mac lbl
    local mac="$1" lbl="$2" btn fpid
    rm -f "$pause"
    LOG cyan "Proximity finder: $lbl  ${mac: -8}   RED = stop"
    bgFinder "$mac" "$lbl" & fpid=$!
    while true; do
        btn=$(WAIT_FOR_INPUT)
        case "$btn" in B|BACK) kill "$fpid" 2>/dev/null; return;; esac
    done
}

# Action menu shown after ANY device's details (radar -> GREEN -> pick a row). What it offers
# depends on the device: a tracker tag (T) gets Find / Ring / Read info, a Bluetooth device (B)
# gets Probe while active mode is on, and every device gets "Mark as known". "Back" is always the
# pre-selected item, so a quick press never starts an active connection or hides a device.
deviceActions() {   # mac src lbl
    local mac="$1" src="$2" lbl="$3" act options
    while true; do
        options=()
        case "$src" in
            TAG*)      options+=("Find (passive)" "Ring (ACTIVE)" "Read info (ACTIVE)") ;;
            BLE*|BTC*) [ "$activeFp" = true ] && options+=("Probe (ACTIVE)") ;;
        esac
        options+=("Mark as known (hide)" "Back")
        act=$(LIST_PICKER "Device ${mac: -8}" "${options[@]}" "Back") || return
        case "$act" in
            "Find (passive)") findTag "$mac" "$lbl" ;;
            "Ring (ACTIVE)")             if [ "$activeFp" = true ]; then ringSelected "$mac" "$lbl"; else activeOffMsg; fi ;;
            "Read info (ACTIVE)")        if [ "$activeFp" = true ]; then readTagInfo "$mac" "$lbl"; else activeOffMsg; fi ;;
            "Probe (ACTIVE)") probeDevice "$mac" ;;
            "Mark as known (hide)")      markKnown "$mac"; return ;;
            *)                           return ;;
        esac
    done
}

# ============================================================
# MENU HUB (pop-up list; shown on launch and when RED pressed in radar)
# ============================================================
# LIST_PICKER signature:  LIST_PICKER <title> <opt1> <opt2> ... <optN> <default>
# The LAST arg is the DEFAULT (pre-selected option, shown with a filled circle) and MUST repeat
# one of the options. If it is OMITTED, the binary eats the last REAL option as the default and
# that option vanishes from the list (this looked like "the menu is truncated / no More item").
# So every LIST_PICKER call ends with an explicit default. The list scrolls when it is long.

# Turn ACTIVE mode ON from the menu, with a confirmation (it is intrusive). Mutates the global
# activeFp so the change persists for the rest of the session.
enableActive() {
    local c
    c=$(LIST_PICKER "Enable ACTIVE mode?" "Yes - go ACTIVE" "No - stay passive" "No - stay passive")
    [ "$c" = "Yes - go ACTIVE" ] || { LOG green "Stayed passive (Stages 1-2 only)."; return; }
    activeFp=true
    LOG red "ACTIVE mode ON - device details now offer Probe (Bluetooth) and a tag's Ring / Read info."
}

menu() {
    local choice modeItem autoItem
    while true; do
        if [ "$activeFp" = true ]; then modeItem="Active mode: ON"; else modeItem="Active mode: OFF"; fi
        if [ "${autoSnapMins:-0}" -gt 0 ] 2>/dev/null; then autoItem="Auto snapshot: ${autoSnapMins} min"; else autoItem="Auto snapshot: OFF"; fi
        # Flat, titled, SCROLLABLE list - scroll down to reach items below the screen. Per-device
        # actions (Bluetooth probe, tag Find / Ring / Read info) live on each device's detail view.
        choice=$(LIST_PICKER "Main Menu" "Start scan" "Take snapshot" "Compare snapshots" "Learn known here" "Clear saved data" "Stop & exit" "$modeItem" "$autoItem" "Start scan") || continue
        case "$choice" in
            "Start scan")                 radar ;;
            "Take snapshot")              snapshotAndClear ;;
            "Compare snapshots")          doCompare ;;
            "Learn known here")           learnKnown ;;
            "Clear saved data")           clearHistory ;;
            "Active mode: OFF")           enableActive ;;
            "Active mode: ON")            activeFp=false; LOG green "ACTIVE mode OFF - passive only (Stages 1-2)." ;;
            "Auto snapshot: "*)           setAutoSnap ;;
            "Stop & exit")                LOG green "Stopping SlipperyPickle."; pruneKnown; cleanupLive; cleanup; exit 0 ;;
        esac
    done
}

# ============================================================
# MAIN
# ============================================================
# Bluetooth needs no scanner of our own: PineAP Recon's blue5 daemon owns the radio and
# writes decoded devices to blue5.db, which bgCollector reads each pass. If the DB isn't
# there yet, blue5 (PineAP Recon) simply isn't running - warn, same as we do for WiFi.
if [ "$liveBle" = true ] && [ ! -f "$blue5Db" ]; then
    LOG yellow "Bluetooth needs PineAP Recon (blue5) running - blue5.db not found yet."
fi
# Single-instance guard: a second copy would collide with this one on the shared /tmp files
# (collector/parser awks, $obs). Refuse to start if another live instance holds the lock; a
# stale lock from a crashed run (its PID no longer alive) is taken over. Must run BEFORE we
# touch any shared state, and cleanup() / cleanupLive() are gated on weOwnLock so this refusal
# path never disturbs the instance that is actually running.
if [ -f "$lockFile" ] && kill -0 "$(cat "$lockFile" 2>/dev/null)" 2>/dev/null; then
    LOG red "Already running (pid $(cat "$lockFile" 2>/dev/null)) - not starting a second copy."
    ERROR_DIALOG "SlipperyPickle is already running. Close the other copy first."
    exit 1
fi
echo $$ > "$lockFile"; weOwnLock=1
# No other instance is alive (checked above), so any collector / parser / sniffer still running
# belongs to an earlier run that was killed without clean-up. Stop them before starting our own.
for stalePid in $(ps w 2>/dev/null | grep -E '[O]BS=/tmp/slipperypickle_obs|[s]lipperypickle_fp[.]awk' | awk '{print $1}'); do kill "$stalePid" 2>/dev/null; done
killOurSniffer

: > "$obs"; rm -f "$pause" "$alertedTags"; rmdir "$snapLockDir" 2>/dev/null
pruneKnown        # drop expired raw-MAC entries from the known list

cleanupLive() {
    # Only our own instance may tear down the shared /tmp state (a refused second copy must not
    # delete the running instance's collector/parser awk files - that was the two-copy foot-gun).
    [ "$weOwnLock" = 1 ] || return 0
    kill "$colPid" "$renPid" "$fpcapPid" "$autoSnapPid" 2>/dev/null
    # stop the resident collector + fp-parser awks (killing the parent closes their stdin so
    # they EOF, but match by name too so a stray never leaks an OUI/parser awk across relaunches).
    for p in $(ps w 2>/dev/null | grep -E '[O]BS=/tmp/slipperypickle_obs|[s]lipperypickle_fp[.]awk' | awk '{print $1}'); do
        kill "$p" 2>/dev/null
    done
    killOurSniffer                        # the Stage-2 IE sniffer (ours only)
    rm -f "$pause" "$obs" "$obs.t" "$trackerAwk" "$collectorAwk" "$fpcapAwk" "$snapAwk" "$cmpAwk" "$iefp" "$seqf" \
          "$alertedTags" "$lockFile" /tmp/sp_b.* /tmp/sp_p.* /tmp/sp_t.* /tmp/sp_l.* /tmp/sp_i.* 2>/dev/null
    rmdir "$snapLockDir" 2>/dev/null
}
trap 'cleanupLive; cleanup' EXIT

# Tracker-tag decoder shared by the collector (radar "T" flag) and the snapshot enrichment, so
# the byte rules exist exactly once. Loaded ahead of either program: awk -f "$trackerAwk" -f ...
cat > "$trackerAwk" <<'TRKEOF'
# one hex byte "A7" -> 167 (busybox awk has no strtonum); -1 if not hex
function hb(s,  a,b){ a=index("0123456789ABCDEF",substr(s,1,1)); b=index("0123456789ABCDEF",substr(s,2,1))
  if(a==0||b==0) return -1; return (a-1)*16+(b-1) }
# blue5 stores svcd as raw advertising structures: <len><0x16><uuid LE><data>... Return the
# data of the structure for 16-bit service UUID u (e.g. "FD5A"), or "NONE" if absent.
function sdata(svcd,u,  p,n,len,uu){ p=1; n=length(svcd)
  while(p+5<=n){ len=hb(substr(svcd,p,2)); if(len<1) break
    if(substr(svcd,p+2,2)=="16" && len>=3){ uu=substr(svcd,p+6,2) substr(svcd,p+4,2)
      if(uu==u) return substr(svcd,p+8,(len-3)*2) }
    p=p+2+len*2 }
  return "NONE" }
# svc16 is a comma list of advertised 16-bit service UUIDs, e.g. "FEF3" or "1105,110A"
function has16(svc16,u){ return index("," svc16 ",", "," u ",")>0 }
# Location-tracker tags. Byte rules follow the AirGuard app (Heinrich et al., arXiv 2202.11813;
# github.com/seemoo-lab/AirGuard) and the Apple/Google DULT draft (service data 0xFCB2).
# "[separated]" = the tag reports it is away from its owner (it keeps one address for about a day).
function tracker(mfr,svcd,svc16,  ln,st,dt,sep,d,b0){
  if(substr(mfr,1,6)=="4C0012" && length(mfr)>=10){        # Apple Find My (offline finding)
    ln=substr(mfr,7,2); st=hb(substr(mfr,9,2)); if(st<0) return ""
    dt=int(st/16)%4; sep=(ln=="19")                       # (status & 0x30)>>4; len 0x19 = separated
    if(dt==1) return "AirTag" (sep?" [separated]":"")
    if(dt==2) return "FindMy-tag" (sep?" [separated]":"") # third-party Find My accessory
    return "" }                                           # 0 = iPhone/Mac, 3 = AirPods: not tags
  d=sdata(svcd,"FD5A")                                    # Samsung SmartTag: data[0] & 0xF8 == 0x10
  if(d!="NONE"){ b0=hb(substr(d,1,2)); if(b0>=0 && int(b0/8)==2) return "SmartTag" }
  d=sdata(svcd,"FEED"); if(substr(d,1,4)=="0200") return "Tile"
  if(has16(svc16,"FE33")) return "Chipolo"
  if(has16(svc16,"FA25") || sdata(svcd,"FA25")!="NONE") return "Pebblebee"
  d=sdata(svcd,"FEAA")                                    # Google Find My Device network frames
  if(substr(d,1,2)=="40") return "Google-FMDN"
  if(substr(d,1,2)=="41") return "Google-FMDN [separated]"
  d=sdata(svcd,"FCB2")            # DULT draft: data = network-id byte, then a byte whose lowest
  if(d!="NONE"){ b0=hb(substr(d,3,2))   #   bit is 1 near the owner and 0 when separated from them
    return "DULT-tag" ((length(d)>=4 && b0>=0 && b0%2==0) ? " [separated]" : "") }
  return "" }
TRKEOF

# Write the resident OUI-transform awk program the collector coprocess runs.
# Loads the OUI table once (BEGIN), then for each "W|..."/"B|..." line on stdin appends a
# decoded "EPOCH|MAC|RSSI|SRC|VENDOR|BLECO|BLENAME|FREQ" row to $obs; "FLUSH|t" flushes.
cat > "$collectorAwk" <<'AWKEOF'
function normmac(s,  u){
  gsub(/[ \t\r]/,"",s); u=toupper(s)
  if(u ~ /^[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]:[0-9A-F][0-9A-F]$/) return u
  if(u ~ /^[0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F][0-9A-F]$/)
     return substr(u,1,2)":"substr(u,3,2)":"substr(u,5,2)":"substr(u,7,2)":"substr(u,9,2)":"substr(u,11,2)
  return ""
}
BEGIN{
  # Load the OUI vendor table ONCE. Lines are TAB-delimited ("AA:BB:CC<TAB>Vendor Name"); the
  # key is the 8-char prefix, the value is the first word of the vendor. Splitting on a fixed
  # tab FS (getline into fields) is ~30% faster than a regex split per line, which matters
  # because this ~40k-line load is the radar's cold-start cost before the first devices appear.
  FS="\t"
  while((getline < OUIFILE) > 0){
     if($2=="") continue
     k=toupper(substr($1,1,8)); if(k in oui) continue
     g=$2; sub(/[ \t].*/,"",g); sub(/[.,]+$/,"",g); oui[k]=g
  }
  close(OUIFILE)
  comp["76"]="Apple"; comp["117"]="Samsung"; comp["224"]="Google"; comp["6"]="Microsoft"
  comp["637"]="Huawei"; comp["343"]="Xiaomi/Huami"; comp["911"]="Xiaomi"; comp["301"]="Sony"; comp["89"]="Nordic"
  # Chinese Android OEM BLE company IDs (Bluetooth SIG assigned numbers). RedMagic = Nubia;
  # Redmi has no own ID (it is Xiaomi, 911). Tecno/Infinix/itel share Transsion.
  comp["1839"]="OnePlus"; comp["1946"]="Oppo"; comp["2103"]="Vivo"; comp["2212"]="Realme"
  comp["2250"]="Nubia"; comp["2392"]="ZTE"; comp["2502"]="Honor"; comp["3790"]="Honor"
  comp["939"]="Meizu"; comp["709"]="Lenovo"; comp["1260"]="Motorola"; comp["8"]="Motorola"; comp["2370"]="Transsion"
  # Other handset makers (SIG company IDs). Mostly Android; Jolla = Sailfish; legacy IDs kept too.
  comp["3275"]="Nothing"; comp["3267"]="HMD/Nokia"; comp["1"]="Nokia"; comp["196"]="LG"; comp["749"]="HTC"
  comp["3014"]="TCL"; comp["36"]="Alcatel"; comp["4298"]="Fairphone"; comp["3649"]="Asus"; comp["60"]="BlackBerry"
  comp["481"]="Jolla"; comp["86"]="SonyEricsson"; comp["162"]="Vertu"; comp["982"]="Yota"; comp["384"]="Gigaset"
  comp["398"]="Google"
  # This Pager's own Wi-Fi / Bluetooth addresses: it hears itself (its link to your network shows up
  # as the strongest Wi-Fi "device"), so they are dropped here, before the radar, snapshots or Compare.
  ownCount=split(toupper(OWN), ownList, ","); for(i=1;i<=ownCount;i++) if(ownList[i]!="") own[ownList[i]]=1
  FS="|"; lc=0
}
# Rotation experiment (measurement only): when a randomized Bluetooth address has been silent for
# 45 s, count the new randomized addresses that first appeared from 4 s before to 40 s after its
# last sighting at a similar signal (+-8 dB) - i.e. how often a "successor" would be unambiguous.
# One line per vanished address: lastSeen|address|rssi|candidateCount|candidate(if exactly one)
function rotationCheck(now,  addr,other,candidates,only){
  for(addr in bleLast){ if(now-bleLast[addr] < 45) continue
    candidates=0; only=""
    for(other in bleFirst){ if(other==addr || bleFirst[other]==0) continue
      if(bleFirst[other] >= bleLast[addr]-4 && bleFirst[other] <= bleLast[addr]+40 &&
         bleRssi[other]-bleRssi[addr] <= 8 && bleRssi[addr]-bleRssi[other] <= 8){ candidates++; only=other } }
    print bleLast[addr] "|" addr "|" bleRssi[addr] "|" candidates "|" (candidates==1 ? only : "") >> ROTLOG
    vanished[addr]=1 }
  for(addr in vanished){ delete bleFirst[addr]; delete bleLast[addr]; delete bleRssi[addr]; delete vanished[addr] }
  close(ROTLOG)
}
$1=="FLUSH"{
  if(ROTLOG!="") rotationCheck($2+0)
  passes++
  if(lc>=1500){ close(OBS); system("tail -n 1000 " OBS " > " OBS ".t 2>/dev/null && mv " OBS ".t " OBS); lc=0 }
  else close(OBS)
  next
}
# Input rows:  W | time | mac | signal | freq                                     (from recon.db)
#              B | last_seen | mac | rssi | company | name | mfr | svcd | svc16 | le_random  (blue5.db)
# Locals: m = normalized MAC, v = OUI vendor, s = signal, co = BLE company name, nm = device name,
#         tg = tracker-tag type (empty if not a tag). lc = rows written since last trim; OBS = $obs.
$1=="W"{ m=normmac($3); if(m=="" || (m in own)){next} v=oui[substr(m,1,8)]; s=($4==""?"-99":$4); print $2"|"m"|"s"|WIFI|"v"|||"$5 >> OBS; lc++; next }
$1=="B"{ m=normmac($3); if(m=="" || (m in own)){next} v=oui[substr(m,1,8)]; s=($4==""?"-99":$4); co=($5 in comp)?comp[$5]:""; nm=$6; gsub(/\|/,"",nm);
  tg=tracker(toupper($7),toupper($8),toupper($9));    # field 9 = tracker type (empty if not a tag) -> radar "T"
  if(tg!=""){                       # a rotating-address tag still on the address we first saw HOLD seconds ago
    if(!(m in tagFirst)) tagFirst[m]=$2+0
    if(HOLD>0 && tg !~ /separated/ && tg ~ /^(AirTag|FindMy-tag|DULT-tag|Google-FMDN)/ && ($2+0)-tagFirst[m] >= HOLD) tg=tg " [persistent]"
  } else if(ROTLOG!="" && $10=="1"){ # randomized non-tag address: remember first / last sighting for rotationCheck
    if(!(m in bleLast)) bleFirst[m]=(passes==0 ? 0 : $2+0)   # 0 = already there at launch, never a "successor"
    bleLast[m]=$2+0; bleRssi[m]=s+0 }
  print $2"|"m"|"s"|BLE|"v"|"co"|"nm"||"tg >> OBS; lc++; next }
AWKEOF

# Stage 2 IE-fingerprint parser: reconstruct each probe-request frame from tcpdump -xx,
# strip radiotap + 24-byte 802.11 header, walk the IEs, emit "MAC|O:<tagorder>#<capbytes>".
# Pure busybox-awk hex (no strtonum). Prints only when a MAC's fingerprint first appears
# or changes, so $iefp stays small. Validated against live wlan0mon probe-reqs.
cat > "$fpcapAwk" <<'FPEOF'
# Vars: H  = the probe-request frame as one lowercase hex string (accumulated from tcpdump -xx);
#       sa = source MAC; rtl = radiotap-header length; hx(c) = one hex digit -> 0..15;
#       b(H,p) = the byte at offset p of H; lo/hi = the two sequence-control bytes; seq = seqno.
function hx(c){ return index("0123456789abcdef", tolower(c)) - 1 }
function b(H,p,  s){ s=substr(H,p*2+1,2); if(length(s)<2) return -1; return hx(substr(s,1,1))*16 + hx(substr(s,2,1)) }
function finish(  rtl,p,total,tag,len,order,caps,fp,lo,hi,seq){
  if(sa=="" || H=="") return
  rtl=b(H,2)+b(H,3)*256; p=rtl+24; total=int(length(H)/2); order=""; caps=""
  # 802.11 sequence number: Sequence Control is 2 bytes at header offset 22-23 (LE);
  # the top 12 bits are the frame seqno, which keeps incrementing across a MAC change
  # (Vanhoef 2016). Written per-MAC to SEQF (latest wins) for manual rotation analysis.
  lo=b(H,rtl+22); hi=b(H,rtl+23)
  if(lo>=0 && hi>=0 && SEQF!=""){ seq=int((lo + hi*256)/16); print toupper(sa) "|" seq >> SEQF; seqn++
    # SEQF is append-only (one line per probe-request); bound it so it can't fill tmpfs/RAM.
    # Only the latest line per MAC is ever read, so keeping the last 300 is plenty.
    if(seqn>=800){ close(SEQF); system("tail -n 300 " SEQF " > " SEQF ".t 2>/dev/null && mv " SEQF ".t " SEQF); seqn=0 }
    else fflush(SEQF) }
  while(p+2<=total){ tag=b(H,p); len=b(H,p+1); if(tag<0||len<0) break; if(p+2+len>total) break
    if(tag!=0) order=order tag ","
    if(tag==1||tag==45||tag==50||tag==127||tag==191||tag==255||tag==221) caps=caps tag ":" substr(H,(p+2)*2+1,len*2) ";"
    p=p+2+len }
  if(order=="") return
  fp="O:" order "#" caps
  if(seenfp[sa]==fp) return
  seenfp[sa]=fp; print toupper(sa) "|" fp; fflush()
}
/Probe Request/ && /SA:/ { finish(); sa=""; H=""; if(match($0,/SA:[0-9a-fA-F:]+/)){ s=substr($0,RSTART+3,RLENGTH-3); gsub(/:/,"",s); sa=s } next }
/0x[0-9a-fA-F]+:/ { line=$0; sub(/^.*0x[0-9a-fA-F]+:[ \t]*/,"",line); gsub(/[^0-9a-fA-F]/,"",line); H=H tolower(line); next }
END{ finish() }
FPEOF

# Snapshot enrichment merge: maps (P=PNL, B=BT le_random/mfr/svcd, H=hostname, F=IE-fp) are
# read first, then each live device row "D" emits the 15-field snapshot record.
cat > "$snapAwk" <<'SNEOF'
function devtype(mfr,svcd,svc16,  t,id){
  mfr=toupper(mfr); svcd=toupper(svcd); svc16=toupper(svc16)
  t=tracker(mfr,svcd,svc16); if(t!="") return t
  if(substr(mfr,1,4)=="4C00"){ t=substr(mfr,5,2)
    if(t=="02")return "AppleBeacon"; if(t=="05")return "AirDrop"
    if(t=="07"){                           # proximity pairing: 07 19 01 <model id, 2 bytes> ...
      if(substr(mfr,7,4)=="1901"){ id=substr(mfr,11,4)
        if(id=="0F20")return "AirPods 2"; if(id=="1320")return "AirPods 3"; if(id=="0E20")return "AirPods Pro"
        if(id=="1420")return "AirPods Pro 2"; if(id=="0A20")return "AirPods Max" }
      return "AirPods" }
    if(t=="09"||t=="0A")return "AirPlay"; if(t=="0C")return "Handoff"
    if(t=="0F")return "NearbyAction"; if(t=="10")return "iPhone/Nearby"; if(t=="12")return "iDevice/FindMy"
    return "Apple" }
  if(substr(mfr,1,4)=="7500") return "Samsung"
  if(substr(mfr,1,4)=="0600") return "Microsoft"
  if(substr(mfr,1,4)=="027D"||substr(mfr,1,4)=="7D02") return "Huawei"
  if(substr(mfr,1,4)=="8F03"||substr(mfr,1,4)=="038F") return "Xiaomi"
  if(sdata(svcd,"FE95")!="NONE" || has16(svc16,"FE95")) return "Xiaomi/Mi"
  if(sdata(svcd,"FE2C")!="NONE" || has16(svc16,"FE2C")) return "FastPair"
  if(sdata(svcd,"FD6F")!="NONE" || has16(svc16,"FD6F")) return "ExposureNotif"
  if(sdata(svcd,"FEAA")!="NONE") return "Eddystone"
  if(sdata(svcd,"FD69")!="NONE" || has16(svc16,"FD69")) return "Samsung-OfflineFind"
  if(sdata(svcd,"FD5A")!="NONE" || has16(svc16,"FD5A")) return "Samsung"
  return ""
}
function osfam(ven,bleco,model){
  if(model ~ /AirTag|FindMy-tag|SmartTag|Tile|Chipolo|Pebblebee|Google-FMDN|DULT-tag/) return "tag"
  if(bleco=="Apple"||ven~/Apple/||model~/Apple|AirP|iPhone|iDevice|Handoff|AirDrop|AirPlay|Nearby/) return "iOS/macOS"
  if(bleco=="Samsung"||ven~/Samsung/||model~/Samsung/) return "Android(Sam)"
  if(bleco=="Google"||ven~/Google/||model~/FastPair/) return "Android"
  if(bleco=="Huawei"||ven~/[Hh]uawei|HONOR/||model~/Huawei/) return "HarmonyOS"
  if(bleco~/Xiaomi/||ven~/Xiaomi|Mijia|Huami|Amazfit/||model~/Xiaomi/) return "Android(Xia)"
  if(bleco~/OnePlus|Oppo|Vivo|Realme|Nubia|ZTE|Honor|Meizu|Lenovo|Motorola|Transsion/||ven~/OnePlus|Oppo|Vivo|Realme|Nubia|ZTE|Meizu|Lenovo|Motorola/) return "Android"
  if(bleco~/Nothing|Nokia|LG|HTC|TCL|Alcatel|Fairphone|Asus|BlackBerry|Vertu|Yota|Gigaset/||ven~/Nothing|Nokia|Fairphone|Alcatel|BlackBerry|Gigaset|Vertu|Yota|Asustek|HTC|TCL/) return "Android"
  if(bleco~/Jolla/||ven~/Jolla/) return "Sailfish"
  return ""
}
BEGIN{FS="\t"}
$1=="P"{ pnl[$2]=$3; next }
$1=="A"{ ap[$2]=1; next }
$1=="B"{ ler[$2]=$3; mfrm[$2]=$4; svcm[$2]=$5; s16[$2]=$6; next }
$1=="H"{ if($3!="") host[$2]=$3; next }
$1=="F"{ fpm[$2]=$3; next }
$1=="D"{
  key=$2; src=$3; mac=$4; rssi=$5; ven=$6; bleco=$7; blen=$8; first=$9; last=$10
  isble=(src ~ /BLE|BTC/)
  # Bluetooth address type unknown (the blue5 read failed) -> assume it rotates, never "stable"
  if(isble){ rnd=(ler[key]==""?1:(ler[key]+0)) } else { rnd=(substr(toupper(mac),2,1) ~ /[2367ABEF]/)?1:0 }
  model=devtype(mfrm[key],svcm[key],s16[key]); os=osfam(ven,bleco,model)
  fp=(isble?"":fpm[key])
  isap=((!isble && (key in ap))?1:0)
  printf "%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n", src, mac, rnd, ven, fp, pnl[key], bleco, blen, model, host[key], os, rssi, isap, first, last
}
SNEOF

# Identity correlation (union-find + PNL rare-SSID union + mutual-NN cross-radio).
cat > "$cmpAwk" <<'CMEOF'
# ---- NAMING (short loop vars i/j/s/n/r/t/a/b/d kept idiomatic; everything else is spelled out) ----
# ANCHOR/key = one observed identity (its strongest token, else "W:src:mac"). ROOT = the cluster an
# anchor resolves to after union-find = one real device. parent[]/find()/union()/noteKey() = union-find.
# key* = per-anchor accumulators & latest evidence; dev* = per-root (per-device) results rolled up in
# END; hist*/knownTok = prior-session history & ignore-list; ssid*/fp* = rare-value union buckets;
# wifiRoots/btRoots/xWifi/xBt = cross-radio pairing; rootSnaps[root] = snapshots a cluster appears in;
# SUBSEP joins compound keys & token lists. Shell -v params (TH NS TOL XMIN CMN FCM XCAP) are uppercase.
# ----------------------------------------------------------------------------------------------------
BEGIN{ FS="|"
  # KNOWN: one identity token per line = your own/authorized devices (see $knownFile).
  if(KNOWN!=""){ while((getline L < KNOWN)>0){ split(L,KF,"\t"); if(KF[1]!="") knownTok[KF[1]]=1 } close(KNOWN) }
  # HIST: token<TAB>firstSeen<TAB>lastSeen<TAB>sessions, from prior runs (see $histFile).
  if(HIST!=""){ while((getline L < HIST)>0){ nf=split(L,HH,"\t"); if(nf>=4 && HH[1]!=""){
       histFirst[HH[1]]=HH[2]+0; histSess[HH[1]]=HH[4]+0 } } close(HIST) }
  # COUNTED: tokens an earlier Compare in THIS session already added to the history; their stored
  # count already includes this session, so take it back off before "+1 for this session" below.
  if(COUNTED!=""){ while((getline L < COUNTED)>0){ if((L in histSess) && histSess[L]>0) histSess[L]-- } close(COUNTED) }
}
# NOTE: "up" must stay a declared local - this used to scribble on the callers' loop counter n,
# which could turn a for(i<=n) loop in END into an endless one (Compare never finished).
function find(x,  r,up){ r=x; while(parent[r]!=r && parent[r]!="") r=parent[r];
                      while(parent[x]!=r && parent[x]!=""){ up=parent[x]; parent[x]=r; x=up } return r }
function union(a,b,  ra,rb){ if(a==""||b=="")return; if(!(a in parent))parent[a]=a;
                      if(!(b in parent))parent[b]=b; ra=find(a); rb=find(b); if(ra!=rb)parent[rb]=ra }
function noteKey(x){ if(x==""||x=="?")return ""; if(!(x in parent))parent[x]=x; return x }
# Past-session history for a cluster = the best (max sessions / earliest first-seen) over its
# strong identity tokens. Tokens are per-device (hostname / BLE name / stable MAC), so they
# persist across MAC rotation and across sessions.
function rollupHistory(r,  i,TT,nn){ devSessions[r]=0; devHistFirst[r]=0
  nn=split(devTokens[r],TT,SUBSEP)
  for(i=1;i<=nn;i++){ if(TT[i]=="")continue
    if((TT[i] in histSess) && histSess[TT[i]]>devSessions[r]) devSessions[r]=histSess[TT[i]]
    if((TT[i] in histFirst) && (devHistFirst[r]==0 || histFirst[TT[i]]<devHistFirst[r])) devHistFirst[r]=histFirst[TT[i]] } }
# Pass 1 (as the records arrive): keep every record, and note Bluetooth names that two DIFFERENT
# addresses carry AT THE SAME TIME in one snapshot (their first..last sightings overlap by more
# than 10 s). Such a name belongs to several devices (two identical TVs / speakers), so it must not
# be used as an identity. A single device that rotated its address does not overlap with itself.
{
  record[++recordCount]=$0
  if($8!="" && $9!="" && $3!=""){
    nameTok="B:" $8 ":" tolower($9); slot=nameTok SUBSEP ($1+0); seenFrom=$15+0; seenTo=$16+0
    for(q=1; q<=holders[slot]; q++){
      if(holderMac[slot SUBSEP q]==$3 || seenFrom<=0 || seenTo<=0 || holderFrom[slot SUBSEP q]<=0) continue
      lo=(seenFrom>holderFrom[slot SUBSEP q]) ? seenFrom : holderFrom[slot SUBSEP q]
      hi=(seenTo<holderTo[slot SUBSEP q]) ? seenTo : holderTo[slot SUBSEP q]
      if(hi-lo > 10) sharedName[nameTok]=1 }
    q=++holders[slot]; holderMac[slot SUBSEP q]=$3; holderFrom[slot SUBSEP q]=seenFrom; holderTo[slot SUBSEP q]=seenTo }
}
# Pass 2 (called from END for each kept record, with $0 restored): build the identity graph.
function processRecord(){
  snap=$1+0; src=$2; mac=$3; rnd=$4; ven=$5; fp=$6; probes=$7;
  bleco=$8; blen=$9; model=$10; host=$11; os=$12; rssi=$13; isap=$14; first=$15; last=$16;
  radio="WIFI"; if(src ~ /BLE|BTC/) radio="BLE";
  delete T; nt=0;
  if(host!=""  && host!="*")                 T[++nt]="H:" tolower(host);
  if(bleco!="" && blen!="" && !(("B:" bleco ":" tolower(blen)) in sharedName)) T[++nt]="B:" bleco ":" tolower(blen);
  if(mac!="" && rnd=="0")                      T[++nt]="M:" mac;
  for(i=1;i<=nt;i++){ noteKey(T[i]); if(i>1) union(T[1],T[i]) }
  if(nt>0) anchor=T[1];
  else { anchor="W:" src ":" mac; noteKey(anchor) }
  # Per-key: strong identity tokens (for known-list + history), known flag, and dwell epochs.
  for(i=1;i<=nt;i++){ if(!((anchor SUBSEP T[i]) in keyTokSeen)){ keyTokSeen[anchor SUBSEP T[i]]=1;
        keyTokens[anchor]=keyTokens[anchor] SUBSEP T[i] } if(T[i] in knownTok) keyKnown[anchor]=1 }
  # a raw MAC learned by "Learn known here" (R:) also marks it known - covers randomized MACs
  if(mac!="" && (("R:" mac) in knownTok)) keyKnown[anchor]=1
  if(first ~ /^[0-9]+$/){ fv=first+0; if(fv>0 && (!(anchor in keyFirst)||fv<keyFirst[anchor])) keyFirst[anchor]=fv }
  if(last  ~ /^[0-9]+$/){ lv=last+0;  if(lv>0 && (!(anchor in keyLast)||lv>keyLast[anchor]))  keyLast[anchor]=lv }
  # The IE fingerprint is NOT unique: every phone of the same model + OS build sends the same
  # IEs. So it is not a strong token; like the PNL it only links identities when it is RARE
  # (shared by 2..FCM identities) - decided in END once all snapshots are read.
  if(fp!="" && !((fp SUBSEP anchor) in fpSeen)){ fpSeen[fp SUBSEP anchor]=1;
     fpAnch[fp]=fpAnch[fp] SUBSEP anchor; fpCnt[fp]++ }
  if(probes!=""){ nProbes=split(probes, PP, ";");
     for(i=1;i<=nProbes;i++){ s=PP[i]; if(s=="")continue; sl=tolower(s);
        if(!((sl SUBSEP anchor) in ssidSeen)){ ssidSeen[sl SUBSEP anchor]=1;
           ssidAnch[sl]=ssidAnch[sl] SUBSEP anchor; ssidCnt[sl]++ } } }
  key=anchor;
  snapSeen[key SUBSEP snap]=1;
  if(rssi ~ /^-?[0-9]+$/){ rv=rssi+0;
      if(rv>-99 && (!((key SUBSEP snap) in keyRssi) || rv>keyRssi[key SUBSEP snap])) keyRssi[key SUBSEP snap]=rv }
  if(!(key in keyRadio)) keyRadio[key]=radio; else if(keyRadio[key]!=radio) keyRadio[key]="MIX";
  if(host!="" && host!="*") keyHost[key]=host;
  if(os!="")   keyOs[key]=os;
  if(model!="") keyModel[key]=model;
  if(bleco!="") keyBleco[key]=bleco;
  if(blen!="")  keyBleName[key]=blen;
  if(ven!="" && ven!="?") keyVendor[key]=ven;
  if(fp!="")   keyFp[key]=fp;
  if(isap=="1") keyAp[key]=1;
  if(model ~ /AirTag|FindMy-tag|SmartTag|Tile|Chipolo|Pebblebee|Google-FMDN|DULT-tag/){
     if(!(key in keyTracker) || model ~ /separated/) keyTracker[key]=model }
  if(probes!="" && !(key in keyPnl)) keyPnl[key]=probes;
  if(mac!="")  keyMacs[key]=keyMacs[key] (index(" " keyMacs[key] " ", " " mac " ")?"":(keyMacs[key]==""?"":" ") mac);
  allKeys[key]=1;
}
END{
  for(recordIndex=1; recordIndex<=recordCount; recordIndex++){ $0=record[recordIndex]; processRecord() }
  for(s in ssidCnt){ if(ssidCnt[s]>=2 && ssidCnt[s]<=CMN){
     n=split(ssidAnch[s], AA, SUBSEP); base="";
     for(i=1;i<=n;i++){ if(AA[i]=="")continue; if(base=="")base=AA[i]; else union(base,AA[i]) } } }
  for(f in fpCnt){ if(fpCnt[f]>=2 && fpCnt[f]<=FCM){
     n=split(fpAnch[f], AA, SUBSEP); base="";
     for(i=1;i<=n;i++){ if(AA[i]=="")continue; if(base=="")base=AA[i]; else union(base,AA[i]) } } }
  for(k in allKeys){ r=find(k); rootOf[k]=r; allRoots[r]=1 }
  for(sk in snapSeen){ split(sk,sa,SUBSEP); kk=sa[1]; sn=sa[2]; r=rootOf[kk];
                   if(!((r SUBSEP sn) in rootSnapHit)){ rootSnapHit[r SUBSEP sn]=1; rootSnaps[r]++ } }
  for(k in allKeys){ r=rootOf[k];
     for(s=1;s<=NS;s++){ if((k SUBSEP s) in keyRssi){ v=keyRssi[k SUBSEP s];
        if(!((r SUBSEP s) in devRssi) || v>devRssi[r SUBSEP s]) devRssi[r SUBSEP s]=v } } }
  for(k in allKeys){ r=rootOf[k];
    if(!(r in devRadio)) devRadio[r]=keyRadio[k]; else if(devRadio[r]!=keyRadio[k]) devRadio[r]="MIX";
    if(keyHost[k]!="")  devHost[r]=keyHost[k];
    if(keyOs[k]!="")    devOs[r]=keyOs[k];
    if(keyModel[k]!="") devModel[r]=keyModel[k];
    if(keyBleco[k]!="") devBleco[r]=keyBleco[k];
    if(keyBleName[k]!="")  devBleName[r]=keyBleName[k];
    if(keyVendor[k]!="")   devVendor[r]=keyVendor[k];
    if(keyFp[k]!="")    devFp[r]=keyFp[k];
    if(k in keyAp)      devAp[r]=1;
    if(k in keyTracker){ if(!(r in devTracker) || keyTracker[k] ~ /separated/) devTracker[r]=keyTracker[k] }
    if(keyPnl[k]!="" && !(r in devPnl)) devPnl[r]=keyPnl[k];
    if(keyMacs[k]!="")  devMacs[r]=devMacs[r] (devMacs[r]==""?"":" ") keyMacs[k];
    if(k in keyKnown) devKnown[r]=1;
    if(k in keyFirst){ if(!(r in devFirst)||keyFirst[k]<devFirst[r]) devFirst[r]=keyFirst[k] }
    if(k in keyLast){  if(!(r in devLast) ||keyLast[k] >devLast[r])  devLast[r] =keyLast[k] }
    nn=split(keyTokens[k],TT,SUBSEP); for(ti=1;ti<=nn;ti++){ if(TT[ti]=="")continue
       if(!((r SUBSEP TT[ti]) in rootTokSeen)){ rootTokSeen[r SUBSEP TT[ti]]=1; devTokens[r]=devTokens[r] SUBSEP TT[ti] } }
  }
  for(r in allRoots){
    lbl=devHost[r];
    if(lbl=="") lbl=(devBleco[r]!=""? devBleco[r] " " devBleName[r] : "");
    if(lbl=="" && devModel[r]!="") lbl=devModel[r];
    if(lbl=="") lbl=(devVendor[r]!=""? devVendor[r] (devOs[r]!=""? " "devOs[r]:"") : "");
    if(lbl=="" && devPnl[r]!=""){ split(devPnl[r],QQ,";"); lbl="PNL:" QQ[1] }
    if(lbl=="" && devFp[r]!="") lbl="fp-dev";
    m=devMacs[r]; sub(/^ +/,"",m); split(m,mm," ");
    if(lbl=="") lbl=mm[1];
    # Access points (anything that beacons) are infrastructure: say so in the label.
    if(r in devAp) lbl="AP " (devVendor[r]!=""? devVendor[r] : mm[1]);
    # Tracker tags: the tag type says more than the vendor ("Apple") does.
    if(r in devTracker) lbl="TAG " devTracker[r];
    devLabel[r]=lbl; devMac1[r]=mm[1];
  }
  # Known/authorized devices (on the ignore-list) are hidden from every result section.
  nk=0; for(r in allRoots){ if(r in devKnown) nk++ }
  n=0; for(r in allRoots){ if(rootSnaps[r]>=TH && !(r in devKnown)) flagOrder[++n]=r }
  for(i=1;i<=n;i++)for(j=i+1;j<=n;j++) if(rootSnaps[flagOrder[j]]>rootSnaps[flagOrder[i]]){t=flagOrder[i];flagOrder[i]=flagOrder[j];flagOrder[j]=t}
  # Tracker tags that recur across separated snapshots = the AirGuard / BLE-Doubt signal:
  # the same tag keeps showing up wherever you are. Tags away from their owner rank first.
  nt=0; for(r in allRoots){ if((r in devTracker) && rootSnaps[r]>=TH && !(r in devKnown)) trkOrder[++nt]=r }
  for(i=1;i<=nt;i++)for(j=i+1;j<=nt;j++){
     si=(devTracker[trkOrder[i]] ~ /separated/); sj=(devTracker[trkOrder[j]] ~ /separated/)
     if(sj>si || (sj==si && rootSnaps[trkOrder[j]]>rootSnaps[trkOrder[i]])){t=trkOrder[i];trkOrder[i]=trkOrder[j];trkOrder[j]=t} }
  ns=0; for(i=1;i<=nt;i++) if(devTracker[trkOrder[i]] ~ /separated/) ns++
  printf("TRACKERS %d %d\n", nt, ns);
  for(i=1;i<=nt;i++){ r=trkOrder[i]; printf("t\t%d/%d\t%s\t%s\n", rootSnaps[r], NS, devTracker[r], devMac1[r]) }
  printf("KNOWN %d\n", nk);
  printf("FLAGGED %d\n", n);
  for(i=1;i<=n;i++){ r=flagOrder[i]; rollupHistory(r)
    dwell=((r in devLast)&&(r in devFirst))?(devLast[r]-devFirst[r]):0; if(dwell<0)dwell=0
    printf("f\t%d/%d\t%s\t%s\t%s\t%s\t%d\t%d\n", rootSnaps[r], NS, devLabel[r],
           (devOs[r]!=""?devOs[r]:"-"), (devRadio[r]!=""?devRadio[r]:"-"), devMac1[r], dwell, devSessions[r]+1);
  }
  nWifiRoots=0; nBtRoots=0;
  for(r in allRoots){ if(rootSnaps[r]<XMIN || (r in devKnown)) continue;
     # an AP cannot be the WiFi radio of a phone/wearable, so APs never enter the pairing
     if(devRadio[r]=="WIFI"){ if(!(r in devAp)) wifiRoots[++nWifiRoots]=r }
     else if(devRadio[r]=="BLE"){ if(!(r in devTracker)) btRoots[++nBtRoots]=r } }   # a tag has no WiFi radio
  for(iw=1;iw<=nWifiRoots;iw++){ a=wifiRoots[iw]; wBestScore[a]=9999; wBestBt[a]="" }
  for(ib=1;ib<=nBtRoots;ib++){ b=btRoots[ib]; bBestScore[b]=9999; bBestWifi[b]="" }
  for(iw=1;iw<=nWifiRoots;iw++){ a=wifiRoots[iw];
    for(ib=1;ib<=nBtRoots;ib++){ b=btRoots[ib];
      if(devOs[a]!="" && devOs[b]!="" && devOs[a]!=devOs[b]) continue;
      shared=0; hits=0; distSum=0;
      for(s=1;s<=NS;s++){
        if((a SUBSEP s) in devRssi && (b SUBSEP s) in devRssi){ shared++;
           d=devRssi[a SUBSEP s]-devRssi[b SUBSEP s]; if(d<0)d=-d;
           if(d<=TOL){ hits++; distSum+=d } } }
      if(shared>=XMIN && hits==shared){ score=distSum/hits;
         pairHits[a SUBSEP b]=hits;
         if(score<wBestScore[a]){ wBestScore[a]=score; wBestBt[a]=b }
         if(score<bBestScore[b]){ bBestScore[b]=score; bBestWifi[b]=a } } } }
  nPairs=0;
  for(iw=1;iw<=nWifiRoots;iw++){ a=wifiRoots[iw]; b=wBestBt[a];
     if(b==""||bBestWifi[b]!=a) continue;
     if(wBestScore[a]>TOL) continue;
     nPairs++; xWifi[nPairs]=a; xBt[nPairs]=b; xHits[nPairs]=pairHits[a SUBSEP b]; xScore[nPairs]=wBestScore[a] }
  for(i=1;i<=nPairs;i++)for(j=i+1;j<=nPairs;j++) if(xScore[j]<xScore[i]){
      t=xWifi[i];xWifi[i]=xWifi[j];xWifi[j]=t; t=xBt[i];xBt[i]=xBt[j];xBt[j]=t;
      t=xHits[i];xHits[i]=xHits[j];xHits[j]=t; t=xScore[i];xScore[i]=xScore[j];xScore[j]=t }
  if(XCAP>0 && nPairs>XCAP) nPairs=XCAP;
  printf("CROSS %d\n", nPairs);
  for(i=1;i<=nPairs;i++){ a=xWifi[i]; b=xBt[i];
      wl=devLabel[a]; if(wl=="")wl=devMac1[a]; bl=devLabel[b]; if(bl=="")bl=devMac1[b];
      printf("x\t%d/%d\t%d\t%s\t%s\t%s\t%s\n", xHits[i], NS, xScore[i], wl, bl, devMac1[a], devMac1[b]) }
  # Emit this session's identity tokens (non-known) so the shell can fold them into the
  # cross-session history store. One "k<TAB>token" line per distinct strong token seen.
  for(r in allRoots){ if(r in devKnown) continue
     nn=split(devTokens[r],TT,SUBSEP); for(i=1;i<=nn;i++){ if(TT[i]!="") print "k\t" TT[i] } }
}
CMEOF

# Stage 2: pick the monitor interface that is actually UP (an up mon iface reports txpower).
if [ "$liveIe" = true ]; then
    for i in wlan0mon wlan1mon wlan2mon; do
        if iw dev "$i" info 2>/dev/null | grep -q txpower; then ieIface="$i"; break; fi
    done
fi

LED BLUE
LOG green "=== SlipperyPickle v$version ready ==="
LOG "RED=menu   GREEN=device info"
# Only mention PineAP Recon when it is NOT running (it is what fills both databases).
pidof pineapd >/dev/null 2>&1 || LOG yellow "PineAP Recon is not running - start it, or the device list stays empty."
# recon.db health note - ERROR LOG ONLY, never on screen. A damaged index (seen on real units) does
# not stop Wi-Fi reads, so a launch-time warning was a false alarm. A read that really fails is
# reported where it happens: the collector warns only when a database stays unreadable for about a
# minute (30 passes in a row), and a snapshot lists what it could not read. The check waits for a busy database instead
# of mistaking "locked" for "damaged".
if [ "$liveWifi" = true ] && [ -f "$reconDb" ]; then
    ( rchk=$(timeout 20 sqlite3 -cmd ".timeout 8000" "$reconDb" "PRAGMA quick_check;" 2>&1 | head -1)
      [ "$rchk" = "ok" ] || echo "note: recon.db quick_check says: $rchk - Wi-Fi reads still work unless a 'Wi-Fi database unreadable' warning appears; resetting recon data in the Pineapple UI clears it." >&2 ) &
fi
[ "$liveIe" = true ] && [ -n "$ieIface" ] && LOG "IE fingerprint: $ieIface"
if [ "$activeFp" = true ]; then LOG red "MODE: ACTIVE fingerprinting ON (will connect to nearby devices)"; else LOG green "MODE: passive only (activeFp=false)"; fi

[ "$rotationLog" = true ] && rotLogFile="$sessionDir/rotation.log"
# Our own interface + Bluetooth adapter addresses, comma-joined, for the collector to skip.
ownMacs=$( { cat /sys/class/net/*/address 2>/dev/null; hciconfig 2>/dev/null | awk '/BD Address/{print $3}'; } \
           | tr 'a-f' 'A-F' | grep -E '^([0-9A-F]{2}:){5}[0-9A-F]{2}$' | grep -v '^00:00:00:00:00:00$' | sort -u | tr '\n' ',')
bgCollector & colPid=$!
startAutoSnap     # only does anything when autoSnapMins > 0
[ "$liveIe" = true ] && [ -n "$ieIface" ] && { bgFpcap & fpcapPid=$!; }
menu
