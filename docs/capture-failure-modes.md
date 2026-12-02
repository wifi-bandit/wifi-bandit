# Reading a capture failure correctly

Four different causes produce the same "nothing captured" and they need four different
responses. The tool distinguishes them; this note is why each distinction exists.

## `no frames at all were heard on channel N`

The radio opened fine and the channel was empty. `uwifi` creates the pcap *lazily on the
first frame*, so a missing file is not an error. This is **not** a broken adapter and
**not** a blocked country code: ch124 captures under `PL`/`US`/`DE`/`GB`/`AU` alike, so do
not chase `-C` when a capture comes up empty.

## `adapter unavailable` / `Access denied`

Another userspace driver owns the single-occupancy MT7612U. `pgrep -fl mt76` and stop the
real-radio `mt76wland` (the `build/sim/` one does not count) or the Kismet server. The tool
checks this before any radio work and names the holder.

## A deauth that worked but produced no hash

The client left and reassociated somewhere the follow-up listen could not see.
`classify_empty` separates:

- *still associated* — the frames had no effect (a real finding: PMF negotiated, or the
  client ignored the deauth)
- *roamed to a BSS we can hear* — re-run with `--bssid <that>`
- *client unheard*
- *target gone*

On a mesh, the client moves bands within minutes.

## Counts that were never real

`uwifi` writes frames it has already flagged **bad FCS** into the pcap, and a bit error in
an 802.11 header decodes into a plausible beacon, auth or EAPOL with plausible MACs.

Measured 2026-11-30: 584 of 4 796 frames in a 60 s window were flagged, and **every** auth,
(re)association and EAPOL frame in that file was one of them — with the flags removed the
capture contained none. `capture` and `inject_record` strip them in place and print both
numbers (`N flagged corrupt, N removed`), so a join count describes frames that existed.

## To remember

The receiver is directional. On a 25 s window locked to the channel this Mac is associated
to (ch124, 802.11ax, 160 MHz), the card decoded 142 data frames from the client and 1
addressed to it, while 60 ping replies prove the downlink was there. An EAPOL M1 comes from
the AP, so the missing half of every handshake is the half this card does not demodulate at
distance. It works at −20 dBm on 2.4 GHz, where the AP's own downlink sits at legacy OFDM
rates.
