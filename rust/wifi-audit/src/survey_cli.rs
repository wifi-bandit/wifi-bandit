//! Standalone passive snapshot; returns before the interactive job dispatcher.
use std::time::{Duration, Instant};
use wifi_audit::live_survey::{snapshot_for, Observations};

const USAGE: &str = "Usage: wifi-audit survey [--seconds N] [--json]\nListen for access-point beacons with the embedded MT7612U driver (default 35 seconds).";

pub(super) fn command(mut args: impl Iterator<Item = String>) -> i32 {
    let mut seconds = 35;
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--seconds" => {
                let Some(n) = args
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|n| *n > 0)
                else {
                    eprintln!("--seconds requires a positive whole number.\n{USAGE}");
                    return 2;
                };
                seconds = n;
            }
            "--json" => json = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            _ => {
                eprintln!("Unknown survey option {arg:?}.\n{USAGE}");
                return 2;
            }
        }
    }

    match snapshot_for(Duration::from_secs(seconds)) {
        Ok(sample) => {
            if json {
                println!("{}", as_json(&sample));
            } else if sample.networks.is_empty() {
                println!("No access-point beacons observed.");
            } else {
                println!("BSSID              Channel   Signal    AP-reported clients   SSID");
                for (id, ap) in sample.networks {
                    let channel = ap.channel.map_or_else(|| "—".into(), |ch| ch.to_string());
                    let signal = ap.signal.map_or_else(|| "—".into(), |n| format!("{n} dBm"));
                    let count = ap
                        .associated_stations
                        .map_or_else(|| "—".into(), |n| n.to_string());
                    let name = if ap.name.is_empty() {
                        "(hidden)"
                    } else {
                        &ap.name
                    };
                    println!("{id}  {channel:>7}   {signal:>7}   {count:>19}   {name}");
                }
            }
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn as_json(sample: &Observations) -> serde_json::Value {
    let now = Instant::now();
    let networks: Vec<_> = sample
        .networks
        .iter()
        .map(|(id, ap)| {
            serde_json::json!({
                "bssid": id, "ssid": ap.name, "channel": ap.channel, "signal_dbm": ap.signal,
                "ap_reported_clients": ap.associated_stations,
                "last_seen_ms_ago": now.saturating_duration_since(ap.seen).as_millis() as u64
            })
        })
        .collect();
    serde_json::json!({ "networks": networks })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wifi_audit::live_survey::Network;

    #[test]
    fn json_preserves_unknown_count_and_escapes_ssid() {
        let mut sample = Observations::default();
        sample.networks.insert(
            "02:00:00:00:00:01".into(),
            Network {
                name: "office \"A\"".into(),
                channel: Some(36),
                signal: Some(-47),
                associated_stations: None,
                seen: Instant::now(),
            },
        );
        let value = as_json(&sample);
        let row = &value["networks"][0];
        assert_eq!(row["ssid"], "office \"A\"");
        assert!(row["ap_reported_clients"].is_null());
        assert_eq!(row["channel"], 36);
    }
}
