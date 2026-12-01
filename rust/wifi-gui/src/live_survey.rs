//! Receive-only beacon metadata from the MT76 service that owns the USB adapter.
use std::collections::BTreeMap;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use wifi_audit::survey::{decode_ssid, is_untrusted_ch};

const MAX_APS: usize = 512;

#[derive(Clone)]
pub(super) struct Network {
    pub name: String,
    pub channel: Option<u16>,
    pub signal: Option<i32>,
    pub seen: Instant,
}

#[derive(Default, Clone)]
pub(super) struct Observations {
    pub status: &'static str,
    pub networks: BTreeMap<String, Network>,
    /// Receive frequencies of valid beacons. A silent dwell leaves no evidence here.
    pub frequencies: BTreeMap<u16, Instant>,
}

pub(super) struct Session {
    data: Arc<Mutex<Observations>>,
    cancel: mpsc::Sender<()>,
    worker: Option<JoinHandle<Result<(), String>>>,
    pub stopping: bool,
    pub error: Option<String>,
    pub ended: Option<Instant>,
}

impl Session {
    pub fn start() -> Self {
        let data = Arc::new(Mutex::new(Observations::default()));
        let observations = Arc::clone(&data);
        let (cancel, stop) = mpsc::channel();
        let worker = thread::spawn(move || {
            let client = Client::connect()?;
            run(&client.socket, &observations, &stop)
        });
        Self {
            data,
            cancel,
            worker: Some(worker),
            stopping: false,
            error: None,
            ended: None,
        }
    }

    pub fn snapshot(&self) -> Observations {
        self.data.lock().unwrap().clone()
    }

    pub fn running(&self) -> bool {
        self.worker.is_some()
    }

    pub fn stop(&mut self) {
        self.stopping = true;
        let _ = self.cancel.send(());
    }

    pub fn poll(&mut self) {
        if self.worker.as_ref().is_some_and(|t| t.is_finished()) {
            self.error = self
                .worker
                .take()
                .unwrap()
                .join()
                .unwrap_or_else(|_| Err("Live survey worker stopped unexpectedly.".into()))
                .err();
            self.ended = Some(Instant::now());
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn paths() -> Vec<PathBuf> {
    let mut paths: Vec<_> = std::env::var_os("MT76_CTRL")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    paths.push("/var/run/mt76/mt76".into());
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(PathBuf::from(home).join("Library/Application Support/MT76/ctrl/mt76"));
    }
    paths
}

pub(super) fn available() -> bool {
    paths()
        .iter()
        .any(|p| p.metadata().is_ok_and(|m| m.file_type().is_socket()))
}

struct Client {
    socket: UnixDatagram,
    _directory: tempfile::TempDir,
}

impl Client {
    fn connect() -> Result<Self, String> {
        // A short, private return address also fits Darwin's 104-byte sun_path.
        let directory = tempfile::Builder::new()
            .prefix("mt76-")
            .tempdir_in("/tmp")
            .map_err(|e| format!("Could not create a survey socket directory: {e}"))?;
        let socket = UnixDatagram::bind(directory.path().join("client"))
            .map_err(|e| format!("Could not open the local survey socket: {e}"))?;
        let timeout = Some(Duration::from_secs(1));
        socket
            .set_read_timeout(timeout)
            .and_then(|_| socket.set_write_timeout(timeout))
            .map_err(|e| e.to_string())?;
        let mut error = None;
        for path in paths() {
            if !path.exists() {
                continue;
            }
            match socket
                .connect(&path)
                .map_err(|e| e.to_string())
                .and_then(|_| request(&socket, "PING"))
            {
                Ok(reply) if reply.trim_end() == "PONG" => {
                    return Ok(Self {
                        socket,
                        _directory: directory,
                    });
                }
                Ok(_) => error = Some(format!("Unexpected reply from {}.", path.display())),
                Err(e) => error = Some(format!("Could not reach {}: {e}", path.display())),
            }
        }
        Err(error.unwrap_or_else(|| {
            "MT76 is unavailable. Connect the USB adapter and start the MT76 service.".into()
        }))
    }
}

fn request(socket: &UnixDatagram, command: &str) -> Result<String, String> {
    socket
        .send(command.as_bytes())
        .map_err(|e| format!("Could not reach MT76: {e}"))?;
    let mut buf = [0; 8192]; // daemon replies are limited to 4096 bytes
    let n = socket
        .recv(&mut buf)
        .map_err(|e| format!("MT76 did not answer: {e}"))?;
    String::from_utf8(buf[..n].to_vec()).map_err(|_| "Invalid survey response from MT76.".into())
}

impl Observations {
    fn insert(&mut self, bssid: &str, mut ap: Network) {
        if let Some(old) = self.networks.get(bssid) {
            if old.seen > ap.seen {
                return;
            }
            if ap.name.is_empty() {
                ap.name.clone_from(&old.name);
            }
        } else if self.networks.len() == MAX_APS {
            let oldest = self
                .networks
                .iter()
                .min_by_key(|(_, ap)| ap.seen)
                .unwrap()
                .0
                .clone();
            self.networks.remove(&oldest);
        }
        self.networks.insert(bssid.to_owned(), ap);
    }

    fn beacon(&mut self, row: &str, now: Instant, started: Instant) {
        let fields: Vec<_> = row.split('\t').collect();
        let [bssid, hex, channel, signal, freq, age] = fields.as_slice() else {
            return;
        };
        let Ok(age) = age.parse::<u64>() else { return };
        let Some(seen) = now.checked_sub(Duration::from_millis(age)) else {
            return;
        };
        if seen < started || !crate::is_unicast_station(bssid) {
            return;
        }
        let Some(name) = decode_ssid(
            if hex.len() <= 64 && hex.len() % 2 == 0 && hex.bytes().all(|b| b == b'0') {
                ""
            } else {
                hex
            },
        ) else {
            return;
        };
        if let Ok(f @ (2400..=2500 | 4900..=5900)) = freq.parse::<u16>() {
            let last = self.frequencies.entry(f).or_insert(seen);
            *last = (*last).max(seen);
        }
        self.insert(
            bssid,
            Network {
                name,
                channel: channel.parse().ok().filter(|n| *n > 0),
                signal: signal.parse().ok(),
                seen,
            },
        );
    }
}

fn run(
    socket: &UnixDatagram,
    data: &Mutex<Observations>,
    stop: &mpsc::Receiver<()>,
) -> Result<(), String> {
    let started = Instant::now();
    loop {
        if stop.try_recv().is_ok() {
            return Ok(());
        }
        let mode = request(socket, "MT76_SURVEY SWEEP")?;
        let status = match mode.trim_end() {
            "SWEEPING" => "Listening across the adapter’s available channels.",
            "STATION" => "Following the station radio on its current channel.",
            "BUSY" => "The station is using the radio. Reading available beacons.",
            "UNKNOWN COMMAND" => return cached_survey(socket, data, stop),
            _ => return Err("MT76 could not start a passive survey.".into()),
        };
        data.lock().unwrap().status = status;
        let mut cursor = 0;
        loop {
            if stop.try_recv().is_ok() {
                return Ok(());
            }
            let now = Instant::now();
            let reply = request(socket, &format!("MT76_SURVEY PAGE {cursor}"))?;
            let mut rows = reply.lines();
            let next = rows
                .next()
                .and_then(|s| s.strip_prefix("NEXT "))
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or("Invalid survey page from MT76.")?;
            let mut sample = data.lock().unwrap();
            for row in rows {
                sample.beacon(row, now, started);
            }
            if next == 0 {
                break;
            }
            if next <= cursor || next > MAX_APS {
                return Err("Invalid survey cursor from MT76.".into());
            }
            cursor = next;
        }
        if !matches!(
            stop.recv_timeout(Duration::from_secs(1)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            return Ok(());
        }
    }
}

// Older daemons expose the station scan cache, including observation age. Only read it.
fn cached_survey(
    socket: &UnixDatagram,
    data: &Mutex<Observations>,
    stop: &mpsc::Receiver<()>,
) -> Result<(), String> {
    data.lock().unwrap().status =
        "Showing the station’s scan cache. Update MT76 for live beacon reception.";
    loop {
        let mut cursor = "FIRST".to_string();
        let mut last_id = None;
        for _ in 0..MAX_APS {
            if stop.try_recv().is_ok() {
                return Ok(());
            }
            let now = Instant::now();
            // Mask selects ID, BSSID, frequency, signal, age and SSID.
            let reply = request(socket, &format!("BSS {cursor} MASK=1287"))?;
            if reply.is_empty() {
                break;
            }
            let fields: BTreeMap<_, _> = reply.lines().filter_map(|s| s.split_once('=')).collect();
            let id = fields
                .get("id")
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or("Invalid station cache reply from MT76.")?;
            if last_id.is_some_and(|last| id <= last) {
                break;
            }
            last_id = Some(id);
            cursor = format!("NEXT-{id}");
            if let Some((bssid, ap)) = cached_network(&fields, now) {
                data.lock().unwrap().insert(bssid, ap);
            }
        }
        if !matches!(
            stop.recv_timeout(Duration::from_secs(4)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            return Ok(());
        }
    }
}

fn cached_network<'a>(
    fields: &BTreeMap<&str, &'a str>,
    now: Instant,
) -> Option<(&'a str, Network)> {
    let bssid = *fields.get("bssid")?;
    if !crate::is_unicast_station(bssid) {
        return None;
    }
    let freq: u16 = fields.get("freq")?.parse().ok()?;
    let channel = match freq {
        2484 => Some(14),
        2412..=2472 if (freq - 2407) % 5 == 0 => Some((freq - 2407) / 5),
        5005..=5900 if freq % 5 == 0 => Some((freq - 5000) / 5),
        _ => None,
    };
    let mut bytes = fields.get("ssid")?.bytes();
    let mut name = Vec::new();
    while let Some(mut b) = bytes.next() {
        if b == b'\\' {
            b = match bytes.next()? {
                b'x' => {
                    (char::from(bytes.next()?).to_digit(16)? * 16
                        + char::from(bytes.next()?).to_digit(16)?) as u8
                }
                b'\\' => b'\\',
                b'"' => b'"',
                _ => return None,
            };
        }
        name.push(b);
        if name.len() > 32 {
            return None;
        }
    }
    if name.iter().all(|b| *b == 0) {
        name.clear();
    }
    let name = String::from_utf8_lossy(&name).into_owned();
    if name.chars().any(is_untrusted_ch) {
        return None;
    }
    let age = Duration::from_secs(fields.get("age")?.parse().ok()?);
    Some((
        bssid,
        Network {
            name,
            channel,
            signal: fields.get("level")?.parse().ok(),
            seen: now.checked_sub(age)?,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn exchange(peer: &UnixDatagram, command: &str, reply: &str) {
        let mut buf = [0; 128];
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], command.as_bytes());
        peer.send(reply.as_bytes()).unwrap();
    }

    fn session_test(serve: impl FnOnce(&UnixDatagram), check: impl FnOnce(&Observations)) {
        let (client, server) = UnixDatagram::pair().unwrap();
        for socket in [&client, &server] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let data = Arc::new(Mutex::new(Observations::default()));
        let store = data.clone();
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || run(&client, &store, &rx));
        serve(&server);
        let deadline = Instant::now() + Duration::from_secs(2);
        while data.lock().unwrap().networks.is_empty() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        tx.send(()).unwrap();
        worker.join().unwrap().unwrap();
        check(&data.lock().unwrap());
    }

    #[test]
    fn reads_paginated_beacons_without_refreshing_stale_observations() {
        session_test(
            |peer| {
                exchange(peer, "MT76_SURVEY SWEEP", "STATION\n");
                exchange(
                    peer,
                    "MT76_SURVEY PAGE 0",
                    "NEXT 16\n02:00:00:00:00:02\t41\t6\t-31\t2412\t999999\n",
                );
                exchange(
                    peer,
                    "MT76_SURVEY PAGE 16",
                    "NEXT 0\n02:00:00:00:00:01\t44656d6f\t6\t-40\t2412\t0\n",
                );
            },
            |data| {
                assert_eq!(data.networks.len(), 1);
                let ap = &data.networks["02:00:00:00:00:01"];
                assert_eq!(
                    (ap.name.as_str(), ap.channel, ap.signal),
                    ("Demo", Some(6), Some(-40))
                );
                assert_eq!(data.frequencies[&2412], ap.seen);
            },
        );
    }

    #[test]
    fn older_service_only_reads_cache_and_preserves_age() {
        session_test(
            |peer| {
                exchange(peer, "MT76_SURVEY SWEEP", "UNKNOWN COMMAND\n");
                exchange(
                    peer,
                    "BSS FIRST MASK=1287",
                    "id=7\nbssid=02:00:00:00:00:01\nfreq=5180\nlevel=-45\nage=120\nssid=Caf\\xc3\\xa9\n",
                );
                exchange(peer, "BSS NEXT-7 MASK=1287", "");
            },
            |data| {
                let ap = &data.networks["02:00:00:00:00:01"];
                assert_eq!((ap.name.as_str(), ap.channel), ("Café", Some(36)));
                assert!(ap.seen.elapsed() >= Duration::from_secs(120));
                assert!(data.frequencies.is_empty());
                assert!(data.status.contains("cache"));
            },
        );
    }
}
