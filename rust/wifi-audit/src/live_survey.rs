//! In-process, receive-only MT7612U survey. The worker owns the interface until Stop.
use crate::survey::is_untrusted_ch;
use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::ptr::NonNull;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_APS: usize = 512;

#[derive(Clone)]
pub struct Network {
    pub name: String,
    pub channel: Option<u16>,
    pub signal: Option<i32>,
    /// Associated stations reported in the most recent beacon's BSS Load element.
    pub associated_stations: Option<u16>,
    pub seen: Instant,
}

#[derive(Default, Clone)]
pub struct Observations {
    pub status: &'static str,
    pub networks: BTreeMap<String, Network>,
    /// Receive frequencies of valid beacons. A silent dwell leaves no evidence here.
    pub frequencies: BTreeMap<u16, Instant>,
}

pub struct Session {
    data: Arc<Mutex<Observations>>,
    cancel: mpsc::Sender<()>,
    worker: Option<JoinHandle<Result<(), String>>>,
    pub duration: Option<Duration>,
    pub stopping: bool,
    pub error: Option<String>,
    pub ended: Option<Instant>,
}

impl Session {
    pub fn start(duration: Option<Duration>) -> Self {
        let data = Arc::new(Mutex::new(Observations::default()));
        let observations = Arc::clone(&data);
        let (cancel, stop) = mpsc::channel();
        let worker = thread::spawn(move || run(&observations, &stop, duration));
        Self {
            data,
            cancel,
            worker: Some(worker),
            duration,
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

    fn beacon(&mut self, frame: &[u8], frequency: u16, signal: i32, now: Instant) {
        if frame.len() < 36 || frame[0] != 0x80 || frame[1] & 0x47 != 0 {
            return;
        }
        let addr = &frame[16..22];
        if addr[0] & 1 != 0 || addr.iter().all(|b| *b == 0) {
            return;
        }
        let mut ies = &frame[36..];
        let (mut ssid, mut ds, mut ht) = (None, None, None);
        let mut associated_stations = None;
        while !ies.is_empty() {
            if ies.len() < 2 {
                return;
            }
            let n = usize::from(ies[1]);
            let Some(value) = ies.get(2..2 + n) else {
                return;
            };
            match (ies[0], value) {
                (0, _) if n <= 32 && ssid.is_none() => ssid = Some(value),
                (0, _) => return,
                (3, [ch]) => ds = Some(*ch),
                (11, [low, high, _, _, _]) => {
                    associated_stations = Some(u16::from_le_bytes([*low, *high]))
                }
                (61, [ch, ..]) => ht = Some(*ch),
                _ => {}
            }
            ies = &ies[2 + n..];
        }
        let Some(ssid) = ssid else { return };
        let name = if ssid.iter().all(|b| *b == 0) {
            String::new()
        } else {
            String::from_utf8_lossy(ssid).into_owned()
        };
        if name.chars().any(is_untrusted_ch) {
            return;
        }
        let bssid = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]
        );
        self.frequencies.insert(frequency, now);
        self.insert(
            &bssid,
            Network {
                name,
                channel: ds.or(ht).filter(|ch| *ch > 0).map(u16::from),
                signal: Some(signal),
                associated_stations,
                seen: now,
            },
        );
    }
}

// Callbacks run on the private USB queue. survey_close drains that queue before
// returning, so the borrowed observation store outlives every callback.
unsafe extern "C" {
    fn survey_usb_status(error: *mut c_char, size: usize) -> c_int;
    fn survey_open(
        receive: unsafe extern "C" fn(*mut c_void, *const u8, usize, c_int, c_int),
        ctx: *mut c_void,
        error: *mut c_char,
        size: usize,
    ) -> *mut c_void;
    fn survey_next_channel(s: *mut c_void, error: *mut c_char, size: usize) -> c_int;
    fn survey_close(s: *mut c_void);
}
struct Radio(NonNull<c_void>);
impl Drop for Radio {
    fn drop(&mut self) {
        unsafe { survey_close(self.0.as_ptr()) }
    }
}
fn message(buf: &[c_char; 512]) -> String {
    // All native diagnostics are NUL-terminated by snprintf.
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

#[derive(Clone, Debug)]
pub enum UsbStatus {
    Available,
    Busy(String),
    Unavailable(String),
}

pub fn usb_status() -> UsbStatus {
    if std::env::var_os("WIFIBANDIT_DEMO").is_some() {
        return UsbStatus::Available;
    }
    let mut error = [0; 512];
    match unsafe { survey_usb_status(error.as_mut_ptr(), error.len()) } {
        0 => UsbStatus::Available,
        n if n == -libc::EBUSY => UsbStatus::Busy(message(&error)),
        _ => UsbStatus::Unavailable(message(&error)),
    }
}

unsafe extern "C" fn receive(
    ctx: *mut c_void,
    bytes: *const u8,
    len: usize,
    signal: i32,
    freq: i32,
) {
    // The transport supplies a validated, CRC-checked beacon within this callback.
    let store = unsafe { &*ctx.cast::<Mutex<Observations>>() };
    let frame = unsafe { std::slice::from_raw_parts(bytes, len) };
    if let Ok(mut data) = store.lock() {
        data.beacon(frame, freq as u16, signal, Instant::now());
    }
}

/// Take one bounded snapshot. Begin timing after the adapter opens and release it before returning.
pub fn snapshot_for(duration: Duration) -> Result<Observations, String> {
    let (_cancel, stop) = mpsc::channel();
    let data = Mutex::new(Observations::default());
    run(&data, &stop, Some(duration))?;
    Ok(data.into_inner().unwrap())
}

/// Fictional observations for `WIFIBANDIT_DEMO`: screenshots and docs without a radio.
/// Locally-administered BSSIDs (02:…) and invented names only — never real networks.
fn demo_fill(data: &Mutex<Observations>) {
    let now = Instant::now();
    let ago = |s: u64| now.checked_sub(Duration::from_secs(s)).unwrap_or(now);
    let net = |name: &str, channel: u16, signal: i32, clients: Option<u16>, seen: Instant| Network {
        name: name.to_string(),
        channel: Some(channel),
        signal: Some(signal),
        associated_stations: clients,
        seen,
    };
    let mut obs = data.lock().unwrap();
    obs.status = "Demonstration data \u{2014} no radio in use.";
    obs.networks
        .insert("02:00:00:00:00:01".into(), net("Rooftop", 6, -51, Some(3), ago(2)));
    obs.networks
        .insert("02:00:00:00:00:02".into(), net("Rooftop", 36, -63, Some(1), ago(4)));
    obs.networks
        .insert("02:00:00:00:00:11".into(), net("Garden", 11, -67, Some(0), ago(3)));
    obs.networks
        .insert("02:00:00:00:00:21".into(), net("", 44, -72, None, ago(9)));
    obs.frequencies.insert(2437, ago(2));
    obs.frequencies.insert(5180, ago(4));
    obs.frequencies.insert(5220, ago(9));
}

fn run(
    data: &Mutex<Observations>,
    stop: &mpsc::Receiver<()>,
    duration: Option<Duration>,
) -> Result<(), String> {
    if std::env::var_os("WIFIBANDIT_DEMO").is_some() {
        demo_fill(data);
        return listen(stop, duration, || Ok(()));
    }
    static RADIO: Mutex<()> = Mutex::new(());
    let _lease = RADIO
        .try_lock()
        .map_err(|_| "A USB survey is already running in this app.")?;
    let mut error = [0; 512];
    let handle = unsafe {
        survey_open(
            receive,
            std::ptr::from_ref(data).cast_mut().cast(),
            error.as_mut_ptr(),
            error.len(),
        )
    };
    let radio = Radio(NonNull::new(handle).ok_or_else(|| {
        if error[0] == 0 {
            "Could not initialize the USB radio.".into()
        } else {
            message(&error)
        }
    })?);
    data.lock().unwrap().status = "Listening with the built-in MT7612U driver.";
    listen(stop, duration, || {
        if unsafe { survey_next_channel(radio.0.as_ptr(), error.as_mut_ptr(), error.len()) } == 0 {
            Ok(())
        } else {
            Err(message(&error))
        }
    })
}

fn listen(
    stop: &mpsc::Receiver<()>,
    duration: Option<Duration>,
    mut next_channel: impl FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let started = Instant::now();
    while duration.is_none_or(|d| started.elapsed() < d)
        && matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty))
    {
        next_channel()?;
        let dwell = Duration::from_millis(250);
        let wait = duration.map_or(dwell, |d| dwell.min(d.saturating_sub(started.elapsed())));
        if !matches!(
            stop.recv_timeout(wait),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn demo_fill_seeds_fictional_locally_administered_networks() {
        let data = Mutex::new(Observations::default());
        demo_fill(&data);
        let obs = data.lock().unwrap();
        assert_eq!(obs.networks.len(), 4, "the demo seeds four access points");
        // Every demo BSSID is locally administered (02:…), never a real address.
        assert!(obs.networks.keys().all(|b| b.starts_with("02:")));
        let rooftop = &obs.networks["02:00:00:00:00:01"];
        assert_eq!(rooftop.name, "Rooftop");
        assert_eq!(rooftop.channel, Some(6));
        assert_eq!(rooftop.signal, Some(-51));
        assert_eq!(rooftop.associated_stations, Some(3));
        // The last entry is a hidden network: present, but nameless.
        assert_eq!(obs.networks["02:00:00:00:00:21"].name, "");
    }
    fn frame(ies: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; 36];
        frame[0] = 0x80;
        frame[16] = 2;
        frame.extend(ies);
        frame
    }
    #[test]
    fn beacon_updates_preserve_name_and_distinguish_advertised_channel() {
        let mut data = Observations::default();
        let now = Instant::now();
        data.beacon(&frame(b"\x00\x04Demo\x03\x01\x06"), 2412, -45, now);
        data.beacon(&frame(b"\x00\x00\x3d\x01\x06"), 2437, -50, now);
        let ap = &data.networks["02:00:00:00:00:00"];
        assert_eq!(
            (ap.name.as_str(), ap.channel, ap.signal),
            ("Demo", Some(6), Some(-50))
        );
        assert_eq!(data.frequencies.len(), 2);
    }
    #[test]
    fn distinguishes_reported_zero_from_an_absent_or_invalid_load_element() {
        let mut data = Observations::default();
        for (load, count) in [
            (&[11, 5, 0x34, 0x12, 0, 0, 0][..], Some(0x1234)),
            (&[11, 5, 0, 0, 0, 0, 0][..], Some(0)),
            (&[11, 2, 1, 0][..], None),
            (&[][..], None),
        ] {
            let ies = [b"\x00\x00".as_slice(), load].concat();
            data.beacon(&frame(&ies), 2412, -40, Instant::now());
            assert_eq!(
                data.networks["02:00:00:00:00:00"].associated_stations,
                count
            );
        }
    }

    #[test]
    fn snapshot_expires_and_live_stop_wakes_the_dwell() {
        let (cancel, stop) = mpsc::channel();
        let mut tuned = 0;
        listen(&stop, Some(Duration::from_millis(15)), || {
            tuned += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(tuned, 1);
        listen(&stop, None, || {
            tuned += 1;
            cancel.send(()).unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(tuned, 2);
    }

    #[test]
    fn ignores_malformed_elements_control_names_and_non_beacons() {
        let mut data = Observations::default();
        let mut probe = frame(b"\x00\x00");
        probe[0] = 0x50;
        for f in [probe, frame(b"\x00\x00\x03\x02\x01"), frame(b"\x00\x01\n")] {
            data.beacon(&f, 2412, -40, Instant::now());
        }
        assert!(data.networks.is_empty() && data.frequencies.is_empty());
    }
    #[test]
    #[ignore = "physical MT7612U survey with bounded listening time"]
    fn check_physical_survey() {
        let before = usb_status();
        let mut session = Session::start(None);
        let started = Instant::now();
        while session.running() && started.elapsed() < Duration::from_secs(8) {
            session.poll();
            thread::sleep(Duration::from_millis(50));
        }
        session.stop();
        while session.running() {
            session.poll();
            thread::sleep(Duration::from_millis(50));
        }
        match before {
            UsbStatus::Busy(_) => {
                let error = session
                    .error
                    .as_deref()
                    .expect("an occupied adapter must be refused");
                assert!(error.contains("in use"), "{error}");
                eprintln!("{error}");
            }
            UsbStatus::Unavailable(reason) => {
                assert!(session.error.is_some(), "{reason}");
                eprintln!("{reason}");
            }
            UsbStatus::Available => {
                assert!(session.error.is_none(), "{:?}", session.error);
                eprintln!("Observed {} BSSIDs", session.snapshot().networks.len());
            }
        }
    }
}
