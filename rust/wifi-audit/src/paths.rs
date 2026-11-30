//! Where captures may be written, and what it takes to create that place safely.
//!
//! This is a library target rather than part of `main.rs` because two programs need exactly these
//! rules: `wifi-audit` (both backends) and `wifi-gui`, which creates the capture directory at launch.
//! Duplicated, they drift - the panel once called `create_dir_all` with no ancestry check at all
//! while the CLI refused the same path. One implementation means one answer to "is this a safe place
//! to put a crackable digest", whichever binary is being asked.
//!
//! The threat is the pre-plant race: anything that can write in a component of the path can swap that
//! component for a symlink between our check and our use of it. So trust is decided by WHO CAN WRITE,
//! not by whether symlinks exist (`/var` is a link on macOS, and refusing all links is useless), and
//! the check has to see the same permissions the kernel will: mode bits, owner, and the ACL.

use std::env;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where captures go when the operator did not say. macOS keeps per-application data under
/// `~/Library/Application Support/<app>`; putting them in `~/captures` scatters a security tool's
/// most sensitive output into the home directory, where the user neither expects nor looks for it.
///
/// The directory is created (0700) by `ensure_out` before anything is written to it. It did not used
/// to be, and the failure that produced was reported as `refusing --out: '…' is not a directory`:
/// accurate about the filesystem, useless as an instruction.
pub fn default_out() -> PathBuf {
    let home = PathBuf::from(env::var("HOME").unwrap_or_else(|_| ".".into()));
    if env::consts::OS == "macos" {
        home.join("Library")
            .join("Application Support")
            .join("Wi-Fi Audit")
            .join("Captures")
    } else {
        home.join("captures")
    }
}


/// Create the capture directory if it is not there yet, WITHOUT ever changing a directory that
/// already existed.
///
/// The first version did `create_dir_all` then `set_permissions(0700)` on an operator-supplied path,
/// before any validation. Two ways that is worse than the bug it was fixing:
///
/// * `set_permissions` follows symlinks, so a `--out` whose leaf is a link to some other directory
///   gets THAT directory chmodded - the tool would be reaching outside the path it was given, through
///   a link it never checked, and had no business changing anything it did not create.
/// * Silently forcing 0700 on a pre-existing world-writable directory makes the `check_outdir`
///   refusal disappear. The operator would never learn that the location they chose is unsafe; the
///   tool would just quietly rearrange somebody's permissions and carry on.
///
/// So: validate first, create only what is missing, one component at a time, refusing a symlink or a
/// foreign-writable component at each step, and never touch the mode of something that already
/// existed - `check_outdir` judges that, and refuses it if it is wrong.
pub fn ensure_out(dir: &Path) -> Result<(), String> {
    // Already there: not ours to modify. check_outdir judges its ownership and mode next.
    match fs::symlink_metadata(dir) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!("'{}' is a symlink", dir.display()));
            }
            if !md.is_dir() {
                return Err(format!("'{}' is not a directory", dir.display()));
            }
            return Ok(());
        }
        Err(_) => {}
    }
    // Find how much of the path is missing, refusing a symlink anywhere along the existing part.
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur = dir.to_path_buf();
    loop {
        let parent = match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => return Err(format!("cannot find an existing parent of {}", dir.display())),
        };
        match fs::symlink_metadata(&cur) {
            Ok(md) if md.is_dir() && !md.file_type().is_symlink() => break,
            Ok(md) if md.file_type().is_symlink() => {
                return Err(format!("{} is a symlink, not a directory", cur.display()));
            }
            Ok(_) => return Err(format!("{} exists and is not a directory", cur.display())),
            Err(_) => {
                missing.push(cur.clone());
                cur = parent;
            }
        }
    }
    // The existing part must be safe to create underneath: a component writable by anyone else lets
    // another user swap the directory we are about to make for a symlink or a link of their own.
    //
    // TWO chains are checked, because they are not the same set of directories.
    // `check_private_ancestry` canonicalizes first, so it inspects the RESOLVED chain - and on macOS
    // `/var` and `/etc` are links, so that is the right thing to judge for permissions. But creation
    // happens along the LEXICAL path, which can pass through a directory owned by somebody else,
    // mode 777, on its way to the symlink that resolves into a private place. Checking only the
    // resolved chain would let the tool create underneath that directory anyway.
    check_private_ancestry(&cur).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    check_lexical_ancestry(&cur).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    // Create from the canonicalized prefix, not from the operator's string: the chain that was
    // checked and the chain that is used have to be the same chain.
    let base = fs::canonicalize(&cur).map_err(|e| format!("{}: {e}", cur.display()))?;
    let names: Vec<&std::ffi::OsStr> = missing
        .iter()
        .rev()
        .filter_map(|p| p.file_name())
        .collect();
    if names.len() != missing.len() {
        return Err(format!("{} has a component with no name", dir.display()));
    }
    let mut built = base;
    for name in &names {
        built = built.join(name);
        DirBuilder::new().mode(0o700).create(&built)
            .map_err(|e| format!("cannot create {}: {e}", built.display()))?;
        // mkdir's mode is masked by umask, so set it explicitly on what we created. Re-read with
        // symlink_metadata first: if the entry is no longer the directory we made, stop. The window
        // between that check and the chmod is only open to a uid that can write in the parent - and
        // both ancestry checks above just established that is only us.
        let md = fs::symlink_metadata(&built).map_err(|e| format!("{}: {e}", built.display()))?;
        if md.file_type().is_symlink() || !md.is_dir() {
            return Err(format!("{} was not created as a real directory", built.display()));
        }
        fs::set_permissions(&built, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot set 0700 on {}: {e}", built.display()))?;
        // Continue from what is now on disk, resolved, so a component that turns out to be a link is
        // followed once, deliberately, and the next mkdir lands where the checks said it would.
        built = fs::canonicalize(&built).map_err(|e| format!("{}: {e}", built.display()))?;
    }
    Ok(())
}


/// Walk the LEXICAL parents and require each to be a directory nobody but root or us can write into.
/// Unlike `check_private_ancestry` this does not canonicalize - its whole job is to notice that the
/// string the operator gave passes through somebody else's writable directory. SUDO_UID is accepted,
/// as in `check_outdir`, because the operator's own home is the normal case under sudo.
pub fn check_lexical_ancestry(p: &Path) -> Result<(), String> {
    let me = uid();
    let sudo_uid: u32 = env::var("SUDO_UID").ok().and_then(|v| v.parse().ok()).unwrap_or(me);
    let mut cur = Some(p);
    while let Some(d) = cur {
        // metadata() follows a link here on purpose: what matters is who can write in the directory
        // the path actually goes through. A link that is itself planted in a private directory cannot
        // be swapped by anyone else, so resolving it is safe.
        let md = match fs::metadata(d) {
            Ok(m) => m,
            // A missing component above the point we stopped at is not possible (we stopped at the
            // first existing one); anything else is a refusal, not a pass.
            Err(e) => return Err(format!("cannot stat {}: {e}", d.display())),
        };
        if !md.is_dir() {
            return Err(format!("{} is not a directory", d.display()));
        }
        is_private_dir(&md, d, me, sudo_uid)?;
        cur = d.parent();
    }
    Ok(())
}


/// Permissions that let somebody write into a directory, as they appear in an ACL entry.
const WRITE_FLAGS: [&str; 10] = [
    "write", "append", "erase", "delete", "delete_child", "add_file", "add_subdirectory",
    "write_acl", "write_attributes", "write_extattr",
];

/// True when `dir` carries an ACL entry that lets somebody other than its owner write in it.
///
/// Mode bits are not the whole answer on macOS. Every home directory here carries
/// `group:everyone deny delete`, which is a DENY and harmless; but an `allow` entry can grant
/// add_file / write / delete_child to a principal the mode string never mentions, and a directory
/// whose mode says 755 can be world-writable through that entry. So the check distinguishes the two:
/// denies are ignored, and an allow for anyone but root or this user is a refusal.
///
/// `ls -lde` is used rather than an ACL binding because it is the same view the operator sees, it
/// exists on every macOS and Linux box this tool runs on, and it adds no dependency. If it is
/// missing or fails, the mode and ownership checks still ran, so the answer degrades to "no ACL
/// seen", not to "safe".
pub fn acl_allows_others_to_write(dir: &Path) -> bool {
    let Ok(out) = Command::new("ls").args(["-lde", &dir.display().to_string()]).output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let Some(head) = lines.next() else { return false };
    let mode = head.split_whitespace().next().unwrap_or("");
    if !mode.contains('+') {
        return false; // no ACL on this directory at all
    }
    let me = env::var("USER").unwrap_or_default();
    for entry in lines {
        let e = entry.trim();
        if e.is_empty() || e.starts_with("total") {
            continue;
        }
        // "0: group:everyone deny delete" - the index prefix is before the first colon.
        let Some((_, rest)) = e.split_once(':') else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (principal, action) = (f[0], f[1]);
        if !action.eq_ignore_ascii_case("allow") {
            continue; // a deny grants nothing
        }
        let ours = principal == "owner@"
            || principal == "user:root"
            || (principal.starts_with("user:") && principal["user:".len()..] == me);
        if ours {
            continue;
        }
        if f[2..].iter().flat_map(|tok| tok.split(',')).any(|fl| WRITE_FLAGS.contains(&fl)) {
            return true;
        }
    }
    false
}

/// The three properties a directory on a capture path must have: nobody but root or us can write in
/// it, it is owned by root or us, and no ACL hands that to somebody else. One function so the three
/// gates cannot disagree about what "private" means.
fn is_private_dir(md: &fs::Metadata, dir: &Path, me: u32, sudo_uid: u32) -> Result<(), String> {
    if md.mode() & 0o022 != 0 {
        return Err(format!("{} writable beyond its owner (mode {:o})", dir.display(), md.mode() & 0o777));
    }
    if md.uid() != 0 && md.uid() != me && md.uid() != sudo_uid {
        return Err(format!("{} owned by uid {}", dir.display(), md.uid()));
    }
    if acl_allows_others_to_write(dir) {
        return Err(format!("{} carries an ACL granting write beyond its owner", dir.display()));
    }
    Ok(())
}

/// Is this directory safe for root to write credential material into?
/// The pre-plant race this protects against needs write access to some component,
/// so trust is decided by who can write, not by whether symlinks exist (/var is a
/// symlink on macOS and in many containers, and refusing all links is useless).
pub fn check_outdir(dir: &Path) -> Result<PathBuf, String> {
    let md = fs::symlink_metadata(dir).map_err(|_| format!("'{}' is not a directory", dir.display()))?;
    if md.file_type().is_symlink() {
        return Err(format!("'{}' is a symlink", dir.display()));
    }
    let canon = fs::canonicalize(dir).map_err(|e| format!("cannot resolve '{}': {e}", dir.display()))?;
    let me = uid();
    // When invoked through sudo, the operator's real uid is SUDO_UID, and a --out under
    // their home is owned by THEM, not by root. Refusing that is a false negative: the
    // whole point is to hand the capture back to them. (The bash version allowed it;
    // the first Rust port dropped it and refused /home/kali/captures outright.)
    let sudo_uid: u32 = env::var("SUDO_UID").ok().and_then(|v| v.parse().ok()).unwrap_or(me);
    let mut cur = Some(canon.as_path());
    while let Some(p) = cur {
        let m = fs::metadata(p).map_err(|e| format!("cannot stat {}: {e}", p.display()))?;
        is_private_dir(&m, p, me, sudo_uid)?;
        cur = p.parent();
    }
    Ok(canon)
}


/// A parent is only safe to create children in if EVERY ancestor up to / is owned by
/// root or by us and writable by nobody else. Checking only the immediate parent is not
/// enough: an attacker who can write /home or /srv can swap the directory underneath it,
/// which is the same rename race with one more step.
/// Follows symlinks deliberately - /run is a symlink to /var/run on many systems, and
/// what matters is the ownership and write bits of the resolved chain.
pub fn check_private_ancestry(p: &Path) -> Result<(), String> {
    let me = uid();
    // NOTE: intentionally STRICTER than check_outdir, which accepts SUDO_UID. This one gates
    // where ROOT creates a work dir; an ancestor owned by the operator (even mode 0755) lets
    // that operator rename the directory out from under a root write - the pre-plant race. So
    // we trust only root or the effective uid here, and make_work prefers /run for exactly
    // this reason. Do NOT add SUDO_UID here to "match" check_outdir - they guard different things.
    // Canonicalize FIRST, then walk. Walking the lexical parents of "/run" goes
    // /run -> / and never inspects /var, which is the real parent of the resolved
    // /var/run - so a writable /var would pass this check while breaking its premise.
    let canon = fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut cur = Some(canon.as_path());
    while let Some(d) = cur {
        let md = fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        // No SUDO_UID here, deliberately: this gates where ROOT writes a work directory.
        is_private_dir(&md, d, me, me)?;
        cur = d.parent();
    }
    Ok(())
}


pub fn uid() -> u32 {
    Command::new("id").arg("-u").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().parse().unwrap_or(1))
        .unwrap_or(1)
}


#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// The ACL half of the gate. Mode bits alone cannot see it: a directory can read 755 in `ls -ld`
    /// and still let anyone write in it through an allow entry. The deny case matters as much -
    /// every home directory on macOS carries `group:everyone deny delete`, and refusing that would
    /// make the tool reject its own default location.
    #[test]
    fn an_acl_granting_write_to_others_is_refused_and_a_deny_acl_is_not() {
        let base = std::env::temp_dir().join(format!("wa-acl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        DirBuilder::new().mode(0o700).create(&base).unwrap();

        let deny = base.join("deny");
        DirBuilder::new().mode(0o700).create(&deny).unwrap();
        let _ = Command::new("chmod")
            .args(["+a", "group:everyone deny delete", deny.to_str().unwrap()])
            .status();
        assert!(!acl_allows_others_to_write(&deny), "a deny entry grants nothing");
        ensure_out(&deny.join("Captures")).expect("a deny-only ACL is not a writability problem");

        let allow = base.join("allow");
        DirBuilder::new().mode(0o700).create(&allow).unwrap();
        let ok = Command::new("chmod")
            .args(["+a", "group:everyone allow add_file,write,delete_child", allow.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            // No ACL support on this filesystem; the mode and ownership checks still stand.
            let _ = fs::remove_dir_all(&base);
            return;
        }
        assert!(acl_allows_others_to_write(&allow), "the grant must be visible to the gate");
        let e = ensure_out(&allow.join("Captures")).expect_err("must not build under it");
        assert!(e.contains("ACL"), "{e}");
        assert!(check_outdir(&allow).is_err(), "the validator must agree with the creator");
        let _ = fs::remove_dir_all(&base);
    }
}
