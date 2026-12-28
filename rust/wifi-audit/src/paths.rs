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


/// Permissions that let somebody write into a directory, as `ls -lde` prints them on this machine.
/// Measured, not recalled: `chmod +a` accepts the short tokens and `ls` prints them verbatim, while
/// the long spellings (`write_attributes`, `write_security`) are rejected outright. "write" is kept
/// as a safety net even though chmod normalizes it away, because an ACL written by another tool may
/// carry it.
const WRITE_FLAGS: [&str; 10] = [
    "write", "append", "delete", "delete_child", "add_file", "add_subdirectory", "chown",
    "writeattr", "writeextattr", "writesecurity",
];

/// What the ACL of a directory says about who may write in it.
#[derive(Debug, PartialEq)]
pub enum AclState {
    /// No ACL at all.
    None,
    /// An ACL is present but grants nothing to anyone but root or us.
    Clean,
    /// An allow entry hands write-equivalent control to somebody else.
    GrantsWrite,
    /// The ACL could not be read or parsed. Treated as a refusal: a gate that cannot see the
    /// permissions must not conclude they are safe.
    Unknown,
}

/// Read the ACL of `dir` and decide whether anyone but root or this process may write in it.
///
/// Mode bits are not the whole answer on macOS: an allow entry can grant add_file / delete_child /
/// chown to a principal the mode string never mentions, so a directory reading 755 can be
/// world-writable through its ACL. Denies are ignored on purpose - every home directory on this
/// machine carries `group:everyone deny delete`, and refusing that would make the tool reject its
/// own default location.
///
/// Identities are resolved to numbers, never compared as strings: the first draft matched the
/// principal against `$USER`, which is an environment variable and therefore settable by whoever
/// launches the process. A `user:` principal is resolved with getpwnam and compared against the
/// trusted uid set; a `group:` principal with getgrnam against our own supplementary groups;
/// `everyone` and anything unresolvable are not us.
pub fn acl_state(dir: &Path, me: u32, sudo_uid: u32) -> AclState {
    // Resolve first: on macOS /var and /etc are links, and `ls -d` on a link prints the link's own
    // mode (lrwxr-xr-x), which would read as "not a directory" and refuse a perfectly ordinary
    // system path. The ACL that matters is the one on the directory the kernel will write into.
    let Ok(resolved) = fs::canonicalize(dir) else { return AclState::Unknown };
    let ls = ["/bin/ls", "/usr/bin/ls"].iter().find(|p| Path::new(p).exists()).copied();
    let Some(ls) = ls else { return AclState::Unknown };
    let Ok(out) = Command::new(ls).arg("-lde").arg("--").arg(&resolved).output() else {
        return AclState::Unknown;
    };
    if !out.status.success() {
        return AclState::Unknown;
    }
    let text = match String::from_utf8(out.stdout.clone()) {
        Ok(t) => t,
        Err(_) => return AclState::Unknown,
    };
    let mut lines = text.lines();
    let Some(head) = lines.next() else { return AclState::Unknown };
    let mode = head.split_whitespace().next().unwrap_or("");
    if !mode.starts_with('d') {
        return AclState::Unknown; // not a directory listing at all
    }
    if !mode.contains('+') {
        return AclState::None; // no ACL on this directory
    }
    let mut clean = true;
    let mut saw_entry = false;
    for entry in lines {
        let e = entry.trim();
        if e.is_empty() || e.starts_with("total") {
            continue;
        }
        saw_entry = true;
        // "0: group:everyone deny delete" - the index prefix is before the first colon.
        let Some((_, rest)) = e.split_once(':') else { return AclState::Unknown };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 3 {
            return AclState::Unknown;
        }
        let (principal, action) = (f[0], f[1]);
        if !action.eq_ignore_ascii_case("allow") {
            continue; // a deny grants nothing
        }
        if principal_is_trusted(principal, me, sudo_uid) {
            continue;
        }
        if f[2..].iter().flat_map(|tok| tok.split(',')).any(|fl| WRITE_FLAGS.contains(&fl)) {
            return AclState::GrantsWrite;
        }
        // An allow to a stranger that we do not recognise as write-equivalent is still an allow we
        // cannot account for; do not call the directory clean on its strength.
        clean = false;
    }
    if !saw_entry {
        return AclState::Unknown; // a '+' in the mode but no entries to read
    }
    if clean { AclState::Clean } else { AclState::Unknown }
}

/// Is this ACL principal root or this process? Resolved to numeric ids; an unresolvable name is not
/// us, and `everyone` never is.
fn principal_is_trusted(principal: &str, me: u32, sudo_uid: u32) -> bool {
    if principal == "owner@" {
        return true;
    }
    // `everyone` (and `local`) are implicit memberships: on macOS `id` lists 12(everyone) for every
    // user, so resolving it through getgrouplist would make the most dangerous principal look like
    // us and invert the gate. These are never us, whatever the group database says.
    if principal == "everyone" || principal == "group:everyone" || principal == "group:local" {
        return false;
    }
    if let Some(name) = principal.strip_prefix("user:") {
        return match uid_of_name(name) {
            // Round-trip the same way as groups: the uid must resolve back to the name we were given.
            Some(u) => (u == 0 || u == me || u == sudo_uid) && name_of_uid(u).as_deref() == Some(name),
            None => false,
        };
    }
    if let Some(name) = principal.strip_prefix("group:") {
        let Some(gid) = gid_of_name(name) else { return false };
        // Round-trip: the record for that gid must be the same group we were named. Two records for
        // one gid, or a name that resolves elsewhere, is an ambiguity and ambiguities are refusals.
        if group_name_of_gid(gid).as_deref() != Some(name) {
            return false;
        }
        return group_is_private_group(name, gid, &[0, me, sudo_uid]);
    }
    false
}

fn uid_of_name(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: getpwnam returns a pointer to static storage that must not be freed.
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        None
    } else {
        Some(unsafe { (*pw).pw_uid })
    }
}

fn gid_of_name(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    let gr = unsafe { libc::getgrnam(c.as_ptr()) };
    if gr.is_null() {
        None
    } else {
        Some(unsafe { (*gr).gr_gid })
    }
}

/// Is this group principal one we may treat as ourselves?
///
/// Membership is not identity, and on macOS it cannot even be enumerated to the kernel's
/// satisfaction: Directory Services synthesizes membership (everyone, localaccounts, interactive,
/// console), network and OD-bound accounts are invisible to getpwent, and a group whose real
/// membership includes other accounts can enumerate as {root, us} and pass. Reconstructing the
/// roster and comparing it is therefore not a proof - it is a guess that fails open.
///
/// So no enumeration. A group principal is trusted only when it is a per-user PRIVATE group: the
/// group whose name is a trusted user's name and whose gid equals that uid, the convention by which
/// such a group has exactly one member by construction. Everything else - staff, admin, wheel,
/// everyone, any DS-synthesized or shared group - is somebody else's, and an allow to it is a grant
/// to strangers. On a host with no private groups, as this one has none, that means no group
/// principal is ever trusted, which is the correct answer for a directory holding crackable digests.
fn group_is_private_group(name: &str, gid: u32, trusted: &[u32]) -> bool {
    trusted.iter().any(|u| name_of_uid(*u).as_deref() == Some(name) && gid == *u)
}

/// The passwd name for a uid, or None. Used for the private-group test and for the round-trip check
/// that the name we resolved is the name the number resolves back to.
fn name_of_uid(uid: u32) -> Option<String> {
    // SAFETY: getpwuid returns a pointer to static storage owned by libc.
    let pw = unsafe { libc::getpwuid(uid as libc::uid_t) };
    if pw.is_null() {
        return None;
    }
    Some(unsafe { std::ffi::CStr::from_ptr((*pw).pw_name) }.to_string_lossy().into_owned())
}

fn group_name_of_gid(gid: u32) -> Option<String> {
    let gr = unsafe { libc::getgrgid(gid as libc::gid_t) };
    if gr.is_null() {
        return None;
    }
    Some(unsafe { std::ffi::CStr::from_ptr((*gr).gr_name) }.to_string_lossy().into_owned())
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
    match acl_state(dir, md.uid(), sudo_uid) {
        AclState::None | AclState::Clean => Ok(()),
        AclState::GrantsWrite => Err(format!(
            "{} carries an ACL granting write beyond its owner", dir.display()
        )),
        AclState::Unknown => Err(format!(
            "the ACL of {} could not be read; refusing rather than assuming it is clean", dir.display()
        )),
    }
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
        assert_eq!(acl_state(&deny, uid(), uid()), AclState::Clean, "a deny entry grants nothing");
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
        assert_eq!(acl_state(&allow, uid(), uid()), AclState::GrantsWrite, "the grant must be visible to the gate");
        let e = ensure_out(&allow.join("Captures")).expect_err("must not build under it");
        assert!(e.contains("ACL"), "{e}");
        assert!(check_outdir(&allow).is_err(), "the validator must agree with the creator");

        // chown and writesecurity are write-equivalent control even though they never touch a file's
        // bytes: with them a stranger can re-own the directory or rewrite its ACL, and then take it.
        let control = base.join("control");
        DirBuilder::new().mode(0o700).create(&control).unwrap();
        let ok = Command::new("chmod")
            .args(["+a", "group:everyone allow chown,writesecurity", control.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert_eq!(
                acl_state(&control, uid(), uid()),
                AclState::GrantsWrite,
                "chown/writesecurity must count as write-equivalent"
            );
            assert!(ensure_out(&control.join("Captures")).is_err());
        }

        // Membership is not identity, and on macOS it cannot be enumerated to the kernel's
        // satisfaction at all - Directory Services synthesizes it and network accounts are invisible
        // to getpwent. So the rule is structural: only a per-user private group (name == user, gid ==
        // uid) is trusted, and every shared or synthesized group is somebody else's. Measured here:
        // staff's roster is root plus this account, and it is still refused.
        let shared = base.join("shared");
        DirBuilder::new().mode(0o700).create(&shared).unwrap();
        let ok = Command::new("chmod")
            .args(["+a", "group:staff allow add_file,delete_child", shared.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert_eq!(
                acl_state(&shared, uid(), uid()),
                AclState::GrantsWrite,
                "a shared group is never us, whatever its roster says"
            );
            assert!(ensure_out(&shared.join("Captures")).is_err());
        }
        // The predicate resolves the uid it is given (group_is_private_group compares the
        // passwd name), so this test has to use the account actually running it. The old
        // literal was the developer's own name and broke for everyone else.
        let me = uid();
        let name = name_of_uid(me).expect("the current uid resolves to a passwd name");
        assert!(group_is_private_group(&name, me, &[0, me, me]));
        assert!(!group_is_private_group(&name, 20, &[0, me, me]), "gid must equal the uid");
        assert!(!group_is_private_group("staff", 20, &[0, me, me]), "a shared name is not private");
        assert!(!group_is_private_group(&name, me, &[0]), "not in the trusted set");

        // A group that cannot be resolved at all is not trusted either.
        let ghost = base.join("ghostgroup");
        DirBuilder::new().mode(0o700).create(&ghost).unwrap();
        let ok = Command::new("chmod")
            .args(["+a", "group:no_such_group_zz allow add_file", ghost.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert_eq!(acl_state(&ghost, uid(), uid()), AclState::GrantsWrite);
        }
        // An allow for OUR OWN user is not a grant to somebody else.
        let mine = base.join("mine");
        DirBuilder::new().mode(0o700).create(&mine).unwrap();
        // Our own name from the passwd database, not $USER: the test constructs an ACL entry and
        // should not depend on the environment any more than the gate does.
        let me = name_of_uid(uid()).expect("our own name resolves");
        let ok = Command::new("chmod")
            .args(["+a", &format!("user:{me} allow add_file,delete_child"), mine.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            assert_eq!(acl_state(&mine, uid(), uid()), AclState::Clean, "our own grant is not a stranger's");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn an_unreadable_acl_is_a_refusal_not_a_pass() {
        // The gate must fail closed. A path that cannot be listed (here: one that does not exist,
        // which makes ls exit non-zero) is Unknown, and Unknown is refused by is_private_dir.
        let ghost = std::env::temp_dir().join(format!("wa-acl-ghost-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ghost);
        assert_eq!(acl_state(&ghost, uid(), uid()), AclState::Unknown);
        let md = fs::metadata(std::env::temp_dir()).unwrap();
        assert!(is_private_dir(&md, &ghost, uid(), uid()).is_err());
    }
}
