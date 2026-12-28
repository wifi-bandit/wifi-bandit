//! Updates through Sparkle 2, from inside WiFiBandit.app.
//!
//! The panel is an egui application, not a Cocoa one, so Sparkle is not linked
//! at build time. `cargo run` has no framework and no bundle and has to keep
//! working; the packaged app carries `Sparkle.framework` (package.sh embeds it
//! and re-signs it with the app, which is what Hardened Runtime's library
//! validation needs), and this module loads it with `dlopen`, then drives
//! `SPUStandardUpdaterController` through the Objective-C runtime.
//!
//! The configuration is entirely the bundle's: `SUFeedURL` and `SUPublicEDKey`
//! in packaging/Info.plist. No feed, no updater - which is also how a
//! development build stays quiet. The signature key's private half lives in the
//! login keychain (see packaging/release.env.example) and appcast.sh signs the
//! feed with it; installed copies only take updates signed by that key.
//!
//! Sparkle shows its own windows, so the panel only needs a way to start a
//! user check (the Settings pane and the app menu) and the automatic-check flag.

use objc2::MainThreadMarker;
use objc2::runtime::{AnyClass, AnyObject};
use objc2::{msg_send, sel};
use objc2_app_kit::{NSApplication, NSMenuItem};
use objc2_foundation::{NSBundle, NSString, ns_string};
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

/// Where package.sh puts the framework, relative to `Contents/MacOS/<exe>`.
/// The version directory is part of Sparkle's layout; `Sparkle.framework/Sparkle`
/// is a symlink to this file.
fn framework_path(executable: &Path) -> Option<PathBuf> {
    let contents = executable.parent()?.parent()?;
    Some(contents.join("Frameworks/Sparkle.framework/Versions/B/Sparkle"))
}

/// A string from the main bundle's Info.plist, or `None` when unbundled.
fn plist_string(key: &str) -> Option<String> {
    let key = NSString::from_str(key);
    let value = NSBundle::mainBundle().objectForInfoDictionaryKey(&key)?;
    value.downcast::<NSString>().ok().map(|value| value.to_string())
}

/// The version Sparkle compares and the Settings pane shows. The bundle wins:
/// package.sh stamps it from rust/wifi-gui/Cargo.toml at packaging time.
pub(crate) fn version() -> String {
    plist_string("CFBundleShortVersionString").unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

/// The updater lives for the whole process. `controller` is a +1 object from
/// `-alloc`/`-init`; it is never released, because eframe's App has no shutdown
/// hook where Sparkle could be torn down safely, and the process exits anyway.
pub(crate) struct Updater {
    controller: *mut AnyObject,
}

impl Updater {
    /// Start Sparkle, or `None` when this isn't the packaged app (or the
    /// package is broken). Must be called on the main thread.
    pub(crate) fn install() -> Option<Self> {
        let mtm = MainThreadMarker::new()?;
        // Both keys are required by Sparkle and both are only in the packaged
        // Info.plist, so this is also the "am I the real app?" test.
        let feed = plist_string("SUFeedURL")?;
        let public_key = plist_string("SUPublicEDKey")?;
        if feed.is_empty() || public_key.is_empty() {
            return None;
        }
        let framework = framework_path(&std::env::current_exe().ok()?).filter(|p| p.is_file())?;
        let path = CString::new(framework.as_os_str().as_encoded_bytes()).ok()?;
        // RTLD_NOW: a framework missing a symbol is a packaging bug, not a
        // surprise to discover on the first check. Loading the framework
        // registers its Objective-C classes for `AnyClass::get` below.
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
        if handle.is_null() {
            // A packaged app that can't load its updater is worth knowing about;
            // there is no window yet, so stderr (Console.app) is the only place.
            let reason = unsafe { libc::dlerror() };
            let reason = if reason.is_null() {
                "unknown dlopen error".into()
            } else {
                unsafe { CStr::from_ptr(reason) }.to_string_lossy().into_owned()
            };
            eprintln!("updates: cannot load {}: {reason}", framework.display());
            return None;
        }
        let Some(class) = AnyClass::get(c"SPUStandardUpdaterController") else {
            eprintln!("updates: Sparkle loaded but SPUStandardUpdaterController is missing");
            return None;
        };
        let controller: *mut AnyObject = unsafe { msg_send![class, alloc] };
        let controller: *mut AnyObject = unsafe {
            msg_send![
                controller,
                initWithStartingUpdater: true,
                updaterDelegate: None::<&AnyObject>,
                userDriverDelegate: None::<&AnyObject>
            ]
        };
        if controller.is_null() {
            eprintln!("updates: Sparkle returned no updater controller");
            return None;
        }
        let updater = Self { controller };
        updater.add_menu_item(mtm);
        Some(updater)
    }

    /// "Check for Updates…" under About, where Mac apps put it. winit builds
    /// the default menu before eframe calls us, so item 0 is the app menu.
    fn add_menu_item(&self, mtm: MainThreadMarker) {
        let app = NSApplication::sharedApplication(mtm);
        let Some(main_menu) = app.mainMenu() else {
            return;
        };
        let Some(app_item) = main_menu.itemAtIndex(0) else {
            return;
        };
        let Some(app_menu) = app_item.submenu() else {
            return;
        };
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                ns_string!("Check for Updates…"),
                Some(sel!(checkForUpdates:)),
                ns_string!(""),
            )
        };
        // Sparkle validates the item itself: it enables it only when
        // `-[SPUUpdater canCheckForUpdates]` is YES.
        unsafe { item.setTarget(Some(&*self.controller)) };
        // After the About item, before the separator winit inserted next.
        app_menu.insertItem_atIndex(&item, 1);
    }

    /// A user-initiated check. Sparkle owns the progress and result windows.
    pub(crate) fn check_for_updates(&self) {
        let _: () = unsafe { msg_send![self.controller, checkForUpdates: None::<&AnyObject>] };
    }

    pub(crate) fn can_check_for_updates(&self) -> bool {
        let updater: *mut AnyObject = unsafe { msg_send![self.controller, updater] };
        unsafe { msg_send![updater, canCheckForUpdates] }
    }

    pub(crate) fn automatically_checks_for_updates(&self) -> bool {
        let updater: *mut AnyObject = unsafe { msg_send![self.controller, updater] };
        unsafe { msg_send![updater, automaticallyChecksForUpdates] }
    }

    pub(crate) fn set_automatically_checks_for_updates(&self, enabled: bool) {
        let updater: *mut AnyObject = unsafe { msg_send![self.controller, updater] };
        let _: () = unsafe { msg_send![updater, setAutomaticallyChecksForUpdates: enabled] };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_framework_is_where_package_sh_embeds_it() {
        // A synthetic bundle path: the test must not depend on a built app.
        let exe = Path::new("/Applications/WiFiBandit.app/Contents/MacOS/WiFiBandit");
        assert_eq!(
            framework_path(exe).unwrap(),
            Path::new(
                "/Applications/WiFiBandit.app/Contents/Frameworks/Sparkle.framework/Versions/B/Sparkle"
            )
        );
    }

    #[test]
    fn the_bundle_publishes_the_feed_and_key_sparkle_requires() {
        // package.sh edits only the versions in this file, so the update
        // contract is exactly what is committed here. A missing key would make
        // every installed copy ignore every update; a feed pointing at the
        // wrong host would make it fetch nothing.
        let plist = include_str!("../packaging/Info.plist");
        assert!(plist.contains("<key>SUFeedURL</key>"));
        assert!(plist.contains("https://wifi-bandit.github.io/appcast.xml"));
        let key = plist
            .split_once("<key>SUPublicEDKey</key>")
            .and_then(|(_, rest)| rest.split_once("<string>"))
            .and_then(|(_, rest)| rest.split_once("</string>"))
            .map(|(key, _)| key)
            .expect("SUPublicEDKey in Info.plist");
        // Ed25519 public keys are 32 bytes: 44 base64 characters with padding.
        assert_eq!(key.len(), 44, "not a base64 Ed25519 public key: {key}");
        assert!(key.ends_with('='), "not a base64 Ed25519 public key: {key}");
    }
}
