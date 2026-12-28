//! Window-owned AppKit navigation. Page contents still use egui on every platform.
use super::View;
use eframe::CreationContext;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSImage, NSToolbar, NSToolbarDelegate, NSToolbarDisplayMode, NSToolbarItem, NSView,
    NSWindowToolbarStyle,
};
use objc2_foundation::{NSArray, NSObject, NSObjectProtocol, NSString, ns_string};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::cell::Cell;

struct Navigation {
    ctx: eframe::egui::Context,
    requested: Cell<Option<View>>,
}

define_class!(
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[name = "WiFiBanditNavigationDelegate"]
    #[ivars = Navigation]
    struct Delegate;

    unsafe impl NSObjectProtocol for Delegate {}

    unsafe impl NSToolbarDelegate for Delegate {
        #[unsafe(method_id(toolbarDefaultItemIdentifiers:))]
        fn default_items(&self, _: &NSToolbar) -> Retained<NSArray<NSString>> {
            identifiers()
        }

        #[unsafe(method_id(toolbarAllowedItemIdentifiers:))]
        fn allowed_items(&self, _: &NSToolbar) -> Retained<NSArray<NSString>> {
            identifiers()
        }

        #[unsafe(method_id(toolbarSelectableItemIdentifiers:))]
        fn selectable_items(&self, _: &NSToolbar) -> Retained<NSArray<NSString>> {
            identifiers()
        }

        #[unsafe(method_id(toolbar:itemForItemIdentifier:willBeInsertedIntoToolbar:))]
        fn item(&self, _: &NSToolbar, id: &NSString, _: bool) -> Option<Retained<NSToolbarItem>> {
            self.navigation_item(id)
        }
    }

    impl Delegate {
        #[unsafe(method(selectPage:))]
        fn select_page(&self, item: &NSToolbarItem) {
            self.ivars().requested.set(page_for(&item.itemIdentifier()));
            self.ivars().ctx.request_repaint();
        }
    }
);

impl Delegate {
    fn navigation_item(&self, id: &NSString) -> Option<Retained<NSToolbarItem>> {
        let page = page_for(id)?;
        let item = NSToolbarItem::initWithItemIdentifier(NSToolbarItem::alloc(self.mtm()), id);
        item.setLabel(id);
        item.setPaletteLabel(id);
        item.setToolTip(Some(id));
        let symbol = match page {
            View::Survey => "wifi",
            View::Tools => "wrench.and.screwdriver",
            View::PasswordPolicy => "checkmark.shield",
            View::FileCatalog => "folder",
            View::Captures => "doc.text.magnifyingglass",
            View::Activity => "waveform.path.ecg",
            View::Settings => "gearshape",
        };
        let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str(symbol),
            Some(id),
        );
        item.setImage(image.as_deref());
        // AppKit sends this selector to this delegate with the clicked item as sender.
        unsafe {
            item.setTarget(Some(self));
            item.setAction(Some(sel!(selectPage:)));
        }
        Some(item)
    }
}

fn identifiers() -> Retained<NSArray<NSString>> {
    NSArray::from_retained_slice(&View::ALL.map(|v| NSString::from_str(v.title())))
}

fn page_for(id: &NSString) -> Option<View> {
    let title = id.to_string();
    View::ALL.into_iter().find(|v| v.title() == title)
}

pub(crate) struct Toolbar {
    bar: Retained<NSToolbar>,
    // AppKit holds its delegate weakly.
    delegate: Retained<Delegate>,
    displayed: Cell<Option<View>>,
}

impl Toolbar {
    pub(crate) fn install(cc: &CreationContext<'_>) -> Option<Self> {
        if !objc2::available!(macos = 11.0) {
            return None;
        }
        let mtm = MainThreadMarker::new()?;
        let handle = cc.window_handle().ok()?;
        let RawWindowHandle::AppKit(handle) = handle.as_raw() else {
            return None;
        };
        // eframe provides a live NSView for the lifetime of the borrowed window handle.
        let view = unsafe { handle.ns_view.cast::<NSView>().as_ref() };
        let window = view.window()?;
        let delegate = Delegate::alloc(mtm).set_ivars(Navigation {
            ctx: cc.egui_ctx.clone(),
            requested: Cell::new(None),
        });
        let delegate: Retained<Delegate> = unsafe { msg_send![super(delegate), init] };
        let bar =
            NSToolbar::initWithIdentifier(NSToolbar::alloc(mtm), ns_string!("WiFiBandit.Pages"));
        bar.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        bar.setDisplayMode(NSToolbarDisplayMode::IconAndLabel);
        window.setToolbarStyle(NSWindowToolbarStyle::Preference);
        window.setToolbar(Some(&bar));
        Some(Self {
            bar,
            delegate,
            displayed: Cell::new(None),
        })
    }

    pub(super) fn take_request(&self) -> Option<View> {
        self.delegate.ivars().requested.take()
    }

    pub(super) fn sync(&self, view: View) {
        // Sub-pages reached from Tools highlight Tools, not a toolbar item that does not exist.
        let shown = match view {
            View::Captures | View::PasswordPolicy | View::FileCatalog => View::Tools,
            other => other,
        };
        if self.displayed.replace(Some(shown)) != Some(shown) {
            self.bar
                .setSelectedItemIdentifier(Some(&NSString::from_str(shown.title())));
        }
    }
}
