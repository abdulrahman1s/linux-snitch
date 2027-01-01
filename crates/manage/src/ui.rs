//! Small things that all views use.

use crate::logic::{self, isolated};
use adw::prelude::*;
use gtk::{gdk, gio, glib};
use snitch_core::rules::Action;
use snitch_core::{exe_icon, i18n, tr};
use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;

/// A widget whose content is an `Rc<Inner>`, made once in its `new`.
macro_rules! view {
    ($(#[$about:meta])* $name:ident, $gtype:literal) => {
        mod imp {
            use adw::subclass::prelude::*;
            use gtk::glib;

            #[derive(Default)]
            pub struct $name {
                pub inner: std::cell::OnceCell<std::rc::Rc<super::Inner>>,
            }
            #[glib::object_subclass]
            impl ObjectSubclass for $name {
                const NAME: &'static str = $gtype;
                type Type = super::$name;
                type ParentType = adw::Bin;
            }
            impl ObjectImpl for $name {}
            impl WidgetImpl for $name {}
            impl BinImpl for $name {}
        }
        gtk::glib::wrapper! {
            $(#[$about])*
            pub struct $name(ObjectSubclass<imp::$name>)
                @extends gtk::Widget, adw::Bin,
                @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
        }
        impl $name {
            pub fn new(backend: &$crate::Backend) -> Self {
                use gtk::subclass::prelude::ObjectSubclassIsExt;
                $crate::ui::style();
                let view: Self = gtk::glib::Object::new();
                let (content, inner) = Inner::new(backend);
                adw::prelude::BinExt::set_child(&view, Some(&content));
                view.imp().inner.set(inner).ok().expect("only here");
                view
            }
            fn inner(&self) -> &std::rc::Rc<Inner> {
                use gtk::subclass::prelude::ObjectSubclassIsExt;
                self.imp().inner.get().expect("set in new")
            }
            /// Shows what the service said last.
            pub fn set_state(&self, state: &snitch_core::protocol::State) {
                self.inner().set_state(state);
            }
        }
    };
}
pub(crate) use view;

pub fn now() -> i64 {
    glib::real_time() / 1_000_000
}

/// A message near the widget that it is about.
pub fn toast(near: &impl IsA<gtk::Widget>, text: &str) -> Option<adw::Toast> {
    let overlay = near.ancestor(adw::ToastOverlay::static_type())?;
    let toast = adw::Toast::builder().title(text).use_markup(false).build();
    overlay.downcast_ref::<adw::ToastOverlay>()?.add_toast(toast.clone());
    Some(toast)
}

pub fn complain(near: &gtk::Widget, problem: &str) {
    let text = tr!("manage-failed", problem = isolated(problem));
    if toast(near, &text).is_none() {
        glib::g_warning!("linux-snitch", "{problem}");
    }
}

/// The style of what is only in here, above the one of the user: an alert has to be
/// readable, whatever that makes of other windows.
pub fn style() {
    thread_local!(static DONE: Cell<bool> = const { Cell::new(false) });
    let Some(display) = gdk::Display::default().filter(|_| !DONE.replace(true)) else { return };
    let provider = gtk::CssProvider::new();
    provider.load_from_string(include_str!("style.css"));
    gtk::style_context_add_provider_for_display(
        &display,
        &provider,
        gtk::STYLE_PROVIDER_PRIORITY_USER + 1,
    );
}

/// Which symbol stands for an app. `icon` is a name or a file, as in `.desktop` files.
pub fn app_icon(id: Option<&str>, icon: Option<&str>) -> gtk::Image {
    let image =
        gtk::Image::builder().pixel_size(24).accessible_role(gtk::AccessibleRole::Presentation);
    let icon = icon.and_then(exe_icon::resolve);
    let icon = icon.as_deref();
    if let Some(path) = icon.filter(|icon| icon.starts_with('/') && Path::new(icon).exists()) {
        return image.gicon(&gio::FileIcon::new(&gio::File::for_path(path))).build();
    }
    let theme = gdk::Display::default().map(|display| gtk::IconTheme::for_display(&display));
    let known = |name: &&str| theme.as_ref().is_some_and(|theme| theme.has_icon(name));
    let (kind, name) = id.and_then(|id| id.split_once(':')).unwrap_or((id.unwrap_or(""), ""));
    // Those of the window. Not all themes have one for each of these.
    let usual = match kind {
        "" => "snitch-kind-app-symbolic",
        "service" => "snitch-kind-service-symbolic",
        "kernel" => "snitch-kind-kernel-symbolic",
        "container" => "snitch-kind-container-symbolic",
        "command" => "snitch-kind-command-symbolic",
        "app" | "packages" | "windows" | "wine" | "steam" => "snitch-kind-app-symbolic",
        _ => "snitch-kind-unknown-symbolic",
    };
    let named = icon.filter(known).or_else(|| Some(name).filter(|_| kind == "app").filter(known));
    let named = named.or_else(|| {
        let maker = match kind {
            "steam" => "steam",
            "windows" => "wine",
            _ => return None,
        };
        Some(maker).filter(known)
    });
    image.icon_name(named.unwrap_or(usual)).build()
}

pub fn action_icon(action: Action) -> gtk::Label {
    let icon =
        gtk::Label::builder().valign(gtk::Align::Center).css_classes(["snitch-action"]).build();
    set_action(&icon, action);
    icon
}

pub fn set_action(icon: &gtk::Label, action: Action) {
    let (text, class) = match action {
        Action::Allow => ("✓", "allow"),
        Action::Deny => ("✕", "deny"),
        Action::Ask => ("?", "ask"),
    };
    icon.set_text(text);
    icon.set_css_classes(&["snitch-action", class]);
    let action = logic::action_text(action);
    icon.set_tooltip_text(Some(&action));
    icon.update_property(&[gtk::accessible::Property::Label(&action)]);
}

pub fn icon_button(icon: &str, tip: &str) -> gtk::Button {
    let button = gtk::Button::builder()
        .icon_name(icon)
        .tooltip_text(tip)
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    button.update_property(&[gtk::accessible::Property::Label(tip)]);
    button
}

/// A row that offers a choice. `keys` are texts in `locales/`.
pub fn choice(title: &str, keys: impl IntoIterator<Item = String>) -> adw::ComboRow {
    let row = adw::ComboRow::builder().title(title).use_markup(false).build();
    set_choices(&row, keys);
    row
}

pub fn set_choices(row: &adw::ComboRow, texts: impl IntoIterator<Item = String>) {
    let texts: Vec<String> = texts.into_iter().collect();
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    row.set_model(Some(&gtk::StringList::new(&texts)));
}

pub fn texts<T>(all: &[(T, &str)]) -> Vec<String> {
    all.iter().map(|(_, key)| i18n::text(key)).collect()
}

/// A list in a frame, with a heading.
pub fn group(title: &str, about: Option<&str>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder().title(glib::markup_escape_text(title)).build();
    group.set_description(about.map(glib::markup_escape_text).as_deref());
    group
}

/// Scrolls, and is not wider than people can read.
pub fn page(content: &impl IsA<gtk::Widget>) -> adw::ToastOverlay {
    let clamp = adw::Clamp::builder()
        .maximum_size(760)
        .margin_top(18)
        .margin_bottom(24)
        .margin_start(18)
        .margin_end(18)
        .child(content)
        .build();
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(&clamp)
        .build();
    toasts(&scroll)
}

/// Where [`toast`] shows messages about what is in it.
pub fn toasts(content: &impl IsA<gtk::Widget>) -> adw::ToastOverlay {
    let overlay = adw::ToastOverlay::new();
    overlay.set_child(Some(content));
    overlay
}

/// Calls it once the user has stopped changing something for a moment.
#[derive(Clone, Default)]
pub struct Later(Rc<RefCell<Option<glib::SourceId>>>);

impl Later {
    pub fn run(&self, action: impl FnOnce() + 'static) {
        if let Some(waiting) = self.0.take() {
            waiting.remove();
        }
        let own = self.0.clone();
        let source =
            glib::timeout_add_local_once(std::time::Duration::from_millis(600), move || {
                own.take();
                action();
            });
        self.0.replace(Some(source));
    }
    pub fn waits(&self) -> bool {
        self.0.borrow().is_some()
    }
}

/// A small window with a form in it. `save` says what is wrong, or that it may close.
pub fn form(
    title: &str,
    save_text: &str,
    content: &impl IsA<gtk::Widget>,
) -> (adw::Dialog, gtk::Button, gtk::Label) {
    let save = gtk::Button::builder().label(save_text).css_classes(["suggested-action"]).build();
    let cancel = gtk::Button::with_label(&tr!("manage-cancel"));
    let problem = gtk::Label::builder()
        .wrap(true)
        .xalign(0.0)
        .visible(false)
        .css_classes(["snitch-problem"])
        .accessible_role(gtk::AccessibleRole::Alert)
        .build();
    let bar = adw::HeaderBar::builder()
        .show_end_title_buttons(false)
        .show_start_title_buttons(false)
        .title_widget(&adw::WindowTitle::new(title, ""))
        .build();
    bar.pack_start(&cancel);
    bar.pack_end(&save);
    let view = adw::ToolbarView::builder().content(&page(content)).build();
    view.add_top_bar(&bar);
    // Not in the part that scrolls, where it could be out of sight.
    view.add_top_bar(&problem);
    let dialog = adw::Dialog::builder()
        .title(title)
        .child(&view)
        .content_width(520)
        .follows_content_size(false)
        .css_classes(["snitch-form"])
        .build();
    if adw::StyleManager::default().is_dark() {
        dialog.add_css_class("dark");
    }
    cancel.connect_clicked(glib::clone!(
        #[weak]
        dialog,
        move |_| {
            dialog.close();
        }
    ));
    (dialog, save, problem)
}

pub fn show_problem(label: &gtk::Label, problem: &str) {
    label.set_text(problem);
    label.set_visible(!problem.is_empty());
}
