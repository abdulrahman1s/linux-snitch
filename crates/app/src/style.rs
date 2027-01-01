//! Our look, whatever theme the user has for other programs: a style sheet in
//! `~/.config/gtk-4.0` made for those can leave this window without a background.

use gtk::{gdk, glib, prelude::*};

/// That of the user's style sheet. The one added last counts, and GTK added it before ours.
/// The map and the pages of `snitch-manage` come right after it.
const USER: u32 = gtk::STYLE_PROVIDER_PRIORITY_USER;

/// Those of libadwaita. As that is part of it, a future version may have other names;
/// then only the repair of a foreign theme is missing.
const ADWAITA: &str = "/org/gnome/Adwaita/styles/gtk.css";

pub fn start() {
    let Some(display) = gdk::Display::default() else { return };
    let resource = gtk::gio::resources_lookup_data(ADWAITA, gtk::gio::ResourceLookupFlags::NONE);
    if resource.is_ok() && user_has_one() {
        let provider = gtk::CssProvider::new();
        // Its parts for dark and for high contrast ask the provider, since GTK 4.20.
        let prefer = |provider: &gtk::CssProvider, style: &adw::StyleManager| {
            let scheme = if style.is_dark() { "dark" } else { "light" };
            let contrast = if style.is_high_contrast() { "more" } else { "no-preference" };
            for (name, wanted) in [("prefers-color-scheme", scheme), ("prefers-contrast", contrast)]
            {
                let value = provider
                    .find_property(name)
                    .and_then(|property| glib::EnumClass::with_type(property.value_type()))
                    .and_then(|class| class.to_value_by_nick(wanted));
                if let Some(value) = value {
                    provider.set_property_from_value(name, &value);
                }
            }
        };
        let style = adw::StyleManager::default();
        prefer(&provider, &style);
        for property in ["dark", "high-contrast"] {
            let provider = provider.clone();
            style.connect_notify_local(Some(property), move |style, _| prefer(&provider, style));
        }
        provider.load_from_resource(ADWAITA);
        gtk::style_context_add_provider_for_display(&display, &provider, USER);
    }
    let provider = gtk::CssProvider::new();
    gtk::style_context_add_provider_for_display(&display, &provider, USER + 50);
    let load = move |style: &adw::StyleManager| {
        let colours =
            if style.is_dark() { include_str!("dark.css") } else { include_str!("light.css") };
        provider.load_from_string(&format!("{colours}\n{}", include_str!("style.css")));
    };
    let style = adw::StyleManager::default();
    load(&style);
    style.connect_dark_notify(load);
}

fn user_has_one() -> bool {
    let folder = glib::user_config_dir().join("gtk-4.0");
    folder.join("gtk.css").exists() || folder.join("gtk-dark.css").exists()
}
