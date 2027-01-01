//! Our look, whatever theme the user has for other programs: a style sheet in
//! `~/.config/gtk-4.0` made for those can leave this window without a background.

use gtk::{gdk, glib, prelude::*};
use snitch_manage::look;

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
    let load = move || {
        let style = adw::StyleManager::default();
        let colours =
            if style.is_dark() { include_str!("dark.css") } else { include_str!("light.css") };
        // Who needs more contrast gets a background.
        let clear = look::is_transparent() && !style.is_high_contrast();
        let clear = if clear { clear_style(style.is_dark()) } else { String::new() };
        provider.load_from_string(&format!("{colours}\n{}\n{clear}", include_str!("style.css")));
    };
    load();
    let style = adw::StyleManager::default();
    for property in ["dark", "high-contrast"] {
        let load = load.clone();
        style.connect_notify_local(Some(property), move |_, _| load());
    }
    look::connect_transparent(move |_| load());
}

fn clear_style(dark: bool) -> String {
    let (window, card, dim) = if dark {
        ("rgb(30 30 30 / 50%)", "rgb(255 255 255 / 6%)", "rgb(255 255 255 / 72%)")
    } else {
        ("rgb(244 244 246 / 62%)", "rgb(255 255 255 / 55%)", "rgb(0 0 0 / 66%)")
    };
    format!(
        "{}window.snitch {{ --window-bg-color: {window}; --card-bg-color: {card}; --snitch-dim: {dim}; }}",
        include_str!("clear.css")
    )
}

fn user_has_one() -> bool {
    let folder = glib::user_config_dir().join("gtk-4.0");
    folder.join("gtk.css").exists() || folder.join("gtk-dark.css").exists()
}
