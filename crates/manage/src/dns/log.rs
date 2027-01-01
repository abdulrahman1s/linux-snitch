//! What was looked up, line by line, the newest first.

use super::{Inner, answer};
use crate::logic::ltr;
use crate::ui;
use adw::prelude::*;
use gtk::{gio, glib};
use snitch_core::dns::{DnsLogEntry, DnsReply, DnsRequest, DnsSettings, milliseconds};
use snitch_core::protocol::Request;
use snitch_core::{i18n, tr};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

/// As many as the resolver keeps.
const MOST: u32 = 2000;

type Text = fn(&DnsLogEntry, &DnsSettings) -> String;

/// The key of the title, the width, and what is in it.
const COLUMNS: [(&str, i32, Text); 8] = [
    ("dns-log-time", 105, |line, _| time(line.time)),
    ("dns-log-request", 70, |line, _| match line.request {
        0 => String::new(),
        number => number.to_string(),
    }),
    ("dns-log-name", 220, |line, _| ltr(&format!("{} {}", line.name, line.kind))),
    ("dns-log-from", 150, |line, settings| line.by(settings)),
    ("dns-protocol", 85, |line, _| {
        line.protocol.map(|protocol| protocol.name().to_owned()).unwrap_or_default()
    }),
    ("dns-log-duration", 80, |line, _| milliseconds(line.milliseconds)),
    ("dns-log-result", 95, |line, _| line.result.clone()),
    ("dns-log-message", 180, |line, _| line.message.clone()),
];

fn time(milliseconds: i64) -> String {
    let time = glib::DateTime::from_unix_local(milliseconds / 1000);
    let text = time.and_then(|time| time.format("%H:%M:%S")).map(String::from);
    ltr(&format!("{}.{:03}", text.unwrap_or_default(), milliseconds.rem_euclid(1000)))
}

pub fn open(view: &Rc<Inner>) {
    let lines = gio::ListStore::new::<glib::BoxedAnyObject>();
    let table = gtk::ColumnView::builder()
        .model(&gtk::NoSelection::new(Some(lines.clone())))
        .show_row_separators(true)
        .css_classes(["data-table"])
        .build();
    let settings = Rc::new(RefCell::new(view.state.borrow().dns.clone()));
    for (key, width, text) in COLUMNS {
        let factory = gtk::SignalListItemFactory::new();
        factory.connect_setup(|_, item| {
            let label = gtk::Label::builder()
                .xalign(0.0)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .css_classes(["numeric"])
                .build();
            item.downcast_ref::<gtk::ListItem>().expect("a cell").set_child(Some(&label));
        });
        let settings = settings.clone();
        factory.connect_bind(move |_, item| {
            let item = item.downcast_ref::<gtk::ListItem>().expect("a cell");
            let line = item.item().and_downcast::<glib::BoxedAnyObject>();
            let label = item.child().and_downcast::<gtk::Label>();
            let Some((line, label)) = line.zip(label) else { return };
            let text = text(&line.borrow::<DnsLogEntry>(), &settings.borrow());
            label.set_text(&text);
            label.set_tooltip_text(Some(&text).filter(|text| text.len() > 12).map(|x| x.as_str()));
        });
        let column = gtk::ColumnViewColumn::builder()
            .title(i18n::text(key))
            .factory(&factory)
            .resizable(true)
            .fixed_width(width)
            .expand(key == "dns-log-name" || key == "dns-log-message")
            .build();
        table.append_column(&column);
    }
    let empty = adw::StatusPage::builder().build();
    let pages = gtk::Stack::new();
    pages.add_named(&empty, Some("empty"));
    let scroll = gtk::ScrolledWindow::builder().vexpand(true).child(&table).build();
    pages.add_named(&scroll, Some("lines"));

    let copy = ui::icon_button("edit-copy-symbolic", &tr!("dns-copy"));
    let bar =
        adw::HeaderBar::builder().title_widget(&adw::WindowTitle::new(&tr!("dns-log"), "")).build();
    bar.pack_start(&copy);
    let page = adw::ToolbarView::builder().content(&pages).build();
    page.add_top_bar(&bar);
    let dialog = adw::Dialog::builder()
        .title(tr!("dns-log"))
        .child(&page)
        .content_width(1040)
        .content_height(600)
        .css_classes(["snitch-form"])
        .build();
    if adw::StyleManager::default().is_dark() {
        dialog.add_css_class("dark");
    }
    copy.connect_clicked(glib::clone!(
        #[weak]
        lines,
        #[strong]
        settings,
        move |button| {
            let all = lines.iter::<glib::BoxedAnyObject>().flatten();
            let text: Vec<String> = all
                .map(|line| {
                    let line = line.borrow::<DnsLogEntry>();
                    COLUMNS.map(|(_, _, text)| text(&line, &settings.borrow())).join("\t")
                })
                .collect();
            button.clipboard().set_text(&text.join("\n"));
        }
    ));

    let (last, asking) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(false)));
    let (view, shown, content) = (view.clone(), dialog.downgrade(), view.content.clone());
    let ask = move || {
        if shown.upgrade().is_none_or(|dialog| dialog.parent().is_none()) {
            return glib::ControlFlow::Break;
        }
        let on = view.status.borrow().log.is_some();
        empty.set_title(&if on { tr!("dns-log-empty") } else { tr!("dns-log-off") });
        pages.set_visible_child_name(if lines.n_items() > 0 { "lines" } else { "empty" });
        if asking.replace(true) {
            return glib::ControlFlow::Continue;
        }
        settings.replace(view.state.borrow().dns.clone());
        let (last, asking, lines) = (last.clone(), asking.clone(), lines.clone());
        let pages = pages.clone();
        let request = Request::Dns(DnsRequest::Log { after: last.get() });
        view.backend.send(request, move |reply| {
            asking.set(false);
            let Ok(DnsReply::Log(new)) = answer(reply) else { return };
            let Some(newest) = new.last() else { return };
            last.set(newest.id);
            let new: Vec<_> = new.into_iter().rev().map(glib::BoxedAnyObject::new).collect();
            lines.splice(0, 0, &new);
            if lines.n_items() > MOST {
                lines.splice(MOST, lines.n_items() - MOST, &[] as &[glib::BoxedAnyObject]);
            }
            pages.set_visible_child_name("lines");
        });
        glib::ControlFlow::Continue
    };
    dialog.present(Some(&content));
    let _ = ask();
    glib::timeout_add_local(Duration::from_secs(1), ask);
}
