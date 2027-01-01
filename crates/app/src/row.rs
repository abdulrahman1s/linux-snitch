//! One row of the list, and the object behind it.

use crate::icons;
use crate::model::{Key, Level, Row, Said};
use crate::widgets::Meter;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use gtk::{glib, pango};
use snitch_core::rules::Action;
use snitch_core::tr;

mod imp {
    use super::*;
    use std::cell::{Cell, OnceCell, RefCell};
    use std::sync::OnceLock;

    #[derive(Default)]
    pub struct RowObject {
        pub row: RefCell<Option<Row>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for RowObject {
        const NAME: &'static str = "SnitchRowObject";
        type Type = super::RowObject;
    }

    impl ObjectImpl for RowObject {
        fn signals() -> &'static [glib::subclass::Signal] {
            static SIGNALS: OnceLock<Vec<glib::subclass::Signal>> = OnceLock::new();
            SIGNALS.get_or_init(|| vec![glib::subclass::Signal::builder("changed").build()])
        }
    }

    pub type Opened = Box<dyn Fn(&Key)>;
    pub type Switched = Box<dyn Fn(&Key, bool)>;

    #[derive(Default)]
    pub struct RowWidget {
        pub indent: OnceCell<gtk::Box>,
        pub arrow: OnceCell<gtk::Button>,
        pub icon: OnceCell<gtk::Image>,
        pub title: OnceCell<gtk::Label>,
        pub via: OnceCell<gtk::Label>,
        pub incoming: OnceCell<gtk::Image>,
        pub meter: OnceCell<Meter>,
        pub switch: OnceCell<gtk::Box>,
        pub deny: OnceCell<gtk::Button>,
        pub allow: OnceCell<gtk::Button>,
        pub bound: RefCell<Option<(super::RowObject, glib::SignalHandlerId)>>,
        pub shown: RefCell<Option<Row>>,
        pub flashes: Cell<u32>,
        pub opened: RefCell<Option<Opened>>,
        pub switched: RefCell<Option<Switched>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for RowWidget {
        const NAME: &'static str = "SnitchRow";
        type Type = super::RowWidget;
        type ParentType = gtk::Box;
    }

    impl ObjectImpl for RowWidget {
        fn constructed(&self) {
            self.parent_constructed();
            let widget = self.obj();
            widget.add_css_class("connection");
            let indent = gtk::Box::default();
            let arrow = gtk::Button::builder()
                .icon_name("pan-end-symbolic")
                .css_classes(["flat", "arrow"])
                .valign(gtk::Align::Center)
                .focusable(false)
                .build();
            arrow.connect_clicked(glib::clone!(
                #[weak]
                widget,
                move |_| widget.open()
            ));
            let icon = gtk::Image::builder().pixel_size(18).build();
            let title = gtk::Label::builder().ellipsize(pango::EllipsizeMode::End).build();
            title.add_css_class("title");
            let via = gtk::Label::builder()
                .css_classes(["badge"])
                .valign(gtk::Align::Center)
                .ellipsize(pango::EllipsizeMode::End)
                .build();
            let incoming = icons::symbol("incoming");
            incoming.set_pixel_size(13);
            incoming.add_css_class("dim");
            incoming.set_tooltip_text(Some(&tr!("incoming-only")));
            let space = gtk::Box::builder().hexpand(true).build();
            let meter = Meter::new();

            // Always with the cross on the same side as in the alerts.
            let switch = gtk::Box::builder().valign(gtk::Align::Center).build();
            switch.add_css_class("verdict");
            let half = |name: &str, allow: bool| {
                let button = gtk::Button::builder()
                    .icon_name(format!("snitch-{name}-symbolic"))
                    .css_classes([name])
                    .focusable(false)
                    .build();
                button.connect_clicked(glib::clone!(
                    #[weak]
                    widget,
                    move |_| widget.switch(allow)
                ));
                button
            };
            let (deny, allow) = (half("deny", false), half("allow", true));
            switch.append(&deny);
            switch.append(&allow);

            widget.append(&indent);
            widget.append(&arrow);
            widget.append(&icon);
            widget.append(&title);
            widget.append(&via);
            widget.append(&incoming);
            widget.append(&space);
            widget.append(&meter);
            widget.append(&switch);
            let fresh = "constructed once";
            self.indent.set(indent).expect(fresh);
            self.arrow.set(arrow).expect(fresh);
            self.icon.set(icon).expect(fresh);
            self.title.set(title).expect(fresh);
            self.via.set(via).expect(fresh);
            self.incoming.set(incoming).expect(fresh);
            self.meter.set(meter).expect(fresh);
            self.switch.set(switch).expect(fresh);
            self.deny.set(deny).expect(fresh);
            self.allow.set(allow).expect(fresh);
        }
    }
    impl WidgetImpl for RowWidget {}
    impl BoxImpl for RowWidget {}
}

glib::wrapper! {
    pub struct RowObject(ObjectSubclass<imp::RowObject>);
}

impl RowObject {
    pub fn new(row: Row) -> Self {
        let object: Self = glib::Object::new();
        object.imp().row.replace(Some(row));
        object
    }

    pub fn row(&self) -> Row {
        self.imp().row.borrow().clone().expect("it is made with one")
    }

    pub fn key(&self) -> Key {
        self.imp().row.borrow().as_ref().expect("it is made with one").key.clone()
    }

    pub fn set_row(&self, row: Row) {
        let old = self.imp().row.replace(Some(row));
        if old != *self.imp().row.borrow() {
            self.emit_by_name::<()>("changed", &[]);
        }
    }
}

glib::wrapper! {
    pub struct RowWidget(ObjectSubclass<imp::RowWidget>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl RowWidget {
    pub fn new(opened: impl Fn(&Key) + 'static, switched: impl Fn(&Key, bool) + 'static) -> Self {
        let widget: Self = glib::Object::builder().property("spacing", 5).build();
        widget.imp().opened.replace(Some(Box::new(opened)));
        widget.imp().switched.replace(Some(Box::new(switched)));
        widget
    }

    pub fn bind(&self, object: &RowObject) {
        let handler = object.connect_closure(
            "changed",
            false,
            glib::closure_local!(
                #[watch(rename_to = widget)]
                self,
                move |object: RowObject| widget.show(&object.row())
            ),
        );
        self.imp().shown.replace(None);
        self.imp().bound.replace(Some((object.clone(), handler)));
        self.show(&object.row());
    }

    pub fn unbind(&self) {
        if let Some((object, handler)) = self.imp().bound.take() {
            object.disconnect(handler);
        }
    }

    pub fn key(&self) -> Option<Key> {
        self.imp().bound.borrow().as_ref().map(|(object, _)| object.key())
    }

    fn open(&self) {
        if let (Some(key), Some(tell)) = (self.key(), &*self.imp().opened.borrow()) {
            tell(&key);
        }
    }

    fn switch(&self, allow: bool) {
        if let (Some(key), Some(tell)) = (self.key(), &*self.imp().switched.borrow()) {
            tell(&key, allow);
        }
    }

    fn show(&self, row: &Row) {
        let imp = self.imp();
        fn part<T>(cell: &std::cell::OnceCell<T>) -> &T {
            cell.get().expect("set when it was constructed")
        }
        let before = imp.shown.replace(Some(row.clone()));
        let depth = row.key.depth();
        if before.as_ref().map(|row| (&row.key, &row.app, &row.country))
            != Some((&row.key, &row.app, &row.country))
        {
            part(&imp.indent).set_width_request(depth as i32 * 16);
            let icon = part(&imp.icon);
            match row.key.level() {
                Level::App => icons::show(icon, &row.app),
                Level::Domain => icons::show_site(icon, row.key.name()),
                Level::Server => icons::show_symbol(icon, "server"),
                Level::Country if row.key.name().is_empty() => icons::show_symbol(icon, "globe"),
                Level::Country => icons::show_flag(icon, &row.country),
            }
            icon.set_pixel_size([18, 15, 13][depth.min(2)]);
            if depth == 0 { self.remove_css_class("inner") } else { self.add_css_class("inner") }
        }
        let arrow = part(&imp.arrow);
        arrow.set_opacity(if row.open.is_some() { 1.0 } else { 0.0 });
        arrow.set_can_target(row.open.is_some());
        let open = row.open == Some(true);
        arrow.set_icon_name(if open { "pan-down-symbolic" } else { "pan-end-symbolic" });
        let text = if open { tr!("close-group") } else { tr!("open-group") };
        arrow.update_property(&[gtk::accessible::Property::Label(&text)]);
        let title = part(&imp.title);
        title.set_text(&row.title);
        title.set_tooltip_text(Some(&row.title));
        let via = part(&imp.via);
        via.set_visible(row.via.is_some());
        if let Some(name) = &row.via {
            via.set_text(name);
            via.set_tooltip_text(Some(&tr!("via", app = name.as_str())));
        }
        part(&imp.incoming).set_visible(row.incoming);
        part(&imp.meter).set_rates(row.up, row.down);
        self.show_verdict(row);

        let denied = before
            .is_some_and(|before| before.key == row.key && before.last_denied < row.last_denied);
        if denied {
            self.flash();
        }
    }

    fn show_verdict(&self, row: &Row) {
        let imp = self.imp();
        let verdict = row.verdict;
        let own = verdict.rule.map(|(_, action)| action);
        let classes = [
            ("denied", own == Some(Action::Deny)),
            ("allowed", own == Some(Action::Allow)),
            // Faint: this is what happens, by another rule or by the mode.
            ("faint-deny", own.is_none() && matches!(verdict.said, Said::Denied | Said::Both)),
            ("faint-allow", own.is_none() && matches!(verdict.said, Said::Allowed | Said::Both)),
            ("unconfirmed", own.is_none() && verdict.unconfirmed),
        ];
        let switch = imp.switch.get().expect("set when it was constructed");
        for (class, on) in classes {
            if on { switch.add_css_class(class) } else { switch.remove_css_class(class) }
        }
        let possible = row.key.remote().is_some();
        switch.set_sensitive(possible);
        let name = row.title.as_str();
        let (deny, allow) = match own {
            _ if !possible => (tr!("switch-not-here"), tr!("switch-not-here")),
            Some(Action::Deny) => (tr!("switch-remove"), tr!("switch-allow", name = name)),
            Some(Action::Allow) => (tr!("switch-deny", name = name), tr!("switch-remove")),
            _ => (tr!("switch-deny", name = name), tr!("switch-allow", name = name)),
        };
        for (button, text) in [(&imp.deny, deny), (&imp.allow, allow)] {
            let button = button.get().expect("set when it was constructed");
            button.set_tooltip_text(Some(&text));
            button.update_property(&[gtk::accessible::Property::Label(&text)]);
        }
    }

    fn flash(&self) {
        let imp = self.imp();
        self.add_css_class("flash");
        imp.flashes.set(imp.flashes.get() + 1);
        let this = imp.flashes.get();
        glib::timeout_add_local_once(
            std::time::Duration::from_millis(600),
            glib::clone!(
                #[weak(rename_to = widget)]
                self,
                move || {
                    if widget.imp().flashes.get() == this {
                        widget.remove_css_class("flash");
                    }
                }
            ),
        );
    }
}
