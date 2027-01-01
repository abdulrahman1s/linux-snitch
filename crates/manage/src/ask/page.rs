//! The part of the settings where the user chooses whom to ask.

use super::keyring::{self, Kept, Key};
use super::question::Question;
use super::server::{KNOWN, Problem, Server};
use super::{Ask, Line, Running};
use crate::logic::{isolated, ltr};
use crate::ui;
use adw::prelude::*;
use gtk::glib;
use snitch_core::tr;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub struct Page {
    pub group: adw::PreferencesGroup,
    on: adw::SwitchRow,
    server: adw::ComboRow,
    address: adw::EntryRow,
    key: adw::PasswordEntryRow,
    forget: gtk::Button,
    model: adw::EntryRow,
    models: gtk::ListBox,
    choose: gtk::MenuButton,
    try_it: adw::ActionRow,
    button: gtk::Button,
    /// Looks for models, or tries a question.
    task: RefCell<Option<Running>>,
    updating: Cell<bool>,
}

fn entry(title: &str) -> adw::EntryRow {
    adw::EntryRow::builder().title(title).show_apply_button(true).use_markup(false).build()
}

impl Page {
    pub fn new() -> Rc<Self> {
        let on = adw::SwitchRow::builder()
            .title(tr!("ask-on"))
            .subtitle(tr!("ask-on-about"))
            .use_markup(false)
            .build();
        let names = KNOWN.iter().map(|(name, _, here)| {
            if *here { tr!("ask-server-here", name = *name) } else { (*name).to_owned() }
        });
        let server =
            ui::choice(&tr!("ask-server"), std::iter::once(tr!("ask-server-other")).chain(names));
        let address = entry(&tr!("ask-address"));
        address.set_input_purpose(gtk::InputPurpose::Url);
        let key = adw::PasswordEntryRow::builder().show_apply_button(true).build();
        let forget = ui::icon_button("user-trash-symbolic", &tr!("ask-key-remove"));
        key.add_suffix(&forget);
        let model = entry(&tr!("ask-model"));

        let models = gtk::ListBox::builder().css_classes(["navigation-sidebar"]).build();
        models.set_selection_mode(gtk::SelectionMode::None);
        let search = gtk::SearchEntry::new();
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(320)
            .width_request(300)
            .child(&models)
            .build();
        let list = gtk::Box::new(gtk::Orientation::Vertical, 6);
        list.append(&search);
        list.append(&scroll);
        let choose = gtk::MenuButton::builder()
            .label(tr!("ask-model-choose"))
            .valign(gtk::Align::Center)
            .popover(&gtk::Popover::builder().child(&list).build())
            .build();
        model.add_suffix(&choose);
        models.set_filter_func(glib::clone!(
            #[weak]
            search,
            #[upgrade_or]
            true,
            move |row| {
                let wanted = search.text().to_lowercase();
                row.widget_name().to_lowercase().contains(wanted.trim())
            }
        ));
        search.connect_search_changed(glib::clone!(
            #[weak]
            models,
            move |_| models.invalidate_filter()
        ));

        let try_it = adw::ActionRow::builder()
            .title(tr!("ask-try"))
            .subtitle(tr!("ask-try-about"))
            .use_markup(false)
            .build();
        let button =
            gtk::Button::builder().label(tr!("ask-try-button")).valign(gtk::Align::Center).build();
        try_it.add_suffix(&button);

        let group = ui::group(&tr!("ask-title"), Some(&tr!("ask-about")));
        group.add(&on);
        for row in [server.upcast_ref::<gtk::Widget>(), address.upcast_ref(), key.upcast_ref()] {
            group.add(row);
        }
        group.add(&model);
        group.add(&try_it);
        let page = Rc::new(Self {
            group,
            on,
            server,
            address,
            key,
            forget,
            model,
            models,
            choose,
            try_it,
            button,
            task: RefCell::default(),
            updating: Cell::new(false),
        });
        page.connect();
        page.show();
        page
    }

    fn connect(self: &Rc<Self>) {
        let weak = Rc::downgrade(self);
        // Unless it was changed from here.
        let page = move || weak.upgrade().filter(|page| !page.updating.get());
        macro_rules! when {
            ($widget:ident.$connect:ident, |$page:ident| $action:expr) => {{
                let page = page.clone();
                self.$widget.$connect(move |_| {
                    if let Some($page) = page() {
                        $action;
                    }
                });
            }};
        }
        when!(on.connect_active_notify, |page| {
            let on = page.on.is_active();
            page.change(|setup| setup.on = on);
        });
        when!(server.connect_selected_notify, |page| {
            let known =
                (page.server.selected() as usize).checked_sub(1).and_then(|at| KNOWN.get(at));
            page.set_address(known.map_or("", |(_, address, _)| *address));
            if known.is_none() {
                page.address.grab_focus();
            }
        });
        when!(address.connect_apply, |page| {
            page.take_address();
        });
        when!(key.connect_apply, |page| page.save_key());
        when!(forget.connect_clicked, |page| page.forget_key());
        when!(model.connect_apply, |page| page.take_model());
        when!(button.connect_clicked, |page| page.try_it());
        when!(group.connect_map, |page| page.look_for_key());
        for row in [&self.address, &self.model] {
            row.connect_changed(|row| row.remove_css_class("error"));
        }
        self.key.connect_changed(|row| row.remove_css_class("error"));
        let popover = self.choose.popover().expect("made with one");
        popover.connect_show(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| page.list_models()
        ));
        self.models.connect_row_activated(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_, row| {
                page.choose.popdown();
                page.model.set_text(&row.widget_name());
                page.take_model();
            }
        ));
        let weak = Rc::downgrade(self);
        Ask::get().listen(move || {
            let Some(page) = weak.upgrade() else { return false };
            page.show();
            true
        });
    }

    fn show(self: &Rc<Self>) {
        let setup = Ask::get().setup.borrow().clone();
        self.updating.set(true);
        self.on.set_active(setup.on);
        let known = KNOWN.iter().position(|(_, address, _)| *address == setup.address);
        self.server.set_selected(known.map_or(0, |at| at as u32 + 1));
        for (row, text) in [(&self.address, &setup.address), (&self.model, &setup.model)] {
            if row.text() != *text {
                row.set_text(text);
            }
        }
        for row in [self.server.upcast_ref::<gtk::Widget>(), self.address.upcast_ref()] {
            row.set_visible(setup.on);
        }
        let usable = setup.on && Server::parse(&setup.address).is_ok();
        for row in [
            self.key.upcast_ref::<gtk::Widget>(),
            self.model.upcast_ref(),
            self.try_it.upcast_ref(),
        ] {
            row.set_visible(usable);
        }
        self.updating.set(false);
    }

    fn change(&self, change: impl FnOnce(&mut super::Setup)) {
        if let Err(problem) = Ask::get().change(change) {
            ui::complain(self.group.upcast_ref(), &problem);
        }
    }

    fn set_address(self: &Rc<Self>, address: &str) {
        if Ask::get().setup.borrow().address == address {
            return;
        }
        self.stop();
        // What was typed was meant for the other one.
        self.key.set_text("");
        self.try_it.set_subtitle(&tr!("ask-try-about"));
        self.change(|setup| {
            address.clone_into(&mut setup.address);
            setup.model.clear();
        });
        self.look_for_key();
    }

    /// The server as it is written now, which may not have been confirmed: a key must never
    /// go to the one from before.
    fn take_address(self: &Rc<Self>) -> Option<Server> {
        match Server::parse(&self.address.text()) {
            Ok(server) => {
                self.set_address(&server.address);
                self.address.set_text(&server.address);
                Some(server)
            }
            Err(problem) => {
                self.address.add_css_class("error");
                ui::toast(&self.address, &problem);
                None
            }
        }
    }

    fn take_model(&self) {
        let model = self.model.text().trim().to_owned();
        self.change(|setup| setup.model = model);
    }

    /// Says where the key is. Does not unlock anything.
    fn look_for_key(self: &Rc<Self>) {
        let setup = Ask::get().setup.borrow().clone();
        let server = Server::parse(&setup.address).ok().filter(|_| setup.on);
        self.show_key(Kept::Nowhere);
        let Some(server) = server.filter(|_| !Ask::get().is_demo()) else { return };
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let kept = keyring::kept(&server.origin).await;
            let Some(page) = weak.upgrade() else { return };
            if is_current(&server) {
                page.show_key(kept);
            }
        });
    }

    fn show_key(&self, kept: Kept) {
        self.key.set_title(&match kept {
            Kept::Keyring => tr!("ask-key-saved"),
            Kept::Memory => tr!("ask-key-memory"),
            Kept::Nowhere => tr!("ask-key"),
        });
        self.forget.set_visible(kept != Kept::Nowhere);
    }

    fn save_key(self: &Rc<Self>) {
        let text = self.key.text();
        if text.trim().is_empty() {
            return;
        }
        // Setting another address empties the field, so this one was typed for it.
        let Some(server) = self.take_address() else { return };
        let Some(key) = Key::new(&text) else {
            self.key.add_css_class("error");
            ui::toast(&self.key, &tr!("ask-error-key-form"));
            return;
        };
        self.key.set_text("");
        if Ask::get().is_demo() {
            return self.show_key(Kept::Keyring);
        }
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let kept = keyring::save(&server.origin, key).await;
            let Some(page) = weak.upgrade() else { return };
            if is_current(&server) {
                page.show_key(kept);
            }
            if kept == Kept::Memory {
                ui::toast(&page.key, &tr!("ask-no-keyring"));
            }
        });
    }

    fn forget_key(self: &Rc<Self>) {
        let address = Ask::get().setup.borrow().address.clone();
        let Ok(server) = Server::parse(&address) else { return };
        if Ask::get().is_demo() {
            return self.show_key(Kept::Nowhere);
        }
        let weak = Rc::downgrade(self);
        glib::spawn_future_local(async move {
            let removed = keyring::remove(&server.origin).await;
            let Some(page) = weak.upgrade() else { return };
            if !removed {
                ui::toast(&page.key, &tr!("ask-error-key-stays"));
            }
            page.look_for_key();
        });
    }

    fn list_models(self: &Rc<Self>) {
        self.models.remove_all();
        let Some(server) = self.take_address() else { return self.choose.popdown() };
        self.models.append(&gtk::Spinner::builder().spinning(true).margin_top(8).build());
        let weak = Rc::downgrade(self);
        self.start(|line| async move {
            let found = Ask::get().models(&server, &line).await;
            let Some(page) = weak.upgrade() else { return };
            page.models.remove_all();
            match found {
                Ok(names) if names.is_empty() => page.say_in_list(&tr!("ask-no-models")),
                Ok(names) => names.iter().for_each(|name| page.models.append(&model_row(name))),
                Err(problem) => page.say_in_list(&problem.text(&server)),
            }
        });
    }

    fn say_in_list(&self, text: &str) {
        let label = gtk::Label::builder().label(text).wrap(true).xalign(0.0).build();
        let row = gtk::ListBoxRow::builder().child(&label).activatable(false).build();
        self.models.append(&row);
    }

    fn try_it(self: &Rc<Self>) {
        let Some(server) = self.take_address() else { return };
        self.take_model();
        let model = Ask::get().setup.borrow().model.clone();
        if model.is_empty() {
            self.model.add_css_class("error");
            self.try_it.set_subtitle(&tr!("ask-error-no-model"));
            return;
        }
        let weak = Rc::downgrade(self);
        self.start(|line| async move {
            let result = Ask::get().ask(&server, &model, &Question::sample(), &line).await;
            let Some(page) = weak.upgrade() else { return };
            page.button.set_sensitive(true);
            page.try_it.set_subtitle(&match result {
                Ok(answer) => tr!("ask-works", answer = isolated(&answer.what)),
                Err(Problem::Model) => tr!("ask-error-model-name", model = ltr(&model)),
                Err(problem) => problem.text(&server),
            });
        });
        self.button.set_sensitive(false);
        self.try_it.set_subtitle(&tr!("ask-asking"));
    }

    /// One at a time.
    fn start<F: Future<Output = ()> + 'static>(&self, task: impl FnOnce(Line) -> F) {
        self.stop();
        self.task.replace(Some(Running::start(task)));
    }

    fn stop(&self) {
        self.task.take();
        if !self.button.is_sensitive() {
            self.button.set_sensitive(true);
            self.try_it.set_subtitle(&tr!("ask-try-about"));
        }
    }
}

fn is_current(server: &Server) -> bool {
    Ask::get().setup.borrow().address == server.address
}

fn model_row(name: &str) -> gtk::ListBoxRow {
    let label = gtk::Label::builder()
        .label(ltr(name))
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .xalign(0.0)
        .build();
    gtk::ListBoxRow::builder().child(&label).name(name).build()
}
