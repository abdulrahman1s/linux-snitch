//! What could be meant, under the search field while something is typed.

use crate::filter::{Hint, Scope, Token};
use crate::icons;
use crate::model::app_name;
use gtk::pango;
use gtk::prelude::*;
use snitch_core::tr;
use std::cell::RefCell;
use std::rc::Rc;

pub struct Hints {
    pub list: gtk::ListBox,
    hints: RefCell<Vec<Hint>>,
}

impl Hints {
    pub fn new(chosen: impl Fn(Token) + 'static) -> Rc<Self> {
        let list = gtk::ListBox::builder()
            .css_classes(["hints"])
            .valign(gtk::Align::Start)
            // The text field keeps the focus.
            .can_focus(false)
            .visible(false)
            .build();
        list.update_property(&[gtk::accessible::Property::Label(&tr!("search-hints"))]);
        let this = Rc::new(Self { list, hints: RefCell::default() });
        let weak = Rc::downgrade(&this);
        this.list.connect_row_activated(move |_, row| {
            let Some(this) = weak.upgrade() else { return };
            let token = this.at(row.index());
            if let Some(token) = token {
                chosen(token);
            }
        });
        this
    }

    fn at(&self, index: i32) -> Option<Token> {
        let index = usize::try_from(index).ok()?;
        self.hints.borrow().get(index).map(|hint| hint.token.clone())
    }

    pub fn show(&self, hints: Vec<Hint>) {
        self.list.remove_all();
        for hint in &hints {
            self.list.append(&row(hint));
        }
        self.list.set_visible(!hints.is_empty());
        self.hints.replace(hints);
    }

    pub fn hide(&self) {
        self.list.set_visible(false);
        self.list.unselect_all();
    }

    /// The one chosen with the keys.
    pub fn chosen(&self) -> Option<Token> {
        let row = self.list.selected_row().filter(|_| self.list.is_visible())?;
        self.at(row.index())
    }

    /// Chooses the next one, or the one before. Says whether there was something to do.
    pub fn step(&self, by: i32) -> bool {
        let now = self.list.selected_row().map_or(-1, |row| row.index());
        if !self.list.is_visible() || now + by < -1 {
            return false;
        }
        match self.list.row_at_index(now + by) {
            Some(row) => self.list.select_row(Some(&row)),
            None if by < 0 => self.list.unselect_all(),
            None => {}
        }
        true
    }
}

fn row(hint: &Hint) -> gtk::ListBoxRow {
    let token = &hint.token;
    let image = gtk::Image::new();
    match (&hint.app, token.scope) {
        (Some(app), _) => icons::show(&image, app),
        (None, Scope::Server) => icons::show_site(&image, &token.text),
        (None, Scope::Country) => icons::show_flag(&image, &hint.country),
        (None, scope) => icons::show_symbol(&image, scope.icon()),
    }
    let name = hint.app.as_ref().map_or_else(|| token.text.clone(), app_name);
    let name = gtk::Label::builder()
        .label(name)
        .xalign(0.0)
        .hexpand(true)
        .ellipsize(pango::EllipsizeMode::Middle)
        .build();
    let kind = gtk::Label::builder().label(tr!(token.scope.key())).css_classes(["dim"]).build();
    let content = gtk::Box::builder().spacing(7).build();
    content.append(&image);
    content.append(&name);
    content.append(&kind);
    gtk::ListBoxRow::builder().child(&content).focusable(false).build()
}
