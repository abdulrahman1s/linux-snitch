//! The list of apps, domains and servers.

use crate::icons;
use crate::model::{self, Key, Row};
use crate::row::{RowObject, RowWidget};
use gtk::prelude::*;
use gtk::{gdk, gio, glib};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

pub struct Tree {
    pub view: gtk::ListView,
    store: gio::ListStore,
    selection: gtk::MultiSelection,
    chosen: RefCell<HashSet<Key>>,
    /// The list is being changed, which is not the user choosing something.
    changing: Cell<bool>,
    tell: Box<dyn Fn(Action)>,
}

pub enum Action {
    /// Open or close it.
    Toggle(Key),
    Switch(Key, bool),
    Chosen,
    Menu(Key, gdk::Rectangle),
}

impl Tree {
    pub fn new(tell: impl Fn(Action) + 'static) -> Rc<Self> {
        let store = gio::ListStore::new::<RowObject>();
        let selection = gtk::MultiSelection::new(Some(store.clone()));
        let view = gtk::ListView::builder()
            .model(&selection)
            .css_classes(["connections"])
            .vexpand(true)
            .build();
        let tree = Rc::new(Self {
            view,
            store,
            selection,
            chosen: RefCell::default(),
            changing: Cell::new(false),
            tell: Box::new(tell),
        });
        tree.view.set_factory(Some(&tree.factory()));
        tree.view.connect_activate(glib::clone!(
            #[weak]
            tree,
            move |_, at| {
                if let Some(row) = tree.row(at).filter(|row| row.open.is_some()) {
                    (tree.tell)(Action::Toggle(row.key));
                }
            }
        ));
        tree.selection.connect_selection_changed(glib::clone!(
            #[weak]
            tree,
            move |selection, _, _| {
                if tree.changing.get() {
                    return;
                }
                let chosen = gtk::BitsetIter::init_first(&selection.selection())
                    .map(|(rest, first)| std::iter::once(first).chain(rest).collect::<Vec<_>>());
                let chosen = chosen.unwrap_or_default();
                let keys = chosen.into_iter().filter_map(|at| tree.row(at)).map(|row| row.key);
                tree.chosen.replace(keys.collect());
                (tree.tell)(Action::Chosen);
            }
        ));
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(glib::clone!(
            #[weak]
            tree,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, state| tree.key(key, state)
        ));
        tree.view.add_controller(keys);
        let scrolled = Cell::new(None::<(gtk::Adjustment, glib::SignalHandlerId)>);
        tree.view.connect_vadjustment_notify(move |view| {
            if let Some((old, handler)) = scrolled.take() {
                old.disconnect(handler);
            }
            scrolled.set(view.vadjustment().map(|new| {
                let handler = new.connect_value_changed(|_| icons::look_for_sites());
                (new, handler)
            }));
        });
        tree
    }

    fn factory(self: &Rc<Self>) -> gtk::SignalListItemFactory {
        let factory = gtk::SignalListItemFactory::new();
        let item = |object: &glib::Object| {
            object.clone().downcast::<gtk::ListItem>().expect("the list makes these")
        };
        factory.connect_setup(glib::clone!(
            #[weak(rename_to = tree)]
            self,
            move |_, object| {
                let widget = RowWidget::new(
                    glib::clone!(
                        #[weak]
                        tree,
                        move |key| (tree.tell)(Action::Toggle(key.clone()))
                    ),
                    glib::clone!(
                        #[weak]
                        tree,
                        move |key, allow| (tree.tell)(Action::Switch(key.clone(), allow))
                    ),
                );
                let click = gtk::GestureClick::builder().button(gdk::BUTTON_SECONDARY).build();
                click.connect_pressed(glib::clone!(
                    #[weak]
                    tree,
                    #[weak]
                    widget,
                    move |_, _, x, y| {
                        let place = widget.compute_point(
                            &tree.view,
                            &gtk::graphene::Point::new(x as f32, y as f32),
                        );
                        if let (Some(key), Some(place)) = (widget.key(), place) {
                            let (x, y) = (place.x() as i32, place.y() as i32);
                            (tree.tell)(Action::Menu(key, gdk::Rectangle::new(x, y, 1, 1)));
                        }
                    }
                ));
                widget.add_controller(click);
                item(object).set_child(Some(&widget));
            }
        ));
        let widget = move |object: &glib::Object| {
            item(object).child().and_downcast::<RowWidget>().expect("set up before")
        };
        factory.connect_bind(move |_, object| {
            let row = item(object).item().and_downcast::<RowObject>().expect("the store has these");
            item(object).set_accessible_label(&row.row().title);
            widget(object).bind(&row);
        });
        factory.connect_unbind(move |_, object| widget(object).unbind());
        factory
    }

    fn row(&self, at: u32) -> Option<Row> {
        self.store.item(at).and_downcast::<RowObject>().map(|object| object.row())
    }

    fn key(&self, key: gdk::Key, state: gdk::ModifierType) -> glib::Propagation {
        if state.intersects(gdk::ModifierType::CONTROL_MASK | gdk::ModifierType::ALT_MASK) {
            return glib::Propagation::Proceed;
        }
        let rtl = self.view.direction() == gtk::TextDirection::Rtl;
        let open = match key {
            gdk::Key::Right | gdk::Key::KP_Right => !rtl,
            gdk::Key::Left | gdk::Key::KP_Left => rtl,
            _ => return glib::Propagation::Proceed,
        };
        let Some(at) = self.focused() else { return glib::Propagation::Proceed };
        let Some(row) = self.row(at) else { return glib::Propagation::Proceed };
        match row.open {
            Some(is) if is != open => (self.tell)(Action::Toggle(row.key)),
            Some(true) => self.go(at + 1),
            _ if !open => {
                let parent = model::parent(&row.key);
                let above = (0..at).rev().find(|at| self.row(*at).map(|row| row.key) == parent);
                if let Some(above) = above {
                    self.go(above);
                }
            }
            _ => {}
        }
        glib::Propagation::Stop
    }

    /// The row with the keyboard.
    fn focused(&self) -> Option<u32> {
        let row = self.view.focus_child()?.first_child().and_downcast::<RowWidget>()?;
        let key = row.key()?;
        (0..self.store.n_items()).find(|at| self.row(*at).is_some_and(|row| row.key == key))
    }

    fn go(&self, at: u32) {
        if at < self.store.n_items() {
            let flags = gtk::ListScrollFlags::FOCUS | gtk::ListScrollFlags::SELECT;
            self.view.scroll_to(at, flags, None);
        }
    }

    pub fn show(&self, rows: Vec<Row>) {
        let old: Vec<RowObject> = self
            .store
            .iter::<RowObject>()
            .map(|object| object.expect("nothing changes it"))
            .collect();
        let old_keys: Vec<Key> = old.iter().map(RowObject::key).collect();
        let new_keys: Vec<Key> = rows.iter().map(|row| row.key.clone()).collect();
        let (start, removed, added) = model::difference(
            &old_keys.iter().collect::<Vec<_>>(),
            &new_keys.iter().collect::<Vec<_>>(),
        );
        // The same object for the same row, so that what is on the screen stays.
        let mut known: HashMap<Key, RowObject> = old_keys.into_iter().zip(old).collect();
        let objects: Vec<RowObject> = rows
            .into_iter()
            .map(|row| match known.remove(&row.key) {
                Some(object) => {
                    object.set_row(row);
                    object
                }
                None => RowObject::new(row),
            })
            .collect();
        if removed + added == 0 {
            return;
        }
        let focused = self.focused().and_then(|at| self.row(at)).map(|row| row.key);
        self.changing.set(true);
        self.store.splice(start as u32, removed as u32, &objects[start..start + added]);
        let chosen = self.chosen.borrow();
        for (at, key) in new_keys.iter().enumerate().skip(start).take(added) {
            if chosen.contains(key) {
                self.selection.select_item(at as u32, false);
            }
        }
        self.changing.set(false);
        if let Some(at) = focused.and_then(|key| new_keys.iter().position(|new| *new == key))
            && (start..start + added).contains(&at)
        {
            self.view.scroll_to(at as u32, gtk::ListScrollFlags::FOCUS, None);
        }
    }

    pub fn chosen(&self) -> Vec<Key> {
        self.chosen.borrow().iter().cloned().collect()
    }

    pub fn choose(&self, keys: impl IntoIterator<Item = Key>) {
        self.chosen.replace(keys.into_iter().collect());
        self.changing.set(true);
        self.selection.unselect_all();
        for at in 0..self.store.n_items() {
            if self.row(at).is_some_and(|row| self.chosen.borrow().contains(&row.key)) {
                self.selection.select_item(at, false);
            }
        }
        self.changing.set(false);
        (self.tell)(Action::Chosen);
    }
}
