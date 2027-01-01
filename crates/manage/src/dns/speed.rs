//! Asks all providers, one after the other, and sorts them.

use super::{Inner, answer};
use crate::logic;
use crate::ui;
use adw::prelude::*;
use gtk::glib;
use snitch_core::dns::{
    Choice, DnsReply, DnsRequest, DnsTest, Protocol, milliseconds, provider, speed_choices,
};
use snitch_core::protocol::Request;
use snitch_core::{i18n, tr};
use std::cell::{Cell, RefCell};
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::rc::{Rc, Weak};

struct Speed {
    view: Rc<Inner>,
    dialog: adw::Dialog,
    protocol: adw::ComboRow,
    start: gtk::Button,
    progress: gtk::ProgressBar,
    list: gtk::ListBox,
    waiting: RefCell<VecDeque<Choice>>,
    done: RefCell<Vec<(Choice, DnsTest)>>,
    count: Cell<usize>,
    /// Another one for each start, so that a late answer is not taken for a new one.
    round: Cell<u32>,
}

pub fn open(view: &Rc<Inner>) {
    let names = Protocol::ALL.map(|protocol| protocol.name().to_owned());
    let protocol = ui::choice(&tr!("dns-protocol"), names);
    let used = view.state.borrow().dns.servers.first().map(|choice| choice.protocol);
    let at = Protocol::ALL.iter().position(|one| Some(*one) == used);
    protocol.set_selected(at.unwrap_or(0) as u32);
    let start = gtk::Button::builder().valign(gtk::Align::Center).build();
    start.add_css_class("suggested-action");
    protocol.add_suffix(&start);
    let group = ui::group("", Some(&tr!("dns-speed-test-about")));
    group.add(&protocol);
    let progress = gtk::ProgressBar::builder().show_text(true).visible(false).build();
    let list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .visible(false)
        .build();
    let content = gtk::Box::new(gtk::Orientation::Vertical, 18);
    content.append(&group);
    content.append(&progress);
    content.append(&list);
    let bar = adw::HeaderBar::builder()
        .title_widget(&adw::WindowTitle::new(&tr!("dns-speed-test"), ""))
        .build();
    let page = adw::ToolbarView::builder().content(&ui::page(&content)).build();
    page.add_top_bar(&bar);
    let dialog = adw::Dialog::builder()
        .title(tr!("dns-speed-test"))
        .child(&page)
        .content_width(560)
        .content_height(640)
        .css_classes(["snitch-form"])
        .build();
    if adw::StyleManager::default().is_dark() {
        dialog.add_css_class("dark");
    }
    let speed = Rc::new(Speed {
        view: view.clone(),
        dialog,
        protocol,
        start,
        progress,
        list,
        waiting: RefCell::default(),
        done: RefCell::default(),
        count: Cell::default(),
        round: Cell::default(),
    });
    speed.show();
    let weak = Rc::downgrade(&speed);
    speed.start.connect_clicked(glib::clone!(
        #[strong]
        weak,
        move |_| {
            let Some(speed) = weak.upgrade() else { return };
            if speed.runs() { speed.stop() } else { speed.begin() }
        }
    ));
    speed.protocol.connect_selected_notify(move |_| {
        let Some(speed) = weak.upgrade() else { return };
        speed.stop();
        speed.done.borrow_mut().clear();
        speed.show();
    });
    speed.dialog.present(Some(&view.content));
    // It lives as long as the dialog.
    let kept = RefCell::new(Some(speed.clone()));
    speed.dialog.connect_closed(move |_| {
        if let Some(speed) = kept.take() {
            speed.stop();
        }
    });
}

/// The fastest first, and those without an answer at the end.
fn order(one: &DnsTest, other: &DnsTest) -> Ordering {
    let failed = one.problem.is_some().cmp(&other.problem.is_some());
    failed.then(one.warm.total_cmp(&other.warm))
}

impl Speed {
    fn runs(&self) -> bool {
        self.count.get() > 0
    }

    fn begin(self: &Rc<Self>) {
        let protocol = Protocol::ALL[self.protocol.selected() as usize];
        let choices = speed_choices(protocol);
        self.round.set(self.round.get() + 1);
        self.count.set(choices.len());
        self.waiting.replace(choices.into());
        self.done.borrow_mut().clear();
        self.next();
    }

    fn stop(self: &Rc<Self>) {
        self.round.set(self.round.get() + 1);
        self.count.set(0);
        self.waiting.borrow_mut().clear();
        self.show();
    }

    fn next(self: &Rc<Self>) {
        let Some(choice) = self.waiting.borrow_mut().pop_front() else { return self.stop() };
        self.show();
        let (weak, round): (Weak<Self>, u32) = (Rc::downgrade(self), self.round.get());
        let request = Request::Dns(DnsRequest::Test(choice.clone()));
        self.view.backend.send(request, move |reply| {
            let Some(speed) = weak.upgrade().filter(|speed| speed.round.get() == round) else {
                return;
            };
            match answer(reply) {
                Ok(DnsReply::Test(test)) => {
                    let mut done = speed.done.borrow_mut();
                    let at = done.partition_point(|(_, one)| order(one, &test).is_lt());
                    done.insert(at, (choice, test));
                    drop(done);
                    speed.next();
                }
                Ok(_) => speed.stop(),
                Err(problem) => {
                    speed.stop();
                    ui::complain(speed.list.upcast_ref(), &problem);
                }
            }
        });
    }

    fn show(self: &Rc<Self>) {
        let done = self.done.borrow();
        let text = if self.runs() { tr!("dns-speed-stop") } else { tr!("dns-speed-start") };
        self.start.set_label(&text);
        self.progress.set_visible(self.runs());
        if self.runs() {
            let count = self.count.get();
            self.progress.set_fraction(done.len() as f64 / count as f64);
            let text = tr!("dns-speed-progress", done = done.len(), count = count);
            self.progress.set_text(Some(&text));
        }
        self.list.remove_all();
        self.list.set_visible(!done.is_empty());
        for (choice, test) in done.iter() {
            self.list.append(&self.row(choice, test));
        }
    }

    fn row(self: &Rc<Self>, choice: &Choice, test: &DnsTest) -> adw::ActionRow {
        let about = provider(&choice.provider).map(|provider| provider.filters.text());
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title(logic::line([choice.title()]))
            .subtitle(about.unwrap_or_default())
            .build();
        if let Some(problem) = &test.problem {
            let failed = gtk::Label::builder()
                .label(tr!("dns-speed-failed"))
                .tooltip_text(i18n::text(problem))
                .css_classes(["dim-label"])
                .build();
            row.add_suffix(&failed);
            return row;
        }
        let times = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .valign(gtk::Align::Center)
            .build();
        let label = |text: &str, classes: &[&str]| {
            gtk::Label::builder().label(text).xalign(1.0).css_classes(classes.to_vec()).build()
        };
        times.append(&label(&milliseconds(test.warm), &["heading", "numeric"]));
        let cold = logic::line([tr!("dns-cold"), milliseconds(test.cold)]);
        times.append(&label(&cold, &["caption", "dim-label", "numeric"]));
        row.add_suffix(&times);
        let used = self.view.state.borrow().dns.servers.contains(choice);
        let button = gtk::Button::builder()
            .label(if used { tr!("dns-speed-used") } else { tr!("dns-speed-use") })
            .sensitive(!used)
            .width_request(92)
            .valign(gtk::Align::Center)
            .build();
        let (view, dialog, choice) = (self.view.clone(), self.dialog.downgrade(), choice.clone());
        button.connect_clicked(move |_| {
            if let Some(dialog) = dialog.upgrade() {
                dialog.close();
            }
            view.use_first(choice.clone());
        });
        row.add_suffix(&button);
        row
    }
}
