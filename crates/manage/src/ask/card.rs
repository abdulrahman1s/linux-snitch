//! The button that asks about one connection, with the answer below it.

use super::answer::Answer;
use super::question::{Question, question};
use super::server::Server;
use super::{Ask, Running, asks};
use crate::logic::ltr;
use crate::ui;
use adw::prelude::*;
use gtk::glib;
use snitch_core::protocol::Entry;
use snitch_core::{format, tr};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

/// The button changes its meaning, so a double click must not press it twice.
const GUARD: Duration = Duration::from_millis(500);

#[derive(Clone, Default)]
enum Step {
    #[default]
    Start,
    /// Before the first question to this server.
    Told(Question),
    Asking(Question),
    /// When it was given, if it is from before.
    Answered(Question, Answer, Option<i64>),
    Failed(Question, String),
}

impl Step {
    fn question(&self) -> Option<&Question> {
        match self {
            Self::Start => None,
            Self::Told(question)
            | Self::Asking(question)
            | Self::Answered(question, ..)
            | Self::Failed(question, _) => Some(question),
        }
    }
}

#[derive(Clone)]
pub struct AskCard {
    inner: Rc<Inner>,
}

struct Inner {
    all: gtk::Box,
    button: gtk::Button,
    sent: gtk::ToggleButton,
    place: gtk::Label,
    below: gtk::Box,
    content: gtk::Box,
    /// What tells one connection from the next, and the connection.
    entry: RefCell<Option<(String, Entry)>>,
    step: RefCell<Step>,
    task: RefCell<Option<Running>>,
    pressed: Cell<Option<Instant>>,
}

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .natural_wrap_mode(gtk::NaturalWrapMode::None)
        .xalign(0.0)
        .css_classes(classes.to_vec())
        .build()
}

/// A line of Arabic can start with a Latin name, which must not turn it around. A model may
/// also answer in another language than it was told.
fn directed(text: &str) -> String {
    let arabic = |line: &str| line.contains(|letter| ('\u{590}'..='\u{8ff}').contains(&letter));
    let lines = text
        .lines()
        .map(|line| if arabic(line) { format!("\u{200f}{line}") } else { line.to_owned() });
    lines.collect::<Vec<_>>().join("\n")
}

impl AskCard {
    /// With a height, the place for the answer has it from the click on, and what does not
    /// fit scrolls: buttons below must not move when the answer arrives.
    pub fn new(height: Option<i32>) -> Self {
        ui::style();
        let button = gtk::Button::builder().focus_on_click(false).build();
        let sent = gtk::ToggleButton::builder()
            .label(tr!("ask-sent"))
            .focus_on_click(false)
            .css_classes(["flat"])
            .build();
        // One below the other in the inspector, which is narrow.
        let direction = match height {
            Some(_) => gtk::Orientation::Horizontal,
            None => gtk::Orientation::Vertical,
        };
        let buttons = gtk::Box::new(direction, 6);
        buttons.append(&button);
        buttons.append(&sent);
        let place = label("", &["caption", "dim-label"]);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let below = gtk::Box::new(gtk::Orientation::Vertical, 6);
        match height {
            Some(height) => {
                let scroll = gtk::ScrolledWindow::builder()
                    .hscrollbar_policy(gtk::PolicyType::Never)
                    .min_content_height(height)
                    .max_content_height(height)
                    .child(&content)
                    .build();
                below.append(&scroll);
            }
            None => below.append(&content),
        }
        // Always the same words, so that it does not change the height either.
        below.append(&label(&tr!("ask-by-ai"), &["caption", "snitch-by-ai"]));
        let all = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .css_classes(["snitch-ask"])
            .build();
        all.append(&buttons);
        all.append(&place);
        all.append(&below);
        let inner = Rc::new(Inner {
            all,
            button,
            sent,
            place,
            below,
            content,
            entry: RefCell::default(),
            step: RefCell::default(),
            task: RefCell::default(),
            pressed: Cell::default(),
        });
        inner.button.connect_clicked(glib::clone!(
            #[weak]
            inner,
            move |_| inner.press()
        ));
        inner.sent.connect_toggled(glib::clone!(
            #[weak]
            inner,
            move |_| inner.show()
        ));
        let weak = Rc::downgrade(&inner);
        Ask::get().listen(move || {
            let Some(inner) = weak.upgrade() else { return false };
            inner.reset();
            true
        });
        inner.show();
        Self { inner }
    }

    pub fn widget(&self) -> &gtk::Widget {
        self.inner.all.upcast_ref()
    }

    /// The connection that it is about. What was asked about another one is over, `id` says
    /// whether it is another.
    pub fn set_entry(&self, entry: Option<(String, Entry)>) {
        let id = |entry: &Option<(String, Entry)>| entry.as_ref().map(|(id, _)| id.clone());
        let same = id(&self.inner.entry.borrow()) == id(&entry);
        self.inner.entry.replace(entry);
        if !same {
            self.inner.reset();
        }
    }

    /// As if the user did it, for pictures.
    #[doc(hidden)]
    pub fn press(&self) {
        self.inner.pressed.take();
        self.inner.press();
    }

    #[doc(hidden)]
    pub fn show_sent(&self, show: bool) {
        self.inner.sent.set_active(show);
    }
}

impl Inner {
    fn reset(self: &Rc<Self>) {
        self.stop();
        self.step.take();
        self.sent.set_active(false);
        self.show();
    }

    fn stop(&self) {
        // That ends it.
        self.task.take();
    }

    fn press(self: &Rc<Self>) {
        if self.pressed.get().is_some_and(|last| last.elapsed() < GUARD) {
            return;
        }
        self.pressed.set(Some(Instant::now()));
        let ask = Ask::get();
        let Some((server, model)) = ask.ready() else { return };
        let step = self.step.borrow().clone();
        self.sent.set_active(false);
        match step {
            Step::Asking(_) => {
                self.stop();
                self.step.take();
                self.show();
            }
            Step::Told(question) => {
                ask.remember_told(&server);
                self.ask(question, server, model);
            }
            Step::Answered(question, ..) | Step::Failed(question, _) => {
                self.ask(question, server, model);
            }
            Step::Start => {
                let Some(question) = self.question() else { return };
                if let Some((answer, time)) = ask.known(&server, &model, &question) {
                    self.step.replace(Step::Answered(question, answer, Some(time)));
                    self.show();
                } else if ask.was_told(&server) {
                    self.ask(question, server, model);
                } else {
                    self.step.replace(Step::Told(question));
                    self.show();
                }
            }
        }
    }

    fn question(&self) -> Option<Question> {
        let entry = self.entry.borrow();
        entry.as_ref().map(|(_, entry)| question(entry, &Ask::get().private()))
    }

    fn ask(self: &Rc<Self>, question: Question, server: Server, model: String) {
        self.step.replace(Step::Asking(question.clone()));
        self.show();
        let weak = Rc::downgrade(self);
        let task = Running::start(|line| async move {
            let result = Ask::get().ask(&server, &model, &question, &line).await;
            let Some(inner) = weak.upgrade() else { return };
            inner.task.take();
            inner.step.replace(match result {
                Ok(answer) => Step::Answered(question, answer, None),
                Err(problem) => Step::Failed(question, problem.text(&server)),
            });
            inner.show();
            let over = match &*inner.step.borrow() {
                Step::Failed(_, problem) => problem.clone(),
                _ => tr!("ask-answered"),
            };
            inner.all.announce(&over, gtk::AccessibleAnnouncementPriority::Medium);
        });
        self.task.replace(Some(task));
    }

    fn show(self: &Rc<Self>) {
        let ready = Ask::get().ready();
        self.all.set_visible(ready.is_some() && self.entry.borrow().is_some());
        let Some((server, _)) = ready else { return };
        self.place.set_text(&asks(&server));
        let step = self.step.borrow();
        self.button.set_label(&match &*step {
            Step::Start => tr!("ask-button"),
            Step::Told(_) => tr!("ask-send"),
            Step::Asking(_) => tr!("manage-cancel"),
            Step::Answered(..) => tr!("ask-again"),
            Step::Failed(..) => tr!("ask-retry"),
        });
        while let Some(child) = self.content.first_child() {
            self.content.remove(&child);
        }
        self.below.set_visible(self.sent.is_active() || !matches!(*step, Step::Start));
        if self.sent.is_active() {
            let question = step.question().cloned().or_else(|| self.question());
            self.exactly(question.as_ref());
            return;
        }
        match &*step {
            Step::Start => {}
            Step::Told(question) => {
                let server = ltr(&server.host);
                self.content.append(&label(&tr!("ask-notice", server = server), &[]));
                self.exactly(Some(question));
            }
            Step::Asking(_) => {
                let wait = gtk::Box::new(gtk::Orientation::Horizontal, 10);
                wait.append(&gtk::Spinner::builder().spinning(true).build());
                wait.append(&label(&tr!("ask-asking"), &["dim-label"]));
                self.content.append(&wait);
            }
            Step::Answered(_, answer, time) => self.answer(answer, *time),
            Step::Failed(_, problem) => self.content.append(&label(problem, &[])),
        }
    }

    fn exactly(&self, question: Option<&Question>) {
        let text = label(&question.map(Question::text).unwrap_or_default(), &["caption"]);
        // In English, and JSON.
        text.set_direction(gtk::TextDirection::Ltr);
        self.content.append(&text);
    }

    /// As text that cannot be marked or clicked: it may say what someone else wants.
    fn answer(&self, answer: &Answer, time: Option<i64>) {
        let whole = answer.deny.is_empty() && answer.assessment.is_empty();
        for (title, text) in [
            ("ask-what", &answer.what),
            ("ask-deny", &answer.deny),
            ("ask-assessment", &answer.assessment),
        ] {
            if text.is_empty() {
                continue;
            }
            if !whole {
                self.content.append(&label(&tr!(title), &["heading"]));
            }
            self.content.append(&label(&directed(text), &[]));
        }
        if let Some(time) = time {
            let text = tr!("ask-from-before", time = format::ago(ui::now() - time));
            self.content.append(&label(&text, &["caption", "dim-label"]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_of_an_answer() {
        let text = "Firefox متصفح\nFirefox is a browser";
        assert_eq!(directed(text), "\u{200f}Firefox متصفح\nFirefox is a browser");
    }
}
