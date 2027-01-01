//! One of the servers, with what can be chosen and how it does.

use super::percent;
use crate::logic::{self, ltr};
use crate::ui;
use adw::prelude::*;
use snitch_core::dns::{
    CUSTOM, Choice, Health, PROVIDERS, Protocol, Provider, ServerStatus, milliseconds, provider,
};
use snitch_core::format::ago;
use snitch_core::{i18n, tr};
use std::cell::RefCell;

pub struct Slot {
    pub row: adw::ExpanderRow,
    /// The first one is always there.
    optional: bool,
    mark: gtk::Label,
    provider: adw::ComboRow,
    protocol: adw::ComboRow,
    /// What the menu has now.
    protocols: RefCell<Vec<Protocol>>,
    id: adw::EntryRow,
    server: adw::EntryRow,
    about: adw::ActionRow,
    website: gtk::LinkButton,
    facts: [(adw::ActionRow, gtk::Label); 5],
    result: adw::ActionRow,
    pub test: gtk::Button,
}

/// A row that says something, and the place for that.
pub fn fact(title: &str) -> (adw::ActionRow, gtk::Label) {
    let value = gtk::Label::builder()
        .css_classes(["dim-label", "numeric"])
        .selectable(true)
        .can_focus(false)
        .build();
    let row = adw::ActionRow::builder().title(title).use_markup(false).build();
    row.add_suffix(&value);
    (row, value)
}

/// Not only a colour, as not everyone sees those.
fn mark(health: Option<Health>) -> (&'static str, &'static str) {
    match health {
        Some(Health::Active) => ("✓", "allow"),
        Some(Health::Idle) => ("✓", "quiet"),
        Some(Health::Down) => ("✕", "deny"),
        Some(Health::Unknown) | None => ("–", "quiet"),
    }
}

impl Slot {
    pub fn new(at: usize) -> Self {
        let optional = at > 0;
        let row = adw::ExpanderRow::builder().use_markup(false).build();
        let mark = gtk::Label::builder()
            .valign(gtk::Align::Center)
            .css_classes(["snitch-action", "quiet"])
            .build();
        row.add_prefix(&mark);
        let first = if optional { Some(tr!("dns-none")) } else { None };
        let names = first.into_iter().chain(PROVIDERS.iter().map(|one| logic::line([one.title()])));
        let provider = ui::choice(&tr!("dns-provider"), names.chain([tr!("dns-custom")]));
        provider.set_expression(Some(gtk::PropertyExpression::new(
            gtk::StringObject::static_type(),
            gtk::Expression::NONE,
            "string",
        )));
        provider.set_enable_search(true);
        let protocol = ui::choice(&tr!("dns-protocol"), []);
        let id = adw::EntryRow::builder().title(tr!("dns-id")).build();
        let server = adw::EntryRow::builder().title(tr!("dns-custom-server")).build();
        let about = adw::ActionRow::builder().use_markup(false).build();
        let website =
            gtk::LinkButton::builder().label(tr!("dns-website")).valign(gtk::Align::Center).build();
        about.add_suffix(&website);
        let facts = ["dns-average", "dns-answered", "dns-reused", "dns-last", "dns-address"]
            .map(|key| fact(&i18n::text(key)));
        let result =
            adw::ActionRow::builder().title(tr!("dns-test-about")).use_markup(false).build();
        let test = gtk::Button::builder().label(tr!("dns-test")).valign(gtk::Align::Center).build();
        result.add_suffix(&test);
        row.add_row(&provider);
        row.add_row(&protocol);
        row.add_row(&id);
        row.add_row(&server);
        row.add_row(&about);
        row.add_row(&result);
        facts.iter().for_each(|(fact, _)| row.add_row(fact));
        let protocols = RefCell::default();
        Self {
            row,
            optional,
            mark,
            provider,
            protocol,
            protocols,
            id,
            server,
            about,
            website,
            facts,
            result,
            test,
        }
    }

    pub fn connect_changed(&self, changed: impl Fn() + Clone + 'static) {
        for row in [&self.provider, &self.protocol] {
            let changed = changed.clone();
            row.connect_selected_notify(move |_| changed());
        }
        for entry in [&self.id, &self.server] {
            let changed = changed.clone();
            entry.connect_changed(move |_| changed());
        }
    }

    /// As it is shown. `before`: what it was until now.
    pub fn choice(&self, before: Option<&Choice>) -> Option<Choice> {
        let at = (self.provider.selected() as usize).checked_sub(usize::from(self.optional))?;
        let Some(provider) = PROVIDERS.get(at) else {
            return Some(Choice::custom(&self.server.text()));
        };
        let protocols = provider.protocols();
        let other = before.is_none_or(|before| before.provider != provider.id);
        let chosen = self.protocols.borrow().get(self.protocol.selected() as usize).copied();
        // Of another provider: the same way to ask, if it has that.
        let chosen = if other { before.map(|before| before.protocol) } else { chosen };
        let protocol = chosen.filter(|one| protocols.contains(one)).unwrap_or(protocols[0]);
        let id = if provider.needs_id { self.id.text().trim().to_owned() } else { String::new() };
        Some(Choice { id, ..Choice::of(provider.id, protocol) })
    }

    pub fn show(&self, choice: Option<&Choice>) {
        let known = choice.and_then(|choice| provider(&choice.provider));
        let place = match choice {
            None => 0,
            Some(choice) => {
                let at = PROVIDERS.iter().position(|one| one.id == choice.provider);
                at.unwrap_or(PROVIDERS.len()) + usize::from(self.optional)
            }
        };
        self.provider.set_selected(place as u32);
        let protocols = known.map(Provider::protocols).unwrap_or_default();
        if *self.protocols.borrow() != protocols {
            let text = |protocol: &Protocol| match protocol.encrypted() {
                true => protocol.name().to_owned(),
                false => format!("{} ({})", protocol.name(), tr!("dns-unencrypted")),
            };
            ui::set_choices(&self.protocol, protocols.iter().map(text));
            self.protocols.replace(protocols.clone());
        }
        if let Some(choice) = choice {
            let at = protocols.iter().position(|one| *one == choice.protocol);
            self.protocol.set_selected(at.unwrap_or(0) as u32);
            let custom = choice.provider == CUSTOM;
            // What is typed stays as it is, also with a space at its end.
            if custom && self.server.text().trim() != choice.server {
                self.server.set_text(&choice.server);
            }
            if !custom && self.id.text().trim() != choice.id {
                self.id.set_text(&choice.id);
            }
        }
        self.protocol.set_visible(known.is_some());
        self.id.set_visible(known.is_some_and(|provider| provider.needs_id));
        self.server.set_visible(choice.is_some() && known.is_none());
        self.about.set_visible(known.is_some());
        if let Some(provider) = known {
            self.about.set_title(&provider.filters.text());
            self.about.set_subtitle(&i18n::text(provider.keeps.key()));
            self.website.set_uri(provider.website);
            self.website.set_tooltip_text(Some(provider.website));
        }
        self.result.set_visible(choice.is_some());
        self.result.set_subtitle("");
        let title = if self.optional { tr!("dns-second") } else { tr!("dns-first") };
        let name = choice.map_or_else(|| tr!("dns-none"), name);
        self.row.set_title(&format!("{title}: {name}"));
        self.show_status(None);
        let text = choice.map(|choice| choice.protocol).map(protocol_text);
        self.row.set_subtitle(&logic::line(text));
    }

    pub fn show_status(&self, status: Option<&ServerStatus>) {
        let (text, class) = mark(status.map(|status| status.health));
        self.mark.set_text(text);
        self.mark.set_css_classes(&["snitch-action", class]);
        for (row, _) in &self.facts {
            row.set_visible(status.is_some());
        }
        let Some(status) = status else { return };
        let health = i18n::text(status.health.key());
        self.mark.set_tooltip_text(Some(&health));
        self.mark.update_property(&[gtk::accessible::Property::Label(&health)]);
        let asked = status.asked > 0;
        let average = milliseconds(status.average);
        let mut parts = vec![protocol_text(status.protocol), health];
        if status.health == Health::Down {
            parts.extend(status.problem.as_deref().map(logic::isolated));
        } else if asked {
            parts.push(average.clone());
        }
        self.row.set_subtitle(&logic::line(parts));
        let none = || tr!("dns-none-yet");
        let values = [
            if asked { average } else { none() },
            percent(status.answered, status.asked),
            percent(status.reused, status.asked),
            if asked { ago(crate::ui::now() - status.last) } else { none() },
            status.address.as_deref().map_or_else(none, ltr),
        ];
        for ((_, label), value) in self.facts.iter().zip(values) {
            label.set_text(&value);
        }
        // It has no connections.
        self.facts[2].0.set_visible(status.protocol != Protocol::Udp);
    }

    pub fn set_testing(&self, testing: bool) {
        self.test.set_sensitive(!testing);
        if testing {
            self.set_result(&tr!("dns-testing"));
        }
    }

    pub fn set_result(&self, text: &str) {
        self.result.set_subtitle(text);
    }
}

/// Also says it if everyone on the way can read along.
fn protocol_text(protocol: Protocol) -> String {
    match protocol.encrypted() {
        true => ltr(protocol.name()),
        false => format!("{} ({})", ltr(protocol.name()), tr!("dns-unencrypted")),
    }
}

fn name(choice: &Choice) -> String {
    if choice.provider == CUSTOM && choice.resolve().is_err() {
        return tr!("dns-custom");
    }
    match choice.provider == CUSTOM {
        true => logic::isolated(&choice.title()),
        false => choice.title(),
    }
}
