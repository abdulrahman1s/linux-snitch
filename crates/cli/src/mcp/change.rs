//! The tools that change something. They send what the other commands send, so the service
//! asks for the password as for everybody.
//!
//! Not here on purpose: answers to alerts, as they usually need no password and would let
//! something through unseen; the settings, which hold the one about the password; new lists
//! and groups, backups and the history.

use super::read::{self, arguments};
use super::{data, meant};
use crate::args::{mode_name, ports};
use crate::show::now;
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use snitch_core::client::Client;
use snitch_core::net::{Direction, Protocol};
use snitch_core::protocol::{ListInfo, Mode, Reply, Request, State};
use snitch_core::rules::{Action, Lifetime, Remote, Rule};
use snitch_core::{i18n, tr};

fn send(client: &mut Client, request: &Request) -> Result<Reply> {
    client.request(request).map_err(|problem| {
        let text = problem.to_string();
        // That one tells people to use sudo, which an assistant must not.
        if text == i18n::text("problem-password-nowhere") {
            return anyhow::anyhow!(
                "This needs the password of the user, but nothing here can ask for it. Nothing was \
                 changed. The user can do it in the window of Linux Snitch."
            );
        }
        problem
    })
}

fn find_rule(state: State, id: u64) -> Result<Rule> {
    let rule = state.rules.into_iter().find(|rule| rule.id == id);
    rule.with_context(|| tr!("cli-no-such-rule"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRule {
    action: Action,
    app: Option<String>,
    domains: Option<Vec<String>>,
    hosts: Option<Vec<String>>,
    addresses: Option<Vec<String>>,
    #[serde(default)]
    local_network: bool,
    direction: Option<Direction>,
    protocol: Option<Protocol>,
    ports: Option<String>,
    profile: Option<String>,
    minutes: Option<i64>,
    note: Option<String>,
}

/// Only the other side. At most one kind of it.
fn remote(new: &mut NewRule) -> Result<Remote> {
    let ranges = new
        .addresses
        .take()
        .map(|ranges| ranges.iter().map(|range| range.parse()).collect::<Result<Vec<_>, String>>());
    let ranges = ranges.transpose().map_err(anyhow::Error::msg)?;
    let kinds = [
        new.domains.take().map(Remote::Domains),
        new.hosts.take().map(Remote::Hosts),
        ranges.map(Remote::Addresses),
        new.local_network.then_some(Remote::LocalNetwork),
    ];
    let mut kinds = kinds.into_iter().flatten();
    let remote = kinds.next().unwrap_or_default();
    ensure!(kinds.next().is_none(), tr!("cli-one-kind"));
    Ok(remote)
}

pub fn add_rule(given: Value) -> Result<Value> {
    let mut new: NewRule = arguments(given)?;
    let remote = remote(&mut new)?;
    let ports = new.ports.as_deref().map(ports).transpose().map_err(anyhow::Error::msg)?;
    ensure!(
        new.app.is_some() || remote != Remote::Any || ports.is_some(),
        "wrong arguments: this would be about everything. Name an app, servers or ports"
    );
    let minutes = new.minutes.unwrap_or(1);
    ensure!((1..=527_040).contains(&minutes), "wrong arguments: minutes is at most a year");
    let mut client = Client::connect()?;
    let state = client.state()?;
    let mut rule = Rule {
        action: new.action,
        remote,
        ports,
        direction: new.direction,
        protocol: new.protocol,
        lifetime: new.minutes.map_or(Lifetime::Forever, |_| Lifetime::Until(now() + minutes * 60)),
        notes: new.note.as_deref().map(data).unwrap_or_default(),
        ..Rule::default()
    };
    if let Some(app) = &new.app {
        // One that was made up would be a rule that never counts, and looks as if it did.
        let entries = crate::entries(&mut client)?;
        let seen = entries.iter().map(|entry| (entry.app.id.as_str(), Some(&entry.app.name)));
        let ruled = state.rules.iter();
        let ruled = ruled.filter_map(|rule| Some((rule.app.as_deref()?, rule.app_name.as_ref())));
        let known: Vec<(&str, Option<&String>)> = seen.chain(ruled).collect();
        let id = meant(known.iter().map(|(id, _)| *id), app)
            .context("there is no app with this ID: look for it with connections")?;
        rule.app = Some(id.into());
        rule.app_name =
            known.iter().find(|(known, _)| *known == id).and_then(|(_, name)| name.cloned());
    }
    if let Some(name) = &new.profile {
        rule.profile = Some(profile(&state, name)?);
    }
    rule.check()?;
    let Reply::Rule(id) = send(&mut client, &Request::SaveRule(Box::new(rule)))? else {
        bail!("the service has another version");
    };
    Ok(json!({ "rule": read::rule(&find_rule(client.state()?, id)?) }))
}

fn profile(state: &State, given: &str) -> Result<String> {
    let names = state.profiles.iter().map(|profile| profile.name.as_str());
    let name = meant(names, given).context("there is no such profile: see lists")?;
    Ok(name.into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Switch {
    id: u64,
    enabled: bool,
}

pub fn set_rule_enabled(given: Value) -> Result<Value> {
    let Switch { id, enabled } = arguments(given)?;
    let mut client = Client::connect()?;
    let rule = Rule { enabled, ..find_rule(client.state()?, id)? };
    send(&mut client, &Request::SaveRule(Box::new(rule)))?;
    Ok(json!({ "rule": read::rule(&find_rule(client.state()?, id)?) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: u64,
}

pub fn delete_rule(given: Value) -> Result<Value> {
    let Id { id } = arguments(given)?;
    let mut client = Client::connect()?;
    let rule = find_rule(client.state()?, id)?;
    send(&mut client, &Request::DeleteRule(id))?;
    Ok(json!({ "deleted": read::rule(&rule) }))
}

/// Of both, as a profile can have its own mode.
fn now_active(client: &mut Client) -> Result<Value> {
    let state = client.state()?;
    Ok(json!({ "mode": mode_name(state.mode), "profile": state.profile.as_deref().map(data) }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewMode {
    mode: Mode,
}

pub fn set_mode(given: Value) -> Result<Value> {
    let NewMode { mode } = arguments(given)?;
    let mut client = Client::connect()?;
    send(&mut client, &Request::SetMode(mode))?;
    now_active(&mut client)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewProfile {
    profile: String,
}

pub fn set_profile(given: Value) -> Result<Value> {
    let NewProfile { profile: name } = arguments(given)?;
    let mut client = Client::connect()?;
    let name = if name == "none" { None } else { Some(profile(&client.state()?, &name)?) };
    send(&mut client, &Request::SetProfile(name))?;
    now_active(&mut client)
}

pub fn set_list_enabled(given: Value) -> Result<Value> {
    let Switch { id, enabled } = arguments(given)?;
    let mut client = Client::connect()?;
    let find = |client: &mut Client| -> Result<ListInfo> {
        let list = client.state()?.lists.into_iter().find(|list| list.id == id);
        list.with_context(|| tr!("cli-no-such-list"))
    };
    let list = ListInfo { enabled, ..find(&mut client)? };
    send(&mut client, &Request::SaveList(list))?;
    Ok(json!({ "list": read::list(&find(&mut client)?) }))
}
