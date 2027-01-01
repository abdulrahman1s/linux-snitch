//! What the service and its clients say to each other: one JSON value per line, over a
//! Unix socket. A client sends requests and gets one reply for each, in order. After
//! [`Request::Watch`] the connection carries only events.

use crate::backup::Backup;
use crate::blocklist::Names;
use crate::dns::{DnsReply, DnsRequest, DnsSettings};
use crate::group::{Group, Skip};
use crate::identity::App;
use crate::limits::{self, Limit, Usage};
use crate::log::Line;
use crate::net::{Direction, Protocol, Zone, zone};
use crate::notice::{NewApp, Notice};
use crate::rules::{Action, Lifetime, Remote, Rule, Source};
use crate::tr;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const SOCKET: &str = "/run/linux-snitch/socket";

/// What happens to a connection that no rule is about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    Alert,
    #[default]
    SilentAllow,
    SilentDeny,
}

impl Mode {
    pub const ALL: [Self; 3] = [Self::Alert, Self::SilentAllow, Self::SilentDeny];
    /// Of its name in `locales/`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Alert => "mode-alert",
            Self::SilentAllow => "mode-silent-allow",
            Self::SilentDeny => "mode-silent-deny",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Place {
    pub latitude: f64,
    pub longitude: f64,
    /// In English, as the country.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub city: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    /// That of ISO 3166, such as `DE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
}

/// All connections of one program to one server and port.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: u64,
    pub app: App,
    /// See [`Identity`](crate::identity::Identity).
    pub process: String,
    /// The program file as it is now.
    pub path: String,
    pub pid: u32,
    pub user: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    pub direction: Direction,
    pub protocol: Protocol,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The last one.
    pub address: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<Place>,
    pub first: i64,
    pub last: i64,
    pub sent: u64,
    pub received: u64,
    /// In the last second.
    pub up: u64,
    pub down: u64,
    pub allowed: u64,
    pub denied: u64,
    pub last_allowed: i64,
    pub last_denied: i64,
    /// When one was last allowed only because of a pause, whatever `decision` says.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_paused: i64,
    /// What the rules say now, and which one. `None`: nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<(Action, Source)>,
    /// The mode decided, and nobody has made a rule since.
    pub unconfirmed: bool,
    /// The server is left out, see [`Request::Unlock`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

fn is_zero(number: &i64) -> bool {
    *number == 0
}

impl Entry {
    /// The name, or the address if there is none.
    pub fn server(&self) -> String {
        if self.hidden {
            return tr!("server-hidden");
        }
        self.host.clone().unwrap_or_else(|| self.address.to_string())
    }
    pub fn domain(&self) -> String {
        if self.hidden {
            return tr!("server-hidden");
        }
        self.host
            .as_deref()
            .map_or_else(|| self.address.to_string(), |h| crate::net::registered_domain(h).into())
    }
}

impl Entry {
    /// Leaves out the server. Only the kind of its network stays.
    pub fn hide(&mut self) {
        let internet = zone(self.address) == Zone::Internet;
        self.address = if internet { [192, 0, 2, 1] } else { [0, 0, 0, 0] }.into();
        (self.host, self.place, self.hidden) = (None, None, true);
    }
}

/// A connection that waits for an answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: u64,
    pub entry: Entry,
    /// When it is decided without an answer, in seconds since 1970.
    pub expires: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Duration {
    /// Only what waits now.
    Once,
    UntilQuit,
    UntilRestart,
    OneHour,
    #[default]
    Forever,
}

/// What an answer is about, besides the app.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    pub alert: u64,
    pub allow: bool,
    pub remote: Remote,
    /// Only this port and protocol.
    pub this_port: bool,
    pub duration: Duration,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    /// Instead of the usual mode.
    pub mode: Option<Mode>,
    /// Networks that switch to it, by their `id`.
    pub networks: Vec<Network>,
}

/// A network that this computer was in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    /// The hardware address of its router.
    pub id: String,
    pub name: String,
}

/// What is in the file of a list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ListKind {
    /// Names and addresses to deny.
    #[default]
    Blocklist,
    /// A [group](crate::group) of rules.
    Rules,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListInfo {
    pub id: u64,
    pub name: String,
    pub url: String,
    pub names: Names,
    pub enabled: bool,
    pub hours: u32,
    /// How many names and addresses it has.
    pub size: usize,
    pub updated: i64,
    /// Why the last update failed.
    pub problem: Option<String>,
    pub kind: ListKind,
    /// Do its rules that allow or ask count, too?
    pub may_allow: bool,
    /// How many of its rules do that.
    pub allowing: usize,
    /// How many rules could not be used, and why.
    pub skipped: BTreeMap<Skip, usize>,
}

impl ListInfo {
    /// With what is known once its file is there.
    pub fn with_group(mut self, group: &Group) -> Self {
        if self.name.is_empty() {
            self.name.clone_from(&group.name);
        }
        (self.size, self.allowing) = (group.len(), group.allowing());
        self.skipped.clone_from(&group.skipped);
        self
    }

    /// Can it only deny more than `old`? It counts as new without one.
    fn only_stricter(&self, old: Option<&Self>) -> bool {
        let rest = |list: &Self| Self {
            enabled: true,
            may_allow: false,
            // These change by themselves.
            size: 0,
            updated: 0,
            problem: None,
            allowing: 0,
            skipped: BTreeMap::new(),
            ..list.clone()
        };
        self.enabled && !self.may_allow && old.is_none_or(|old| rest(old) == rest(self))
    }
}

/// When the service asks for the password of the user, over polkit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Confirm {
    Never,
    /// For what could let something through. See [`Request::needs_password`].
    #[default]
    Changes,
    /// For answers to alerts, too.
    Always,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub mode: Mode,
    /// How long an alert waits, and what happens then.
    pub alert_seconds: u32,
    pub alert_default: Action,
    /// Where this computer is on the map. `None`: about there, from its time zone.
    pub home: Option<(f64, f64)>,
    pub keep_days: u32,
    /// Ask about connections that come in, too.
    pub ask_incoming: bool,
    /// May the window get the icons of sites, from the sites themselves? Only of those that
    /// this computer was allowed to connect to anyway.
    pub site_icons: bool,
    pub confirm: Confirm,
    /// Tell the user about apps that connect for the first time, unless they are asked anyway.
    pub new_apps: bool,
    /// Programs have to ask the user for the password before they learn which servers were
    /// contacted. Otherwise every one of them could read what a browser was used for.
    pub private: bool,
    /// For how many minutes the password is not asked again in the same terminal, or when the
    /// window is opened again. Zero asks each time.
    pub private_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::SilentAllow,
            alert_seconds: 60,
            alert_default: Action::Allow,
            home: None,
            keep_days: 365,
            ask_incoming: true,
            site_icons: true,
            confirm: Confirm::default(),
            new_apps: true,
            private: true,
            private_minutes: 15,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub version: String,
    /// With the one of the profile, if that has one.
    pub mode: Mode,
    pub settings: Settings,
    /// Until then everything that goes out is allowed, in seconds since 1970.
    #[serde(default)]
    pub paused_until: Option<i64>,
    pub profile: Option<String>,
    pub profiles: Vec<Profile>,
    /// That of now, if a profile could be for it.
    pub network: Option<Network>,
    pub rules: Vec<Rule>,
    pub lists: Vec<ListInfo>,
    #[serde(default)]
    pub limits: Vec<Usage>,
    pub home: (f64, f64),
    /// Is there a database of places?
    pub places: bool,
    /// What does not work, as keys in `locales/` (`problem-…`).
    pub problems: Vec<String>,
    /// Encrypted DNS. How it does is not in here: see [`DnsRequest::Status`].
    #[serde(default)]
    pub dns: DnsSettings,
    /// This client has to send [`Request::Unlock`] to see servers and the rules of the user.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub locked: bool,
}

impl State {
    /// Leaves out the rules of the user: after some days of alerts they name most servers.
    pub fn hide(&mut self) {
        self.rules.retain(|rule| !rule.editable());
        self.locked = true;
    }

    /// From an [`Event::Tick`].
    pub fn set_used(&mut self, limits: &[(u64, u64)]) {
        for usage in &mut self.limits {
            let now = limits.iter().find(|(id, _)| *id == usage.limit.id);
            usage.used = now.map_or(usage.used, |(_, used)| *used);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Request {
    State,
    /// Show this process the servers, too, after the user has entered the password. That
    /// counts for all its connections, until it ends.
    Unlock,
    Entries,
    /// Events from now on. With `alerts` this client shows alerts to the user, so there
    /// is someone to wait for.
    Watch {
        alerts: bool,
        /// It can also show a [`Notice`] and an [`Event::Limit`]. Only one of these clients
        /// gets each.
        #[serde(default)]
        notices: bool,
        /// Also [`Event::Log`].
        #[serde(default)]
        log: bool,
    },
    Traffic(Period),
    /// The last connections, one by one.
    Log,
    Answer(Answer),
    SaveRule(Box<Rule>),
    DeleteRule(u64),
    SetSettings(Settings),
    SetMode(Mode),
    /// Allow everything that goes out, for this many minutes from now.
    Pause(u32),
    /// End that before its time.
    Resume,
    SetProfile(Option<String>),
    SaveProfile {
        old: Option<String>,
        profile: Profile,
    },
    DeleteProfile(String),
    SaveList(ListInfo),
    DeleteList(u64),
    UpdateList(u64),
    SaveLimit(Limit),
    DeleteLimit(u64),
    /// Allows more until its period ends, or not any more.
    LiftLimit {
        id: u64,
        lifted: bool,
    },
    /// Those of a list of rules. They are not in the state, as there can be thousands.
    GroupRules(u64),
    /// Remove from the history.
    Forget(Vec<u64>),
    /// All of it, or nothing if something in it is wrong.
    Restore {
        backup: Box<Backup>,
        /// Instead of what is there, not next to it.
        replace: bool,
    },
    Dns(DnsRequest),
}

impl Request {
    /// Could it let something through, or hide what happened? What only makes it stricter
    /// is free, as is looking.
    pub fn needs_password(&self, state: &State) -> bool {
        let sensitive = match self {
            Self::State
            | Self::Unlock // It asks another question.
            | Self::Entries
            | Self::Watch { .. }
            | Self::Traffic(_)
            | Self::Log
            | Self::GroupRules(_)
            | Self::Resume
            | Self::UpdateList(_) => return false,
            Self::Answer(_) => return state.settings.confirm == Confirm::Always,
            Self::SaveRule(rule) => {
                let old = state.rules.iter().find(|old| old.id == rule.id && rule.id != 0);
                // How often it was used changes by itself.
                let (uses, last_used) = (rule.uses, rule.last_used);
                let on = old.is_none_or(|old| {
                    Rule { enabled: true, uses, last_used, ..old.clone() } == **rule
                });
                !(rule.action == Action::Deny && rule.enabled && on)
            }
            Self::DeleteRule(id) => {
                let rule = state.rules.iter().find(|rule| rule.id == *id);
                rule.is_some_and(|rule| rule.action != Action::Allow)
            }
            Self::SetMode(mode) => strictness(*mode) < strictness(state.settings.mode),
            Self::SetSettings(new) => {
                let old = &state.settings;
                let looser = !new.private || new.private_minutes > old.private_minutes;
                if old.private && looser {
                    return true;
                }
                let harmless = Settings {
                    alert_seconds: old.alert_seconds,
                    home: old.home,
                    site_icons: old.site_icons,
                    new_apps: old.new_apps,
                    private: old.private,
                    private_minutes: old.private_minutes,
                    ..new.clone()
                };
                harmless != *old
            }
            Self::SaveList(list) => {
                let old = state.lists.iter().find(|old| old.id == list.id);
                (list.id != 0 && old.is_none()) || !list.only_stricter(old)
            }
            Self::Dns(request) => request.needs_password(&state.dns),
            Self::SaveLimit(limit) => {
                let old = state.limits.iter().find(|old| old.limit.id == limit.id);
                // A new one only adds to the others.
                limit.id != 0 && !old.is_some_and(|old| limit.only_stricter(&old.limit))
            }
            Self::LiftLimit { lifted, .. } => *lifted,
            Self::Pause(_)
            | Self::SetProfile(_)
            | Self::SaveProfile { .. }
            | Self::DeleteProfile(_)
            | Self::DeleteList(_)
            | Self::DeleteLimit(_)
            | Self::Forget(_)
            | Self::Restore { .. } => true,
        };
        sensitive && state.settings.confirm != Confirm::Never
    }
}

fn strictness(mode: Mode) -> u8 {
    match mode {
        Mode::SilentAllow => 0,
        Mode::Alert => 1,
        Mode::SilentDeny => 2,
    }
}

/// What happened in the last 24 hours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    /// Connections that a block list denied, and all others that were denied.
    pub denied_by_lists: u64,
    pub denied_otherwise: u64,
    /// Names that were looked up.
    pub lookups: u64,
    pub sent: u64,
    pub received: u64,
}

impl std::ops::AddAssign for Counts {
    fn add_assign(&mut self, other: Self) {
        self.denied_by_lists += other.denied_by_lists;
        self.denied_otherwise += other.denied_otherwise;
        self.lookups += other.lookups;
        self.sent += other.sent;
        self.received += other.received;
    }
}

/// Traffic from one time to another, in seconds since 1970.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Period {
    pub from: i64,
    pub to: i64,
    /// Seconds for each bar.
    pub step: i64,
    /// Only these entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<u64>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Traffic {
    /// Sent and received, for each step.
    pub bars: Vec<(u64, u64)>,
    /// Sent and received by each entry.
    pub totals: BTreeMap<u64, (u64, u64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reply {
    Done,
    State(Box<State>),
    Entries(Vec<Entry>),
    Traffic(Traffic),
    /// The number of the rule or limit that was saved.
    /// The oldest first.
    Log(Vec<Line>),
    Rule(u64),
    /// What was there before, to undo it.
    Restored(Box<Backup>),
    Rules(Vec<Rule>),
    Dns(Box<DnsReply>),
    Error(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Event {
    /// Something in it changed. Also the first event.
    State(Box<State>),
    /// Each second: the traffic of this computer, and what changed.
    Tick {
        up: u64,
        down: u64,
        entries: Vec<Entry>,
        #[serde(default)]
        day: Counts,
        /// The bytes used of each limit, by its `id`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        limits: Vec<(u64, u64)>,
    },
    Alert(Box<Alert>),
    /// It was answered, or nobody did.
    AlertOver(u64),
    /// Only for clients that show alerts. It comes once.
    Limit(Box<limits::Notice>),
    /// Also out of the log.
    Forgotten(Vec<u64>),
    /// An app connected for the first time.
    NewApp(Box<NewApp>),
    /// To show to the user.
    Notice(Box<Notice>),
    /// New lines, and known ones that count more now. Each second if there are any, and
    /// after the tick, which has their entries.
    Log(Vec<Line>),
}

impl Answer {
    /// The rule that it makes. Without a lifetime, which only the service can find out.
    pub fn rule(&self, entry: &Entry) -> Rule {
        Rule {
            action: if self.allow { Action::Allow } else { Action::Deny },
            direction: Some(entry.direction),
            app: Some(entry.app.id.clone()),
            app_name: Some(entry.app.name.clone()),
            remote: self.remote.clone(),
            protocol: self.this_port.then_some(entry.protocol),
            ports: self.this_port.then_some((entry.port, entry.port)),
            profile: self.profile.clone(),
            lifetime: Lifetime::Forever,
            ..Rule::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_names_a_hidden_server() {
        let entry = crate::demo::entries().into_iter().find(|entry| entry.host.is_some());
        let mut entry = Entry { address: [93, 184, 215, 14].into(), ..entry.unwrap() };
        let before = entry.clone();
        entry.hide();
        let text = serde_json::to_string(&entry).unwrap();
        for secret in [before.host.unwrap(), before.address.to_string()] {
            assert!(!text.contains(&secret), "{text}");
        }
        assert_eq!((entry.place.is_none(), zone(entry.address)), (true, zone(before.address)));
        assert_eq!((entry.server(), entry.sent), (tr!("server-hidden"), before.sent));
    }

    #[test]
    fn only_what_lets_through_needs_a_password() {
        let rule = |id, action| Rule { id, action, ..Rule::default() };
        let (deny, allow) = (rule(1, Action::Deny), rule(2, Action::Allow));
        let off = Rule { enabled: false, ..rule(3, Action::Deny) };
        let group = ListInfo {
            id: 1,
            kind: ListKind::Rules,
            enabled: true,
            may_allow: true,
            ..ListInfo::default()
        };
        let list = |id| ListInfo { id, may_allow: false, ..group.clone() };
        let mut state = State {
            mode: Mode::Alert,
            settings: Settings { mode: Mode::Alert, ..Settings::default() },
            rules: vec![deny.clone(), allow.clone(), off.clone()],
            lists: vec![group.clone(), ListInfo { id: 2, enabled: false, ..group.clone() }],
            ..State::default()
        };
        let save = |rule: Rule| Request::SaveRule(Box::new(rule));
        let set = |change: fn(&mut Settings)| {
            let mut settings = Settings { mode: Mode::Alert, ..Settings::default() };
            change(&mut settings);
            Request::SetSettings(settings)
        };
        let answer = Request::Answer(Answer {
            alert: 1,
            allow: true,
            remote: Remote::default(),
            this_port: false,
            duration: Duration::Once,
            profile: None,
        });
        let free = [
            Request::Entries,
            Request::Log,
            Request::Watch { alerts: true, notices: true, log: true },
            answer.clone(),
            save(rule(0, Action::Deny)),
            save(Rule { enabled: true, uses: 9, ..off.clone() }),
            Request::DeleteRule(2),
            Request::SetMode(Mode::SilentDeny),
            Request::Resume,
            set(|settings| settings.site_icons = false),
            set(|settings| settings.new_apps = false),
            Request::GroupRules(1),
            Request::SaveList(list(0)),
            Request::SaveList(ListInfo { size: 9, ..list(1) }),
            Request::SaveList(list(2)),
            Request::Dns(DnsRequest::Status),
        ];
        let asked = [
            save(rule(0, Action::Allow)),
            save(Rule { enabled: false, ..deny.clone() }),
            save(Rule { ports: Some((1, 1)), ..deny }),
            Request::DeleteRule(1),
            Request::SetMode(Mode::SilentAllow),
            Request::Pause(5),
            set(|settings| settings.confirm = Confirm::Never),
            set(|settings| settings.alert_default = Action::Ask),
            Request::DeleteList(1),
            Request::SaveList(ListInfo { may_allow: true, ..list(0) }),
            Request::SaveList(ListInfo { enabled: false, ..list(1) }),
            Request::SaveList(ListInfo { may_allow: true, ..list(2) }),
            Request::SaveList(ListInfo { url: "https://other.example".into(), ..list(1) }),
            Request::SaveList(ListInfo { hours: 1, ..list(1) }),
            Request::SaveList(list(3)),
            Request::Forget(vec![1]),
            Request::Dns(DnsRequest::Set(DnsSettings::suggested())),
            // Also if it only denies more.
            Request::Restore { backup: Box::default(), replace: false },
            Request::Restore { backup: Box::default(), replace: true },
        ];
        for request in &free {
            assert!(!request.needs_password(&state), "{request:?}");
        }
        for request in &asked {
            assert!(request.needs_password(&state), "{request:?}");
        }
        state.settings.confirm = Confirm::Always;
        assert!(answer.needs_password(&state));
        state.settings.confirm = Confirm::Never;
        assert!(!asked.iter().any(|request| request.needs_password(&state)));
        // Whatever else is free, no program may open the history for itself.
        let open = |settings: &mut Settings| settings.private = false;
        assert!(set(open).needs_password(&state));
        assert!(set(|settings| settings.private_minutes += 1).needs_password(&state));
        assert!(!set(|settings| settings.private_minutes = 0).needs_password(&state));
        state.settings.private = false;
        assert!(!set(|_| {}).needs_password(&state));
    }

    #[test]
    fn a_limit_gets_looser_only_with_a_password() {
        use crate::limits::{Every, Reached};
        let limit = Limit { id: 1, bytes: 5, action: Reached::Warn, ..Limit::default() };
        let strong = Limit { id: 2, action: Reached::Block, ..limit.clone() };
        let off = Limit { id: 3, enabled: false, ..limit.clone() };
        let usage = |limit: &Limit| Usage { limit: limit.clone(), ..Usage::default() };
        let state = State { limits: [&limit, &strong, &off].map(usage).into(), ..State::default() };
        let save = Request::SaveLimit;
        for free in [
            save(Limit { id: 0, ..limit.clone() }),
            save(Limit { bytes: 4, ..strong.clone() }),
            save(Limit { action: Reached::Block, ..limit.clone() }),
            save(Limit { enabled: true, ..off.clone() }),
            Request::LiftLimit { id: 2, lifted: false },
        ] {
            assert!(!free.needs_password(&state), "{free:?}");
        }
        for asked in [
            save(Limit { bytes: 6, ..limit.clone() }),
            save(Limit { enabled: false, ..limit.clone() }),
            save(Limit { action: Reached::Warn, ..strong.clone() }),
            save(Limit { start: 2, ..limit.clone() }),
            save(Limit { period: Every::Day, bytes: 1, ..limit.clone() }),
            save(Limit { app: Some("app:a".into()), ..limit.clone() }),
            save(Limit { id: 9, ..limit }),
            Request::DeleteLimit(1),
            Request::LiftLimit { id: 2, lifted: true },
        ] {
            assert!(asked.needs_password(&state), "{asked:?}");
        }
    }

    #[test]
    fn older_clients_and_services() {
        let old = serde_json::from_str(r#"{"watch": {"alerts": true}}"#);
        assert!(matches!(old, Ok(Request::Watch { alerts: true, notices: false, log: false })));
        let line = r#"{"id": 1, "time": 2, "entry": 3, "allowed": true, "count": 4}"#;
        assert_eq!(serde_json::from_str::<Line>(line).unwrap().left_out, 0);
    }

    #[test]
    fn a_list_saved_before_there_were_groups() {
        let text = r#"{"id": 1, "name": "Ads", "url": "https://example.org/ads", "names": "hosts",
            "enabled": true, "hours": 24, "size": 7, "updated": 1, "problem": null}"#;
        let list: ListInfo = serde_json::from_str(text).unwrap();
        assert_eq!((list.kind, list.may_allow), (ListKind::Blocklist, false));
    }
}
