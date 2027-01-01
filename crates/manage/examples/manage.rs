//! All views with sample data, and a service that only remembers what it is told.
//!
//! `cargo run -p snitch-manage --example manage` opens a window. With
//! `SNITCH_PICTURES=folder` it puts a picture of each view there and quits, which is best
//! done on a display of its own. `SNITCH_DARK=1` and `LANG=ar_EG.UTF-8` change them.

use adw::prelude::*;
use gtk::glib;
use snitch_core::backup::{Backup, Present};
use snitch_core::identity::{App, Kind};
use snitch_core::limits::{Every, Limit, Reached, Usage};
use snitch_core::net::{Direction, Protocol};
use snitch_core::protocol::*;
use snitch_core::rules::{Action, Lifetime, Origin, Remote, Rule};
use snitch_manage::ask;
use snitch_manage::{Alerts, Backend, ListsView, ProfilesView, RulesView, SettingsView};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration as Time;

const HERE: &str = "http://localhost:11434/v1";
const ONLINE: &str = "https://ai.example.com/v1";

fn now() -> i64 {
    glib::real_time() / 1_000_000
}

fn sample() -> State {
    let rule = |id, action, app: Option<(&str, &str)>, remote| Rule {
        id,
        action,
        app: app.map(|(id, _)| id.into()),
        app_name: app.map(|(_, name)| name.into()),
        remote,
        ..Rule::default()
    };
    let domains = |names: &[&str]| Remote::Domains(names.iter().map(|n| n.to_string()).collect());
    let browser = Some(("app:org.mozilla.firefox", "Firefox"));
    let music = Some(("app:com.example.Music", "Music"));
    let mail = Some(("app:com.example.Mail", "Mail"));
    let network = |id: &str, name: &str| Network { id: id.into(), name: name.into() };
    let plan = Limit::default();
    let small = Limit { bytes: 2_000_000_000, ..Limit::default() };
    State {
        profile: Some("Work".into()),
        profiles: vec![
            Profile {
                name: "Home".into(),
                mode: None,
                networks: vec![network("02:00:5e:10:00:01", "192.0.2.1 (wlan0)")],
            },
            Profile { name: "Work".into(), mode: Some(Mode::Alert), networks: vec![] },
        ],
        network: Some(network("02:00:5e:10:00:02", "198.51.100.1 (eth0)")),
        mode: Mode::Alert,
        home: (30.05, 31.25),
        rules: vec![
            Rule {
                origin: Origin::Factory,
                protocol: Some(Protocol::Udp),
                ports: Some((53, 53)),
                ..rule(
                    1,
                    Action::Allow,
                    Some(("service:systemd-resolved", "systemd-resolved")),
                    Remote::Any,
                )
            },
            Rule { origin: Origin::System, ..rule(2, Action::Allow, None, Remote::LocalNetwork) },
            Rule {
                direction: Some(Direction::Out),
                protocol: Some(Protocol::Tcp),
                ports: Some((443, 443)),
                ..rule(1000, Action::Allow, browser, domains(&["example.com"]))
            },
            Rule {
                notes: "Crash reports".into(),
                ..rule(
                    1001,
                    Action::Deny,
                    browser,
                    domains(&[
                        "telemetry.example.org",
                        "metrics.example.net",
                        "stats.example.org",
                        "log.example.net",
                        "a.example",
                    ]),
                )
            },
            Rule {
                lifetime: Lifetime::Until(now() + 2600),
                priority: true,
                ..rule(
                    1002,
                    Action::Allow,
                    music,
                    Remote::Addresses(vec!["203.0.113.0/24".parse().unwrap()]),
                )
            },
            Rule {
                enabled: false,
                profile: Some("Work".into()),
                ..rule(1003, Action::Ask, music, Remote::Any)
            },
            // The second is enough for the first, and the third was not used for long.
            Rule {
                ports: Some((993, 993)),
                ..rule(1004, Action::Allow, mail, domains(&["mail.example.com"]))
            },
            rule(1005, Action::Allow, mail, domains(&["example.com"])),
            Rule {
                created: now() - 200 * 86400,
                last_used: now() - 120 * 86400,
                ..rule(1006, Action::Deny, mail, domains(&["example.net"]))
            },
        ],
        lists: vec![
            ListInfo {
                id: 1,
                name: "OISD small".into(),
                url: "https://small.oisd.nl/domainswild2".into(),
                enabled: true,
                hours: 24,
                size: 71561,
                updated: now() - 7300,
                ..ListInfo::default()
            },
            ListInfo {
                id: 2,
                name: "Example".into(),
                url: "https://lists.example.com/hosts".into(),
                enabled: false,
                hours: 168,
                problem: Some("404 Not Found".into()),
                ..ListInfo::default()
            },
        ],
        limits: vec![
            limit(1, None, 180_000_000_000, Limit { bytes: 250_000_000_000, start: 15, ..plan }),
            limit(2, music, 1_720_000_000, Limit { period: Every::Week, ..small.clone() }),
            limit(3, mail, 2_100_000_000, Limit { action: Reached::Block, ..small }),
        ],
        ..State::default()
    }
}

fn limit(id: u64, app: Option<(&str, &str)>, used: u64, limit: Limit) -> Usage {
    let (app, app_name) = app.map(|(id, name)| (id.to_owned(), name.to_owned())).unzip();
    let limit = Limit { id, app, app_name, ..limit };
    Usage { limit, used, until: now() + 5 * 86400, ..Usage::default() }
}

fn alert(
    id: u64,
    name: &str,
    app: &str,
    host: Option<&str>,
    address: &str,
    direction: Direction,
) -> Alert {
    Alert {
        id,
        expires: now() + 47,
        entry: Entry {
            hidden: false,
            id,
            app: App {
                id: app.into(),
                name: name.into(),
                icon: app.rsplit(['.', ':', '/']).next().map(Into::into),
                kind: Kind::App,
            },
            process: "firefox/bin/firefox".into(),
            path: "/usr/lib/firefox/firefox".into(),
            pid: 4711,
            user: 0,
            via: (id == 2).then(|| "Terminal".into()),
            direction,
            protocol: Protocol::Tcp,
            port: if direction == Direction::In { 22 } else { 443 },
            host: host.map(Into::into),
            address: address.parse().unwrap(),
            place: (id != 3).then(|| Place {
                latitude: 52.5,
                longitude: 13.4,
                city: "Berlin".into(),
                country: "Germany".into(),
                code: "DE".into(),
            }),
            first: now(),
            last: now(),
            sent: 0,
            received: 0,
            up: 0,
            down: 0,
            allowed: 0,
            denied: 0,
            last_allowed: 0,
            last_denied: 0,
            last_paused: 0,
            decision: None,
            unconfirmed: false,
        },
    }
}

/// What the real service does, without any checks.
fn change(state: &mut State, request: Request) -> Reply {
    let next = |ids: &mut dyn Iterator<Item = u64>| ids.max().unwrap_or(0) + 1;
    match request {
        Request::SaveRule(mut rule) => {
            if rule.id == 0 {
                rule.id = next(&mut state.rules.iter().map(|rule| rule.id));
            }
            state.rules.retain(|known| known.id != rule.id);
            state.rules.push(*rule);
        }
        Request::DeleteRule(id) => state.rules.retain(|rule| rule.id != id),
        Request::SaveList(mut list) => {
            if list.id == 0 {
                list.id = next(&mut state.lists.iter().map(|list| list.id));
            }
            match state.lists.iter_mut().find(|known| known.id == list.id) {
                Some(known) => *known = list,
                None => state.lists.push(list),
            }
        }
        Request::SaveLimit(mut limit) => {
            if limit.id == 0 {
                limit.id = next(&mut state.limits.iter().map(|usage| usage.limit.id));
            }
            match state.limits.iter_mut().find(|known| known.limit.id == limit.id) {
                Some(known) => known.limit = limit,
                None => state.limits.push(Usage { limit, ..Usage::default() }),
            }
        }
        Request::DeleteLimit(id) => state.limits.retain(|usage| usage.limit.id != id),
        Request::LiftLimit { id, lifted } => {
            state.limits.iter_mut().filter(|usage| usage.limit.id == id).for_each(|usage| {
                usage.lifted = lifted;
            });
        }
        Request::DeleteList(id) => state.lists.retain(|list| list.id != id),
        Request::UpdateList(_) => return Reply::Error("the sample has no network".into()),
        Request::SetSettings(settings) => state.settings = settings,
        Request::SetProfile(profile) => state.profile = profile,
        Request::SaveProfile { old, profile } => {
            match state.profiles.iter_mut().find(|known| Some(&known.name) == old.as_ref()) {
                Some(known) => *known = profile,
                None => state.profiles.push(profile),
            }
        }
        Request::DeleteProfile(name) => state.profiles.retain(|profile| profile.name != name),
        Request::State => return Reply::State(Box::new(state.clone())),
        Request::Restore { backup, replace } => {
            let before = Box::new(Backup::of(state, now()));
            let here = Present {
                rules: state.rules.clone(),
                lists: state.lists.clone(),
                profiles: state.profiles.clone(),
                profile: state.profile.clone(),
                settings: state.settings.clone(),
                limits: state.limits.iter().map(|usage| usage.limit.clone()).collect(),
                dns: state.dns.clone(),
            };
            match backup.restore(here, replace, now(), |_| false) {
                Ok(new) => {
                    (state.rules, state.lists) = (new.rules, new.lists);
                    (state.profiles, state.profile) = (new.profiles, new.profile);
                    state.settings = new.settings;
                    let limits = new.limits.into_iter();
                    state.limits =
                        limits.map(|limit| Usage { limit, ..Usage::default() }).collect();
                    state.dns = new.dns;
                }
                Err(problem) => return Reply::Error(problem.to_string()),
            }
            return Reply::Restored(before);
        }
        Request::Entries => {
            let entry =
                alert(1, "Firefox", "app:org.mozilla.firefox", None, "192.0.2.7", Direction::Out)
                    .entry;
            return Reply::Entries(vec![entry]);
        }
        _ => {}
    }
    Reply::Done
}

fn main() -> glib::ExitCode {
    let language = snitch_core::i18n::start(None);
    let app = adw::Application::builder()
        .application_id("io.github.abdulrahman1s.LinuxSnitch.Manage")
        .flags(gtk::gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.connect_activate(move |app| {
        if language.right_to_left {
            gtk::Widget::set_default_direction(gtk::TextDirection::Rtl);
        }
        if std::env::var_os("SNITCH_DARK").is_some() {
            adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
        } else if std::env::var_os("SNITCH_PICTURES").is_some() {
            adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceLight);
        }
        open(app);
    });
    app.run()
}

fn open(app: &adw::Application) {
    let state = Rc::new(RefCell::new(sample()));
    type Update = Rc<RefCell<Box<dyn Fn(&State)>>>;
    let update: Update = Rc::new(RefCell::new(Box::new(|_| {})));
    let backend = Backend::new({
        let (state, update) = (state.clone(), update.clone());
        move |request, done| {
            let (state, update) = (state.clone(), update.clone());
            glib::idle_add_local_once(move || {
                let reply = change(&mut state.borrow_mut(), request);
                let now = state.borrow().clone();
                update.borrow()(&now);
                done(match reply {
                    Reply::Error(problem) => Err(problem),
                    reply => Ok(reply),
                });
            });
        }
    });
    // Nothing here may ask for real.
    ask::use_demo(HERE, false);
    let rules = RulesView::new(&backend);
    let (lists, profiles) = (ListsView::new(&backend), ProfilesView::new(&backend));
    let settings = SettingsView::new(&backend);
    let alerts = Alerts::new(app, &backend);
    *update.borrow_mut() = Box::new({
        let (rules, lists, profiles) = (rules.clone(), lists.clone(), profiles.clone());
        let (settings, alerts) = (settings.clone(), alerts.clone());
        move |state| {
            rules.set_state(state);
            lists.set_state(state);
            profiles.set_state(state);
            settings.set_state(state);
            alerts.set_state(state);
        }
    });
    let now = state.borrow().clone();
    update.borrow()(&now);

    let stack = adw::ViewStack::new();
    stack.add_titled(&rules, Some("rules"), "Rules");
    stack.add_titled(&lists, Some("lists"), "Lists");
    stack.add_titled(&profiles, Some("profiles"), "Profiles");
    stack.add_titled(&settings, Some("settings"), "Settings");
    let bar = adw::HeaderBar::new();
    bar.set_title_widget(Some(&adw::ViewSwitcher::builder().stack(&stack).build()));
    let view = adw::ToolbarView::builder().content(&stack).build();
    view.add_top_bar(&bar);
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .default_width(820)
        .default_height(900)
        .content(&view)
        .build();
    window.present();
    let name = ("Firefox", "app:org.mozilla.firefox");
    let mut waiting = [
        alert(1, name.0, name.1, Some("www.example.com"), "192.0.2.7", Direction::Out),
        alert(
            2,
            "fwupdmgr",
            "command:/usr/bin/fwupdmgr",
            Some("cdn.fwupd.org"),
            "198.51.100.9",
            Direction::Out,
        ),
        alert(3, "sshd", "service:sshd", None, "192.168.1.20", Direction::In),
    ];
    // One that has an explanation.
    (waiting[1].entry.process, waiting[1].entry.path) =
        ("/usr/bin/fwupdmgr".into(), "/usr/bin/fwupdmgr".into());
    waiting.into_iter().for_each(|alert| alerts.add(alert));

    let Some(folder) = std::env::var_os("SNITCH_PICTURES") else { return };
    glib::spawn_future_local(pictures(
        folder.into(),
        window,
        stack,
        (rules, settings),
        alerts,
        app.clone(),
    ));
}

async fn pictures(
    folder: std::path::PathBuf,
    window: adw::ApplicationWindow,
    stack: adw::ViewStack,
    (rules, settings): (RulesView, SettingsView),
    alerts: Alerts,
    app: adw::Application,
) {
    let wait = || glib::timeout_future(Time::from_millis(900));
    for page in ["rules", "lists", "profiles", "settings"] {
        stack.set_visible_child_name(page);
        if matches!(page, "lists" | "profiles") {
            let child = stack.visible_child().expect("a page");
            expand(&child, &mut 1);
        }
        wait().await;
        save(&window, &folder.join(format!("{page}.png")));
    }
    let settings_page = stack.visible_child().expect("a page");
    let title = snitch_core::tr!("ask-try-button");
    press_text(&settings_page, &title);
    let scroll = find(&settings_page, &|widget| widget.is::<gtk::ScrolledWindow>());
    let scroll = scroll.and_downcast::<gtk::ScrolledWindow>().expect("the page scrolls");
    scroll.vadjustment().set_value(560.0);
    glib::timeout_future(Time::from_secs(2)).await;
    save(&window, &folder.join("settings-ask.png"));
    scroll.vadjustment().set_value(0.0);
    let alert = alerts.window();
    let focus = gtk::prelude::GtkWindowExt::focus(&alert);
    assert!(focus.is_some_and(|focus| focus.is::<gtk::Label>()), "nothing is chosen at first");
    save(&alert, &folder.join("alert.png"));
    // The details open.
    open_details(alert.upcast_ref());
    wait().await;
    save(&alert, &folder.join("alert-details.png"));
    questions(&alerts, &alert, &folder).await;
    alert.close();
    wait().await;
    save(&alert, &folder.join("alert-pill.png"));
    check(&alerts, &alert, &folder).await;
    assert!(!alert.is_visible(), "no alert is left");
    stack.set_visible_child_name("rules");
    wait().await;
    tidy(&window, &folder).await;
    let rule = sample().rules.into_iter().find(|rule| rule.id == 1001).expect("a sample");
    rules.edit(&rule);
    glib::timeout_future(Time::from_secs(2)).await;
    save(&window, &folder.join("editor.png"));
    // Once more, as a new one.
    let edited = stack.visible_child().and_then(|page| page.root()).expect("a window");
    press(edited.upcast_ref(), "suggested-action", "");
    wait().await;
    rules.edit(&Rule { id: 0, ..rule });
    wait().await;
    press(edited.upcast_ref(), "suggested-action", "");
    wait().await;
    let problem = find(edited.upcast_ref(), &|widget| widget.has_css_class("snitch-problem"));
    assert!(problem.is_some_and(|problem| problem.is_mapped()), "there is such a rule");
    save(&window, &folder.join("editor-error.png"));
    println!("editor: right");
    window.visible_dialog().expect("the editor").force_close();
    let limits = sample().limits;
    rules.edit_limit(&limits[0].limit);
    glib::timeout_future(Time::from_secs(2)).await;
    save(&window, &folder.join("limit.png"));
    press(edited.upcast_ref(), "suggested-action", "");
    wait().await;
    assert!(window.visible_dialog().is_none(), "the limit is saved");
    stack.set_visible_child_name("settings");
    let file = folder.join("backup.json");
    Backup::of(&sample(), now()).save(&file).expect("save a backup");
    settings.restore(&file);
    glib::timeout_future(Time::from_secs(2)).await;
    save(&window, &folder.join("restore.png"));
    press_text(edited.upcast_ref(), &snitch_core::tr!("backup-restore-now"));
    wait().await;
    save(&window, &folder.join("restored.png"));
    press_text(edited.upcast_ref(), &snitch_core::tr!("manage-undo"));
    wait().await;
    println!("backup: right");
    std::fs::write(&file, "{}").expect("write a file");
    settings.restore(&file);
    wait().await;
    save(&window, &folder.join("restore-error.png"));
    app.quit();
}

/// The rules that could go: one is removed with its button, and comes back.
async fn tidy(window: &adw::ApplicationWindow, folder: &std::path::Path) {
    let wait = || glib::timeout_future(Time::from_millis(900));
    let inside = window.upcast_ref::<gtk::Widget>();
    let bar = || find(inside, &|widget| widget.has_css_class("snitch-tidy")).expect("the line");
    let title = || {
        let row = find(&bar(), &|widget| widget.is::<adw::ActionRow>());
        row.and_downcast::<adw::ActionRow>().expect("a row").title()
    };
    assert_eq!(title(), snitch_core::tr!("tidy-needless", count = 1));
    let row = find(&bar(), &|widget| widget.is::<adw::ActionRow>()).expect("a row");
    row.activate();
    wait().await;
    save(window, &folder.join("tidy.png"));
    press(inside, "snitch-tidy-all", "");
    wait().await;
    assert_eq!(title(), snitch_core::tr!("tidy-unused", count = 1));
    save(window, &folder.join("tidy-removed.png"));
    let undo = find(inside, &|widget| {
        let button = widget.downcast_ref::<gtk::Button>();
        let label = button.and_then(|button| button.label());
        widget.is_mapped() && label.is_some_and(|text| text == snitch_core::tr!("manage-undo"))
    });
    undo.and_downcast::<gtk::Button>().expect("undo").emit_clicked();
    wait().await;
    assert_eq!(title(), snitch_core::tr!("tidy-needless", count = 1));
    window.visible_dialog().expect("the reasons").close();
    wait().await;
    println!("tidy: right");
}

/// Asking an AI: the buttons below stay where they are from the click on.
async fn questions(alerts: &Alerts, window: &gtk::Window, folder: &std::path::Path) {
    let wait = || glib::timeout_future(Time::from_millis(400));
    let card = alerts.ask_card();
    let place = || {
        let inside = window.upcast_ref();
        let allow = find(inside, &|widget| widget.has_css_class("snitch-answer"));
        let bounds = allow.and_then(|allow| allow.compute_bounds(window)).expect("a place");
        (bounds.x(), bounds.y(), window.width(), window.height())
    };
    // Another font for a line can be a pixel higher, which moves no button away from a click.
    let stays = |before: (f32, f32, i32, i32), when: &str| {
        let (_, y, _, height) = place();
        assert!((y - before.1).abs() <= 2.0 && (height - before.3).abs() <= 2, "{when}");
    };
    ask::use_demo(ONLINE, false);
    wait().await;
    save(window, &folder.join("ask.png"));
    card.show_sent(true);
    wait().await;
    save(window, &folder.join("ask-sent.png"));
    card.show_sent(false);
    card.press();
    wait().await;
    save(window, &folder.join("ask-notice.png"));
    let before = place();
    card.press();
    wait().await;
    stays(before, "while asking");
    save(window, &folder.join("ask-asking.png"));
    glib::timeout_future(Time::from_secs(2)).await;
    stays(before, "with an answer");
    save(window, &folder.join("ask-answer.png"));
    let focus = gtk::prelude::GtkWindowExt::focus(window);
    assert!(focus.is_some_and(|focus| focus.has_css_class("snitch-question")), "not on Allow");
    // It was told already, so it asks at once. Cancelled, there is no answer.
    card.press();
    card.press();
    glib::timeout_future(Time::from_secs(2)).await;
    let label = |text: String| {
        find(window.upcast_ref(), &|widget| {
            let button = widget.downcast_ref::<gtk::Button>().filter(|button| button.is_mapped());
            button.and_then(|button| button.label()).is_some_and(|label| label == text)
        })
    };
    assert!(label(snitch_core::tr!("ask-button")).is_some(), "it was cancelled");
    ask::use_demo(HERE, true);
    card.press();
    wait().await;
    stays(before, "another question");
    glib::timeout_future(Time::from_secs(2)).await;
    stays(before, "with an error");
    save(window, &folder.join("ask-error.png"));
    ask::use_demo(HERE, false);
    wait().await;
    println!("questions: right");
}

/// How answering behaves. Three alerts are there.
async fn check(alerts: &Alerts, window: &gtk::Window, folder: &std::path::Path) {
    press(window.upcast_ref(), "snitch-pill", "");
    let question = gtk::prelude::GtkWindowExt::focus(window).expect("something has the focus");
    assert!(question.is::<gtk::Label>(), "Enter must not press {question:?}");
    assert!(window.default_widget().is_none());
    let count = |waiting: i32| {
        let text = find(window.upcast_ref(), &|widget| widget.has_css_class("snitch-pill"));
        let text = text.and_then(|pill| pill.downcast::<gtk::Button>().ok()?.label());
        let text = text.expect("the button that is there when it is small");
        assert_eq!(text, snitch_core::tr!("alert-waiting", count = waiting));
    };
    press(window.upcast_ref(), "snitch-answer", "allow");
    count(3);
    glib::timeout_future(Time::from_millis(600)).await;
    press(window.upcast_ref(), "snitch-answer", "allow");
    count(2);
    // The next question is there now, and was not read yet.
    press(window.upcast_ref(), "snitch-answer", "deny");
    count(2);
    glib::timeout_future(Time::from_millis(600)).await;
    save(window, &folder.join("alert-about.png"));
    alerts.remove(2);
    alerts.remove(3);
    println!("answers: right");
}

fn find(widget: &gtk::Widget, wanted: &dyn Fn(&gtk::Widget) -> bool) -> Option<gtk::Widget> {
    if wanted(widget) {
        return Some(widget.clone());
    }
    let mut child = widget.first_child();
    while let Some(next) = child {
        if let Some(found) = find(&next, wanted) {
            return Some(found);
        }
        child = next.next_sibling();
    }
    None
}

fn press(inside: &gtk::Widget, class: &str, other: &str) {
    let found = find(inside, &|widget| {
        widget.is_mapped()
            && widget.has_css_class(class)
            && (other.is_empty() || widget.has_css_class(other))
    });
    found.and_downcast::<gtk::Button>().expect("a button").emit_clicked();
}

fn press_text(inside: &gtk::Widget, text: &str) {
    let found = find(inside, &|widget| {
        let button = widget.downcast_ref::<gtk::Button>().filter(|button| button.is_mapped());
        button.is_some_and(|button| {
            find(button.upcast_ref(), &|part| {
                part.downcast_ref::<gtk::Label>().is_some_and(|label| label.text() == text)
            })
            .is_some()
        })
    });
    found.and_downcast::<gtk::Button>().expect("a button").emit_clicked();
}

/// Opens that many rows.
fn expand(widget: &gtk::Widget, count: &mut u32) {
    let mut child = widget.first_child();
    while let Some(next) = child {
        if let Some(row) = next.downcast_ref::<adw::ExpanderRow>().filter(|_| *count > 0) {
            row.set_expanded(true);
            *count -= 1;
        }
        expand(&next, count);
        child = next.next_sibling();
    }
}

fn open_details(widget: &gtk::Widget) {
    let mut child = widget.first_child();
    while let Some(next) = child {
        if let Some(expander) = next.downcast_ref::<gtk::Expander>() {
            expander.set_expanded(true);
        }
        open_details(&next);
        child = next.next_sibling();
    }
}

fn save(window: &impl IsA<gtk::Window>, path: &std::path::Path) {
    let (width, height) = (window.as_ref().width(), window.as_ref().height());
    let snapshot = gtk::Snapshot::new();
    let paintable = gtk::WidgetPaintable::new(Some(window.as_ref()));
    paintable.snapshot(&snapshot, width.into(), height.into());
    let renderer = window.as_ref().renderer().expect("the window is open");
    let node = snapshot.to_node().expect("something is in the window");
    renderer.render_texture(node, None).save_to_png(path).expect("save the picture");
    println!("{} {width}x{height}", path.display());
}
