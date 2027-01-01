use super::*;
use crate::blocklist::{Blocklist, Names};
use crate::rules::{self, ActiveList};
use serde_json::json;

fn connection() -> Connection {
    Connection {
        app: "app:brave".into(),
        process: "brave/bin/brave".into(),
        pid: 42,
        user: 1000,
        direction: Direction::Out,
        host: Some("www.ads.example.com".into()),
        address: "93.184.216.34".parse().unwrap(),
        port: 443,
        protocol: Protocol::Tcp,
    }
}

fn parse(file: &Value) -> Group {
    Group::parse(file.to_string().as_bytes()).unwrap()
}

/// A file of Little Snitch with one rule for any program.
fn one(more: Value) -> Group {
    let mut rule = json!({"process": "any", "action": "deny"});
    rule.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    parse(&json!({"rules": [rule]}))
}

fn says(group: &Group, may_allow: bool, connection: &Connection) -> Option<Action> {
    let groups = [ActiveGroup { id: 1, group, may_allow }];
    evaluate(connection, &groups).map(|(action, _)| action)
}

#[test]
fn a_file_of_little_snitch() {
    let group = parse(&json!({
        "name": "Mixed\n",
        "description": "Of the documentation, more or less",
        "rules": [
            {"action": "allow", "process": "/Applications/LaunchBar.app/Contents/MacOS/LaunchBar",
             "remote-hosts": "sw-update.obdev.at"},
            {"action": "deny", "process": "any", "remote-domains": ["Facebook.com", "twitter.com"],
             "ports": "80-443", "protocol": "6", "notes": "No", "creationDate": 1.5},
            {"process": "any", "remote": "local-net", "direction": "incoming", "disabled": true},
            {"action": "deny", "process": "any", "remote-addresses": "10.0.0.1, 10.1.0.0/16"},
        ],
        "denied-remote-domains": ["youtube.com", "youtube.com", "not a name"],
        "denied-remote-hosts": ["a.example", "b.example"],
        "denied-remote-addresses": ["192.0.2.1-192.0.2.9"],
        "denied-remote-notes": "About %REMOTE%"
    }));
    assert_eq!(group.name, "Mixed");
    assert_eq!(group.skipped, [(Skip::Program, 1), (Skip::Unknown, 1)].into());
    assert_eq!((group.len(), group.allowing()), (3 + 1 + 2 + 1, 1));
    let rules: Vec<&Rule> = group.rules().collect();
    let expected = Rule {
        action: Action::Deny,
        direction: Some(Direction::Out),
        remote: Remote::Domains(vec!["facebook.com".into(), "twitter.com".into()]),
        ports: Some((80, 443)),
        protocol: Some(Protocol::Tcp),
        notes: "No".into(),
        ..Rule::default()
    };
    assert_eq!(rules[0], &expected);
    assert_eq!(rules[1].action, Action::Ask);
    assert_eq!((rules[1].direction, rules[1].enabled), (Some(Direction::In), false));
    assert_eq!(rules[3].notes, "About …");
}

#[test]
fn what_cannot_be_said_here_is_skipped() {
    use Skip::*;
    for (rule, why) in [
        (json!({"process": "/usr/bin/curl", "remote": "any"}), Program),
        (
            json!({"process": "identifier.MLZF7K7B5R/at.obdev.littlesnitch", "remote": "any"}),
            Program,
        ),
        (json!({"via": "/sbin/ping", "remote": "any"}), Program),
        (json!({"remote": "bonjour"}), Kind),
        (json!({"remote": "dns-servers"}), Kind),
        (json!({"remote": "bpf"}), Kind),
        (json!({"remote": "any", "protocol": "icmp"}), Kind),
        (json!({"remote": "any", "priority": "high"}), Priority),
        (json!({"remote": "any", "owner": "me"}), Elsewhere),
        (json!({"remote-hosts": "localhost"}), Loopback),
        (json!({"remote-addresses": "127.0.0.0/8"}), Loopback),
        (json!({"remote-addresses": "1.1.1.1, ::1"}), Loopback),
        (json!({}), Unknown),
        (json!({"remote": "any", "remote-hosts": "a.example"}), Unknown),
        (json!({"remote": "everything"}), Unknown),
        (json!({"remote-domains": []}), Unknown),
        (json!({"remote-domains": ["a.example", "1.2.3.4"]}), Unknown),
        (json!({"remote": "any", "ports": "9-1"}), Unknown),
        (json!({"remote": "any", "ports": 80}), Unknown),
        (json!({"remote": "any", "action": "block"}), Unknown),
        (json!({"remote": "any", "only-on": "Mondays"}), Unknown),
        (json!({"remote": "any", "process": null}), Unknown),
    ] {
        let group = one(rule.clone());
        assert_eq!(group.skipped, [(why, 1)].into(), "{rule}");
        assert!(group.is_empty());
    }
}

#[test]
fn an_export_of_our_own() {
    let good = Rule {
        id: 1000,
        app: Some("service:nginx".into()),
        app_name: Some("Firefox".into()),
        remote: Remote::Addresses(vec!["10.0.0.0/8".parse().unwrap()]),
        uses: 7,
        ..Rule::default()
    };
    let file = json!([
        good,
        Rule { user: Some(1000), ..good.clone() },
        Rule { profile: Some("Work".into()), ..good.clone() },
        Rule { lifetime: Lifetime::Until(5), ..good.clone() },
        Rule { priority: true, ..good.clone() },
        {"acton": "deny"},
        {},
    ]);
    let group = parse(&file);
    let skipped = [(Skip::Priority, 1), (Skip::Elsewhere, 3), (Skip::Unknown, 2)];
    assert_eq!(group.skipped, skipped.into());
    let expected = Rule { id: 0, app_name: None, uses: 0, ..good };
    assert_eq!(group.rules().collect::<Vec<_>>(), [&expected]);
}

#[test]
fn broken_files_and_limits() {
    let fails = |text: &str| Group::parse(text.as_bytes()).unwrap_err();
    for text in ["", "<html>", "{", "{}", "[]", "7", r#"{"rules": {}}"#, r#"{"rules": [{"#] {
        fails(text);
    }
    let many = |count: usize, rule: &dyn Fn(usize) -> Value| {
        json!({"rules": (0..count).map(rule).collect::<Vec<_>>()}).to_string()
    };
    let named = |at: usize| json!({"process": "any", "action": "deny", "remote-hosts": format!("h{at}.example")});
    assert!(Group::parse(many(MOST_RULES, &named).as_bytes()).is_ok());
    fails(&many(MOST_RULES + 1, &named));
    fails(&many(MOST_ALIKE + 1, &|_| json!({"process": "any", "remote": "any"})));
    // Each of these takes very many blocks.
    assert!(blocks("1::1-ffff::fffe".parse().unwrap()).count() > 100);
    let wide: Vec<String> = (1..5000).map(|at| format!("{at:x}::1-ffff::fffe")).collect();
    fails(&json!({"denied-remote-addresses": wide}).to_string());
}

#[test]
fn nothing_of_this_computer_loses() {
    // As specific as it gets, against as general as it gets.
    let strong = json!({"remote-addresses": "93.184.216.34", "ports": "443", "protocol": "tcp"});
    let list = Blocklist::parse("example.com", Names::Domains);
    for action in ["deny", "allow"] {
        let mut strong = strong.clone();
        strong["action"] = action.into();
        let group = one(strong);
        let groups = [ActiveGroup { id: 1, group: &group, may_allow: true }];
        let both = |rules: &[Rule], lists: &[ActiveList]| {
            rules::evaluate(&connection(), rules, lists, None)
                .or_else(|| evaluate(&connection(), &groups))
        };
        for own in [Action::Allow, Action::Deny, Action::Ask] {
            for origin in [Origin::User, Origin::Alert, Origin::Factory, Origin::System] {
                let rule = Rule { id: 5, action: own, origin, ..Rule::default() };
                assert_eq!(both(&[rule], &[]), Some((own, Source::Rule(5))));
            }
        }
        let lists = [ActiveList { id: 2, list: &list }];
        assert_eq!(both(&[], &lists), Some((Action::Deny, Source::Blocklist(2))));
        let off = Rule { enabled: false, ..Rule::default() };
        assert_eq!(both(&[off], &[]).unwrap().1, Source::Group(1, 0));
    }
}

#[test]
fn allowing_has_to_be_allowed() {
    for action in ["allow", "ask"] {
        let group = one(json!({"action": action, "remote": "any"}));
        assert_eq!(says(&group, false, &connection()), None);
        assert!(says(&group, true, &connection()).is_some());
    }
    // One that is ignored does not hide one that denies.
    let group = parse(&json!({
        "rules": [{"process": "any", "action": "allow", "remote-hosts": "www.ads.example.com"}],
        "denied-remote-domains": ["example.com"]
    }));
    assert_eq!(says(&group, false, &connection()), Some(Action::Deny));
    assert_eq!(says(&group, true, &connection()), Some(Action::Allow));
}

#[test]
fn loopback_is_left_alone() {
    let group = parse(&json!({
        "rules": [
            {"process": "any", "action": "deny", "remote": "any"},
            {"process": "any", "action": "deny", "remote-addresses": "0.0.0.0-255.255.255.255"},
        ],
        "denied-remote-domains": ["example.com"]
    }));
    assert_eq!(says(&group, false, &connection()), Some(Action::Deny));
    for address in ["127.0.0.1", "127.8.0.1", "::1", "::ffff:127.0.0.1"] {
        let local = Connection { address: address.parse().unwrap(), ..connection() };
        assert_eq!(says(&group, true, &local), None, "{address}");
    }
}

/// The maps have to say the same as trying each rule.
#[test]
fn found_as_without_maps() {
    let list = [
        json!({"remote": "any"}),
        json!({"remote": "any", "ports": "443"}),
        json!({"remote": "any", "ports": "1-1000", "action": "allow"}),
        json!({"remote": "local-net", "action": "allow"}),
        json!({"remote": "any", "direction": "incoming", "action": "allow"}),
        json!({"remote-domains": "example.com"}),
        json!({"remote-domains": ["ads.example.com", "b.example"], "action": "allow"}),
        json!({"remote-domains": ["com", "example.com"], "action": "allow"}),
        json!({"remote-hosts": "www.ads.example.com"}),
        json!({"remote-hosts": ["www.ads.example.com", "c.example"], "action": "allow"}),
        json!({"remote-addresses": "93.184.0.0-93.184.217.1"}),
        json!({"remote-addresses": "93.184.216.0/24", "action": "allow"}),
        json!({"remote-addresses": "93.184.216.34,::/0", "action": "allow"}),
    ];
    let connections: Vec<Connection> = [
        ("www.ads.example.com", "93.184.216.34"),
        ("example.com", "93.184.0.0"),
        ("other.com", "93.184.217.1"),
        ("badexample.com", "93.184.217.2"),
        ("x.b.example", "192.168.1.1"),
        ("c.example", "2001:db8::1"),
    ]
    .into_iter()
    .flat_map(|(host, address)| {
        let address = address.parse().unwrap();
        let named = Connection { host: Some(host.into()), address, ..connection() };
        let port = Connection { port: 5000, ..named.clone() };
        let incoming = Connection { direction: Direction::In, ..named.clone() };
        [Connection { host: None, ..named.clone() }, named, port, incoming]
    })
    .collect();
    // All subsets.
    for chosen in 1..1usize << list.len() {
        let rules = list.iter().enumerate().filter(|(at, _)| chosen >> at & 1 == 1);
        let rules = rules.map(|(_, rule)| {
            let mut rule = rule.clone();
            rule["process"] = "any".into();
            let action = rule["action"].as_str().unwrap_or("deny").to_owned();
            rule["action"] = action.into();
            rule
        });
        let group = parse(&json!({"rules": rules.collect::<Vec<_>>()}));
        let plain: Vec<Rule> =
            (0..).zip(group.rules()).map(|(id, r)| Rule { id, ..r.clone() }).collect();
        for connection in &connections {
            let expected = rules::evaluate(connection, &plain, &[], None).map(|(action, _)| action);
            assert_eq!(says(&group, true, connection), expected, "{plain:?}\n{connection:?}");
        }
    }
}

#[test]
fn each_of_the_short_form_is_a_rule() {
    let group = parse(&json!({
        "rules": [{"process": "any", "action": "allow",
                   "remote-domains": ["ads.example.com", "b.example"]}],
        "denied-remote-domains": ["www.ads.example.com", "c.example", "d.example", "e.example"]
    }));
    // A list of four would lose against one of two.
    assert_eq!(says(&group, true, &connection()), Some(Action::Deny));
    let incoming = Connection { direction: Direction::In, ..connection() };
    assert_eq!(says(&group, false, &incoming), None);
}

/// `cargo test --release -p snitch-core -- --ignored --nocapture speed`
#[test]
#[ignore = "measures"]
fn speed() {
    let time = |what: &str, run: &mut dyn FnMut()| {
        let start = std::time::Instant::now();
        run();
        println!("{what}: {:?}", start.elapsed());
    };
    let rules = |at: usize| match at % 20 {
        0 => json!({"process": "any", "action": "deny", "remote": "any", "ports": format!("{at}")}),
        1 => {
            json!({"process": "any", "action": "deny", "remote-addresses": format!("10.{}.{}.0/24", at / 256, at % 256)})
        }
        _ => {
            json!({"process": "any", "action": "deny", "remote-domains": format!("h{at}.example")})
        }
    };
    let names: Vec<String> = (0..200_000).map(|at| format!("n{at}.tracker.example")).collect();
    let file = json!({"rules": (0..MOST_RULES).map(rules).collect::<Vec<_>>(), "denied-remote-domains": names});
    let text = file.to_string();
    let mut group = Group::default();
    time("parse", &mut || group = Group::parse(text.as_bytes()).unwrap());
    println!("{} rules, {} bytes", group.len(), text.len());
    time("find, 50000 times", &mut || {
        for _ in 0..50_000 {
            assert_eq!(says(&group, false, &connection()), None);
        }
    });
    let plain: Vec<Rule> = group.rules().take(MOST_RULES).cloned().collect();
    time("without maps, 1000 times", &mut || {
        for _ in 0..1000 {
            assert_eq!(rules::evaluate(&connection(), &plain, &[], None), None);
        }
    });
}
