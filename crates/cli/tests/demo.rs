//! The command against the demo, each as a process of its own.

use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const PROGRAM: &str = env!("CARGO_BIN_EXE_snitchctl");

/// A demo on a socket of its own.
struct Demo {
    folder: PathBuf,
    server: Option<Child>,
}

impl Demo {
    fn new(name: &str) -> Self {
        let folder = std::env::temp_dir().join(format!("snitchctl-{name}-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let mut demo = Self { folder, server: None };
        demo.start();
        demo
    }
    fn command(&self, line: &str) -> Command {
        let mut command = Command::new(PROGRAM);
        command
            .args(line.split_whitespace())
            .env("LINUX_SNITCH_SOCKET", self.folder.join("socket"));
        command.env("LC_ALL", "C.UTF-8");
        command
    }
    fn start(&mut self) {
        self.server = Some(self.command("demo").stderr(Stdio::null()).spawn().unwrap());
        let start = Instant::now();
        while !self.command("status").output().unwrap().status.success() {
            assert!(start.elapsed() < Duration::from_secs(10), "the demo did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn stop(&mut self) {
        let mut server = self.server.take().unwrap();
        server.kill().unwrap();
        server.wait().unwrap();
    }
    fn run(&self, line: &str) -> String {
        let output = self.command(line).output().unwrap();
        let problem = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{line}: {problem}");
        String::from_utf8(output.stdout).unwrap()
    }
    fn json(&self, line: &str) -> Value {
        serde_json::from_str(&self.run(&format!("{line} --json"))).unwrap()
    }
}

impl Drop for Demo {
    fn drop(&mut self) {
        if self.server.is_some() {
            self.stop();
        }
        std::fs::remove_dir_all(&self.folder).unwrap();
    }
}

#[test]
fn shows_and_changes() {
    let demo = Demo::new("changes");
    assert!(demo.run("status").contains("Home"));
    assert!(demo.run("connections spotify").lines().count() > 3);

    demo.run("mode silent-allow");
    assert_eq!(demo.json("mode"), "silent-allow");
    demo.run("profile none");
    assert_eq!(demo.json("profile"), Value::Null);

    let id = demo.json("rules add deny --app app:firefox --domain bbc.co.uk")["id"].clone();
    let rule = |demo: &Demo| {
        let rules = demo.json("rules");
        rules.as_array().unwrap().iter().find(|rule| rule["id"] == id).cloned()
    };
    assert_eq!(rule(&demo).unwrap()["app_name"], "Firefox");
    let connection = demo.json("connections bbc.co.uk");
    assert_eq!(connection[0]["decision"][0], "deny");
    demo.run(&format!("rules disable {id}"));
    assert_eq!(rule(&demo).unwrap()["enabled"], false);

    // Exported, deleted and imported, it is there again.
    let file = demo.folder.join("rules.json");
    std::fs::write(&file, demo.run("rules export")).unwrap();
    demo.run(&format!("rules delete {id}"));
    assert_eq!(rule(&demo), None);
    demo.run(&format!("rules import {}", file.display()));
    assert!(demo.run("rules").contains("bbc.co.uk"));

    demo.run("lists add Mine https://example.org/list");
    assert!(demo.run("lists").contains("Mine"));

    // The one of the demo, with what could not be used.
    assert!(demo.run("groups").contains("Less telemetry"));
    assert!(demo.run("groups show 3").contains("about Mac programs"));
    assert_eq!(demo.json("groups show 3").as_array().unwrap().len(), 4);
    demo.run("groups may-allow 3");
    demo.run("groups disable 3");
    let group = demo.json("groups")[0].clone();
    assert_eq!((&group["may_allow"], &group["enabled"]), (&true.into(), &false.into()));
    demo.run("groups add Mine https://example.org/rules.lsrules");
    assert_eq!(demo.json("groups").as_array().unwrap().len(), 2);
    assert!(!demo.run("lists").contains("telemetry"));
    demo.run("groups delete 3");
    // A block list is not a group.
    for line in ["groups delete 1", "groups show 1", "lists delete 3"] {
        assert!(!demo.command(line).output().unwrap().status.success(), "{line}");
    }

    for line in ["rules delete 1", "rules enable 99999", "profile Nowhere", "answer 1 allow"] {
        assert!(!demo.command(line).output().unwrap().status.success(), "{line}");
    }
}

#[test]
fn pauses() {
    let demo = Demo::new("pause");
    assert!(!demo.run("status").contains("Paused"));
    assert!(demo.run("pause 5").contains("5:00"));
    let end = demo.json("status")["paused_until"].as_i64().unwrap();
    assert!(demo.run("status").contains("everything that goes out is allowed"));
    demo.run("pause");
    assert!(demo.json("status")["paused_until"].as_i64().unwrap() >= end + 300);
    assert_eq!(demo.json("mode"), "alert");
    demo.run("resume");
    assert_eq!(demo.json("status")["paused_until"], Value::Null);
    demo.run("resume");
}

#[test]
fn data_limits() {
    let demo = Demo::new("limits");
    let text = demo.run("limits");
    assert!(text.contains("APT") && text.contains("All apps together"), "{text}");
    assert!(demo.run("connections mirror.netcologne.de").contains("denied by data limit 3"));
    let id = demo.json("limits add block 5GB month --app app:firefox --start 15")["id"].clone();
    let find = || {
        let all = demo.json("limits");
        all.as_array().unwrap().iter().find(|one| one["limit"]["id"] == id).cloned()
    };
    let limit = find().unwrap()["limit"].clone();
    assert_eq!(
        (&limit["app_name"], &limit["bytes"]),
        (&"Firefox".into(), &5_000_000_000_u64.into())
    );
    demo.run(&format!("limits disable {id}"));
    assert_eq!(find().unwrap()["limit"]["enabled"], false);
    demo.run(&format!("limits delete {id}"));
    assert_eq!(find(), None);
    demo.run("limits allow 3");
    assert!(!demo.run("connections mirror.netcologne.de").contains("limit"));
    for line in ["limits enable 99", "limits delete 99", "limits allow 99"] {
        assert!(!demo.command(line).output().unwrap().status.success(), "{line}");
    }
}

#[test]
fn a_line_for_each_connection() {
    let demo = Demo::new("log");
    let all = demo.json("log");
    let all = all.as_array().unwrap();
    assert!(all.len() > 500);
    assert!(all.iter().any(|line| line["direction"] == "in"));
    let denied = demo.json("log --denied --app firefox");
    let denied = denied.as_array().unwrap();
    assert!(!denied.is_empty() && denied.len() < all.len());
    for line in denied {
        assert_eq!((&line["app"], &line["allowed"]), (&"Firefox".into(), &false.into()));
    }
    let text = demo.run("log --app app:spotify");
    assert!(text.lines().all(|line| line.contains("Spotify → ")), "{text}");

    let last = all.last().unwrap()["id"].as_u64().unwrap();
    let mut follow = demo.command("log --follow --json").stdout(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(follow.stdout.take().unwrap())
        .lines()
        .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap());
    assert_eq!(lines.next().unwrap()["id"], all[0]["id"], "first what was there before");
    assert!(lines.any(|line| line["id"].as_u64().unwrap() > last + 3));
    follow.kill().unwrap();
    follow.wait().unwrap();
}

#[test]
fn backs_up_and_restores() {
    let demo = Demo::new("backup");
    let count = |what: &str| demo.json(what).as_array().unwrap().len();
    let before = (count("rules"), count("lists"));
    let file = demo.folder.join("backup.json");
    let file = file.to_str().unwrap();
    assert!(
        demo.run(&format!("backup {file}")).contains("2 block lists, 1 group of rules, 2 profiles")
    );
    assert!(demo.run("backup -").contains("\"linux-snitch-backup\": 2"));

    demo.run("lists delete 1");
    demo.run("limits delete 1");
    demo.run("rules add deny --domain example.org");
    demo.run("mode silent-deny");
    demo.run(&format!("restore {file}"));
    assert_eq!((count("rules"), count("lists")), (before.0 + 1, before.1));
    assert_eq!(demo.json("mode"), "silent-deny");
    assert_eq!(demo.json(&format!("restore {file} --replace"))["done"], true);
    assert_eq!((count("rules"), count("lists")), before);
    assert_eq!(demo.json("mode"), "alert");
    assert_eq!(count("limits"), 3);

    // What `rules export` writes, and something else.
    std::fs::write(file, demo.run("rules export")).unwrap();
    demo.run(&format!("restore {file} --replace"));
    assert_eq!((count("rules"), count("lists")), before);
    std::fs::write(file, "{}").unwrap();
    let output = demo.command(&format!("restore {file}")).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr).unwrap().contains("not a backup"));
}

#[test]
fn rules_that_could_go() {
    let demo = Demo::new("check");
    let found = demo.json("rules check");
    let [needless, unused] = &found.as_array().unwrap()[..] else { panic!("{found}") };
    assert_eq!((&needless["reason"], &needless["removable"]), (&"redundant".into(), &true.into()));
    assert_eq!((&unused["reason"], &unused["removable"]), (&"unused".into(), &false.into()));
    let text = demo.run("rules check");
    assert!(text.contains(&format!("rule {} decides the same", needless["by"])), "{text}");
    for one in [needless, unused] {
        demo.run(&format!("rules delete {}", one["id"]));
    }
    assert_eq!(demo.json("rules check"), serde_json::json!([]));
    assert_eq!(demo.run("rules check").lines().count(), 1);
}

#[test]
fn lines_for_panels() {
    let mut demo = Demo::new("panel");
    let mut watch = demo.command("watch --json --alerts").stdout(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(watch.stdout.take().unwrap())
        .lines()
        .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap());
    let first = lines.next().unwrap();
    assert_eq!((&first["running"], &first["mode"]), (&true.into(), &"alert".into()));
    assert_eq!(first["profiles"].as_array().unwrap().len(), 2);
    assert!(!first["apps"].as_array().unwrap().is_empty());
    assert!(!first["denied"].as_array().unwrap().is_empty());
    let reached = &first["limits"][2];
    assert_eq!((&reached["app"], &reached["level"]), (&"packages:apt".into(), &100.into()));
    assert_eq!(reached["blocked"], true);

    let waits = lines.find(|line| line["alerts"][0]["id"].is_u64()).unwrap();
    let alert = &waits["alerts"][0];
    assert_eq!(alert["app"], "Photo Studio");
    demo.run(&format!("answer {} deny --for hour", alert["id"]));
    let after = lines.find(|line| line["alerts"].as_array().unwrap().is_empty()).unwrap();
    assert!(after["denied"][0]["app"].is_string());

    demo.stop();
    assert_eq!(
        lines.find(|line| line["running"] == false).unwrap(),
        serde_json::json!({"running": false})
    );
    demo.start();
    assert!(lines.any(|line| line["running"] == true));

    // Who was just added to the group is not in it before the next start.
    use std::os::unix::fs::PermissionsExt;
    demo.stop();
    let socket = demo.folder.join("socket");
    let _closed = std::os::unix::net::UnixListener::bind(&socket).or_else(|_| {
        std::fs::remove_file(&socket)?;
        std::os::unix::net::UnixListener::bind(&socket)
    });
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o0)).unwrap();
    assert!(lines.any(|line| line == serde_json::json!({"running": false, "forbidden": true})));
    watch.kill().unwrap();
    watch.wait().unwrap();
}

#[test]
fn watching_says_which_apps_are_new() {
    let demo = Demo::new("new");
    demo.run("mode silent-allow");
    let mut watch = demo.command("watch").stdout(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(watch.stdout.take().unwrap()).lines().map(Result::unwrap);
    assert!(lines.any(|line| line == "first connection: Video Call → meet.videocall.example"));
    watch.kill().unwrap();
    watch.wait().unwrap();
}

#[test]
fn encrypted_dns() {
    let demo = Demo::new("dns");
    let status = demo.run("dns");
    assert!(status.contains("Quad9") && status.contains("Active"), "{status}");
    demo.run("dns set cloudflare google/tls --local corp.example");
    demo.run("dns off");
    let settings = demo.json("dns")["settings"].clone();
    assert_eq!(settings["on"], false);
    assert_eq!(settings["servers"][1]["protocol"], "tls");
    assert_eq!(settings["local"][0], "corp.example");
    demo.run("dns set quad9");
    assert_eq!(demo.json("dns")["settings"]["local"][0], "corp.example");
    demo.run("dns set quad9 --local=");
    assert_eq!(demo.json("dns")["settings"]["local"], serde_json::json!([]));
    assert!(demo.run("dns test").contains("Quad9"));
    let speed = demo.json("dns speed tls");
    let warm = |test: &Value| test["warm"].as_f64().unwrap();
    assert!(speed.as_array().unwrap().is_sorted_by(|a, b| warm(a) <= warm(b)));
    assert!(demo.run("dns providers").contains("nextdns"));
    demo.run("dns on");
    assert!(demo.run("dns log").contains("www.example.com"));
    demo.run("dns log off");
    assert_eq!(demo.json("dns log"), serde_json::json!([]));
    demo.run("dns pause");
    demo.run("dns resume");
    demo.run("dns flush");
}

#[test]
fn works_without_a_service() {
    let run = |line: &str, language: &str| {
        let mut command = Command::new(PROGRAM);
        command.args(line.split_whitespace()).env("LC_ALL", language).env_remove("LANGUAGE");
        command.env("LINUX_SNITCH_SOCKET", "/nonexistent/socket").output().unwrap()
    };
    assert!(!run("status", "C.UTF-8").status.success());
    assert_eq!(run("nonsense", "C.UTF-8").status.code(), Some(2));
    let text = |line: &str, language: &str| String::from_utf8(run(line, language).stdout).unwrap();
    assert!(text("status --demo", "C.UTF-8").contains("Profile"));
    assert!(text("status --demo", "ar_EG.UTF-8").contains("الملف الشخصي"));
    // For programs it is the same in each language.
    let keys = |language: &str| {
        let state: Value = serde_json::from_str(&text("status --demo --json", language)).unwrap();
        state["mode"].clone()
    };
    assert_eq!(keys("ar_EG.UTF-8"), keys("C.UTF-8"));
    for shell in ["bash", "zsh", "fish"] {
        let line = format!("completions {shell}");
        assert!(text(&line, "C.UTF-8").contains("snitchctl"));
    }
}
