//! The pause, without packets: those are for the tests in virtual machines.

use super::*;

const SERVER: &str = "198.51.100.2";

/// An engine with a folder of its own, which is gone with it.
struct Test {
    engine: Engine,
    folder: PathBuf,
}

impl Drop for Test {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn start(folder: PathBuf, saved: Option<Saved>) -> Engine {
    let history = History::open(&folder).unwrap();
    let places = Places::open(&folder.join("none"));
    Engine::new(folder, System::default(), saved, places, history).unwrap()
}

impl Test {
    fn new(name: &str, mode: Mode) -> Self {
        let folder =
            std::env::temp_dir().join(format!("snitchd-pause-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let mut engine = start(folder.clone(), None);
        engine.saved.settings.mode = mode;
        Self { engine, folder }
    }

    /// As after a crash: with what is in the file, and nothing else.
    fn restart(&mut self) {
        let saved = store::read_json(&store::file(&self.folder)).unwrap();
        self.engine = start(self.folder.clone(), saved);
    }

    fn deny_all(&mut self) {
        self.engine.save_rule(Rule { priority: true, ..Rule::default() }).unwrap();
    }

    /// An open connection. `lifted`: a pause allowed it.
    fn open(&mut self, port: u16, direction: Direction, lifted: bool) -> Flow {
        let flow = Flow {
            remote: SERVER.parse().unwrap(),
            local_port: port,
            remote_port: 443,
            protocol: TCP,
            host: true,
        };
        let active = Active {
            entry: None,
            connection: Some(connection(&plain(App::unknown(), 1000), &flow, direction, None)),
            sent: 0,
            received: 0,
            moved: Instant::now(),
            decided: Some((true, self.engine.generation)),
            once: false,
            lifted,
        };
        self.engine.flows.insert(flow, active);
        flow
    }

    fn ended(&self, flow: Flow) -> bool {
        self.engine.severed.contains_key(&flow)
    }

    /// As if all its time had passed.
    fn let_it_end(&mut self) {
        self.engine.saved.pause = Some(Pause::new(&self.engine.boot, uptime() - 60, 1));
    }

    fn lets_out(&self, direction: Direction) -> bool {
        let flow = Flow {
            remote: SERVER.parse().unwrap(),
            local_port: 1,
            remote_port: 1,
            protocol: TCP,
            host: true,
        };
        self.engine.lets_out(&connection(&plain(App::unknown(), 1000), &flow, direction, None))
    }

    fn until(&self) -> Option<i64> {
        self.engine.state().paused_until
    }
}

#[test]
fn what_it_allows() {
    let mut test = Test::new("allows", Mode::SilentDeny);
    test.deny_all();
    assert!(!test.lets_out(Direction::Out));
    test.engine.request(Request::Pause(10)).unwrap();
    assert!(test.lets_out(Direction::Out) && !test.lets_out(Direction::In));
    let until = test.until().unwrap();
    assert!((until - now() - 600).abs() <= 1);
    // The mode is what it was. A new time takes the place of the old one.
    assert_eq!(test.engine.state().mode, Mode::SilentDeny);
    test.engine.request(Request::Pause(5)).unwrap();
    assert!((test.until().unwrap() - now() - 300).abs() <= 1);
    for wrong in [0, LONGEST + 1, u32::MAX] {
        assert!(test.engine.request(Request::Pause(wrong)).is_err());
    }
    assert!((test.until().unwrap() - now() - 300).abs() <= 1);
}

#[test]
fn what_happens_without_it() {
    let mut test = Test::new("fate", Mode::Alert);
    let flow = test.open(1, Direction::Out, false);
    let out = test.engine.flows[&flow].connection.clone().unwrap();
    let incoming = Connection { direction: Direction::In, ..out.clone() };
    let by = |action| Some((action, Source::Rule(1)));
    for mode in Mode::ALL {
        test.engine.saved.settings.mode = mode;
        for (action, fate) in
            [(Action::Allow, Fate::Allow), (Action::Deny, Fate::Deny), (Action::Ask, Fate::Ask)]
        {
            assert_eq!(test.engine.fate(&out, by(action)), fate);
            assert_eq!(test.engine.fate(&incoming, by(action)), fate);
        }
        let fate = match mode {
            Mode::Alert => Fate::Ask,
            Mode::SilentAllow => Fate::Allow,
            Mode::SilentDeny => Fate::Deny,
        };
        assert_eq!(test.engine.fate(&out, None), fate);
        assert_eq!(test.engine.fate(&incoming, None), fate);
    }
    test.engine.saved.settings.mode = Mode::Alert;
    test.engine.saved.settings.ask_incoming = false;
    assert_eq!(test.engine.fate(&incoming, None), Fate::Allow);
    assert_eq!(test.engine.fate(&out, None), Fate::Ask);
}

#[test]
fn open_connections_end_with_it() {
    for by_hand in [true, false] {
        let mut test = Test::new(&format!("open-{by_hand}"), Mode::Alert);
        test.engine.request(Request::Pause(10)).unwrap();
        let (out, incoming) =
            (test.open(1, Direction::Out, true), test.open(2, Direction::In, false));
        // A new rule waits for its end, but not for what comes in.
        test.deny_all();
        assert!(!test.ended(out) && test.ended(incoming));
        test.engine.check_pause();
        assert!(!test.ended(out));
        if by_hand {
            test.engine.request(Request::Resume).unwrap();
        } else {
            test.let_it_end();
            test.engine.check_pause();
        }
        assert!(test.ended(out) && !test.lets_out(Direction::Out));
        assert_eq!(test.until(), None);
    }
}

#[test]
fn the_mode_ends_only_what_the_pause_allowed() {
    for (mode, ends) in [(Mode::SilentDeny, true), (Mode::Alert, false), (Mode::SilentAllow, false)]
    {
        let mut test = Test::new(mode.key(), mode);
        let before = test.open(1, Direction::Out, false);
        test.engine.request(Request::Pause(10)).unwrap();
        let during = test.open(2, Direction::Out, true);
        test.engine.request(Request::Resume).unwrap();
        assert_eq!((test.ended(before), test.ended(during)), (false, ends), "{mode:?}");
        // Later it is like all others, for which a new mode does not count.
        test.engine.request(Request::SetMode(Mode::SilentDeny)).unwrap();
        assert!(!test.ended(before));
        assert_eq!(test.ended(during), ends);
    }
}

#[test]
fn denied_once_is_asked_again() {
    let mut test = Test::new("once", Mode::Alert);
    let flow = test.open(1, Direction::Out, false);
    let active = test.engine.flows.get_mut(&flow).unwrap();
    (active.decided, active.once) = (Some((false, 1)), true);
    test.engine.request(Request::Pause(10)).unwrap();
    assert!(!test.engine.flows[&flow].once);
    assert!(test.engine.generation > 1);
}

#[test]
fn a_restart_goes_on_with_the_rest() {
    let mut test = Test::new("restart", Mode::SilentDeny);
    test.engine.request(Request::Pause(10)).unwrap();
    let pause = test.engine.saved.pause.clone();
    test.restart();
    assert!(test.engine.pausing && test.lets_out(Direction::Out));
    assert_eq!(test.engine.saved.pause, pause);

    // Over while the service did not run. What it allowed and still moves ends, too.
    test.let_it_end();
    test.engine.save();
    test.restart();
    assert!(!test.engine.pausing && !test.lets_out(Direction::Out));
    let (lifted, other) = (test.open(1, Direction::Out, true), test.open(2, Direction::Out, false));
    assert!(test.engine.outlived_pause(&test.engine.flows[&lifted]));
    assert!(!test.engine.outlived_pause(&test.engine.flows[&other]));

    // Another start of the computer.
    test.engine.saved.pause = Some(Pause::new("another", uptime(), 10));
    test.engine.save();
    test.restart();
    assert_eq!((test.engine.saved.pause.clone(), test.until()), (None, None));
}

#[test]
fn a_clock_that_is_set_back_changes_only_what_is_shown() {
    let mut test = Test::new("clock", Mode::Alert);
    let (sender, events) = std::sync::mpsc::sync_channel(8);
    test.engine.command(Command::Watch {
        alerts: false,
        notices: false,
        log: false,
        events: sender,
    });
    test.engine.request(Request::Pause(10)).unwrap();
    let pause = test.engine.saved.pause.clone();
    let _ = events.try_iter().count();
    test.engine.check_pause();
    assert_eq!(events.try_iter().count(), 0);
    // An hour ago it was an hour earlier, so the end that was told is wrong now.
    test.engine.told_end += 3600;
    test.engine.check_pause();
    let told = events.try_iter().last();
    let Some(Event::State(state)) = told else { panic!("{told:?}") };
    assert!((state.paused_until.unwrap() - now() - 600).abs() <= 1);
    assert_eq!(test.engine.saved.pause, pause);
}

#[test]
fn a_backup_leaves_it_alone() {
    let mut test = Test::new("backup", Mode::Alert);
    test.engine.request(Request::Pause(10)).unwrap();
    let backup = Backup::of(&test.engine.state(), now());
    assert!(!String::from_utf8(backup.text().unwrap()).unwrap().contains("pause"));
    let restore = |test: &mut Test| {
        let backup = Box::new(backup.clone());
        test.engine.request(Request::Restore { backup, replace: true }).unwrap();
    };
    restore(&mut test);
    assert!(test.until().is_some());
    test.engine.request(Request::Resume).unwrap();
    restore(&mut test);
    assert_eq!(test.until(), None);
}

#[test]
fn a_state_from_before_there_was_one() {
    let saved: Saved = serde_json::from_str(r#"{"rules": [], "hours": []}"#).unwrap();
    assert_eq!(saved.pause, None);
}
