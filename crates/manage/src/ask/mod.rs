//! Asks a language model what a connection is for: when the user clicks, for this one
//! connection, and a server that the user chose. The answer is only shown. Nothing in here
//! can answer an alert or make a rule, whatever the model says.

mod answer;
mod card;
mod kept;
mod keyring;
mod page;
mod question;
mod server;

pub use card::AskCard;
pub(crate) use page::Page;

use crate::ui;
use answer::Answer;
use gtk::{gio, glib};
pub(crate) use kept::write;
use kept::{Answers, Setup};
use question::{Private, Question};
use server::{Client, PATIENCE, Problem, Server};
use snitch_core::tr;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

thread_local! {
    static ASK: Rc<Ask> = Rc::new(Ask::new());
}

/// What was set up, for all parts of the window.
struct Ask {
    setup: RefCell<Setup>,
    /// `None` in the demo, which has invented answers, and neither files nor a network.
    files: RefCell<Option<Files>>,
    /// For a picture of it.
    fails: Cell<bool>,
    /// Told when something changed, until they say that they are gone.
    listeners: RefCell<Vec<Rc<dyn Fn() -> bool>>>,
}

struct Files {
    setup: PathBuf,
    answers: Answers,
}

/// From now on everything is invented. `address` is of the server that seems to answer.
pub fn use_demo(address: &str, fails: bool) {
    let ask = Ask::get();
    ask.files.replace(None);
    ask.fails.set(fails);
    let setup = Setup {
        on: true,
        address: address.into(),
        model: "example-model".into(),
        told: Vec::new(),
    };
    ask.setup.replace(setup);
    ask.changed();
}

/// What is asked now, and how to end it.
#[derive(Clone, Default)]
struct Line(Rc<RefCell<Option<Client>>>);

/// A task that ends with its request when this is dropped. Ending only the task is not
/// enough: the thread that waits for the server keeps what is in it.
struct Running {
    task: glib::JoinHandle<()>,
    line: Line,
}

impl Running {
    fn start<F: Future<Output = ()> + 'static>(task: impl FnOnce(Line) -> F) -> Self {
        let line = Line::default();
        Self { task: glib::spawn_future_local(task(line.clone())), line }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(client) = self.line.0.take() {
            client.stop();
        }
    }
}

impl Ask {
    fn new() -> Self {
        let setup = glib::user_config_dir().join("linux-snitch/ask.json");
        let answers = Answers { file: glib::user_cache_dir().join("linux-snitch/answers.json") };
        Self {
            setup: RefCell::new(Setup::read(&setup)),
            files: RefCell::new(Some(Files { setup, answers })),
            fails: Cell::new(false),
            listeners: RefCell::default(),
        }
    }

    fn get() -> Rc<Self> {
        ASK.with(Rc::clone)
    }

    fn is_demo(&self) -> bool {
        self.files.borrow().is_none()
    }

    fn listen(&self, listener: impl Fn() -> bool + 'static) {
        self.listeners.borrow_mut().push(Rc::new(listener));
    }

    fn changed(&self) {
        let listeners = self.listeners.borrow().clone();
        let gone: Vec<_> = listeners.into_iter().filter(|listener| !listener()).collect();
        let mut listeners = self.listeners.borrow_mut();
        listeners.retain(|one| !gone.iter().any(|other| Rc::ptr_eq(one, other)));
    }

    fn change(&self, change: impl FnOnce(&mut Setup)) -> Result<(), String> {
        let before = self.setup.borrow().clone();
        let mut setup = before.clone();
        change(&mut setup);
        if setup == before {
            return Ok(());
        }
        self.setup.replace(setup.clone());
        let mut result = Ok(());
        if let Some(files) = &*self.files.borrow() {
            if before.on && !setup.on {
                files.answers.forget();
            }
            result = setup.write(&files.setup).map_err(|problem| problem.to_string());
        }
        self.changed();
        result
    }

    /// The server and the model, if all is set up.
    fn ready(&self) -> Option<(Server, String)> {
        let setup = self.setup.borrow();
        let server = Server::parse(&setup.address).ok()?;
        (setup.on && !setup.model.is_empty()).then(|| (server, setup.model.clone()))
    }

    fn private(&self) -> Private {
        // The names of the demo are invented, and those of its user belong in no picture.
        if self.is_demo() { Private::default() } else { Private::read() }
    }

    fn was_told(&self, server: &Server) -> bool {
        server.place == server::Place::Here || self.setup.borrow().told.contains(&server.origin)
    }

    /// Nobody is told that it changed, as that would end the question.
    fn remember_told(&self, server: &Server) {
        let mut setup = self.setup.borrow_mut();
        setup.told.push(server.origin.clone());
        if let Some(files) = &*self.files.borrow() {
            // If that fails, the user is told once more the next time.
            let _ = setup.write(&files.setup);
        }
    }

    /// An answer from before, with its time.
    fn known(&self, server: &Server, model: &str, question: &Question) -> Option<(Answer, i64)> {
        let files = self.files.borrow();
        files.as_ref()?.answers.get(&subject(server, model, question), ui::now())
    }

    async fn client(&self, server: &Server, patience: Duration) -> Result<Client, Problem> {
        let key = keyring::load(&server.origin).await.map_err(|_| Problem::Locked)?;
        Ok(Client::new(server, key, patience))
    }

    async fn ask(
        &self,
        server: &Server,
        model: &str,
        question: &Question,
        line: &Line,
    ) -> Result<Answer, Problem> {
        if self.is_demo() {
            return self.invented(question).await;
        }
        let client = self.client(server, PATIENCE).await?;
        line.0.replace(Some(client.clone()));
        let (wanted, asked) = (model.to_owned(), question.clone());
        let text = gio::spawn_blocking(move || client.ask(&wanted, &asked)).await;
        let text = text.map_err(|_| Problem::Unreadable)??;
        let answer = answer::answer(&text).ok_or(Problem::Unreadable)?;
        // It may have been turned off since.
        if let Some(files) = self.files.borrow().as_ref().filter(|_| self.setup.borrow().on)
            && !question.subject.is_empty()
        {
            // Without a file it is asked again the next time.
            let subject = subject(server, model, question);
            let _ = files.answers.put(&subject, &answer, ui::now());
        }
        Ok(answer)
    }

    async fn models(&self, server: &Server, line: &Line) -> Result<Vec<String>, Problem> {
        if self.is_demo() {
            return Ok(vec!["example-model".into(), "example-model-large".into()]);
        }
        let client = self.client(server, Duration::from_secs(20)).await?;
        line.0.replace(Some(client.clone()));
        let list = gio::spawn_blocking(move || client.models()).await;
        list.map_err(|_| Problem::Unreadable)?
    }

    async fn invented(&self, question: &Question) -> Result<Answer, Problem> {
        glib::timeout_future(Duration::from_millis(1500)).await;
        if self.fails.get() {
            return Err(Problem::NotRunning);
        }
        let data: serde_json::Value = serde_json::from_str(&question.data).unwrap_or_default();
        let name = |key: &str| crate::logic::isolated(data[key].as_str().unwrap_or_default());
        Ok(Answer {
            what: tr!("ask-demo-what", app = name("app"), server = name("server")),
            deny: tr!("ask-demo-deny", app = name("app")),
            assessment: tr!("ask-demo-assessment"),
        })
    }
}

fn subject(server: &Server, model: &str, question: &Question) -> String {
    format!("{} {model} {}", server.address, question.subject)
}

/// The line that says where the question goes.
fn asks(server: &Server) -> String {
    match server.place {
        server::Place::Here => tr!("ask-asks-here"),
        _ => tr!("ask-asks", server = crate::logic::ltr(&server.host)),
    }
}

#[cfg(test)]
mod tests {
    use super::server::tests::{Reply, fake, said};
    use super::*;
    use serde_json::json;
    use std::io::Read;
    use std::sync::mpsc;

    fn ask(name: &str, server: &Server) -> Ask {
        let folder = std::env::temp_dir().join(format!("snitch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let files = Files {
            setup: folder.join("ask.json"),
            answers: Answers { file: folder.join("answers.json") },
        };
        let setup = Setup {
            on: true,
            address: server.address.clone(),
            model: "small".into(),
            told: Vec::new(),
        };
        Ask {
            setup: RefCell::new(setup),
            files: RefCell::new(Some(files)),
            fails: Cell::new(false),
            listeners: RefCell::default(),
        }
    }

    fn clean(ask: &Ask) {
        let files = ask.files.borrow();
        let _ = std::fs::remove_dir_all(files.as_ref().unwrap().setup.parent().unwrap());
    }

    fn question(subject: &str) -> Question {
        Question { subject: subject.into(), ..Question::sample() }
    }

    #[test]
    fn asked_once_and_remembered() {
        let fake = fake(vec![said(&json!(r#"{"what": "A", "deny": "B", "assessment": "C"}"#))]);
        let ask = ask("remembered", &fake.server);
        let (server, model) = ask.ready().unwrap();
        let question = question("one");
        assert_eq!(ask.known(&server, &model, &question), None);
        let answer = glib::MainContext::new().block_on(ask.ask(
            &server,
            &model,
            &question,
            &Line::default(),
        ));
        assert_eq!(answer.unwrap().deny, "B");
        // The key is in the keyring or in memory, and there is none for this one.
        assert!(!fake.asked()[0].contains("authorization"));
        assert_eq!(ask.known(&server, &model, &question).unwrap().0.what, "A");
        assert_eq!(ask.known(&server, "large", &question), None);
        ask.change(|setup| setup.on = false).unwrap();
        assert!(ask.ready().is_none());
        assert_eq!(ask.known(&server, &model, &question), None, "forgotten when turned off");
        clean(&ask);
    }

    #[test]
    fn the_key_of_its_server_only() {
        let (one, other) = (fake(vec![said(&json!("A"))]), fake(vec![said(&json!("A"))]));
        let ask = ask("key", &one.server);
        glib::MainContext::new().block_on(async {
            let key = keyring::Key::new("sk-secret").unwrap();
            assert_eq!(keyring::save(&one.server.origin, key).await, keyring::Kept::Memory);
            for fake in [&one, &other] {
                ask.ask(&fake.server, "small", &question(""), &Line::default()).await.unwrap();
            }
        });
        assert!(one.asked()[0].contains("Bearer sk-secret"));
        assert!(!other.asked()[0].contains("sk-secret"));
        ask.change(|setup| setup.model = "large".into()).unwrap();
        let files = ask.files.borrow();
        let folder = files.as_ref().unwrap().setup.parent().unwrap();
        for file in std::fs::read_dir(folder).unwrap() {
            let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
            assert!(!text.contains("sk-secret"), "{text}");
        }
        clean(&ask);
    }

    /// As when the alert is answered or the user cancels.
    #[test]
    fn nobody_waits_any_more() {
        let (here, arrived) = mpsc::channel();
        let (gone, over) = mpsc::channel();
        let wait: Reply = Box::new(move |stream| {
            here.send(()).unwrap();
            gone.send(stream.read(&mut [0; 1]).unwrap_or(0)).unwrap();
        });
        let fake = fake(vec![wait]);
        let ask = Rc::new(ask("waits", &fake.server));
        let context = glib::MainContext::new();
        let (own, server) = (ask.clone(), fake.server.clone());
        let task = context
            .with_thread_default(|| {
                Running::start(|line| async move {
                    let _ = own.ask(&server, "small", &question(""), &line).await;
                })
            })
            .unwrap();
        while arrived.try_recv().is_err() {
            context.iteration(false);
        }
        drop(task);
        assert_eq!(over.recv_timeout(Duration::from_secs(5)), Ok(0));
    }

    #[test]
    fn told_once_for_each_server() {
        let told = |ask: &Ask, address: &str| ask.was_told(&Server::parse(address).unwrap());
        let server = Server::parse("https://ai.site.com/v1").unwrap();
        let ask = ask("told", &server);
        assert!(told(&ask, "http://localhost:1/v1"));
        assert!(!told(&ask, "http://192.168.1.5/v1") && !ask.was_told(&server));
        ask.remember_told(&server);
        assert!(ask.was_told(&server) && !told(&ask, "https://other.site.com/v1"));
        let files = ask.files.borrow();
        assert_eq!(Setup::read(&files.as_ref().unwrap().setup).told, [server.origin]);
        clean(&ask);
    }
}
