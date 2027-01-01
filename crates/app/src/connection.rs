//! Talks to the service. Other threads wait for it, so the window never does.

use gtk::glib;
use snitch_core::client::{Client, socket};
use snitch_core::dns::DnsRequest;
use snitch_core::protocol::{Event, Reply, Request};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Why there is no connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    Missing,
    Forbidden,
    /// It answers, but not in our language.
    Version,
}

pub enum Message {
    Offline(Trouble),
    Event(Event),
}

pub type Callback = Box<dyn FnOnce(Result<Reply, String>)>;

#[derive(Default)]
struct Main {
    receive: Option<Rc<dyn Fn(Message)>>,
    waiting: HashMap<u64, Callback>,
    next: u64,
}

thread_local! {
    static MAIN: RefCell<Main> = RefCell::default();
}

#[derive(Clone)]
pub struct Connection {
    looks: Queue,
    answers: Queue,
    /// These may wait for a password.
    changes: Queue,
    /// These wait for servers that may not answer.
    tests: Queue,
}

type Queue = mpsc::Sender<(u64, Request)>;

fn asker() -> Queue {
    let (requests, queue) = mpsc::channel();
    thread::spawn(move || ask(&queue));
    requests
}

impl Connection {
    /// `receive` is called in this thread, from its main loop.
    pub fn open(receive: impl Fn(Message) + 'static) -> Self {
        MAIN.with_borrow_mut(|main| main.receive = Some(Rc::new(receive)));
        thread::spawn(watch);
        Self { looks: asker(), answers: asker(), changes: asker(), tests: asker() }
    }

    pub fn send(&self, request: Request, callback: Callback) {
        let id = MAIN.with_borrow_mut(|main| {
            main.next += 1;
            main.waiting.insert(main.next, callback);
            main.next
        });
        let queue = match request {
            Request::State
            | Request::Entries
            | Request::Traffic(_)
            | Request::Log
            | Request::Dns(DnsRequest::Status | DnsRequest::Log { .. }) => &self.looks,
            Request::Dns(DnsRequest::Test(_)) => &self.tests,
            Request::Answer(_) => &self.answers,
            _ => &self.changes,
        };
        // The other thread ends only with the program.
        let _ = queue.send((id, request));
    }
}

fn deliver(message: Message) {
    glib::MainContext::default().invoke(move || {
        let receive = MAIN.with_borrow(|main| main.receive.clone());
        if let Some(receive) = receive {
            receive(message);
        }
    });
}

fn watch() {
    loop {
        let result = Client::connect().and_then(|client| {
            client.watch_as(&Request::Watch { alerts: true, notices: true, log: true }, |event| {
                deliver(Message::Event(event));
                true
            })
        });
        let trouble = match result {
            Ok(()) => Trouble::Missing,
            Err(problem) => trouble(&problem),
        };
        deliver(Message::Offline(trouble));
        thread::sleep(Duration::from_secs(2));
    }
}

fn trouble(
    problem: &impl std::ops::Deref<Target = dyn std::error::Error + Send + Sync>,
) -> Trouble {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&**problem);
    while let Some(error) = cause {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            return match io.kind() {
                std::io::ErrorKind::PermissionDenied => Trouble::Forbidden,
                _ => Trouble::Missing,
            };
        }
        cause = error.source();
    }
    if socket().exists() { Trouble::Version } else { Trouble::Missing }
}

fn ask(queue: &mpsc::Receiver<(u64, Request)>) {
    let mut client: Option<Client> = None;
    for (id, request) in queue {
        let was_open = client.is_some();
        let mut result = request_with(&mut client, &request);
        // The service was restarted since the last question.
        if client.is_none() && was_open && result.is_err() {
            result = request_with(&mut client, &request);
        }
        glib::MainContext::default().invoke(move || {
            let callback = MAIN.with_borrow_mut(|main| main.waiting.remove(&id));
            if let Some(callback) = callback {
                callback(result);
            }
        });
    }
}

fn request_with(client: &mut Option<Client>, request: &Request) -> Result<Reply, String> {
    let connected = match client {
        Some(client) => client,
        None => client.insert(Client::connect().map_err(|problem| problem.to_string())?),
    };
    connected.request(request).map_err(|problem| {
        // An answer that says no leaves the connection as it is, but it costs nothing to
        // open another, and after anything else there has to be one.
        *client = None;
        problem.to_string()
    })
}
