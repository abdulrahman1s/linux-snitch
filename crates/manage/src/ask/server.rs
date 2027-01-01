//! A server that speaks the API of OpenAI, as most do: on this computer, in the local network
//! or on the internet.

use super::keyring::Key;
use super::question::Question;
use serde_json::{Value, json};
use snitch_core::net::{Zone, public_name, zone};
use snitch_core::tr;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use ureq::http::{HeaderValue, Uri};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

/// As in the documentation of each, January 2027. `true`: it runs on this computer.
pub const KNOWN: [(&str, &str, bool); 9] = [
    ("Ollama", "http://localhost:11434/v1", true),
    ("LM Studio", "http://localhost:1234/v1", true),
    // Older ones listen on 8080.
    ("llama.cpp", "http://localhost:9931/v1", true),
    ("vLLM", "http://localhost:8000/v1", true),
    ("OpenAI", "https://api.openai.com/v1", false),
    ("OpenRouter", "https://openrouter.ai/api/v1", false),
    ("Groq", "https://api.groq.com/openai/v1", false),
    ("Mistral", "https://api.mistral.ai/v1", false),
    ("Google Gemini", "https://generativelanguage.googleapis.com/v1beta/openai", false),
];

/// Models on slow computers need long, and those that think first.
pub const PATIENCE: Duration = Duration::from_secs(120);
const CONNECT: Duration = Duration::from_secs(10);
const LARGEST: u64 = 1024 * 1024;
const MODELS: usize = 2000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Here,
    LocalNetwork,
    Internet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    /// Without a slash at the end.
    pub address: String,
    pub host: String,
    pub place: Place,
    /// Whose the key is: scheme, host and port.
    pub origin: String,
    https: bool,
}

impl Server {
    pub fn parse(text: &str) -> Result<Self, String> {
        let wrong = || tr!("ask-error-address");
        let text = text.trim().trim_end_matches('/');
        // What some documentations tell to ask.
        let text = text.strip_suffix("/chat/completions").unwrap_or(text);
        if text.contains(['?', '#', '@', '\\']) || text.contains(char::is_whitespace) {
            return Err(wrong());
        }
        let uri: Uri = text.parse().map_err(|_| wrong())?;
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(wrong()),
        };
        let host = uri.host().unwrap_or_default().trim_matches(['[', ']']).to_ascii_lowercase();
        let host = host.trim_end_matches('.').to_owned();
        let place = match host.parse::<IpAddr>() {
            Ok(address) => match zone(address) {
                Zone::Loopback => Place::Here,
                Zone::Local => Place::LocalNetwork,
                Zone::Internet => Place::Internet,
                Zone::Broadcast | Zone::Multicast => return Err(wrong()),
            },
            Err(_) if host == "localhost" || host.ends_with(".localhost") => Place::Here,
            Err(_) if snitch_core::net::host_name(&host).is_none() => return Err(wrong()),
            Err(_) if public_name(&host) => Place::Internet,
            Err(_) => Place::LocalNetwork,
        };
        if !https && place == Place::Internet {
            return Err(tr!("ask-error-http"));
        }
        let scheme = if https { "https" } else { "http" };
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let origin = format!("{scheme}://{host}:{port}");
        Ok(Self { address: text.to_owned(), host, place, origin, https })
    }
}

/// Why there is no answer. Never with words of the server, as these can contain the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Nothing answers, and it should be on this computer.
    NotRunning,
    Unreachable,
    Certificate,
    TooSlow,
    Key,
    Model,
    Credit,
    /// It sends us to another address.
    Elsewhere,
    /// There is no such page.
    Page,
    Refused(u16),
    Broken(u16),
    TooLarge,
    Unreadable,
    Locked,
}

impl Problem {
    pub fn text(self, server: &Server) -> String {
        let host = crate::logic::ltr(&server.host);
        match self {
            Self::NotRunning => tr!("ask-error-not-running"),
            Self::Unreachable => tr!("ask-error-unreachable", server = host),
            Self::Certificate => tr!("ask-error-certificate", server = host),
            Self::TooSlow => tr!("ask-error-slow"),
            Self::Key => tr!("ask-error-key"),
            Self::Model => tr!("ask-error-model"),
            Self::Credit => tr!("ask-error-credit"),
            Self::Elsewhere => tr!("ask-error-elsewhere"),
            Self::Page => tr!("ask-error-page"),
            Self::Refused(code) => tr!("ask-error-refused", code = code.to_string()),
            Self::Broken(code) => tr!("ask-error-broken", code = code.to_string()),
            Self::TooLarge => tr!("ask-error-large"),
            Self::Unreadable => tr!("ask-error-unreadable"),
            Self::Locked => tr!("ask-error-locked"),
        }
    }
}

/// A name can lead anywhere. Without encryption only to this network, and what is called
/// this computer is this computer.
#[derive(Debug)]
struct Near {
    here: bool,
    https: bool,
    usual: DefaultResolver,
}

impl Resolver for Near {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = self.usual.resolve(uri, config, timeout)?;
        let fits = |address: IpAddr| match zone(address) {
            Zone::Loopback => true,
            Zone::Local => !self.here,
            _ => !self.here && self.https,
        };
        if found.iter().all(|address| fits(address.ip())) {
            Ok(found)
        } else {
            Err(ureq::Error::HostNotFound)
        }
    }
}

#[derive(Clone)]
pub struct Client {
    server: Server,
    key: Option<Key>,
    agent: ureq::Agent,
    stopped: Arc<AtomicBool>,
}

impl Client {
    pub fn new(server: &Server, key: Option<Key>, patience: Duration) -> Self {
        let near = Near {
            here: server.place == Place::Here,
            https: server.https,
            usual: DefaultResolver::default(),
        };
        // Others must not get what is meant for this network, or read what is not encrypted.
        let proxy = (server.place == Place::Internet).then(ureq::Proxy::try_from_env).flatten();
        let config = ureq::Agent::config_builder()
            .https_only(server.https)
            .http_status_as_error(false)
            // None at all, as the key and the question are for this server only.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(proxy)
            .user_agent("linux-snitch")
            .timeout_resolve(Some(CONNECT.min(patience)))
            .timeout_connect(Some(CONNECT.min(patience)))
            .timeout_global(Some(patience))
            .build();
        let agent = ureq::Agent::with_parts(config, DefaultConnector::default(), near);
        Self { server: server.clone(), key, agent, stopped: Arc::default() }
    }

    /// Ends what another thread waits for, so that a model on this computer stops working.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.agent.clone().shutdown();
    }

    pub fn models(&self) -> Result<Vec<String>, Problem> {
        let text = self.send("models", None).map_err(|refusal| refusal.problem(false))?;
        let value: Value = serde_json::from_slice(&text).map_err(|_| Problem::Unreadable)?;
        let list = value["data"].as_array().ok_or(Problem::Unreadable)?;
        let names = list.iter().filter_map(|model| model["id"].as_str());
        let fits = |name: &&str| {
            !name.is_empty() && name.len() <= 200 && !name.contains(|c: char| c.is_control())
        };
        let mut names: Vec<String> = names.filter(fits).map(str::to_owned).collect();
        names.sort_by_key(|name| name.to_lowercase());
        names.dedup();
        names.truncate(MODELS);
        Ok(names)
    }

    /// What the model says, as it is.
    pub fn ask(&self, model: &str, question: &Question) -> Result<String, Problem> {
        let mut body = json!({
            "model": model,
            "messages": [
                { "role": "system", "content": question.rules },
                { "role": "user", "content": question.data },
            ],
            "response_format": { "type": "json_object" },
            "stream": false,
        });
        let mut result = self.send("chat/completions", Some(&body));
        // Not every server knows how to keep a model to JSON.
        if let Err(Refusal::Status(400 | 422, _)) = &result
            && let Some(body) = body.as_object_mut()
        {
            body.remove("response_format");
            result = self.send("chat/completions", Some(&json!(body)));
        }
        let text = result.map_err(|refusal| refusal.problem(true))?;
        let value: Value = serde_json::from_slice(&text).map_err(|_| Problem::Unreadable)?;
        match &value["choices"][0]["message"]["content"] {
            Value::String(text) => Ok(text.clone()),
            // Mistral puts the thoughts of a model into a part of their own.
            Value::Array(parts) => {
                let texts = parts.iter().filter(|part| part["type"] == "text");
                Ok(texts.filter_map(|part| part["text"].as_str()).collect())
            }
            _ => Err(Problem::Unreadable),
        }
    }

    fn send(&self, page: &str, body: Option<&Value>) -> Result<Vec<u8>, Refusal> {
        let address = format!("{}/{page}", self.server.address);
        let key = self.key.as_ref().map(|key| {
            let value = HeaderValue::try_from(format!("Bearer {}", key.reveal()));
            value.map(|mut value| {
                // Libraries then leave it out of what they log.
                value.set_sensitive(true);
                value
            })
        });
        let key = key.transpose().map_err(|_| Refusal::Problem(Problem::Key))?;
        let failed = |problem| Refusal::Problem(self.failure(&problem));
        let mut response = match body {
            None => {
                let mut request = self.agent.get(&address);
                if let Some(key) = key {
                    request = request.header("authorization", key);
                }
                request.call()
            }
            Some(body) => {
                let mut request = self.agent.post(&address).content_type("application/json");
                if let Some(key) = key {
                    request = request.header("authorization", key);
                }
                request.send(body.to_string())
            }
        }
        .map_err(failed)?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Err(Refusal::Problem(Problem::Elsewhere));
        }
        let mut text = Vec::new();
        let read = response.body_mut().as_reader().take(LARGEST + 1).read_to_end(&mut text);
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&text[..text.len().min(10_000)]).to_lowercase();
            return Err(Refusal::Status(status, text));
        }
        read.map_err(|problem| failed(ureq::Error::from(problem)))?;
        if text.len() as u64 > LARGEST {
            return Err(Refusal::Problem(Problem::TooLarge));
        }
        Ok(text)
    }

    fn failure(&self, problem: &ureq::Error) -> Problem {
        match problem {
            ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => self.silent(),
            ureq::Error::Timeout(_) => Problem::TooSlow,
            ureq::Error::Tls(_) | ureq::Error::Rustls(_) => Problem::Certificate,
            // That is how errors of the encryption arrive while connecting.
            ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidData => {
                Problem::Certificate
            }
            _ => self.silent(),
        }
    }

    fn silent(&self) -> Problem {
        if self.server.place == Place::Here { Problem::NotRunning } else { Problem::Unreachable }
    }
}

enum Refusal {
    Problem(Problem),
    /// With what it said, to find out what it means. Not for people.
    Status(u16, String),
}

impl Refusal {
    fn problem(self, with_model: bool) -> Problem {
        let (code, text) = match self {
            Self::Problem(problem) => return problem,
            Self::Status(code, text) => (code, text),
        };
        let about_model = with_model
            && text.contains("model")
            && [
                "not found",
                "not exist",
                "not_found",
                "invalid model",
                "invalid_model",
                "not a valid",
            ]
            .iter()
            .any(|words| text.contains(words));
        match code {
            401 | 403 => Problem::Key,
            402 | 429 => Problem::Credit,
            400 | 404 | 422 if about_model => Problem::Model,
            404 | 405 => Problem::Page,
            500.. => Problem::Broken(code),
            _ => Problem::Refused(code),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Mutex, mpsc};
    use std::time::Instant;

    const SECRET: &str = "sk-very-secret";

    /// Each connection gets the next of these, and what was asked is kept.
    pub struct Fake {
        pub server: Server,
        asked: Arc<Mutex<Vec<String>>>,
    }

    pub type Reply = Box<dyn Fn(&mut TcpStream) + Send>;

    pub fn fake(replies: Vec<Reply>) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/v1", listener.local_addr().unwrap());
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let list = asked.clone();
        std::thread::spawn(move || {
            for reply in replies {
                let (mut stream, _) = listener.accept().unwrap();
                list.lock().unwrap().push(request(&stream));
                reply(&mut stream);
            }
        });
        Fake { server: Server::parse(&address).unwrap(), asked }
    }

    fn request(stream: &TcpStream) -> String {
        let mut reader = BufReader::new(stream);
        let mut text = String::new();
        while !text.ends_with("\r\n\r\n") {
            assert!(reader.read_line(&mut text).unwrap() > 0, "{text}");
        }
        let length = text.lines().find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("content-length").then(|| value.parse::<usize>().unwrap())
        });
        let mut body = vec![0; length.unwrap_or(0)];
        reader.read_exact(&mut body).unwrap();
        text + &String::from_utf8(body).unwrap()
    }

    fn say(status: &str, body: &str) -> Reply {
        let text = format!(
            "HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        Box::new(move |stream| drop(stream.write_all(text.as_bytes())))
    }

    pub fn said(content: &Value) -> Reply {
        let message = json!({ "choices": [{ "message": { "content": content } }] });
        say("200 OK", &message.to_string())
    }

    impl Fake {
        fn client(&self, patience: Duration) -> Client {
            Client::new(&self.server, Some(Key::new(SECRET).unwrap()), patience)
        }
        fn ask(&self) -> Result<String, Problem> {
            self.client(Duration::from_secs(10)).ask("small", &Question::sample())
        }
        pub fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[test]
    fn addresses() {
        for (text, address, place) in [
            ("http://localhost:11434/v1/", "http://localhost:11434/v1", Place::Here),
            ("http://127.0.0.1:1/v1", "http://127.0.0.1:1/v1", Place::Here),
            ("http://[::1]:8000", "http://[::1]:8000", Place::Here),
            ("http://192.168.1.5/v1", "http://192.168.1.5/v1", Place::LocalNetwork),
            ("http://nas.lan:8000/v1", "http://nas.lan:8000/v1", Place::LocalNetwork),
            (" https://ai.site.com/v1 ", "https://ai.site.com/v1", Place::Internet),
            ("https://ai.site.com/v1/chat/completions", "https://ai.site.com/v1", Place::Internet),
            ("https://1.1.1.1/v1", "https://1.1.1.1/v1", Place::Internet),
        ] {
            let server = Server::parse(text).expect(text);
            assert_eq!((server.address.as_str(), server.place), (address, place));
        }
        for wrong in [
            "",
            "localhost:11434",
            "http://ai.site.com/v1",
            "http://1.1.1.1/v1",
            "ftp://localhost",
            "https://user:word@ai.site.com/v1",
            "https://ai.site.com/v1?key=a",
            "https://ai.site.com/#a",
            "http://localhost@site.com/v1",
            "http://localhost\\.site.com",
            "http://255.255.255.255/v1",
            "https://",
            "https://a b",
        ] {
            assert!(Server::parse(wrong).is_err(), "{wrong}");
        }
        for (name, address, here) in KNOWN {
            let server = Server::parse(address).expect(name);
            assert_eq!((server.address.as_str(), server.place == Place::Here), (address, here));
        }
    }

    #[test]
    fn a_key_is_for_one_server() {
        let origin = |text: &str| Server::parse(text).unwrap().origin;
        assert_eq!(origin("https://a.site.com/v1"), origin("https://A.site.com:443/other"));
        for other in ["https://b.site.com/v1", "https://a.site.com:8443/v1", "https://site.com"] {
            assert_ne!(origin("https://a.site.com/v1"), origin(other));
        }
        assert_ne!(origin("http://localhost:1/v1"), origin("http://localhost:2/v1"));
        assert_ne!(origin("http://nas.lan:443"), origin("https://nas.lan:443"));
    }

    #[test]
    fn names_lead_only_where_they_may() {
        let resolve = |here, https, address: &str| {
            let near = Near { here, https, usual: DefaultResolver::default() };
            let config = ureq::Agent::config_builder().build();
            let after = ureq::unversioned::transport::time::Duration::from_secs(5);
            let timeout = NextTimeout { after, ..NextTimeout::default() };
            near.resolve(&address.parse().unwrap(), &config, timeout).is_ok()
        };
        assert!(resolve(true, false, "http://127.0.0.1/"));
        assert!(!resolve(true, false, "http://192.168.1.5/"));
        assert!(!resolve(true, true, "https://1.1.1.1/"));
        assert!(resolve(false, false, "http://192.168.1.5/"));
        assert!(!resolve(false, false, "http://1.1.1.1/"));
        assert!(resolve(false, true, "https://1.1.1.1/"));
    }

    #[test]
    fn a_list_of_models() {
        let list = r#"{"data": [{"id": "b"}, {"id": "A"}, {"id": "b"}, {"id": ""}, {"x": 1}]}"#;
        let fake = fake(vec![say("200 OK", list), say("200 OK", "<html>"), say("200 OK", "{}")]);
        let client = fake.client(Duration::from_secs(10));
        assert_eq!(client.models(), Ok(vec!["A".to_owned(), "b".to_owned()]));
        assert_eq!(client.models(), Err(Problem::Unreadable));
        assert_eq!(client.models(), Err(Problem::Unreadable));
        let asked = fake.asked();
        assert!(asked[0].starts_with("GET /v1/models HTTP/1.1\r\n"), "{}", asked[0]);
        assert!(asked[0].contains(&format!("authorization: Bearer {SECRET}\r\n")));
    }

    #[test]
    fn a_question() {
        let thinking = json!([
            { "type": "thinking", "thinking": [{ "type": "text", "text": "hm" }] },
            { "type": "text", "text": "Fine" },
        ]);
        let fake = fake(vec![said(&json!("Hello")), said(&thinking), said(&Value::Null)]);
        assert_eq!(fake.ask(), Ok("Hello".into()));
        assert_eq!(fake.ask(), Ok("Fine".into()));
        assert_eq!(fake.ask(), Err(Problem::Unreadable));
        let asked = &fake.asked()[0];
        assert!(asked.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"), "{asked}");
        let body: Value = serde_json::from_str(asked.split_once("\r\n\r\n").unwrap().1).unwrap();
        let question = Question::sample();
        assert_eq!(body["messages"][0]["content"], question.rules);
        assert_eq!(body["messages"][1]["content"], question.data);
        // Nothing but what "What is sent" shows, and how to answer.
        let keys: Vec<&String> = body.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["messages", "model", "response_format", "stream"]);
    }

    #[test]
    fn servers_that_do_not_know_the_form() {
        let fake = fake(vec![
            say("400 Bad Request", r#"{"error": "response_format.type must be text"}"#),
            said(&json!("Hello")),
        ]);
        assert_eq!(fake.ask(), Ok("Hello".into()));
        let asked = fake.asked();
        assert!(asked[0].contains("response_format") && !asked[1].contains("response_format"));
    }

    #[test]
    fn errors() {
        let echo = format!("wrong key {SECRET}");
        for (status, body, problem) in [
            ("401 Unauthorized", echo.as_str(), Problem::Key),
            ("402 Payment Required", "", Problem::Credit),
            ("429 Too Many Requests", "", Problem::Credit),
            ("404 Not Found", r#"{"error": "model 'small' not found"}"#, Problem::Model),
            ("404 Not Found", "404 page not found", Problem::Page),
            ("500 Internal Server Error", "", Problem::Broken(500)),
            ("418 No", &echo, Problem::Refused(418)),
        ] {
            let fake = fake(vec![say(status, body)]);
            assert_eq!(fake.ask(), Err(problem), "{status}");
            assert!(!problem.text(&fake.server).contains(SECRET));
        }
        let invalid = r#"{"message": "Invalid model: small"}"#;
        let fake = fake(vec![say("400 Bad Request", invalid), say("400 Bad Request", invalid)]);
        assert_eq!(fake.ask(), Err(Problem::Model));
    }

    #[test]
    fn nobody_there() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let client = |server: &Server| Client::new(server, None, Duration::from_secs(5));
        let here = Server::parse(&address).unwrap();
        assert_eq!(client(&here).models(), Err(Problem::NotRunning));
        let server = Server { place: Place::LocalNetwork, ..here };
        assert_eq!(client(&server).models(), Err(Problem::Unreachable));
    }

    #[test]
    fn the_key_goes_nowhere_else() {
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        other.set_nonblocking(true).unwrap();
        for status in ["301 Moved Permanently", "302 Found", "307 Temporary Redirect"] {
            let to = other.local_addr().unwrap();
            let text = format!("{status}\r\nlocation: http://{to}/v1/chat/completions");
            let fake = fake(vec![say(&text, ""), say(&text, "")]);
            assert_eq!(fake.ask(), Err(Problem::Elsewhere));
            let client = fake.client(Duration::from_secs(5));
            assert_eq!(client.models(), Err(Problem::Elsewhere));
        }
        assert!(other.accept().is_err(), "nobody came");
    }

    #[test]
    fn huge_and_endless() {
        let forever = |pause: u64, piece: usize| -> Reply {
            Box::new(move |stream| {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n");
                while stream.write_all(&vec![b' '; piece]).is_ok() {
                    std::thread::sleep(Duration::from_millis(pause));
                }
            })
        };
        let fake = fake(vec![forever(0, 64 * 1024), forever(50, 1)]);
        assert_eq!(fake.ask(), Err(Problem::TooLarge));
        let start = Instant::now();
        let client = fake.client(Duration::from_secs(1));
        assert_eq!(client.ask("small", &Question::sample()), Err(Problem::TooSlow));
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn stopping_hangs_up() {
        let (here, arrived) = mpsc::channel();
        let (gone, over) = mpsc::channel();
        let fake = fake(vec![Box::new(move |stream| {
            here.send(()).unwrap();
            // Nothing comes, until the other side closes it.
            gone.send(stream.read(&mut [0; 1]).unwrap_or(0)).unwrap();
        })]);
        let client = fake.client(Duration::from_secs(60));
        let asking = client.clone();
        let asked = std::thread::spawn(move || asking.ask("small", &Question::sample()));
        arrived.recv_timeout(Duration::from_secs(5)).unwrap();
        client.stop();
        assert_eq!(over.recv_timeout(Duration::from_secs(5)), Ok(0));
        assert!(asked.join().unwrap().is_err());
        assert!(client.models().is_err(), "it does not start again");
    }

    #[test]
    fn a_key_is_not_shown() {
        let fake = fake(vec![]);
        let key = Key::new(SECRET).unwrap();
        assert!(!format!("{key:?} {:?}", fake.server).contains(SECRET));
    }
}
