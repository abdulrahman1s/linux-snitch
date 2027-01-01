//! The side of the protocol that asks.

use crate::protocol::{Event, Reply, Request, SOCKET, State};
use anyhow::{Context, Result, bail};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

pub struct Client {
    stream: BufReader<UnixStream>,
}

/// Another one than usual is for tests and the demo.
pub fn socket() -> PathBuf {
    std::env::var_os("LINUX_SNITCH_SOCKET").map_or_else(|| SOCKET.into(), Into::into)
}

impl Client {
    pub fn connect() -> Result<Self> {
        let path = socket();
        let stream = UnixStream::connect(&path).with_context(|| match path.try_exists() {
            Ok(true) => "the service does not let this user in. Add it to the group linux-snitch, then restart the computer".to_owned(),
            _ => format!("the service is not running ({} is missing)", path.display()),
        })?;
        Ok(Self { stream: BufReader::new(stream) })
    }

    fn send(&mut self, request: &Request) -> Result<()> {
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        Ok(self.stream.get_mut().write_all(&line)?)
    }

    fn line<T: serde::de::DeserializeOwned>(&mut self) -> Result<Option<T>> {
        let mut line = String::new();
        if self.stream.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&line).context("the service has another version")?))
    }

    pub fn request(&mut self, request: &Request) -> Result<Reply> {
        self.send(request)?;
        match self.line()?.context("the service stopped")? {
            // Some are keys of texts.
            Reply::Error(problem) if problem.starts_with("problem-") => {
                bail!(crate::i18n::text(&problem))
            }
            Reply::Error(problem) => bail!(problem),
            reply => Ok(reply),
        }
    }

    pub fn state(&mut self) -> Result<State> {
        match self.request(&Request::State)? {
            Reply::State(state) => Ok(*state),
            _ => bail!("the service has another version"),
        }
    }

    /// Calls it with each event, until it returns `false` or the service stops.
    pub fn watch(self, alerts: bool, each: impl FnMut(Event) -> bool) -> Result<()> {
        self.watch_as(&Request::Watch { alerts, notices: false, log: false }, each)
    }

    /// For one that shows more than alerts.
    pub fn watch_as(
        mut self,
        request: &Request,
        mut each: impl FnMut(Event) -> bool,
    ) -> Result<()> {
        self.send(request)?;
        while let Some(event) = self.line()? {
            if !each(event) {
                break;
            }
        }
        Ok(())
    }
}
