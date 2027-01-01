//! Talks to the service, which decides who may change what. Nobody else gets in.

use crate::resolver::Resolver;
use anyhow::{Context, Result};
use snitch_core::dns::{DnsReply, DnsRequest, NAMES};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast::error::RecvError;

const LONGEST: u64 = 64 * 1024;

/// When somebody asked something last, in milliseconds.
#[derive(Clone, Default)]
pub struct Asked(Arc<AtomicI64>);

impl Asked {
    fn now(&self) {
        self.0.store(crate::log::milliseconds(), Ordering::Relaxed);
    }
    pub fn seconds_ago(&self) -> i64 {
        (crate::log::milliseconds() - self.0.load(Ordering::Relaxed)) / 1000
    }
}

pub fn open(path: &Path) -> Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).with_context(|| path.display().to_string())?;
    // Who it is decides, as the service may not change the owner.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

pub async fn serve(listener: UnixListener, resolver: Arc<Resolver>, asked: Asked) {
    asked.now();
    // SAFETY: always succeeds.
    let own = unsafe { libc::geteuid() };
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        if !stream.peer_cred().is_ok_and(|peer| peer.uid() == 0 || peer.uid() == own) {
            continue;
        }
        let (resolver, asked) = (resolver.clone(), asked.clone());
        tokio::spawn(async move { drop(talk(stream, &resolver, &asked).await) });
    }
}

async fn send(stream: &mut (impl AsyncWriteExt + Unpin), reply: &DnsReply) -> Result<()> {
    let mut line = serde_json::to_vec(reply)?;
    line.push(b'\n');
    Ok(stream.write_all(&line).await?)
}

async fn talk(mut stream: UnixStream, resolver: &Arc<Resolver>, asked: &Asked) -> Result<()> {
    let (read, mut write) = stream.split();
    let mut read = BufReader::new(read);
    loop {
        let mut line = String::new();
        if (&mut read).take(LONGEST).read_line(&mut line).await? == 0 {
            return Ok(());
        }
        if line.trim_end() == NAMES {
            let mut names = resolver.names.subscribe();
            loop {
                match names.recv().await {
                    Ok((name, addresses)) => {
                        send(&mut write, &DnsReply::Names(name, addresses)).await?;
                    }
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return Ok(()),
                }
            }
        }
        asked.now();
        let reply = match serde_json::from_str(&line) {
            Ok(request) => answer(request, resolver).await,
            Err(problem) => DnsReply::Error(format!("not a request: {problem}")),
        };
        send(&mut write, &reply).await?;
    }
}

async fn answer(request: DnsRequest, resolver: &Arc<Resolver>) -> DnsReply {
    match request {
        DnsRequest::Status => DnsReply::Status(Box::new(resolver.status())),
        DnsRequest::Set(settings) => match resolver.set(settings) {
            Ok(()) => DnsReply::Done,
            Err(problem) => DnsReply::Error(format!("{problem:#}")),
        },
        DnsRequest::Test(choice) => DnsReply::Test(resolver.test(&choice).await),
        DnsRequest::Log { after } => DnsReply::Log(resolver.log.after(after)),
        DnsRequest::SetLog(on) => {
            resolver.log.set(on);
            DnsReply::Done
        }
        DnsRequest::Flush => {
            resolver.flush();
            DnsReply::Done
        }
        DnsRequest::Pause(minutes) => {
            resolver.pause(minutes.min(snitch_core::dns::MOST_PAUSE_MINUTES));
            DnsReply::Done
        }
    }
}
