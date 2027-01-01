//! Takes the questions of programs, over UDP and TCP.

use crate::link::{framed, read_framed};
use crate::resolver::Resolver;
use crate::wire::Query;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Questions at the same time. More come only from a program that went mad.
const MOST_QUESTIONS: usize = 2000;
const MOST_CONNECTIONS: usize = 200;
const IDLE: Duration = Duration::from_secs(15);
const LARGEST: usize = 65_535;

pub struct Sockets(Arc<UdpSocket>, TcpListener);

impl Sockets {
    pub async fn open(address: SocketAddr) -> Result<Self> {
        let why = || format!("cannot listen on {address}");
        let datagrams = UdpSocket::bind(address).await.with_context(why)?;
        Ok(Self(Arc::new(datagrams), TcpListener::bind(address).await.with_context(why)?))
    }

    pub async fn serve(self, resolver: Arc<Resolver>) {
        tokio::join!(datagrams(self.0, resolver.clone()), connections(self.1, resolver));
    }
}

async fn datagrams(socket: Arc<UdpSocket>, resolver: Arc<Resolver>) {
    let places = Arc::new(Semaphore::new(MOST_QUESTIONS));
    let mut buffer = vec![0; LARGEST];
    loop {
        // Errors are about one that was sent before, to a program that has ended.
        let Ok((length, sender)) = socket.recv_from(&mut buffer).await else { continue };
        let query = match Query::read(&buffer[..length]) {
            Ok(query) => query,
            Err(reply) => {
                if let Some(reply) = reply {
                    let _ = socket.send_to(&reply, sender).await;
                }
                continue;
            }
        };
        if let Some(reply) = resolver.quick(&query, query.room()) {
            let _ = socket.send_to(&reply, sender).await;
            continue;
        }
        // It asks again if nothing comes.
        let Ok(place) = places.clone().try_acquire_owned() else { continue };
        let (socket, resolver) = (socket.clone(), resolver.clone());
        tokio::spawn(async move {
            let reply = resolver.answer(&query, query.room()).await;
            let _ = socket.send_to(&reply, sender).await;
            drop(place);
        });
    }
}

async fn connections(listener: TcpListener, resolver: Arc<Resolver>) {
    let places = Arc::new(Semaphore::new(MOST_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // Too many files are open. It does not help to try at once.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(place) = places.clone().try_acquire_owned() else { continue };
        let resolver = resolver.clone();
        tokio::spawn(async move {
            let _ = connection(stream, &resolver).await;
            drop(place);
        });
    }
}

async fn connection(mut stream: TcpStream, resolver: &Arc<Resolver>) -> Result<()> {
    loop {
        let message = timeout(IDLE, read_framed(&mut stream)).await??;
        let reply = match Query::read(&message) {
            Ok(query) => resolver.answer(&query, LARGEST).await,
            Err(Some(reply)) => reply,
            Err(None) => return Ok(()),
        };
        timeout(IDLE, stream.write_all(&framed(&reply))).await??;
    }
}
