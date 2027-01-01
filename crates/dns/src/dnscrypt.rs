//! DNSCrypt, version 2: <https://dnscrypt.info/protocol>.

use crate::link::{datagram, framed, random, read_framed};
use crate::wire::{self, Question, TXT};
use anyhow::{Context, Result, ensure};
use crypto_box::aead::{Aead, generic_array::GenericArray};
use crypto_box::{ChaChaBox, PublicKey, SalsaBox, SecretKey};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::alg_id;
use snitch_core::dns::Server;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const CERTIFICATE: usize = 124;
const ANSWER: &[u8] = b"r6fnvWj8";
/// What the cipher adds.
const TAG: usize = 16;
/// An answer over UDP is never longer than the question, or this could be used to flood others.
const LEAST: usize = 256;
/// Certificates change each day, and our own key with them.
const LASTS: Duration = Duration::from_secs(3600);

enum Cipher {
    Salsa(SalsaBox),
    ChaCha(ChaChaBox),
}

/// What is agreed with a server for an hour.
pub struct Dnscrypt {
    address: SocketAddr,
    /// By which the server finds its key.
    magic: [u8; 8],
    own: [u8; 32],
    cipher: Cipher,
    since: Instant,
}

#[derive(Debug, PartialEq)]
struct Certificate {
    key: [u8; 32],
    magic: [u8; 8],
    serial: u32,
    chacha: bool,
}

impl Certificate {
    /// `None` if it is not from this provider, or not for now.
    fn read(bytes: &[u8], provider: &[u8; 32], now: u64) -> Option<Self> {
        let bytes: &[u8] = bytes.get(..).filter(|all| all.len() >= CERTIFICATE)?;
        let chacha = match (&bytes[..4], wire::word(bytes, 4)?) {
            (b"DNSC", 1) => false,
            (b"DNSC", 2) => true,
            _ => return None,
        };
        let (signature, signed) = bytes[8..].split_at(64);
        // That of rustls, as no other library here does it.
        let algorithms = default_provider().signature_verification_algorithms.all;
        let algorithm = algorithms.iter().find(|one| {
            one.signature_alg_id() == alg_id::ED25519 && one.public_key_alg_id() == alg_id::ED25519
        })?;
        algorithm.verify_signature(provider, signed, signature).ok()?;
        let number = |at: usize| Some(u32::from_be_bytes(signed.get(at..at + 4)?.try_into().ok()?));
        let (start, end) = (number(44)?, number(48)?);
        (u64::from(start) <= now && now <= u64::from(end)).then_some(Self {
            key: signed[..32].try_into().ok()?,
            magic: signed[32..40].try_into().ok()?,
            serial: number(40)?,
            chacha,
        })
    }
}

fn pad(query: &[u8]) -> Vec<u8> {
    let mut bytes = query.to_vec();
    bytes.push(0x80);
    bytes.resize(bytes.len().max(LEAST).next_multiple_of(64), 0);
    bytes
}

fn unpad(mut bytes: Vec<u8>) -> Option<Vec<u8>> {
    let end = bytes.iter().rposition(|byte| *byte != 0)?;
    (bytes[end] == 0x80).then(|| bytes.truncate(end))?;
    Some(bytes)
}

async fn tcp(address: SocketAddr, message: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(&framed(message)).await?;
    Ok(read_framed(&mut stream).await?)
}

impl Dnscrypt {
    pub async fn new(server: &Server, address: SocketAddr) -> Result<Self> {
        let question = Question::new(&server.host, TXT).context("the name is too long")?;
        let mut query = wire::question(&question, false, false, false);
        let id: [u8; 2] = random();
        query[..2].copy_from_slice(&id);
        let fits = |data: &[u8]| (data.get(..2) == Some(&id)).then(|| data.to_vec());
        let mut answer = datagram(address, &query, fits).await?;
        if wire::is_cut(&answer) {
            answer = tcp(address, &query).await?;
        }
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)?.as_secs();
        let found = wire::texts(&answer);
        let found = found.iter().filter_map(|text| Certificate::read(text, &server.key, now));
        let best = found.max_by_key(|one| (one.serial, one.chacha));
        let best = best.context("the server has no valid certificate")?;
        let own = SecretKey::from(random::<32>());
        let public = PublicKey::from(best.key);
        let cipher = if best.chacha {
            Cipher::ChaCha(ChaChaBox::new(&public, &own))
        } else {
            Cipher::Salsa(SalsaBox::new(&public, &own))
        };
        let own = *own.public_key().as_bytes();
        Ok(Self { address, magic: best.magic, own, cipher, since: Instant::now() })
    }

    pub fn is_valid(&self) -> bool {
        self.since.elapsed() < LASTS
    }

    fn close(&self, nonce: &[u8; 24], plain: &[u8]) -> Option<Vec<u8>> {
        let nonce = GenericArray::from_slice(nonce);
        match &self.cipher {
            Cipher::Salsa(cipher) => cipher.encrypt(nonce, plain).ok(),
            Cipher::ChaCha(cipher) => cipher.encrypt(nonce, plain).ok(),
        }
    }

    fn open(&self, half: &[u8; 12], data: &[u8]) -> Option<Vec<u8>> {
        let rest = data.strip_prefix(ANSWER)?;
        let (nonce, closed) = rest.split_at_checked(24)?;
        if nonce[..12] != half[..] || closed.len() <= TAG {
            return None;
        }
        let nonce = GenericArray::from_slice(nonce);
        let plain = match &self.cipher {
            Cipher::Salsa(cipher) => cipher.decrypt(nonce, closed).ok()?,
            Cipher::ChaCha(cipher) => cipher.decrypt(nonce, closed).ok()?,
        };
        unpad(plain)
    }

    pub async fn ask(&self, query: &[u8]) -> Result<Vec<u8>> {
        let half: [u8; 12] = random();
        let mut nonce = [0; 24];
        nonce[..12].copy_from_slice(&half);
        let closed = self.close(&nonce, &pad(query)).context("cannot encrypt")?;
        let mut packet = [&self.magic[..], &self.own, &half].concat();
        packet.extend(closed);
        let answer = datagram(self.address, &packet, |data| self.open(&half, data)).await?;
        if !wire::is_cut(&answer) {
            return Ok(answer);
        }
        let answer = tcp(self.address, &packet).await?;
        let answer = self.open(&half, &answer).context("a broken answer")?;
        ensure!(!wire::is_cut(&answer), "an answer that is too long");
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding() {
        for length in [0, 17, 255, 256, 300, 319, 320] {
            let query = vec![7; length];
            let padded = pad(&query);
            assert!(
                padded.len().is_multiple_of(64) && padded.len() >= LEAST && padded.len() > length
            );
            assert_eq!(unpad(padded).unwrap(), query);
        }
        assert_eq!(unpad(vec![1, 2, 0, 0]), None);
        assert_eq!(unpad(vec![0; 9]), None);
    }

    #[test]
    fn both_ends_understand_each_other() {
        let (ours, theirs) = (SecretKey::from([1; 32]), SecretKey::from([2; 32]));
        let ends = |own: &SecretKey, other: &SecretKey, chacha: bool| {
            let other = other.public_key();
            if chacha {
                Cipher::ChaCha(ChaChaBox::new(&other, own))
            } else {
                Cipher::Salsa(SalsaBox::new(&other, own))
            }
        };
        for chacha in [true, false] {
            let end = |cipher| Dnscrypt {
                address: ([127, 0, 0, 1], 1).into(),
                magic: [0; 8],
                own: [0; 32],
                cipher,
                since: Instant::now(),
            };
            let (client, server) =
                (end(ends(&ours, &theirs, chacha)), end(ends(&theirs, &ours, chacha)));
            let nonce = [5; 24];
            let mut answer = ANSWER.to_vec();
            answer.extend(nonce);
            answer.extend(server.close(&nonce, &pad(b"hello")).unwrap());
            assert_eq!(client.open(&[5; 12], &answer).unwrap(), b"hello");
            // For another question, changed, or cut off.
            assert_eq!(client.open(&[6; 12], &answer), None);
            for at in 0..answer.len() {
                let mut wrong = answer.clone();
                wrong[at] ^= 1;
                assert_eq!(client.open(&[5; 12], &wrong), None);
                assert_eq!(client.open(&[5; 12], &answer[..at]), None);
            }
        }
    }

    #[test]
    fn a_certificate_of_someone_else() {
        let mut bytes = vec![0; CERTIFICATE];
        bytes[..6].copy_from_slice(b"DNSC\0\x01");
        for key in [[0; 32], [9; 32]] {
            assert_eq!(Certificate::read(&bytes, &key, 0), None);
        }
        assert_eq!(Certificate::read(&bytes[..50], &[9; 32], 0), None);
    }
}
