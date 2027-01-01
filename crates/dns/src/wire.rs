//! Messages of DNS, as they are on the wire. Answers stay the bytes that the server sent,
//! but for what has to change: so records that nobody here has heard of arrive intact.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const A: u16 = 1;
pub const CNAME: u16 = 5;
pub const SOA: u16 = 6;
pub const PTR: u16 = 12;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
const OPT: u16 = 41;
const IXFR: u16 = 251;
const AXFR: u16 = 252;

pub const NOERROR: u16 = 0;
pub const FORMERR: u16 = 1;
pub const SERVFAIL: u16 = 2;
pub const NXDOMAIN: u16 = 3;
pub const NOTIMP: u16 = 4;
pub const REFUSED: u16 = 5;

const HEADER: usize = 12;
const LONGEST_NAME: usize = 255;
/// Larger answers could be split up on the way, and get lost.
const SIZE: u16 = 1232;
/// What a program on this computer can be sent over UDP, if it takes it.
const LARGEST_LOCAL: u16 = 4096;
/// Nobody needs to trust an answer longer than a day.
const LONGEST_TTL: u32 = 24 * 3600;
const LONGEST_NEGATIVE: u32 = 3600;
/// Of an old answer, as in RFC 8767.
const STALE_TTL: u32 = 30;
/// Of RFC 8914.
pub const EXPLAIN_STALE: u16 = 3;
pub const EXPLAIN_UNREACHABLE: u16 = 22;

pub fn word(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn long(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// What is asked, in lower case, so that equal questions are equal.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    /// Labels with their lengths, and the 0 at the end.
    pub name: Box<[u8]>,
    pub kind: u16,
    pub class: u16,
}

impl Question {
    pub fn new(name: &str, kind: u16) -> Option<Self> {
        let mut bytes = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            bytes.push(u8::try_from(label.len()).ok().filter(|length| *length < 64)?);
            bytes.extend(label.to_ascii_lowercase().bytes());
        }
        bytes.push(0);
        (bytes.len() <= LONGEST_NAME).then(|| Self { name: bytes.into(), kind, class: 1 })
    }

    /// Without compression, which a question has no use for.
    fn read(data: &[u8]) -> Option<(Self, usize)> {
        let end = HEADER + plain_name(data.get(HEADER..)?)?;
        let name = data[HEADER..end].to_ascii_lowercase().into();
        Some((Self { name, kind: word(data, end)?, class: word(data, end + 2)? }, end + 4))
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes = self.name.to_vec();
        bytes.extend(self.kind.to_be_bytes());
        bytes.extend(self.class.to_be_bytes());
        bytes
    }

    /// As people write it. Everything unusual in it becomes `\ddd`.
    pub fn text(&self) -> String {
        let mut text = String::new();
        for label in self.labels() {
            if !text.is_empty() {
                text.push('.');
            }
            for byte in label {
                match byte {
                    b'.' | b'\\' => text.extend(['\\', char::from(*byte)]),
                    b'!'..=b'~' => text.push(char::from(*byte)),
                    _ => text.push_str(&format!("\\{byte:03}")),
                }
            }
        }
        if text.is_empty() { ".".into() } else { text }
    }

    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = &self.name[..];
        std::iter::from_fn(move || {
            let (length, after) = rest.split_first()?;
            let (label, after) = after.split_at_checked((*length).into())?;
            rest = after;
            (*length > 0).then_some(label)
        })
    }

    pub fn kind_text(&self) -> String {
        let name = match self.kind {
            A => "A",
            2 => "NS",
            CNAME => "CNAME",
            SOA => "SOA",
            PTR => "PTR",
            15 => "MX",
            TXT => "TXT",
            AAAA => "AAAA",
            33 => "SRV",
            35 => "NAPTR",
            43 => "DS",
            46 => "RRSIG",
            47 => "NSEC",
            48 => "DNSKEY",
            50 => "NSEC3",
            52 => "TLSA",
            64 => "SVCB",
            65 => "HTTPS",
            255 => "ANY",
            257 => "CAA",
            other => return format!("TYPE{other}"),
        };
        name.into()
    }
}

/// The length of a name without compression.
fn plain_name(data: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        let length = usize::from(*data.get(at)?);
        at += 1 + length;
        if length > 63 || at > LONGEST_NAME {
            return None;
        }
        if length == 0 {
            return Some(at);
        }
    }
}

/// Where a name ends that may point to another one.
fn skip_name(data: &[u8], mut at: usize) -> Option<usize> {
    let start = at;
    loop {
        let length = *data.get(at)?;
        match length {
            0 => return Some(at + 1),
            1..=63 => at += 1 + usize::from(length),
            0xc0.. => return (at + 2 <= data.len()).then_some(at + 2),
            _ => return None,
        }
        if at - start > LONGEST_NAME {
            return None;
        }
    }
}

/// From a program of this computer.
#[derive(Clone, Debug)]
pub struct Query {
    id: u16,
    flags: u16,
    pub question: Question,
    /// As it was written, as some check that.
    written: Vec<u8>,
    /// How large an answer may be, if it knows EDNS at all.
    edns: Option<u16>,
    /// It wants the signatures, too.
    pub signatures: bool,
}

const ANSWER: u16 = 0x8000;
const CUT: u16 = 0x0200;
const RECURSE: u16 = 0x0100;
const RECURSES: u16 = 0x0080;
const GENUINE: u16 = 0x0020;
const UNCHECKED: u16 = 0x0010;
const OPERATION: u16 = 0x7800;

impl Query {
    /// `Err` with what to send back, if anything.
    pub fn read(data: &[u8]) -> Result<Self, Option<Vec<u8>>> {
        let (Some(id), Some(flags)) = (word(data, 0), word(data, 2)) else { return Err(None) };
        // Never answer an answer: two such programs would go on forever.
        if data.len() < HEADER || flags & ANSWER != 0 {
            return Err(None);
        }
        let refuse = |code: u16| {
            let flags = ANSWER | RECURSES | flags & (OPERATION | RECURSE) | code;
            let mut answer = id.to_be_bytes().to_vec();
            answer.extend(flags.to_be_bytes());
            answer.resize(HEADER, 0);
            Some(answer)
        };
        if flags & OPERATION != 0 {
            return Err(refuse(NOTIMP));
        }
        if word(data, 4) != Some(1) {
            return Err(refuse(FORMERR));
        }
        let Some((question, end)) = Question::read(data) else { return Err(refuse(FORMERR)) };
        if matches!(question.kind, OPT | AXFR | IXFR) {
            return Err(refuse(REFUSED));
        }
        let mut query = Self {
            id,
            flags,
            question,
            written: data[HEADER..end].to_vec(),
            edns: None,
            signatures: false,
        };
        let count: u32 = [6, 8, 10].iter().filter_map(|at| word(data, *at)).map(u32::from).sum();
        let mut at = end;
        for _ in 0..count {
            let Some(record) = Record::read(data, at) else { return Err(refuse(FORMERR)) };
            if record.kind == OPT {
                query.edns = Some(record.class.max(512));
                query.signatures = record.ttl & 0x8000 != 0;
            }
            at = record.end;
        }
        Ok(query)
    }

    pub fn unchecked(&self) -> bool {
        self.flags & UNCHECKED != 0
    }

    /// The longest answer over UDP.
    pub fn room(&self) -> usize {
        self.edns.map_or(512, |size| size.min(LARGEST_LOCAL)).into()
    }

    fn header(&self, code: u16, more: u16) -> Vec<u8> {
        let flags = ANSWER | RECURSES | self.flags & (RECURSE | UNCHECKED) | more | code & 15;
        let mut answer = self.id.to_be_bytes().to_vec();
        answer.extend(flags.to_be_bytes());
        answer.extend([0, 1, 0, 0, 0, 0, 0, 0]);
        answer.extend(&self.written);
        answer
    }

    /// Only if it can be read: who sent none does not know it.
    fn add_edns(&self, answer: &mut Vec<u8>, code: u16, explain: Option<u16>) {
        if self.edns.is_none() {
            return;
        }
        answer.push(0);
        answer.extend(OPT.to_be_bytes());
        answer.extend(SIZE.to_be_bytes());
        answer.extend([(code >> 4) as u8, 0, if self.signatures { 0x80 } else { 0 }, 0]);
        let option = explain.map(|why| [0, 15, 0, 2, (why >> 8) as u8, why as u8]);
        let option = option.as_ref().map_or(&[][..], |option| option);
        answer.extend((option.len() as u16).to_be_bytes());
        answer.extend(option);
        let count = word(answer, 10).unwrap_or(0).saturating_add(1);
        answer[10..12].copy_from_slice(&count.to_be_bytes());
    }

    pub fn fail(&self, code: u16, explain: Option<u16>) -> Vec<u8> {
        let mut answer = self.header(code, 0);
        self.add_edns(&mut answer, code, explain);
        answer
    }

    /// An answer of our own, with these addresses or none.
    pub fn say(&self, code: u16, addresses: &[IpAddr]) -> Vec<u8> {
        let mut answer = self.header(code, 0);
        let mut count = 0u16;
        for address in addresses {
            let bytes = match address {
                IpAddr::V4(address) if self.question.kind == A => address.octets().to_vec(),
                IpAddr::V6(address) if self.question.kind == AAAA => address.octets().to_vec(),
                _ => continue,
            };
            answer.extend([0xc0, HEADER as u8]);
            answer.extend(self.question.kind.to_be_bytes());
            answer.extend([0, 1, 0, 0, 0, 60, 0, bytes.len() as u8]);
            answer.extend(bytes);
            count += 1;
        }
        answer[6..8].copy_from_slice(&count.to_be_bytes());
        self.add_edns(&mut answer, code, None);
        answer
    }

    /// What the program gets. `age`: for how long we have had it, in seconds.
    pub fn reply(&self, found: &Answer, age: u32, stale: bool, room: usize) -> Vec<u8> {
        // It wants to know whether someone checked the signatures, or gets them itself.
        let asks = self.signatures || self.flags & GENUINE != 0;
        let genuine = if found.genuine && asks { GENUINE } else { 0 };
        // Without EDNS there is no room for the others.
        let code = if self.edns.is_none() && found.code > 15 { SERVFAIL } else { found.code };
        let header = self.header(code, genuine);
        let mut answer = found.bytes.clone();
        // Except for the letters' case, the question is the same.
        answer[..4].copy_from_slice(&header[..4]);
        answer[HEADER..header.len()].copy_from_slice(&header[HEADER..]);
        for at in &found.ttls {
            let ttl = long(&answer, *at).unwrap_or(0).min(LONGEST_TTL);
            let left = if stale { STALE_TTL } else { ttl.saturating_sub(age) };
            answer[*at..at + 4].copy_from_slice(&left.to_be_bytes());
        }
        let explain = stale.then_some(EXPLAIN_STALE);
        self.add_edns(&mut answer, code, explain);
        if answer.len() > room {
            let mut short = self.header(code, genuine | CUT);
            self.add_edns(&mut short, code, explain);
            return short;
        }
        answer
    }
}

struct Record {
    kind: u16,
    class: u16,
    ttl: u32,
    /// Where the TTL is, and where the content starts.
    ttl_at: usize,
    data: usize,
    end: usize,
}

impl Record {
    fn read(data: &[u8], at: usize) -> Option<Self> {
        let at = skip_name(data, at)?;
        let length = usize::from(word(data, at + 8)?);
        let end = at + 10 + length;
        (end <= data.len()).then_some(())?;
        Some(Self {
            kind: word(data, at)?,
            class: word(data, at + 2)?,
            ttl: long(data, at + 4)?,
            ttl_at: at + 4,
            data: at + 10,
            end,
        })
    }
}

/// From a server, or an older one from the memory.
#[derive(Clone, Debug, Default)]
pub struct Answer {
    /// Without its EDNS record, which is only between the server and us.
    bytes: Vec<u8>,
    ttls: Vec<usize>,
    /// For how long it is true, in seconds.
    pub ttl: u32,
    pub code: u16,
    /// The server says that it checked the signatures.
    genuine: bool,
    pub addresses: Vec<IpAddr>,
}

impl Answer {
    pub fn size(&self) -> usize {
        self.bytes.len() + self.ttls.len() * size_of::<usize>()
    }

    /// `Err` if it is no answer to this question.
    pub fn read(data: &[u8], question: &Question) -> Result<Self, &'static str> {
        let broken = "a broken answer";
        let flags = word(data, 2).ok_or(broken)?;
        if flags & ANSWER == 0 || data.len() < HEADER {
            return Err(broken);
        }
        let code = flags & 15;
        if word(data, 4) == Some(0) && code != NOERROR {
            return Err("the server refused");
        }
        let (found, start) = Question::read(data).ok_or(broken)?;
        if word(data, 4) != Some(1) || found != *question {
            return Err("an answer to another question");
        }
        let counts = [6, 8, 10].map(|at| word(data, at).unwrap_or(0));
        let mut kept = [0u16; 3];
        let mut answer = Self { code, genuine: flags & GENUINE != 0, ..Self::default() };
        let (mut positive, mut negative) = (None::<u32>, None::<u32>);
        let mut at = start;
        let mut end = None;
        for (section, count) in counts.into_iter().enumerate() {
            for _ in 0..count {
                let record = Record::read(data, at).ok_or(broken)?;
                if record.kind == OPT {
                    answer.code |= (record.ttl >> 24 << 4) as u16;
                    end = end.or(Some(at));
                } else if end.is_none() {
                    // What follows the EDNS record would have to move. It comes last in
                    // practice, and what is with it is only additional.
                    kept[section] += 1;
                    answer.ttls.push(record.ttl_at);
                    let ttl = record.ttl.min(LONGEST_TTL);
                    if section == 0 {
                        positive = Some(positive.map_or(ttl, |least| least.min(ttl)));
                        answer.addresses.extend(address(data, &record));
                    } else if record.kind == SOA && section == 1 {
                        let least = long(data, record.end.saturating_sub(4)).unwrap_or(0);
                        negative = Some(ttl.min(least).min(LONGEST_NEGATIVE));
                    }
                }
                at = record.end;
            }
        }
        // Without a record of the zone nobody knows for how long something is missing.
        // With only an alias, the shorter of both counts.
        let complete = answer.code == NOERROR && positive.is_some();
        answer.ttl = match (positive, negative) {
            (Some(ttl), None) if complete => ttl,
            (Some(ttl), Some(negative)) => ttl.min(negative),
            (None, Some(negative)) => negative,
            _ => 0,
        };
        answer.bytes = data[..end.unwrap_or(at)].to_vec();
        for (count, at) in kept.into_iter().zip([6, 8, 10]) {
            answer.bytes[at..at + 2].copy_from_slice(&count.to_be_bytes());
        }
        Ok(answer)
    }
}

fn address(data: &[u8], record: &Record) -> Option<IpAddr> {
    let content = data.get(record.data..record.end)?;
    match record.kind {
        A => Some(Ipv4Addr::from(<[u8; 4]>::try_from(content).ok()?).into()),
        AAAA => Some(Ipv6Addr::from(<[u8; 16]>::try_from(content).ok()?).into()),
        _ => None,
    }
}

pub fn is_cut(data: &[u8]) -> bool {
    word(data, 2).is_some_and(|flags| flags & CUT != 0)
}

/// The content of all TXT records in the answer, for certificates of DNSCrypt.
pub fn texts(data: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let Some((_, mut at)) = Question::read(data) else { return found };
    for _ in 0..word(data, 6).unwrap_or(0) {
        let Some(record) = Record::read(data, at) else { break };
        at = record.end;
        if record.kind != TXT {
            continue;
        }
        let (mut rest, mut text) = (&data[record.data..record.end], Vec::new());
        while let Some((length, after)) = rest.split_first()
            && let Some((part, after)) = after.split_at_checked((*length).into())
        {
            text.extend(part);
            rest = after;
        }
        found.push(text);
    }
    found
}

/// For a server. Nothing of the program is in it but the question: its own options could
/// say more about it.
pub fn question(question: &Question, signatures: bool, unchecked: bool, pad: bool) -> Vec<u8> {
    // Asking for the signatures or for whether they are right: then the answer fits both.
    let flags = RECURSE | GENUINE | if unchecked { UNCHECKED } else { 0 };
    let mut query = vec![0, 0];
    query.extend(flags.to_be_bytes());
    query.extend([0, 1, 0, 0, 0, 0, 0, 1]);
    query.extend(question.bytes());
    query.push(0);
    query.extend(OPT.to_be_bytes());
    query.extend(SIZE.to_be_bytes());
    query.extend([0, 0, if signatures { 0x80 } else { 0 }, 0]);
    if !pad {
        query.extend([0, 0]);
        return query;
    }
    // So that its length does not tell which name it is about, as in RFC 8467.
    let length = query.len() + 6;
    let padding = length.next_multiple_of(128) - length;
    query.extend((padding as u16 + 4).to_be_bytes());
    query.extend([0, 12]);
    query.extend((padding as u16).to_be_bytes());
    query.resize(length + padding, 0);
    query
}

pub fn code_text(code: u16) -> String {
    let name = match code {
        NOERROR => "NOERROR",
        FORMERR => "FORMERR",
        SERVFAIL => "SERVFAIL",
        NXDOMAIN => "NXDOMAIN",
        NOTIMP => "NOTIMP",
        REFUSED => "REFUSED",
        other => return format!("RCODE{other}"),
    };
    name.into()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A record about the name of the question.
    pub fn record(kind: u16, ttl: u32, content: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0xc0, 12];
        bytes.extend(kind.to_be_bytes());
        bytes.extend([0, 1]);
        bytes.extend(ttl.to_be_bytes());
        bytes.extend((content.len() as u16).to_be_bytes());
        bytes.extend(content);
        bytes
    }

    fn opt(code: u8) -> Vec<u8> {
        vec![0, 0, 41, 4, 208, code, 0, 0, 0, 0, 0]
    }

    pub fn answer(query: &[u8], code: u16, sections: [&[Vec<u8>]; 3]) -> Vec<u8> {
        let (question, end) = Question::read(query).unwrap();
        let mut bytes = query[..end].to_vec();
        let flags = ANSWER | RECURSE | RECURSES | GENUINE | code;
        bytes[2..4].copy_from_slice(&flags.to_be_bytes());
        for (section, at) in sections.iter().zip([6, 8, 10]) {
            bytes[at..at + 2].copy_from_slice(&(section.len() as u16).to_be_bytes());
            section.iter().for_each(|record| bytes.extend(record));
        }
        assert!(Answer::read(&bytes, &question).is_ok());
        bytes
    }

    pub fn soa(ttl: u32, least: u32) -> Vec<u8> {
        let mut content = vec![0, 0];
        for number in [1, 2, 3, 4, least] {
            content.extend(number.to_be_bytes());
        }
        record(SOA, ttl, &content)
    }

    fn example() -> Question {
        Question::new("www.Example.com", A).unwrap()
    }

    #[test]
    fn names() {
        assert_eq!(example().text(), "www.example.com");
        assert_eq!(Question::new("", 2).unwrap().text(), ".");
        assert!(Question::new(&"a".repeat(64), A).is_none());
        assert!(Question::new(&"abc.".repeat(64), A).is_none());
        let odd = Question { name: [3, b'a', b'.', 7, 0].into(), kind: 1, class: 1 };
        assert_eq!(odd.text(), "a\\.\\007");
    }

    #[test]
    fn a_question_says_nothing_more() {
        for (pad, name) in [(true, "a.org"), (true, "www.a-much-longer-name.example"), (false, "a")]
        {
            let asked = Question::new(name, AAAA).unwrap();
            let bytes = question(&asked, true, false, pad);
            assert!(!pad || bytes.len() == 128, "{}", bytes.len());
            let read = Query::read(&bytes).unwrap();
            assert_eq!((&read.question, read.signatures, read.unchecked()), (&asked, true, false));
        }
    }

    #[test]
    fn an_answer_gets_older() {
        let mut asked = question(&example(), false, false, false);
        asked[..2].copy_from_slice(&[7, 9]);
        asked[13] = b'W';
        let sent = answer(
            &asked,
            NOERROR,
            [&[record(A, 300, &[1, 2, 3, 4]), record(A, 200, &[1, 2, 3, 5])], &[], &[opt(0)]],
        );
        let found = Answer::read(&sent, &example()).unwrap();
        assert_eq!((found.ttl, found.code, found.genuine), (200, NOERROR, true));
        let addresses: Vec<IpAddr> = vec![[1, 2, 3, 4].into(), [1, 2, 3, 5].into()];
        assert_eq!(found.addresses, addresses);

        let query = Query::read(&asked).unwrap();
        let reply = query.reply(&found, 50, false, query.room());
        assert_eq!(reply[..2], [7, 9]);
        // As the program wrote it.
        assert_eq!(reply[13], b'W');
        let again = Answer::read(&reply, &example()).unwrap();
        assert_eq!((again.ttl, again.genuine), (150, true));
        let stale = query.reply(&found, 5000, true, query.room());
        assert_eq!(Answer::read(&stale, &example()).unwrap().ttl, 30);

        // Too long for it: an invitation to come over TCP.
        let short = query.reply(&found, 0, false, 40);
        assert!(is_cut(&short) && !is_cut(&reply));
        // Who does not know EDNS gets none, and is not told what it did not ask.
        let mut old = asked[..asked.len() - 11].to_vec();
        (old[11], old[3]) = (0, 0);
        let query = Query::read(&old).unwrap();
        assert_eq!(query.room(), 512);
        let reply = query.reply(&found, 0, false, 512);
        assert_eq!(word(&reply, 10), Some(0));
        assert!(!Answer::read(&reply, &example()).unwrap().genuine);
    }

    #[test]
    fn what_is_not_there() {
        fn ttl(code: u16, sections: [&[Vec<u8>]; 3]) -> u32 {
            let asked = question(&example(), false, false, false);
            Answer::read(&answer(&asked, code, sections), &example()).unwrap().ttl
        }
        assert_eq!(ttl(NXDOMAIN, [&[], &[soa(900, 60)], &[]]), 60);
        assert_eq!(ttl(NOERROR, [&[], &[soa(30, 60)], &[]]), 30);
        assert_eq!(ttl(NOERROR, [&[], &[soa(90_000, 90_000)], &[]]), LONGEST_NEGATIVE);
        assert_eq!(ttl(NXDOMAIN, [&[], &[], &[]]), 0);
        assert_eq!(ttl(SERVFAIL, [&[], &[], &[]]), 0);
        // An alias to a name without an address.
        assert_eq!(ttl(NOERROR, [&[record(CNAME, 500, &[0])], &[soa(900, 60)], &[]]), 60);
    }

    #[test]
    fn codes_of_edns() {
        let asked = question(&example(), false, false, false);
        let found = Answer::read(&answer(&asked, 0, [&[], &[], &[opt(1)]]), &example()).unwrap();
        assert_eq!(found.code, 16);
        let query = Query::read(&asked).unwrap();
        let reply = query.reply(&found, 0, false, 512);
        assert_eq!(Answer::read(&reply, &example()).unwrap().code, 16);
    }

    #[test]
    fn strange_questions() {
        let good = question(&example(), false, false, false);
        let change = |at: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[at] = value;
            Query::read(&bytes)
        };
        // An answer, and one that is cut off before it says anything.
        assert!(matches!(change(2, 0x81), Err(None)));
        assert!(matches!(Query::read(&good[..5]), Err(None)));
        let code = |result: Result<Query, Option<Vec<u8>>>| result.unwrap_err().unwrap()[3] & 15;
        assert_eq!(code(change(2, 0x28)), NOTIMP as u8);
        assert_eq!(code(change(5, 2)), FORMERR as u8);
        assert_eq!(code(change(12, 0xc0)), FORMERR as u8);
        assert_eq!(code(change(11, 9)), FORMERR as u8);
        let transfer = question(&Question::new("example.com", AXFR).unwrap(), false, false, false);
        assert_eq!(code(Query::read(&transfer)), REFUSED as u8);
    }

    #[test]
    fn own_answers() {
        let asked = question(&Question::new("localhost", AAAA).unwrap(), false, false, false);
        let query = Query::read(&asked).unwrap();
        let said = query.say(NOERROR, &[Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]);
        let read = Answer::read(&said, &query.question).unwrap();
        assert_eq!(read.addresses, [IpAddr::V6(Ipv6Addr::LOCALHOST)]);
        let failed = query.fail(SERVFAIL, Some(EXPLAIN_UNREACHABLE));
        assert_eq!(Answer::read(&failed, &query.question).unwrap().code, SERVFAIL);
    }

    #[test]
    fn another_question_or_none() {
        let asked = question(&example(), false, false, false);
        let sent = answer(&asked, NOERROR, [&[], &[], &[]]);
        assert!(Answer::read(&sent, &Question::new("example.com", A).unwrap()).is_err());
        assert!(Answer::read(&asked, &example()).is_err());
        let mut refused = vec![0, 0, 0x81, 5];
        refused.resize(12, 0);
        assert!(Answer::read(&refused, &example()).is_err());
    }

    /// Whatever someone sends, it is no reason to stop.
    #[test]
    fn broken_packets() {
        let asked = question(&example(), true, false, true);
        let sent = answer(
            &asked,
            NOERROR,
            [
                &[record(CNAME, 9, &[1, b'a', 0xc0, 12]), record(A, 3, &[1, 2, 3, 4])],
                &[soa(1, 2)],
                &[opt(3)],
            ],
        );
        let query = Query::read(&asked).unwrap();
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random as usize
        };
        let mut read = 0;
        for round in 0..200_000 {
            let mut bytes = if round % 2 == 0 { sent.clone() } else { asked.clone() };
            for _ in 0..1 + next() % 4 {
                let at = next() % bytes.len();
                bytes[at] = next() as u8;
            }
            if next() % 3 == 0 {
                bytes.truncate(next() % bytes.len());
            }
            let _ = Query::read(&bytes).map(|query| query.question.text());
            let _ = (texts(&bytes), is_cut(&bytes));
            if let Ok(found) = Answer::read(&bytes, &example()) {
                read += 1;
                for room in [12, 100, 512, 4096] {
                    assert!(query.reply(&found, 1, false, room).len() <= room.max(200));
                }
            }
        }
        assert!(read > 1000, "{read}");
    }
}
