// SPDX-License-Identifier: MIT OR Apache-2.0
//! The part of an IMAP4rev1 (RFC 3501) client the email transport's polling receive uses: LOGIN,
//! STARTTLS, SELECT, FETCH, UID FETCH and LOGOUT (ROADMAP row 59).
//!
//! One command is outstanding at a time. The server is not trusted: a line and a whole response each
//! have a size limit. A literal that would pass the response limit is read and thrown away, and reads
//! as `NIL`; a longer line, or more thrown away than [`MAX_DRAIN`], ends the session with an error.

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

/// Longest single line, and the most one response may hold outside its literals.
const MAX_LINE: usize = 64 * 1024;
/// Most bytes one response may hold, literals included.
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
/// Most literal bytes one response may have thrown away.
const MAX_DRAIN: usize = 1024 * 1024 * 1024;
/// Deepest parenthesis nesting accepted in a FETCH value.
const MAX_DEPTH: usize = 32;

#[derive(Debug)]
pub(crate) enum ImapError {
    Io(std::io::Error),
    /// The server closed the connection, or said something this client cannot continue from.
    Protocol(String),
    /// The server answered the command with `NO` or `BAD`.
    Refused(String),
}

impl std::fmt::Display for ImapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImapError::Io(e) => write!(f, "{e}"),
            ImapError::Protocol(what) => write!(f, "protocol error: {what}"),
            ImapError::Refused(what) => write!(f, "server refused: {what}"),
        }
    }
}

impl From<std::io::Error> for ImapError {
    fn from(e: std::io::Error) -> Self {
        ImapError::Io(e)
    }
}

/// What SELECT reported about the mailbox.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Mailbox {
    pub uid_validity: Option<u32>,
    pub uid_next: Option<u32>,
}

/// One message out of a FETCH.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Fetched {
    pub uid: Option<u32>,
    /// The `RFC822` or `BODY[]` item.
    pub body: Option<Vec<u8>>,
}

/// One item from [`ImapClient::next_fetch`].
#[derive(Debug)]
pub(crate) enum FetchItem {
    Message(Fetched),
    /// A FETCH response that did not parse. The session is still usable.
    Unreadable(String),
    /// The command completed.
    Done,
}

/// A connection, plain or inside TLS.
pub(crate) trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

/// How the connection is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Security {
    /// `use_ssl` is off.
    Plain,
    /// Port 143 with `use_ssl`: nothing but STARTTLS is said before TLS is up.
    StartTls,
    /// Any other port with `use_ssl`: TLS from the first byte.
    Tls,
}

impl Security {
    pub(crate) fn new(use_ssl: bool, port: u16) -> Self {
        match (use_ssl, port) {
            (false, _) => Security::Plain,
            (true, 143) => Security::StartTls,
            (true, _) => Security::Tls,
        }
    }
}

/// Connects, brings up the protection asked for and reads the greeting. The server's certificate
/// is checked against `tls`'s roots and `host`; nothing falls back to plain text.
pub(crate) async fn open(
    host: &str,
    port: u16,
    security: Security,
    tls: native_tls::TlsConnector,
) -> Result<ImapClient<Box<dyn Wire>>, ImapError> {
    let tcp = tokio::net::TcpStream::connect((host, port)).await?;
    let tls = tokio_native_tls::TlsConnector::from(tls);
    let failed = |e: native_tls::Error| ImapError::Protocol(format!("TLS failed: {e}"));
    match security {
        Security::Plain => ImapClient::connect(Box::new(tcp) as Box<dyn Wire>).await,
        Security::Tls => {
            let stream = tls.connect(host, tcp).await.map_err(failed)?;
            ImapClient::connect(Box::new(stream) as Box<dyn Wire>).await
        }
        Security::StartTls => {
            let tcp = ImapClient::connect(tcp).await?.starttls().await?;
            let stream = tls.connect(host, tcp).await.map_err(failed)?;
            // No second greeting follows STARTTLS.
            Ok(ImapClient::new(Box::new(stream) as Box<dyn Wire>))
        }
    }
}

pub(crate) struct ImapClient<S> {
    stream: BufReader<S>,
    commands: u32,
    tag: String,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ImapClient<S> {
    fn new(stream: S) -> Self {
        ImapClient {
            stream: BufReader::new(stream),
            commands: 0,
            tag: String::new(),
        }
    }

    /// Asks for TLS and hands the stream back for the handshake.
    async fn starttls(mut self) -> Result<S, ImapError> {
        self.send("STARTTLS").await?;
        self.drain().await?;
        // Bytes already here came unprotected and would be read as if they had not.
        if !self.stream.buffer().is_empty() {
            return Err(ImapError::Protocol(
                "data followed the STARTTLS reply".to_string(),
            ));
        }
        Ok(self.stream.into_inner())
    }

    /// Takes a connected stream and reads the server's greeting.
    pub(crate) async fn connect(stream: S) -> Result<Self, ImapError> {
        let mut client = Self::new(stream);
        let greeting = client.read_response().await?;
        if starts_with_word(&greeting, b"* OK") || starts_with_word(&greeting, b"* PREAUTH") {
            Ok(client)
        } else {
            Err(ImapError::Protocol(format!(
                "unexpected greeting: {}",
                shown(&greeting)
            )))
        }
    }

    pub(crate) async fn login(&mut self, user: &str, password: &str) -> Result<(), ImapError> {
        let command = format!("LOGIN {} {}", quoted(user)?, quoted(password)?);
        self.send(&command).await?;
        self.drain().await
    }

    pub(crate) async fn select(&mut self, mailbox: &str) -> Result<Mailbox, ImapError> {
        let command = format!("SELECT {}", quoted(mailbox)?);
        self.send(&command).await?;
        let mut out = Mailbox::default();
        loop {
            let response = self.read_response().await?;
            if self.completion(&response)? {
                return Ok(out);
            }
            if let Some(n) = response_code(&response, "UIDVALIDITY") {
                out.uid_validity = Some(n);
            }
            if let Some(n) = response_code(&response, "UIDNEXT") {
                out.uid_next = Some(n);
            }
        }
    }

    /// Starts `FETCH 1:* RFC822`, or `UID FETCH <from>:* (UID RFC822)`. Read the results with
    /// [`Self::next_fetch`] until it answers [`FetchItem::Done`].
    pub(crate) async fn start_fetch(&mut self, from_uid: Option<u32>) -> Result<(), ImapError> {
        match from_uid {
            Some(uid) => self.send(&format!("UID FETCH {uid}:* (UID RFC822)")).await,
            None => self.send("FETCH 1:* RFC822").await,
        }
    }

    pub(crate) async fn next_fetch(&mut self) -> Result<FetchItem, ImapError> {
        loop {
            let response = self.read_response().await?;
            if self.completion(&response)? {
                return Ok(FetchItem::Done);
            }
            match parse_fetch(&response) {
                Ok(Some(fetched)) => return Ok(FetchItem::Message(fetched)),
                Ok(None) => {}
                Err(what) => return Ok(FetchItem::Unreadable(what)),
            }
        }
    }

    pub(crate) async fn logout(&mut self) -> Result<(), ImapError> {
        self.send("LOGOUT").await?;
        self.drain().await
    }

    async fn send(&mut self, command: &str) -> Result<(), ImapError> {
        self.commands += 1;
        self.tag = format!("A{:04}", self.commands);
        let line = format!("{} {command}\r\n", self.tag);
        let stream = self.stream.get_mut();
        stream.write_all(line.as_bytes()).await?;
        stream.flush().await?;
        Ok(())
    }

    /// Reads and discards untagged responses up to the command's completion.
    async fn drain(&mut self) -> Result<(), ImapError> {
        loop {
            let response = self.read_response().await?;
            if self.completion(&response)? {
                return Ok(());
            }
        }
    }

    /// `Ok(true)` when `response` completes the outstanding command with `OK`, `Ok(false)` when it
    /// is untagged, an error otherwise.
    fn completion(&self, response: &[u8]) -> Result<bool, ImapError> {
        if response.starts_with(b"* ") {
            return Ok(false);
        }
        let status = response
            .strip_prefix(self.tag.as_bytes())
            .and_then(|rest| rest.strip_prefix(b" "));
        match status {
            Some(status) if starts_with_word(status, b"OK") => Ok(true),
            Some(status) => Err(ImapError::Refused(shown(status))),
            None => Err(ImapError::Protocol(format!(
                "unexpected line: {}",
                shown(response)
            ))),
        }
    }

    /// One whole response: a line, plus every literal it announces and the lines that follow them.
    async fn read_response(&mut self) -> Result<Vec<u8>, ImapError> {
        let mut response = Vec::new();
        let mut text = 0;
        let mut drained = 0;
        loop {
            let start = response.len();
            let limit = (MAX_LINE - text) as u64;
            (&mut self.stream)
                .take(limit)
                .read_until(b'\n', &mut response)
                .await?;
            if !response[start..].ends_with(b"\r\n") {
                return Err(ImapError::Protocol(
                    if (response.len() - start) as u64 == limit {
                        "line too long".to_string()
                    } else {
                        "connection closed or line not ended by CRLF".to_string()
                    },
                ));
            }
            text += response.len() - start;
            let literal = if carries_literals(&response) {
                announced_literal(&response[start..])
            } else {
                None
            };
            let Some(length) = literal else {
                return Ok(response);
            };
            if length > MAX_RESPONSE.saturating_sub(response.len()) {
                if length > MAX_DRAIN - drained {
                    return Err(ImapError::Protocol(format!(
                        "literal of {length} bytes is over the limit"
                    )));
                }
                drained += length;
                self.discard(length).await?;
                tracing::warn!("IMAP literal of {length} bytes is too large and was skipped");
                if let Some(open) = response.iter().rposition(|&b| b == b'{') {
                    response.truncate(open);
                    response.extend_from_slice(b"NIL");
                }
                continue;
            }
            let from = response.len();
            response.resize(from + length, 0);
            self.stream.read_exact(&mut response[from..]).await?;
        }
    }

    /// Reads `length` bytes and keeps none of them.
    async fn discard(&mut self, length: usize) -> Result<(), ImapError> {
        let mut rest = (&mut self.stream).take(length as u64);
        let read =
            tokio::io::copy_buf(&mut BufReader::new(&mut rest), &mut tokio::io::sink()).await?;
        if read != length as u64 {
            return Err(ImapError::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        Ok(())
    }
}

/// Only untagged data announces literals. The text of a status response (`OK`, `NO`, `BAD`, `BYE`,
/// `PREAUTH`), of a tagged completion and of a continuation request is free text that may well end
/// in `{5}`.
fn carries_literals(response: &[u8]) -> bool {
    response.strip_prefix(b"* ").is_some_and(|rest| {
        ![&b"OK"[..], b"NO", b"BAD", b"BYE", b"PREAUTH"]
            .iter()
            .any(|status| starts_with_word(rest, status))
    })
}

/// The length `n` of a line ending `{n}\r\n`. A number too big for `usize` reads as `usize::MAX`.
fn announced_literal(line: &[u8]) -> Option<usize> {
    let line = line.strip_suffix(b"}\r\n")?;
    let open = line.iter().rposition(|&b| b == b'{')?;
    let digits = &line[open + 1..];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(
        std::str::from_utf8(digits)
            .ok()?
            .parse()
            .unwrap_or(usize::MAX),
    )
}

fn starts_with_word(line: &[u8], word: &[u8]) -> bool {
    line.len() >= word.len()
        && line[..word.len()].eq_ignore_ascii_case(word)
        && matches!(line.get(word.len()), None | Some(b' ' | b'\r'))
}

/// The start of a server line, safe to put in an error.
fn shown(line: &[u8]) -> String {
    String::from_utf8_lossy(&line[..line.len().min(200)])
        .trim_end()
        .escape_debug()
        .to_string()
}

/// `text` as a quoted string. CR, LF and NUL cannot be quoted, so a value holding one is refused
/// before anything is sent: it would otherwise end the command and start another.
fn quoted(text: &str) -> Result<String, ImapError> {
    if text.contains(['\r', '\n', '\0']) {
        return Err(ImapError::Protocol(
            "a command argument holds CR, LF or NUL".to_string(),
        ));
    }
    Ok(format!(
        "\"{}\"",
        text.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// The number of `* OK [<name> <number>] ...`.
fn response_code(response: &[u8], name: &str) -> Option<u32> {
    let text = std::str::from_utf8(response).ok()?;
    let (head, rest) = text.strip_prefix("* ")?.split_once(" [")?;
    if !head.eq_ignore_ascii_case("OK") {
        return None;
    }
    let (code, _) = rest.split_once(']')?;
    let (found, number) = code.split_once(' ')?;
    if found.eq_ignore_ascii_case(name) {
        number.parse().ok()
    } else {
        None
    }
}

/// `Ok(None)` for an untagged response that is not `* <n> FETCH (...)`.
fn parse_fetch(response: &[u8]) -> Result<Option<Fetched>, String> {
    let mut words = response.splitn(4, |&b| b == b' ');
    let (Some(b"*"), Some(number), Some(kind), Some(rest)) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Ok(None);
    };
    if !number.iter().all(u8::is_ascii_digit) || !kind.eq_ignore_ascii_case(b"FETCH") {
        return Ok(None);
    }
    let mut cursor = Cursor { rest };
    cursor.expect(b'(')?;
    let mut out = Fetched::default();
    loop {
        cursor.spaces();
        if cursor.eat(b')') {
            break;
        }
        let name = cursor.name()?;
        cursor.spaces();
        let value = cursor.value(0)?;
        if name.eq_ignore_ascii_case(b"UID") {
            let uid = value
                .and_then(|v| std::str::from_utf8(&v).ok()?.parse().ok())
                .ok_or("UID is not a number")?;
            out.uid = Some(uid);
        } else if name.eq_ignore_ascii_case(b"RFC822") || name.eq_ignore_ascii_case(b"BODY[]") {
            out.body = value;
        }
    }
    if cursor.rest != b"\r\n" {
        return Err("bytes after the closing parenthesis".to_string());
    }
    Ok(Some(out))
}

struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn eat(&mut self, byte: u8) -> bool {
        match self.rest.split_first() {
            Some((&first, rest)) if first == byte => {
                self.rest = rest;
                true
            }
            _ => false,
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        if self.eat(byte) {
            Ok(())
        } else {
            Err(format!("expected `{}`", char::from(byte)))
        }
    }

    fn spaces(&mut self) {
        while self.eat(b' ') {}
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.rest.len() {
            return Err("response ends early".to_string());
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// A data item name, such as `UID` or `BODY[HEADER.FIELDS (TO)]`.
    fn name(&mut self) -> Result<&'a [u8], String> {
        let mut brackets = 0usize;
        let mut n = 0;
        for &b in self.rest {
            match b {
                b'[' => brackets += 1,
                b']' => brackets = brackets.saturating_sub(1),
                b' ' | b'(' | b')' | b'\r' if brackets == 0 => break,
                _ => {}
            }
            n += 1;
        }
        if n == 0 {
            return Err("expected a data item name".to_string());
        }
        self.take(n)
    }

    /// A value atom. `[` is an ordinary byte here: only a data item name has sections.
    fn atom(&mut self) -> Result<&'a [u8], String> {
        let n = self
            .rest
            .iter()
            .position(|&b| matches!(b, b' ' | b'(' | b')' | b'\r'))
            .unwrap_or(self.rest.len());
        if n == 0 {
            return Err("expected a value".to_string());
        }
        self.take(n)
    }

    /// The bytes of an atom, quoted string or literal; `None` for `NIL` and for a list, whose
    /// contents are checked and dropped.
    fn value(&mut self, depth: usize) -> Result<Option<Vec<u8>>, String> {
        if depth > MAX_DEPTH {
            return Err("lists nested too deeply".to_string());
        }
        if self.eat(b'(') {
            loop {
                self.spaces();
                if self.eat(b')') {
                    return Ok(None);
                }
                self.value(depth + 1)?;
            }
        }
        if self.eat(b'"') {
            let mut out = Vec::new();
            loop {
                match self.take(1)?[0] {
                    b'"' => return Ok(Some(out)),
                    b'\\' => out.push(self.take(1)?[0]),
                    b => out.push(b),
                }
            }
        }
        if self.eat(b'{') {
            let end = self
                .rest
                .iter()
                .position(|&b| b == b'}')
                .ok_or("unterminated literal length")?;
            let length = std::str::from_utf8(self.take(end)?)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or("bad literal length")?;
            if self.take(3)? != b"}\r\n" {
                return Err("literal length not followed by CRLF".to_string());
            }
            return Ok(Some(self.take(length)?.to_vec()));
        }
        let atom = self.atom()?;
        Ok((!atom.eq_ignore_ascii_case(b"NIL")).then(|| atom.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    /// A client whose server has already said everything in `script`, then closed.
    async fn client(script: &[u8]) -> (ImapClient<DuplexStream>, DuplexStream) {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        far.write_all(b"* OK ready\r\n").await.expect("greeting");
        far.write_all(script).await.expect("script");
        let client = ImapClient::connect(near).await.expect("connect");
        (client, far)
    }

    async fn items(script: &[u8]) -> Vec<Fetched> {
        let (mut client, _far) = client(script).await;
        client.start_fetch(None).await.expect("fetch");
        let mut out = Vec::new();
        loop {
            match client.next_fetch().await.expect("item") {
                FetchItem::Message(m) => out.push(m),
                FetchItem::Unreadable(what) => panic!("unreadable: {what}"),
                FetchItem::Done => return out,
            }
        }
    }

    /// A throwaway password, so no test holds one in its source.
    fn secret() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    fn message(uid: Option<u32>, body: &[u8]) -> Fetched {
        Fetched {
            uid,
            body: Some(body.to_vec()),
        }
    }

    #[tokio::test]
    async fn a_literal_is_read_by_its_length_whatever_it_holds() {
        let got = items(
            b"* 1 FETCH (UID 7 RFC822 {17}\r\n)\r\nA0001 OK {9}\r\n)\r\n\
              * 2 FETCH (FLAGS (\\Seen) BODY[] {2}\r\nhi UID 8)\r\n\
              * 3 EXISTS\r\n\
              A0001 OK done\r\n",
        )
        .await;
        assert_eq!(
            got,
            vec![
                message(Some(7), b")\r\nA0001 OK {9}\r\n"),
                message(Some(8), b"hi"),
            ]
        );
    }

    #[tokio::test]
    async fn quoted_and_nil_values_parse() {
        let got = items(
            b"* 1 FETCH (RFC822 \"a \\\"b\\\\\")\r\n* 2 FETCH (RFC822 NIL UID 3)\r\nA0001 OK\r\n",
        )
        .await;
        assert_eq!(got[0], message(None, b"a \"b\\"));
        assert_eq!(
            got[1],
            Fetched {
                uid: Some(3),
                body: None
            }
        );
    }

    #[tokio::test]
    async fn an_unreadable_fetch_does_not_end_the_session() {
        let (mut client, _far) =
            client(b"* 1 FETCH (UID x)\r\n* 2 FETCH (UID 2)\r\nA0001 OK\r\n").await;
        client.start_fetch(Some(1)).await.expect("fetch");
        assert!(matches!(
            client.next_fetch().await,
            Ok(FetchItem::Unreadable(_))
        ));
        assert!(matches!(
            client.next_fetch().await,
            Ok(FetchItem::Message(Fetched { uid: Some(2), .. }))
        ));
        assert!(matches!(client.next_fetch().await, Ok(FetchItem::Done)));
    }

    #[tokio::test]
    async fn select_reports_uidvalidity_and_uidnext() {
        let (mut client, _far) = client(
            b"* 4 EXISTS\r\n* OK [UIDVALIDITY 9] x\r\n* OK [UIDNEXT 12] y\r\nA0001 OK [READ-WRITE] z\r\n",
        )
        .await;
        assert_eq!(
            client.select("INBOX").await.expect("select"),
            Mailbox {
                uid_validity: Some(9),
                uid_next: Some(12)
            }
        );
    }

    #[tokio::test]
    async fn a_refusal_and_a_closed_connection_are_errors() {
        let (mut client_no, _far) = client(b"A0001 NO LOGIN failed\r\n").await;
        assert!(matches!(
            client_no.login("u", &secret()).await,
            Err(ImapError::Refused(_))
        ));

        let (near, mut far) = tokio::io::duplex(1024);
        far.write_all(b"* OK ready\r\n* 1 FETCH (RFC822 {50}\r\nshort")
            .await
            .expect("script");
        let mut cut = ImapClient::connect(near).await.expect("connect");
        cut.start_fetch(None).await.expect("fetch");
        far.shutdown().await.expect("close");
        assert!(matches!(cut.next_fetch().await, Err(ImapError::Io(_))));
    }

    #[tokio::test]
    async fn the_server_cannot_make_the_client_buffer_without_limit() {
        for script in [
            b"* 1 FETCH (RFC822 {99999999999999999999999}\r\n".to_vec(),
            format!("* 1 FETCH (RFC822 {{{}}}\r\n", MAX_DRAIN + 1).into_bytes(),
            vec![b'a'; MAX_LINE + 1],
        ] {
            let (mut client, _far) = client(&script).await;
            client.start_fetch(None).await.expect("fetch");
            assert!(matches!(
                client.next_fetch().await,
                Err(ImapError::Protocol(what)) if what.contains("limit") || what.contains("too long")
            ));
        }
    }

    #[tokio::test]
    async fn an_oversized_literal_is_skipped_and_its_uid_still_read() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let feed = tokio::spawn(async move {
            let length = MAX_RESPONSE + 1;
            let head = format!("* OK ready\r\n* 1 FETCH (RFC822 {{{length}}}\r\n");
            far.write_all(head.as_bytes()).await.expect("head");
            far.write_all(&vec![b'a'; length]).await.expect("body");
            far.write_all(b" UID 5)\r\n* 2 FETCH (UID 6 RFC822 {2}\r\nhi)\r\nA0001 OK\r\n")
                .await
                .expect("tail");
            far
        });
        let mut client = ImapClient::connect(near).await.expect("connect");
        client.start_fetch(None).await.expect("fetch");
        assert!(matches!(
            client.next_fetch().await,
            Ok(FetchItem::Message(Fetched {
                uid: Some(5),
                body: None
            }))
        ));
        assert!(matches!(
            client.next_fetch().await,
            Ok(FetchItem::Message(Fetched { uid: Some(6), .. }))
        ));
        assert!(matches!(client.next_fetch().await, Ok(FetchItem::Done)));
        feed.await.expect("feed");
    }

    #[tokio::test]
    async fn status_text_ending_in_braces_announces_no_literal() {
        let (mut client, _far) = client(b"* OK still here {5}\r\nA0001 NO quota {7}\r\n").await;
        client.start_fetch(None).await.expect("fetch");
        let wait = std::time::Duration::from_secs(5);
        assert!(matches!(
            tokio::time::timeout(wait, client.next_fetch()).await,
            Ok(Err(ImapError::Refused(_)))
        ));
    }

    #[tokio::test]
    async fn a_bracket_in_a_value_atom_does_not_swallow_the_response() {
        let got = items(b"* 1 FETCH (FLAGS (foo[) UID 4 RFC822 {2}\r\nhi)\r\nA0001 OK\r\n").await;
        assert_eq!(got, vec![message(Some(4), b"hi")]);
    }

    #[test]
    fn use_ssl_decides_the_protection_and_143_means_starttls() {
        assert_eq!(Security::new(false, 993), Security::Plain);
        assert_eq!(Security::new(true, 143), Security::StartTls);
        assert_eq!(Security::new(true, 993), Security::Tls);
        assert_eq!(Security::new(true, 1993), Security::Tls);
    }

    /// STARTTLS refused, or never offered: nothing after it is sent, and no plain session results.
    #[tokio::test]
    async fn starttls_is_required_and_a_refusal_ends_the_session() {
        let (client_no, mut far) = client(b"A0001 BAD no STARTTLS here\r\n").await;
        assert!(matches!(
            client_no.starttls().await,
            Err(ImapError::Refused(_))
        ));
        let mut sent = Vec::new();
        far.read_to_end(&mut sent).await.expect("read");
        assert_eq!(sent, b"A0001 STARTTLS\r\n");
    }

    #[tokio::test]
    async fn bytes_sent_before_the_handshake_are_not_believed() {
        let (client_ok, _far) = client(b"A0001 OK go\r\n* OK injected\r\n").await;
        assert!(matches!(
            client_ok.starttls().await,
            Err(ImapError::Protocol(_))
        ));
    }

    /// Both protected modes against a TLS server: LOGIN arrives inside TLS, and a certificate the
    /// connector does not trust ends the attempt before it.
    #[tokio::test]
    async fn tls_and_starttls_log_in_inside_tls_and_check_the_certificate() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let pem = cert.cert.pem();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        // rustls 0.23.48 deprecates the ring provider (no post-quantum key exchange).
        // Kept: the only replacement is another crypto provider, a separate decision.
        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        for (security, trusted) in [
            (Security::Tls, true),
            (Security::StartTls, true),
            (Security::Tls, false),
            (Security::StartTls, false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let acceptor = acceptor.clone();
            let server = tokio::spawn(async move {
                let (mut tcp, _) = listener.accept().await.expect("accept");
                if security == Security::StartTls {
                    tcp.write_all(b"* OK hi\r\n").await.expect("greeting");
                    let mut line = [0u8; 64];
                    let n = tcp.read(&mut line).await.expect("starttls");
                    assert_eq!(&line[..n], b"A0001 STARTTLS\r\n");
                    tcp.write_all(b"A0001 OK go\r\n").await.expect("go");
                }
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return Vec::new();
                };
                if security == Security::Tls {
                    let _ = tls.write_all(b"* OK hi\r\n").await;
                }
                let mut line = vec![0u8; 256];
                let n = tls.read(&mut line).await.unwrap_or(0);
                line.truncate(n);
                let _ = tls.write_all(b"A0001 OK in\r\n").await;
                line
            });
            let mut builder = native_tls::TlsConnector::builder();
            if trusted {
                builder.add_root_certificate(
                    native_tls::Certificate::from_pem(pem.as_bytes()).expect("root"),
                );
            }
            let connector = builder.build().expect("connector");
            let password = secret();
            match open("localhost", port, security, connector).await {
                Ok(mut client) => {
                    assert!(trusted, "{security:?} accepted an untrusted certificate");
                    client.login("u", &password).await.expect("login");
                    let got = server.await.expect("server");
                    assert!(String::from_utf8_lossy(&got).contains(&password));
                }
                Err(e) => {
                    assert!(!trusted, "{security:?}: {e}");
                    assert!(server.await.expect("server").is_empty());
                }
            }
        }
    }

    #[tokio::test]
    async fn arguments_are_quoted_and_cannot_start_a_second_command() {
        let (mut client, mut far) = client(b"A0001 OK\r\n").await;
        let injected = "u\r\nA9 DELETE INBOX";
        assert!(client.login(injected, &secret()).await.is_err());
        // A quote and a backslash, between parts made at run time.
        let (head, tail) = (secret(), secret());
        let password = [head.as_str(), "\"", "\\", tail.as_str()].concat();
        client.login("u", &password).await.expect("login");
        let mut sent = [0u8; 128];
        let n = far.read(&mut sent).await.expect("read");
        let expected = format!("A0001 LOGIN \"u\" \"{head}\\\"\\\\{tail}\"\r\n");
        assert_eq!(&sent[..n], expected.as_bytes());
    }
}
