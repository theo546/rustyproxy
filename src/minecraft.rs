//! Just enough of the Minecraft Java protocol to route on the handshake hostname,
//! and to tell players why no server answers.

use std::io;
use std::net::Shutdown;

use socket2::SockRef;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::net::{self, PREFACE_TIMEOUT};

const MAX_HANDSHAKE: usize = 4096;

#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct Handshake {
    pub host: String,
    pub login: bool,
}

#[cfg_attr(test, derive(Debug, PartialEq))]
struct Invalid;

/// Reads the handshake into `buf`, which then holds everything received so far.
pub async fn read_handshake(stream: &TcpStream, buf: &mut Vec<u8>) -> io::Result<Handshake> {
    let read = async {
        buf.resize(MAX_HANDSHAKE, 0);
        let mut filled = 0;
        loop {
            filled += net::read_some(stream, &mut buf[filled..]).await?;
            match parse_handshake(&buf[..filled]) {
                Ok(Some(handshake)) => {
                    buf.truncate(filled);
                    return Ok(handshake);
                }
                // Never at the end of `buf`: `MAX_HANDSHAKE` bounds the packet.
                Ok(None) => {}
                Err(Invalid) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "not a minecraft handshake",
                    ));
                }
            }
        }
    };
    timeout(PREFACE_TIMEOUT, read).await?
}

/// Shows `reason` to a client, answers its status ping, then closes gracefully:
/// closing with unread client bytes would reset the connection. `received` holds
/// what the client sent so far, handshake included.
pub async fn reject(
    stream: &TcpStream,
    mut received: Vec<u8>,
    login: bool,
    reason: &str,
) -> io::Result<()> {
    net::write_all(stream, &unavailable(login, reason)).await?;
    let mut buf = [0; 512];
    let pong = async {
        while !login && received.len() < MAX_HANDSHAKE {
            if let Some(ping) = find_ping(&received) {
                return net::write_all(stream, ping).await;
            }
            let n = net::read_some(stream, &mut buf).await?;
            received.extend_from_slice(&buf[..n]);
        }
        Ok(())
    };
    // One deadline for the whole wait, however slowly the client trickles bytes.
    let _ = timeout(PREFACE_TIMEOUT, pong).await;
    SockRef::from(stream).shutdown(Shutdown::Write)?;
    let drain = async { while net::read_some(stream, &mut buf).await.is_ok() {} };
    let _ = timeout(PREFACE_TIMEOUT, drain).await;
    Ok(())
}

/// Returns `Ok(None)` while the handshake packet is incomplete.
fn parse_handshake(buf: &[u8]) -> Result<Option<Handshake>, Invalid> {
    let Some((len, prefix)) = varint(buf)? else {
        return Ok(None);
    };
    let len = len as usize;
    if prefix + len > MAX_HANDSHAKE {
        return Err(Invalid);
    }
    let Some(mut packet) = buf.get(prefix..prefix + len) else {
        return Ok(None);
    };
    let mut next = || {
        let (value, used) = varint(packet)?.ok_or(Invalid)?;
        packet = &packet[used..];
        Ok::<_, Invalid>(value)
    };
    if next()? != 0 {
        return Err(Invalid);
    }
    let _protocol = next()?;
    let host_len = next()? as usize;
    let host = packet.get(..host_len).ok_or(Invalid)?;
    let host = std::str::from_utf8(host).map_err(|_| Invalid)?;
    packet = packet.get(host_len + 2..).ok_or(Invalid)?;
    let (state, _) = varint(packet)?.ok_or(Invalid)?;
    let login = match state {
        1 => false,
        2 | 3 => true,
        _ => return Err(Invalid),
    };
    Ok(Some(Handshake {
        host: normalize_host(host),
        login,
    }))
}

/// Forge appends `\0FML…\0` markers and some clients keep the trailing dot of FQDNs.
pub fn normalize_host(host: &str) -> String {
    let host = host.split_once('\0').map_or(host, |(host, _)| host);
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Packet shown to the client when no server can take the connection.
fn unavailable(login: bool, reason: &str) -> Vec<u8> {
    let json = if login {
        format!(r#"{{"text":"{reason}"}}"#)
    } else {
        format!(
            r#"{{"version":{{"name":"rustyproxy","protocol":-1}},"players":{{"max":0,"online":0}},"description":{{"text":"{reason}"}}}}"#
        )
    };
    let mut body = vec![0];
    put_varint(&mut body, json.len() as u32);
    body.extend_from_slice(json.as_bytes());
    let mut packet = Vec::with_capacity(body.len() + 3);
    put_varint(&mut packet, body.len() as u32);
    packet.extend_from_slice(&body);
    packet
}

/// Finds the status ping (packet 1 with an 8-byte payload) among the client's packets;
/// echoing it back is the pong.
fn find_ping(mut buf: &[u8]) -> Option<&[u8]> {
    while let Ok(Some((len, prefix))) = varint(buf) {
        let packet = buf.get(..prefix + len as usize)?;
        if len == 9 && packet[prefix] == 1 {
            return Some(packet);
        }
        buf = &buf[packet.len()..];
    }
    None
}

fn varint(buf: &[u8]) -> Result<Option<(u32, usize)>, Invalid> {
    let mut value = 0;
    for (i, &byte) in buf.iter().take(5).enumerate() {
        value |= u32::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok(Some((value, i + 1)));
        }
    }
    if buf.len() >= 5 {
        Err(Invalid)
    } else {
        Ok(None)
    }
}

fn put_varint(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(host: &str, state: u32) -> Vec<u8> {
        let mut body = vec![0];
        put_varint(&mut body, 769);
        put_varint(&mut body, host.len() as u32);
        body.extend_from_slice(host.as_bytes());
        body.extend_from_slice(&25565u16.to_be_bytes());
        put_varint(&mut body, state);
        let mut packet = Vec::new();
        put_varint(&mut packet, body.len() as u32);
        packet.extend_from_slice(&body);
        packet
    }

    #[test]
    fn parses_login_and_status() {
        let login = handshake("Play.Example.com.\0FML3\0", 2);
        assert_eq!(
            parse_handshake(&login),
            Ok(Some(Handshake {
                host: "play.example.com".into(),
                login: true
            }))
        );
        let status = handshake("play.example.com", 1);
        assert!(!parse_handshake(&status).unwrap().unwrap().login);
        let transfer = handshake("play.example.com", 3);
        assert!(parse_handshake(&transfer).unwrap().unwrap().login);
    }

    #[test]
    fn waits_for_complete_packet() {
        let packet = handshake("play.example.com", 2);
        for end in 0..packet.len() {
            assert_eq!(
                parse_handshake(&packet[..end]),
                Ok(None),
                "prefix of {end} bytes"
            );
        }
        let mut trailing = packet.clone();
        trailing.extend_from_slice(&[5, 0, 3, b'b', b'o', b'b']);
        assert!(parse_handshake(&trailing).unwrap().is_some());
    }

    #[test]
    fn rejects_other_protocols() {
        assert_eq!(parse_handshake(&[2, 1, 0]), Err(Invalid));
        assert_eq!(parse_handshake(&[0xff; 6]), Err(Invalid));
        assert_eq!(
            parse_handshake(&[0xff, 0xff, 0xff, 0xff, 0x0f]),
            Err(Invalid)
        );
        assert_eq!(parse_handshake(&handshake("a", 9)), Err(Invalid));
    }

    #[test]
    fn varint_round_trip() {
        for value in [0, 1, 127, 128, 255, 25565, 2_097_151, u32::MAX] {
            let mut buf = Vec::new();
            put_varint(&mut buf, value);
            assert_eq!(varint(&buf), Ok(Some((value, buf.len()))));
        }
    }

    #[test]
    fn finds_status_ping() {
        let ping = [9, 1, 0, 0, 0, 0, 0, 0, 0, 42];
        assert_eq!(find_ping(&ping), Some(&ping[..]));
        let mut after_request = vec![1, 0];
        after_request.extend_from_slice(&ping);
        assert_eq!(find_ping(&after_request), Some(&ping[..]));
        assert_eq!(find_ping(&ping[..5]), None);
        assert_eq!(find_ping(&[1, 0]), None);
    }

    #[test]
    fn unavailable_packets_are_framed() {
        let packet = unavailable(true, "down");
        let (len, prefix) = varint(&packet).unwrap().unwrap();
        assert_eq!(prefix + len as usize, packet.len());
        assert_eq!(packet[prefix], 0);
    }
}
