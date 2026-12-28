//! Connecting through a SOCKS v4/v5 or HTTP CONNECT proxy (-x / -X).
//!
//! Derived from OpenBSD socks.c:
//! Copyright (c) 1999 Niklas Hallqvist. All rights reserved.
//! Copyright (c) 2004, 2005 Damien Miller. All rights reserved.

use std::ffi::OsStr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::config::{Config, ProxyProto};
use crate::net::{AddrInfoList, Hints, gai_strerror, remote_connect};
use crate::readwrite::{read_exact, write_all};
use crate::util::{err, errx};

const SOCKS_PORT: &str = "1080";
const HTTP_PROXY_PORT: &str = "3128";
const HTTP_MAXHDRS: usize = 64;
const SOCKS_V5: u8 = 5;
const SOCKS_V4: u8 = 4;
const SOCKS_NOAUTH: u8 = 0;
const SOCKS_NOMETHOD: u8 = 0xff;
const SOCKS_CONNECT: u8 = 1;
const SOCKS_IPV4: u8 = 1;
const SOCKS_DOMAIN: u8 = 3;
const SOCKS_IPV6: u8 = 4;

/// Truncate like printf's "%.64s".
fn trunc64(s: &str) -> String {
    s.chars().take(64).collect()
}

enum Decoded {
    V4(libc::sockaddr_in),
    V6(libc::sockaddr_in6),
}

/// Resolve `h`/`p` to a single socket address. With `numeric`, a failure
/// returns None instead of exiting.
fn decode_addrport(h: &str, p: &str, v4only: bool, numeric: bool) -> Option<Decoded> {
    let hints = Hints {
        family: if v4only {
            libc::AF_INET
        } else {
            libc::AF_UNSPEC
        },
        flags: if numeric { libc::AI_NUMERICHOST } else { 0 },
        socktype: libc::SOCK_STREAM,
        protocol: 0,
    };
    let res = match AddrInfoList::lookup(Some(h.as_ref()), Some(p.as_ref()), &hints) {
        Ok(r) => r,
        Err(e) => {
            if !numeric {
                errx(
                    1,
                    format!(
                        "getaddrinfo(\"{}\", \"{}\"): {}",
                        trunc64(h),
                        trunc64(p),
                        gai_strerror(e)
                    ),
                );
            }
            return None;
        }
    };
    let ai = res.first();
    // SAFETY: ai_addr points at a sockaddr of the family it declares.
    unsafe {
        match ai.ai_family {
            libc::AF_INET => Some(Decoded::V4(*(ai.ai_addr as *const libc::sockaddr_in))),
            libc::AF_INET6 => Some(Decoded::V6(*(ai.ai_addr as *const libc::sockaddr_in6))),
            _ => errx(1, "internal error: silly AF"),
        }
    }
}

/// Read a CRLF/LF-terminated line, dropping CRs.
fn proxy_read_line(fd: RawFd, bufsz: usize) -> Vec<u8> {
    let mut line = Vec::new();
    loop {
        if line.len() >= bufsz {
            errx(1, "proxy read too long");
        }
        let mut c = [0u8; 1];
        if read_exact(fd, &mut c) != 1 {
            err(1, "proxy read");
        }
        match c[0] {
            b'\r' => continue,
            b'\n' => return line,
            b => line.push(b),
        }
    }
}

fn send(fd: RawFd, buf: &[u8]) {
    let cnt = write_all(fd, buf, false);
    if cnt != buf.len() {
        err(1, format!("write failed ({}/{})", cnt, buf.len()));
    }
}

fn recv(fd: RawFd, buf: &mut [u8]) {
    let cnt = read_exact(fd, buf);
    if cnt != buf.len() {
        err(1, format!("read failed ({}/{})", cnt, buf.len()));
    }
}

/// Connect to `host`:`port` through the configured proxy. Returns the
/// proxied connection, or None if the proxy itself could not be reached.
pub fn socks_connect(host: &OsStr, port: &OsStr, cfg: &Config) -> Option<OwnedFd> {
    let (proxyhost, proxyport) = cfg.proxy.as_ref().expect("proxy configured");
    let proto = cfg.proxy_proto.unwrap_or(ProxyProto::Socks5);
    let default_port = if proto == ProxyProto::HttpConnect {
        HTTP_PROXY_PORT
    } else {
        SOCKS_PORT
    };
    let proxyport = proxyport.as_deref().unwrap_or(default_port.as_ref());

    let proxyhints = Hints {
        family: cfg.family,
        socktype: libc::SOCK_STREAM,
        protocol: libc::IPPROTO_TCP,
        flags: if cfg.numeric { libc::AI_NUMERICHOST } else { 0 },
    };
    let proxy = remote_connect(proxyhost, proxyport, &proxyhints, cfg)?;
    let fd = proxy.as_raw_fd();

    let host_s = host.to_string_lossy();
    let port_s = port.to_string_lossy();

    // Abuse API to look up the port (network byte order bytes).
    let serverport: [u8; 2] = match decode_addrport("0.0.0.0", &port_s, true, true) {
        Some(Decoded::V4(sin)) => sin.sin_port.to_ne_bytes(),
        _ => errx(1, format!("unknown port \"{}\"", trunc64(&port_s))),
    };

    match proto {
        ProxyProto::Socks5 => {
            let addr = decode_addrport(&host_s, &port_s, false, true);

            // Version 5, one method: no authentication.
            send(fd, &[SOCKS_V5, 1, SOCKS_NOAUTH]);
            let mut reply = [0u8; 2];
            recv(fd, &mut reply);
            if reply[1] == SOCKS_NOMETHOD {
                errx(1, "authentication method negotiation failed");
            }

            let mut req = vec![SOCKS_V5, SOCKS_CONNECT, 0];
            match addr {
                None => {
                    // Max domain name length is 255 bytes.
                    let name = host_s.as_bytes();
                    if name.len() > 255 {
                        errx(1, "host name too long for SOCKS5");
                    }
                    req.push(SOCKS_DOMAIN);
                    req.push(name.len() as u8);
                    req.extend_from_slice(name);
                    req.extend_from_slice(&serverport);
                }
                Some(Decoded::V4(sin)) => {
                    req.push(SOCKS_IPV4);
                    req.extend_from_slice(&sin.sin_addr.s_addr.to_ne_bytes());
                    req.extend_from_slice(&sin.sin_port.to_ne_bytes());
                }
                Some(Decoded::V6(sin6)) => {
                    req.push(SOCKS_IPV6);
                    req.extend_from_slice(&sin6.sin6_addr.s6_addr);
                    req.extend_from_slice(&sin6.sin6_port.to_ne_bytes());
                }
            }
            send(fd, &req);

            // Reply: VER REP RSV ATYP, then BND.ADDR and BND.PORT.
            let mut head = [0u8; 4];
            recv(fd, &mut head);
            if head[1] != 0 {
                errx(1, format!("connection failed, SOCKS error {}", head[1]));
            }
            // Consume the bound address so it doesn't leak into the data
            // stream. (The C code always read 10 bytes, which is only right
            // for an IPv4 reply.)
            let rest = match head[3] {
                SOCKS_IPV6 => 16 + 2,
                SOCKS_DOMAIN => {
                    let mut l = [0u8; 1];
                    recv(fd, &mut l);
                    l[0] as usize + 2
                }
                _ => 4 + 2,
            };
            let mut tail = vec![0u8; rest];
            recv(fd, &mut tail);
        }
        ProxyProto::Socks4 => {
            // This will exit on lookup failure.
            let Some(Decoded::V4(sin)) = decode_addrport(&host_s, &port_s, true, false) else {
                errx(1, "internal error: silly AF");
            };
            let mut req = vec![SOCKS_V4, SOCKS_CONNECT];
            req.extend_from_slice(&sin.sin_port.to_ne_bytes());
            req.extend_from_slice(&sin.sin_addr.s_addr.to_ne_bytes());
            req.push(0); // empty username
            send(fd, &req);

            let mut reply = [0u8; 8];
            recv(fd, &mut reply);
            if reply[1] != 90 {
                errx(1, format!("connection failed, SOCKS error {}", reply[1]));
            }
        }
        ProxyProto::HttpConnect => {
            // Disallow bad chars in hostname.
            if host_s.bytes().any(|c| b"\r\n\t []:".contains(&c)) {
                errx(1, "Invalid hostname");
            }
            let port_num = u16::from_be_bytes(serverport);
            // Try to be sane about numeric IPv6 addresses.
            let req = if host_s.contains(':') {
                format!("CONNECT [{host_s}]:{port_num} HTTP/1.0\r\n\r\n")
            } else {
                format!("CONNECT {host_s}:{port_num} HTTP/1.0\r\n\r\n")
            };
            if req.len() >= 1024 {
                errx(1, "hostname too long");
            }
            send(fd, req.as_bytes());

            // Read reply; discard headers until we hit an empty line.
            for r in 0..HTTP_MAXHDRS {
                let line = proxy_read_line(fd, 1024);
                if r == 0 && !line.starts_with(b"HTTP/1.0 200") {
                    errx(
                        1,
                        format!("Proxy error: \"{}\"", String::from_utf8_lossy(&line)),
                    );
                }
                if line.is_empty() {
                    break;
                }
            }
        }
    }

    Some(proxy)
}
