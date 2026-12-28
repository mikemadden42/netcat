//! IPv4 source routing (imported by Apple from the telnet project).
//!
//! The route is given as `[!]@hop1@hop2...[@|:]dst`. A leading `!` asks for
//! a strict source route; otherwise it is loose. Hops may also be separated
//! by `,`. The result is an `IP_OPTIONS` value: the option header, every
//! hop's address, and the destination, padded to a 32-bit boundary with a
//! NOP.
//!
//! The shipping C build does not define INET6, so only IPv4 is supported.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use libc::c_int;

use crate::consts::{IP_OPTIONS, IPOPT_LSRR, IPOPT_NOP, IPOPT_OLEN, IPOPT_SSRR};
use crate::net::{AddrInfoList, Hints, gai_strerror};
use crate::util::{errno, strerror};

const BUFSIZE: usize = 1024;

/// A ready-to-apply socket option.
pub struct SrcRouteOpt {
    pub level: c_int,
    pub name: c_int,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SrcRouteError {
    /// Syntax error: unknown characters or too many hosts.
    Syntax,
    /// A hostname in the path could not be resolved (already reported).
    UnknownHost(String),
}

fn resolve_v4(name: &[u8]) -> Result<[u8; 4], SrcRouteError> {
    let host = OsStr::from_bytes(name);
    let mut hints = Hints {
        family: libc::AF_INET,
        socktype: libc::SOCK_STREAM,
        flags: libc::AI_NUMERICHOST,
        ..Default::default()
    };
    let mut res = AddrInfoList::lookup(Some(host), None, &hints);
    if let Err(e) = res
        && (e == libc::EAI_NODATA || e == libc::EAI_NONAME)
    {
        hints.flags = 0;
        res = AddrInfoList::lookup(Some(host), None, &hints);
    }
    let shown = host.to_string_lossy();
    match res {
        Ok(list) => {
            let ai = list.first();
            // SAFETY: with AF_INET hints, ai_addr points at a sockaddr_in.
            let sin = unsafe { &*(ai.ai_addr as *const libc::sockaddr_in) };
            Ok(sin.sin_addr.s_addr.to_ne_bytes())
        }
        Err(e) => {
            let saved = errno();
            eprintln!("{shown}: {}", gai_strerror(e));
            if e == libc::EAI_SYSTEM {
                eprintln!("{shown}: {}", strerror(saved));
            }
            Err(SrcRouteError::UnknownHost(shown.into_owned()))
        }
    }
}

/// Build the source-route option for a socket of address family `family`.
pub fn sourceroute(family: c_int, arg: &OsStr) -> Result<SrcRouteOpt, SrcRouteError> {
    if family != libc::AF_INET {
        return Err(SrcRouteError::Syntax);
    }
    let b = arg.as_bytes();
    let mut i = 0;

    let mut buf = Vec::with_capacity(40);
    if b.first() == Some(&b'!') {
        i += 1;
        buf.push(IPOPT_SSRR);
    } else {
        buf.push(IPOPT_LSRR);
    }
    if b.get(i) != Some(&b'@') {
        return Err(SrcRouteError::Syntax);
    }
    i += 1;
    buf.push(0); // length, filled in below
    buf.push(4); // pointer

    let mut rest = &b[i..];
    let mut last_delim = 0u8;
    loop {
        // After a ':' the remainder is the final destination, verbatim.
        let (token, next) = if last_delim == b':' {
            (rest, None)
        } else {
            match rest.iter().position(|&c| matches!(c, b',' | b'@' | b':')) {
                Some(p) => {
                    last_delim = rest[p];
                    let mut n = &rest[p + 1..];
                    if last_delim == b',' && n.first() == Some(&b'@') {
                        n = &n[1..];
                    }
                    (&rest[..p], Some(n))
                }
                None => (rest, None),
            }
        };

        buf.extend_from_slice(&resolve_v4(token)?);

        match next {
            Some(n) => rest = n,
            None => break,
        }
        // Make sure there is space for the next address.
        if buf.len() + 4 > BUFSIZE {
            return Err(SrcRouteError::Syntax);
        }
    }

    // The C code stores the length in a (signed) char before comparing.
    let len = buf.len();
    if len <= 7 || len > i8::MAX as usize {
        return Err(SrcRouteError::Syntax);
    }
    buf[IPOPT_OLEN] = len as u8;
    buf.push(IPOPT_NOP); // 32-bit word align it

    Ok(SrcRouteOpt {
        level: libc::IPPROTO_IP,
        name: IP_OPTIONS,
        data: buf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loose_route() {
        let opt = sourceroute(libc::AF_INET, "@10.0.0.1@10.0.0.2:10.0.0.3".as_ref())
            .unwrap_or_else(|_| panic!("should parse"));
        assert_eq!(opt.level, libc::IPPROTO_IP);
        assert_eq!(
            opt.data,
            vec![
                IPOPT_LSRR, 15, 4, 10, 0, 0, 1, 10, 0, 0, 2, 10, 0, 0, 3, IPOPT_NOP
            ]
        );
    }

    #[test]
    fn strict_route_with_commas() {
        let opt = sourceroute(libc::AF_INET, "!@1.2.3.4,@5.6.7.8".as_ref())
            .unwrap_or_else(|_| panic!("should parse"));
        assert_eq!(
            opt.data,
            vec![IPOPT_SSRR, 11, 4, 1, 2, 3, 4, 5, 6, 7, 8, IPOPT_NOP]
        );
    }

    #[test]
    fn errors() {
        // Needs at least two addresses.
        assert_eq!(
            sourceroute(libc::AF_INET, "@1.2.3.4".as_ref()).err(),
            Some(SrcRouteError::Syntax)
        );
        // Must start with '@' (after an optional '!').
        assert_eq!(
            sourceroute(libc::AF_INET, "!1.2.3.4".as_ref()).err(),
            Some(SrcRouteError::Syntax)
        );
        assert_eq!(
            sourceroute(libc::AF_INET6, "@::1@::2".as_ref()).err(),
            Some(SrcRouteError::Syntax)
        );
    }
}
