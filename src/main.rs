//! nc: a Rust port of Apple's netcat (netcat-56), which is the OpenBSD
//! nc(1) rewrite with Apple-specific socket options.
//!
//! Original C implementation:
//!   Copyright (c) 2001 Eric Jackson <ericj@monkey.org>
//!   Re-written nc(1) for OpenBSD. Original implementation by
//!   *Hobbit* <hobbit@avian.org>.
//! See NOTICE for the full licenses of the original sources.

#[cfg(not(target_os = "macos"))]
compile_error!(
    "this port uses Darwin-only APIs (connectx, kqueue socket events, private socket options)"
);

mod config;
mod consts;
mod getopt;
mod net;
mod readwrite;
mod socks;
mod sourceroute;
mod util;

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use config::Config;
use net::Hints;

fn main() {
    // Rust ignores SIGPIPE by default; C nc is killed by it, so restore that.
    // SAFETY: resetting a signal disposition at startup.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };

    let mut args = std::env::args_os();
    let argv0 = args.next().unwrap_or_else(|| "nc".into());
    util::set_progname(&argv0);

    let cfg = config::parse_args(args.collect());
    std::process::exit(run(&cfg));
}

fn run(cfg: &Config) -> i32 {
    let hints = Hints {
        family: cfg.family,
        socktype: cfg.socktype(),
        protocol: cfg.protocol(),
        flags: if cfg.numeric { libc::AI_NUMERICHOST } else { 0 },
    };

    if cfg.listen {
        listen_mode(cfg, &hints)
    } else if cfg.family == libc::AF_UNIX {
        unix_client(cfg)
    } else {
        client_mode(cfg, &hints)
    }
}

fn listen_mode(cfg: &Config, hints: &Hints) -> i32 {
    let host = cfg.host.as_deref();
    let port = cfg.port.as_deref();
    let unix = cfg.family == libc::AF_UNIX;

    let unix_sock = if unix {
        Some(net::unix_listen(host.unwrap_or_default()).unwrap_or_else(|| util::err_bare(1)))
    } else {
        None
    };

    // Allow only one connection at a time, but stay alive with -k.
    loop {
        let listener = if unix {
            None
        } else {
            Some(net::local_listen(host, port, hints, cfg).unwrap_or_else(|| util::err_bare(1)))
        };
        let s = unix_sock
            .as_ref()
            .or(listener.as_ref())
            .expect("socket")
            .as_raw_fd();

        let conn: Option<OwnedFd> = if cfg.udp {
            // For UDP, peek at the first datagram to learn the peer, then
            // connect to it and use the regular functions.
            let mut buf = [0u8; 8192];
            // SAFETY: an all-zero sockaddr_storage is valid.
            let mut z: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of_val(&z) as libc::socklen_t;
            // SAFETY: buffers are valid for the given lengths.
            let rv = unsafe {
                libc::recvfrom(
                    s,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    1024,
                    libc::MSG_PEEK,
                    &mut z as *mut _ as *mut libc::sockaddr,
                    &mut len,
                )
            };
            if rv < 0 {
                util::err(1, "recvfrom");
            }
            // SAFETY: z/len were filled in by recvfrom.
            if unsafe { libc::connect(s, &z as *const _ as *const libc::sockaddr, len) } < 0 {
                util::err(1, "connect");
            }
            None // the listening socket itself is the connection
        } else {
            // SAFETY: an all-zero sockaddr_storage is valid.
            let mut cli: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of_val(&cli) as libc::socklen_t;
            // SAFETY: cli/len are valid output buffers.
            let fd =
                unsafe { libc::accept(s, &mut cli as *mut _ as *mut libc::sockaddr, &mut len) };
            // SAFETY: fd is a freshly accepted descriptor we now own.
            (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
        };

        let connfd = if cfg.udp {
            Some(s)
        } else {
            conn.as_ref().map(|c| c.as_raw_fd())
        };
        if let Some(fd) = connfd {
            readwrite::readwrite(fd, cfg);
        }
        drop(conn);
        drop(listener);

        if !cfg.keep_listening {
            break;
        }
    }
    0
}

fn unix_client(cfg: &Config) -> i32 {
    let path = cfg.host.as_deref().unwrap_or_default();
    match net::unix_connect(path) {
        Some(s) => {
            if !cfg.zero_io {
                readwrite::readwrite(s.as_raw_fd(), cfg);
            }
            0
        }
        None => 1,
    }
}

fn client_mode(cfg: &Config, hints: &Hints) -> i32 {
    let host = cfg.host.as_deref().unwrap_or_default();
    let ports = net::build_ports(cfg.port.as_deref().unwrap_or_default(), cfg);
    let mut ret = 1;
    let mut s: Option<OwnedFd> = None;

    // Cycle through the port list, connecting to each port.
    for port in &ports {
        drop(s.take()); // close the previous connection first

        s = if cfg.proxy.is_some() {
            socks::socks_connect(host, port, cfg)
        } else if !cfg.use_connect {
            net::remote_connectx(host, port, hints, cfg)
        } else {
            net::remote_connect(host, port, hints, cfg)
        };
        let Some(sock) = &s else { continue };
        let fd = sock.as_raw_fd();

        ret = 0;
        if cfg.verbose || cfg.zero_io {
            // For UDP, make sure we are connected.
            if cfg.udp && !net::udptest(fd) {
                ret = 1;
                continue;
            }
            // Don't look up port if -n.
            let sv = if cfg.numeric {
                None
            } else {
                net::service_name(port, cfg.proto_name())
            };
            eprintln!(
                "Connection to {} port {} [{}/{}] succeeded!",
                host.to_string_lossy(),
                port.to_string_lossy(),
                cfg.proto_name(),
                sv.as_deref().unwrap_or("*")
            );
        }
        if !cfg.zero_io {
            readwrite::readwrite(fd, cfg);
        }
    }
    drop(s);
    ret
}
