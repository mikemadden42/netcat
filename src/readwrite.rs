//! The data pump between the network socket and stdin/stdout, plus the
//! helpers it needs: full reads and writes with flow-advisory handling,
//! TOS-in-cmsg send/receive, telnet option refusal and the socket-event
//! monitor thread.

use std::mem;
use std::os::fd::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};

use libc::{c_int, c_void};

use crate::config::Config;
use crate::consts::*;
use crate::util::{err, errno, errx, perror, set_errno, warn};

// ---------------------------------------------------------------------------
// atomicio

static FLOWADV_KQ: AtomicI32 = AtomicI32::new(-1);

/// Got ENOBUFS: wait until the socket becomes writable again.
/// Returns 0 to retry, 1 on error, 2 on EOF.
fn wait_for_flowadv(fd: RawFd) -> i32 {
    let mut kq = FLOWADV_KQ.load(Ordering::Relaxed);
    if kq < 0 {
        // SAFETY: plain syscall.
        kq = unsafe { libc::kqueue() };
        if kq < 0 {
            errx(1, "failed to create kqueue for flow advisory");
        }
        FLOWADV_KQ.store(kq, Ordering::Relaxed);
    }
    // SAFETY: zeroed kevent structs are valid; pointers are to locals.
    unsafe {
        let mut change: libc::kevent = mem::zeroed();
        change.ident = fd as usize;
        change.filter = libc::EVFILT_WRITE;
        change.flags = libc::EV_ADD | libc::EV_ENABLE;
        if libc::kevent(kq, &change, 1, ptr::null_mut(), 0, ptr::null()) < 0 {
            return 1;
        }
        let mut ev: libc::kevent = mem::zeroed();
        if libc::kevent(kq, ptr::null(), 0, &mut ev, 1, ptr::null()) < 0 {
            return 1;
        }
        if ev.flags & libc::EV_EOF != 0 {
            return 2;
        }
    }
    0
}

/// Keep calling `f` until all of `len` bytes are transferred. Returns the
/// number of bytes moved; short counts mean EOF (errno = EPIPE) or error.
fn atomicio(fd: RawFd, len: usize, flowadv: bool, mut f: impl FnMut(usize) -> isize) -> usize {
    let mut pos = 0;
    while pos < len {
        match f(pos) {
            -1 => {
                let e = errno();
                if e == libc::EINTR || e == libc::EAGAIN {
                    continue;
                }
                if e == libc::ENOBUFS && flowadv && wait_for_flowadv(fd) == 0 {
                    continue;
                }
                return 0;
            }
            0 => {
                set_errno(libc::EPIPE);
                return pos;
            }
            n => pos += n as usize,
        }
    }
    pos
}

/// Write all of `buf` to `fd`.
pub fn write_all(fd: RawFd, buf: &[u8], flowadv: bool) -> usize {
    atomicio(fd, buf.len(), flowadv, |pos| {
        // SAFETY: buf[pos..] is a valid readable region.
        unsafe { libc::write(fd, buf[pos..].as_ptr() as *const c_void, buf.len() - pos) }
    })
}

/// Fill all of `buf` from `fd`.
pub fn read_exact(fd: RawFd, buf: &mut [u8]) -> usize {
    let len = buf.len();
    let base = buf.as_mut_ptr();
    atomicio(fd, len, false, |pos| {
        // SAFETY: base[pos..len] is a valid writable region.
        unsafe { libc::read(fd, base.add(pos) as *mut c_void, len - pos) }
    })
}

// ---------------------------------------------------------------------------
// TOS via control messages (--apple-tos-cmsg)

// SAFETY: CMSG_SPACE is pure arithmetic on its argument.
const CMSG_INT_SPACE: usize = unsafe { libc::CMSG_SPACE(mem::size_of::<c_int>() as u32) } as usize;

/// Send `buf` with the TOS/traffic class carried in a control message.
fn sendmsg_tos(fd: RawFd, buf: &[u8], tos: u8, family: c_int) -> isize {
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let mut ctrl = [0u8; CMSG_INT_SPACE];
    // SAFETY: msghdr/cmsghdr manipulation over correctly sized local buffers.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr() as *mut c_void;
        msg.msg_controllen = ctrl.len() as libc::socklen_t;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        let v6 = family == libc::AF_INET6;
        (*cmsg).cmsg_level = if v6 {
            libc::IPPROTO_IPV6
        } else {
            libc::IPPROTO_IP
        };
        (*cmsg).cmsg_type = if v6 { IPV6_TCLASS } else { IP_TOS };
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<c_int>() as u32);
        ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut c_int, tos as c_int);
        libc::sendmsg(fd, &msg, 0)
    }
}

/// Receive into `buf`, extracting the TOS/traffic class if present.
fn recvmsg_tos(fd: RawFd, buf: &mut [u8], tos: &mut c_int) -> isize {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let mut ctrl = [0u8; CMSG_INT_SPACE];
    // SAFETY: msghdr/cmsghdr walking over correctly sized local buffers.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr() as *mut c_void;
        msg.msg_controllen = ctrl.len() as libc::socklen_t;
        let n = libc::recvmsg(fd, &mut msg, 0);
        if n > 0 {
            let int_len = libc::CMSG_LEN(mem::size_of::<c_int>() as u32);
            let char_len = libc::CMSG_LEN(mem::size_of::<u8>() as u32);
            let mut cm = libc::CMSG_FIRSTHDR(&msg);
            while !cm.is_null() {
                let c = &*cm;
                if c.cmsg_len != 0 {
                    if c.cmsg_level == libc::IPPROTO_IPV6
                        && c.cmsg_type == IPV6_TCLASS
                        && c.cmsg_len == int_len
                    {
                        *tos = ptr::read_unaligned(libc::CMSG_DATA(cm) as *const c_int);
                    } else if c.cmsg_level == libc::IPPROTO_IP
                        && c.cmsg_type == IP_RECVTOS
                        && c.cmsg_len == char_len
                    {
                        *tos = *libc::CMSG_DATA(cm) as c_int;
                    }
                }
                cm = libc::CMSG_NXTHDR(&msg, cm);
            }
        }
        n
    }
}

/// Send to the network, via cmsg when --apple-tos-cmsg and a TOS are set.
/// Returns true if every byte was sent.
fn net_send(nfd: RawFd, buf: &[u8], cfg: &Config) -> bool {
    match cfg.tos {
        Some(tos) if cfg.tos_cmsg => {
            sendmsg_tos(nfd, buf, tos as u8, cfg.family) == buf.len() as isize
        }
        _ => write_all(nfd, buf, cfg.flowadv()) == buf.len(),
    }
}

// ---------------------------------------------------------------------------
// Telnet

/// Deal with RFC 854 WILL/WONT DO/DONT negotiation at the start of `buf`
/// by refusing everything.
fn atelnet(nfd: RawFd, buf: &[u8], cfg: &Config) {
    let mut p = 0;
    while p < buf.len() && buf[p] == IAC {
        let (Some(&cmd), Some(&opt)) = (buf.get(p + 1), buf.get(p + 2)) else {
            break; // truncated sequence
        };
        p += 3;
        let reply = match cmd {
            WILL | WONT => DONT,
            DO | DONT => WONT,
            _ => continue,
        };
        if !net_send(nfd, &[IAC, reply, opt], cfg) {
            warn("Write Error!");
        }
    }
}

// ---------------------------------------------------------------------------
// Socket events (--apple-sockev)

fn sockev_receive(sock: RawFd) {
    // SAFETY: plain syscall.
    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        errx(1, "failed to create kqueue");
    }
    const NAMES: &[(u32, &str)] = &[
        (NOTE_CONNRESET, "CONNRESET"),
        (NOTE_READCLOSED, "READCLOSED"),
        (NOTE_WRITECLOSED, "WRITECLOSED"),
        (NOTE_TIMEOUT, "TIMEOUT"),
        (NOTE_NOSRCADDR, "NOSRCADDR"),
        (NOTE_IFDENIED, "IFDENIED"),
        (NOTE_SUSPEND, "SUSPEND"),
        (NOTE_RESUME, "RESUME"),
        (NOTE_KEEPALIVE, "KEEPALIVE"),
        (NOTE_ADAPTIVE_WTIMO, "ADAPTIVE_WTIMO"),
        (NOTE_ADAPTIVE_RTIMO, "ADAPTIVE_RTIMO"),
        (NOTE_CONNECTED, "CONNECTED"),
        (NOTE_DISCONNECTED, "DISCONNECTED"),
        (NOTE_CONNINFO_UPDATED, "CONNINFO_UPDATED"),
    ];
    loop {
        // SAFETY: zeroed kevent structs are valid; pointers are to locals.
        let ev = unsafe {
            let mut change: libc::kevent = mem::zeroed();
            change.ident = sock as usize;
            change.filter = EVFILT_SOCK;
            change.flags = libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR;
            change.fflags = EVFILT_SOCK_ALL_MASK;
            let mut ev: libc::kevent = mem::zeroed();
            if libc::kevent(kq, &change, 1, &mut ev, 1, ptr::null()) < 0 {
                perror("kevent system call failed");
                return;
            }
            ev
        };
        let data = ev.data;
        for &(bit, name) in NAMES {
            if ev.fflags & bit != 0 {
                println!("Received {name} event, data 0x{data:x}");
            }
        }
        if ev.fflags & NOTE_NOTIFY_ACK != 0 {
            println!("Received NOTIFY_ACK event, data 0x{data:x}");
            let mut ack = TcpNotifyAckComplete::default();
            let mut len = mem::size_of::<TcpNotifyAckComplete>() as libc::socklen_t;
            // SAFETY: ack is a correctly sized output buffer.
            let rc = unsafe {
                libc::getsockopt(
                    sock,
                    libc::IPPROTO_TCP,
                    TCP_NOTIFY_ACKNOWLEDGEMENT,
                    &mut ack as *mut _ as *mut c_void,
                    &mut len,
                )
            };
            if rc != 0 {
                perror("getsockopt TCP_NOTIFY_ACKNOWLEDGEMENT failed: ");
            } else {
                println!(
                    "pending: {} complete: {} id: {} ",
                    ack.notify_pending, ack.notify_complete_count, ack.notify_complete_id[0]
                );
            }
        }
        if ev.flags & libc::EV_EOF != 0 {
            println!("reached EOF");
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// The main loop

/// Poll the network descriptor and stdin, copying network input to stdout
/// and stdin to the network, until the network side reaches EOF, an error
/// occurs, or the -w timeout expires.
pub fn readwrite(nfd: RawFd, cfg: &Config) {
    const PLEN: usize = 1024;
    let mut buf = [0u8; 8192];
    let stdin_fd: RawFd = libc::STDIN_FILENO;
    let stdout_fd: RawFd = libc::STDOUT_FILENO;
    let flowadv = cfg.flowadv();
    let mut notify_ack = cfg.notify_ack;
    let mut marker_id: c_int = 0;

    let sockev_thread = cfg.sockev.then(|| {
        std::thread::Builder::new()
            .spawn(move || sockev_receive(nfd))
            .unwrap_or_else(|e| errx(1, format!("pthread_create failed: {e}")))
    });

    let mut net_open = true;
    let mut stdin_open = !cfg.detach_stdin;
    // The shipping build uses select(2) with a timeout in seconds.
    let timeout_ms = cfg.timeout.map_or(-1, |t| t * 1000);

    while net_open {
        if cfg.interval > 0 {
            std::thread::sleep(std::time::Duration::from_secs(cfg.interval as u64));
        }

        let mut pfd = [
            libc::pollfd {
                fd: nfd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if stdin_open { stdin_fd } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: pfd is a valid array of two pollfds.
        let n = unsafe { libc::poll(pfd.as_mut_ptr(), 2, timeout_ms) };
        if n < 0 {
            let e = errno();
            // SAFETY: closing the descriptor before exiting, as the C code does.
            unsafe { libc::close(nfd) };
            set_errno(e);
            err(1, "Polling Error");
        }
        if n == 0 {
            return;
        }
        // select(2) reports EOF and errors as readable; poll(2) may report
        // only POLLHUP/POLLERR, so treat those as readable too.
        let readable =
            |p: &libc::pollfd| p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;

        if readable(&pfd[0]) {
            let n = if cfg.tos_cmsg {
                let mut tos: c_int = 0;
                let n = recvmsg_tos(nfd, &mut buf[..PLEN], &mut tos);
                if n < 0 {
                    return;
                }
                if n > 0 {
                    let tag = format!("[TOS: {tos}]");
                    if write_all(stdout_fd, tag.as_bytes(), flowadv) != tag.len() {
                        return;
                    }
                }
                n
            } else {
                // SAFETY: buf has at least PLEN bytes.
                let n = unsafe { libc::read(nfd, buf.as_mut_ptr() as *mut c_void, PLEN) };
                if n < 0 {
                    return;
                }
                n
            };

            if n == 0 {
                // SAFETY: plain syscall.
                unsafe { libc::shutdown(nfd, libc::SHUT_RD) };
                net_open = false;
            } else {
                let data = &buf[..n as usize];
                if cfg.telnet {
                    atelnet(nfd, data, cfg);
                }
                if write_all(stdout_fd, data, flowadv) != data.len() {
                    return;
                }
            }
        }

        if stdin_open && readable(&pfd[1]) {
            // SAFETY: buf has at least PLEN bytes.
            let n = unsafe { libc::read(stdin_fd, buf.as_mut_ptr() as *mut c_void, PLEN) };
            if n < 0 {
                return;
            }
            if n == 0 {
                // SAFETY: plain syscall.
                unsafe { libc::shutdown(nfd, libc::SHUT_WR) };
                stdin_open = false;
            } else {
                let data = &buf[..n as usize];
                if cfg.crlf && data.last() == Some(&b'\n') {
                    if !net_send(nfd, &data[..data.len() - 1], cfg) || !net_send(nfd, b"\r\n", cfg)
                    {
                        return;
                    }
                } else if !net_send(nfd, data, cfg) {
                    return;
                }
                if notify_ack {
                    marker_id += 1;
                    if !crate::net::setsockopt(
                        nfd,
                        libc::IPPROTO_TCP,
                        TCP_NOTIFY_ACKNOWLEDGEMENT,
                        &marker_id,
                    ) {
                        perror("setsockopt TCP_NOTIFY_ACKNOWLEDGEMENT failed");
                        notify_ack = false;
                    }
                }
            }
        }
    }

    if let Some(t) = sockev_thread
        && t.join().is_err()
    {
        errx(1, "pthread_join failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn telnet_refuses_options() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let cfg = Config::default();
        atelnet(a.as_raw_fd(), &[IAC, WILL, 1, IAC, DO, 3, b'h', b'i'], &cfg);
        drop(a);
        let mut out = Vec::new();
        b.read_to_end(&mut out).unwrap();
        assert_eq!(out, vec![IAC, DONT, 1, IAC, WONT, 3]);
    }

    #[test]
    fn telnet_truncated_sequence_is_safe() {
        let (a, mut b) = UnixStream::pair().unwrap();
        atelnet(a.as_raw_fd(), &[IAC, WILL], &Config::default());
        drop(a);
        let mut out = Vec::new();
        b.read_to_end(&mut out).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn full_read_write() {
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(write_all(a.as_raw_fd(), b"hello", false), 5);
        let mut buf = [0u8; 5];
        assert_eq!(read_exact(b.as_raw_fd(), &mut buf), 5);
        assert_eq!(&buf, b"hello");
        drop(a);
        // Short read at EOF.
        let mut buf = [0u8; 2];
        assert_eq!(read_exact(b.as_raw_fd(), &mut buf), 0);
    }
}
