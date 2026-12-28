//! Socket setup: name resolution, connecting, listening, socket options and
//! the port list.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use libc::{c_int, c_void, socklen_t};

use crate::config::Config;
use crate::consts::*;
use crate::sourceroute::sourceroute;
use crate::util::{self, err, errx, perror, warn};

pub const PORT_MAX: u32 = 65535;

// ---------------------------------------------------------------------------
// getaddrinfo(3)

#[derive(Clone, Copy, Default, Debug)]
pub struct Hints {
    pub family: c_int,
    pub socktype: c_int,
    pub protocol: c_int,
    pub flags: c_int,
}

/// An owned `struct addrinfo` list.
pub struct AddrInfoList(*mut libc::addrinfo);

impl AddrInfoList {
    pub fn lookup(
        host: Option<&OsStr>,
        port: Option<&OsStr>,
        hints: &Hints,
    ) -> Result<Self, c_int> {
        let h = host.map(util::cstring);
        let p = port.map(util::cstring);
        // SAFETY: an all-zero addrinfo is a valid hints value.
        let mut ai: libc::addrinfo = unsafe { mem::zeroed() };
        ai.ai_family = hints.family;
        ai.ai_socktype = hints.socktype;
        ai.ai_protocol = hints.protocol;
        ai.ai_flags = hints.flags;
        let mut res = ptr::null_mut();
        // SAFETY: all pointers are valid or NULL; res receives an owned list.
        let rc = unsafe {
            libc::getaddrinfo(
                h.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                p.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
                &ai,
                &mut res,
            )
        };
        if rc != 0 {
            return Err(rc);
        }
        Ok(AddrInfoList(res))
    }

    /// Like `lookup`, but `errx(1, "getaddrinfo: ...")` on failure.
    pub fn lookup_or_die(host: Option<&OsStr>, port: Option<&OsStr>, hints: &Hints) -> Self {
        Self::lookup(host, port, hints)
            .unwrap_or_else(|e| errx(1, format!("getaddrinfo: {}", gai_strerror(e))))
    }

    pub fn iter(&self) -> impl Iterator<Item = &libc::addrinfo> {
        let mut cur = self.0;
        std::iter::from_fn(move || {
            // SAFETY: cur is either NULL or a node of the list we own.
            let node = unsafe { cur.as_ref()? };
            cur = node.ai_next;
            Some(node)
        })
    }

    pub fn first(&self) -> &libc::addrinfo {
        // getaddrinfo never returns success with an empty list.
        self.iter().next().expect("empty addrinfo list")
    }
}

impl Drop for AddrInfoList {
    fn drop(&mut self) {
        // SAFETY: self.0 came from getaddrinfo and is freed exactly once.
        unsafe { libc::freeaddrinfo(self.0) };
    }
}

pub fn gai_strerror(code: c_int) -> String {
    // SAFETY: gai_strerror returns a static NUL-terminated string.
    unsafe { CStr::from_ptr(libc::gai_strerror(code)) }
        .to_string_lossy()
        .into_owned()
}

// ---------------------------------------------------------------------------
// Socket option helpers

pub fn setsockopt<T>(fd: RawFd, level: c_int, name: c_int, val: &T) -> bool {
    // SAFETY: val points to a live T of the given size.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            val as *const T as *const c_void,
            mem::size_of::<T>() as socklen_t,
        ) == 0
    }
}

pub fn setsockopt_bytes(fd: RawFd, level: c_int, name: c_int, val: &[u8]) -> bool {
    // SAFETY: val is a valid buffer of the given length.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            val.as_ptr() as *const c_void,
            val.len() as socklen_t,
        ) == 0
    }
}

fn socket(family: c_int, socktype: c_int, protocol: c_int) -> Option<OwnedFd> {
    // SAFETY: plain syscall.
    let fd = unsafe { libc::socket(family, socktype, protocol) };
    // SAFETY: fd is a freshly created descriptor we now own.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Apply the socket options requested on the command line.
pub fn set_common_sockopts(fd: RawFd, af: c_int, cfg: &Config) {
    let one: c_int = 1;
    let sol = libc::SOL_SOCKET;
    let tcp = libc::IPPROTO_TCP;

    if cfg.so_debug && !setsockopt(fd, sol, libc::SO_DEBUG, &one) {
        err(1, "SO_DEBUG");
    }
    if cfg.recv_anyif && !setsockopt(fd, sol, SO_RECV_ANYIF, &one) {
        err(1, "SO_RECV_ANYIF");
    }
    if cfg.awdl_unrestricted && !setsockopt(fd, sol, SO_AWDL_UNRESTRICTED, &one) {
        err(1, "SO_AWDL_UNRESTRICTED");
    }
    if cfg.intcoproc_allow && !setsockopt(fd, sol, SO_INTCOPROC_ALLOW, &one) {
        err(1, "SO_INTCOPROC_ALLOW");
    }
    if cfg.boundif.is_some() && (cfg.listen || cfg.use_connect) {
        // Socket family could be AF_UNSPEC, so try both.
        let ifscope = cfg.ifscope as c_int;
        if !setsockopt(fd, libc::IPPROTO_IP, IP_BOUND_IF, &ifscope)
            && !setsockopt(fd, libc::IPPROTO_IPV6, IPV6_BOUND_IF, &ifscope)
        {
            err(1, "{IP,IPV6}_BOUND_IF");
        }
    }
    if cfg.no_cellular && !setsockopt(fd, sol, SO_RESTRICTIONS, &SO_RESTRICT_DENY_CELLULAR) {
        err(1, "SO_RESTRICTIONS: SO_RESTRICT_DENY_CELLULAR");
    }
    if cfg.no_expensive && !setsockopt(fd, sol, SO_RESTRICTIONS, &SO_RESTRICT_DENY_EXPENSIVE) {
        err(1, "SO_RESTRICTIONS: SO_RESTRICT_DENY_EXPENSIVE");
    }
    if let Some((name, v)) = &cfg.netsvctype
        && !setsockopt(fd, sol, SO_NET_SERVICE_TYPE, v)
    {
        err(
            1,
            format!("SO_NET_SERVICE_TYPE netsvctype_optarg {name} netsvctype {v}"),
        );
    }
    if let Some(tc) = cfg.tclass
        && !setsockopt(fd, sol, SO_TRAFFIC_CLASS, &tc)
    {
        err(1, "SO_TRAFFIC_CLASS");
    }
    if let Some(v) = cfg.conn_timeout
        && !setsockopt(fd, tcp, TCP_CONNECTIONTIMEOUT, &v)
    {
        err(1, "TCP_CONNECTIONTIMEOUT");
    }
    if (cfg.keepidle.is_some() || cfg.keepintvl.is_some() || cfg.keepcnt.is_some())
        && !setsockopt(fd, sol, libc::SO_KEEPALIVE, &one)
    {
        err(1, "SO_KEEPALIVE");
    }
    if let Some(v) = cfg.keepidle
        && !setsockopt(fd, tcp, TCP_KEEPALIVE, &v)
    {
        err(1, "TCP_KEEPALIVE");
    }
    if let Some(v) = cfg.keepintvl
        && !setsockopt(fd, tcp, TCP_KEEPINTVL, &v)
    {
        err(1, "TCP_KEEPINTVL");
    }
    if let Some(v) = cfg.keepcnt
        && !setsockopt(fd, tcp, TCP_KEEPCNT, &v)
    {
        err(1, "TCP_KEEPCNT");
    }
    if let Some(v) = cfg.kao
        && !setsockopt(fd, tcp, TCP_KEEPALIVE_OFFLOAD, &v)
    {
        err(1, "TCP_KEEPALIVE_OFFLOAD");
    }
    if let Some(v) = cfg.adaptive_rtimo
        && !setsockopt(fd, tcp, TCP_ADAPTIVE_READ_TIMEOUT, &v)
    {
        err(1, "TCP_ADAPTIVE_READ_TIMEOUT");
    }
    if let Some(v) = cfg.adaptive_wtimo
        && !setsockopt(fd, tcp, TCP_ADAPTIVE_WRITE_TIMEOUT, &v)
    {
        err(1, "TCP_ADAPTIVE_WRITE_TIMEOUT");
    }
    if let Some(pid) = cfg.delegate_pid
        && !setsockopt(fd, sol, SO_DELEGATED, &pid)
    {
        err(1, "SO_DELEGATED");
    }
    if let Some(uuid) = &cfg.delegate_uuid
        && !setsockopt_bytes(fd, sol, SO_DELEGATED_UUID, uuid)
    {
        err(1, "SO_DELEGATED_UUID");
    }
    if cfg.ext_bk_idle && !setsockopt(fd, sol, SO_EXTENDED_BK_IDLE, &one) {
        err(1, "SO_EXTENDED_BK_IDLE");
    }
    if let Some(v) = cfg.nowakefromsleep {
        if !setsockopt(fd, sol, SO_NOWAKEFROMSLEEP, &v) {
            err(1, "SO_NOWAKEFROMSLEEP");
        }
        if v > 1 && !setsockopt(fd, sol, SO_WANT_KEV_SOCKET_CLOSED, &one) {
            err(1, "SO_WANT_KEV_SOCKET_CLOSED");
        }
    }
    if let Some(v) = cfg.ecn_mode
        && !setsockopt(fd, tcp, TCP_ECN_MODE, &v)
    {
        err(1, "TCP_ECN_MODE");
    }
    let (ip_level, tos_opt, recv_opt) = if af == libc::AF_INET6 {
        (libc::IPPROTO_IPV6, IPV6_TCLASS, IPV6_RECVTCLASS)
    } else {
        (libc::IPPROTO_IP, IP_TOS, IP_RECVTOS)
    };
    if let Some(tos) = cfg.tos
        && !cfg.tos_cmsg
        && !setsockopt(fd, ip_level, tos_opt, &tos)
    {
        err(1, "set IP ToS");
    }
    if cfg.tos_cmsg
        && (af == libc::AF_INET6 || af == libc::AF_INET)
        && !setsockopt(fd, ip_level, recv_opt, &one)
    {
        err(
            1,
            if af == libc::AF_INET6 {
                "set IPV6_RECVTCLASS"
            } else {
                "set IP_RECVTOS"
            },
        );
    }
    if cfg.tcp_maxseg != 0 && !setsockopt(fd, tcp, TCP_MAXSEG, &cfg.tcp_maxseg) {
        err(1, "set TCP_MAXSEG");
    }
}

// ---------------------------------------------------------------------------
// Connecting and listening

fn bind_hints(family: c_int, cfg: &Config) -> Hints {
    Hints {
        family,
        socktype: cfg.socktype(),
        protocol: cfg.protocol(),
        flags: libc::AI_PASSIVE,
    }
}

/// Resolve the local address requested with -s / -p, if any.
fn local_bind_addr(family: c_int, cfg: &Config) -> Option<AddrInfoList> {
    if cfg.source_addr.is_none() && cfg.local_port.is_none() {
        return None;
    }
    Some(AddrInfoList::lookup_or_die(
        cfg.source_addr.as_deref(),
        cfg.local_port.as_deref(),
        &bind_hints(family, cfg),
    ))
}

/// Returns a socket connected to a remote host using connect(2) (-O).
/// Binds to a local port or source address if needed.
pub fn remote_connect(host: &OsStr, port: &OsStr, hints: &Hints, cfg: &Config) -> Option<OwnedFd> {
    let res = AddrInfoList::lookup_or_die(Some(host), Some(port), hints);

    for ai in res.iter() {
        let Some(s) = socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol) else {
            continue;
        };
        let fd = s.as_raw_fd();

        if let Some(ares) = local_bind_addr(ai.ai_family, cfg) {
            let a = ares.first();
            // SAFETY: a.ai_addr/ai_addrlen describe a valid sockaddr.
            if unsafe { libc::bind(fd, a.ai_addr, a.ai_addrlen) } < 0 {
                errx(1, format!("bind failed: {}", util::strerror(util::errno())));
            }
        }

        if cfg.srcroute {
            let hosts = cfg.srcroute_hosts.as_deref().unwrap_or_default();
            match sourceroute(res.first().ai_family, hosts) {
                Ok(opt) => {
                    if !setsockopt_bytes(fd, opt.level, opt.name, &opt.data) {
                        perror("setsockopt (source route)");
                    }
                }
                Err(_) => {
                    warn(format!(
                        "bad source route option: {}",
                        hosts.to_string_lossy()
                    ));
                }
            }
        }

        if !cfg.sockopts_after {
            set_common_sockopts(fd, ai.ai_family, cfg);
        }

        // SAFETY: ai.ai_addr/ai_addrlen describe a valid sockaddr.
        if unsafe { libc::connect(fd, ai.ai_addr, ai.ai_addrlen) } == 0 {
            if cfg.sockopts_after {
                set_common_sockopts(fd, ai.ai_family, cfg);
            }
            return Some(s);
        } else if cfg.verbose {
            warn(format!(
                "connect to {} port {} ({}) failed",
                host.to_string_lossy(),
                port.to_string_lossy(),
                cfg.proto_name()
            ));
        }
    }
    None
}

/// Returns a socket connected to a remote host using connectx(2), which
/// also allows choosing the outgoing interface (-b).
pub fn remote_connectx(host: &OsStr, port: &OsStr, hints: &Hints, cfg: &Config) -> Option<OwnedFd> {
    let res = AddrInfoList::lookup_or_die(Some(host), Some(port), hints);

    for ai in res.iter() {
        let Some(s) = socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol) else {
            warn(format!(
                "socket({},{},{}) failed",
                ai.ai_family, ai.ai_socktype, ai.ai_protocol
            ));
            continue;
        };
        let fd = s.as_raw_fd();

        let ares = local_bind_addr(ai.ai_family, cfg);

        if !cfg.sockopts_after {
            set_common_sockopts(fd, ai.ai_family, cfg);
        }

        let mut sa = libc::sa_endpoints_t {
            sae_srcif: cfg.ifscope,
            sae_srcaddr: ptr::null(),
            sae_srcaddrlen: 0,
            sae_dstaddr: ai.ai_addr,
            sae_dstaddrlen: ai.ai_addrlen,
        };
        if let Some(a) = &ares {
            let a = a.first();
            sa.sae_srcaddr = a.ai_addr;
            sa.sae_srcaddrlen = a.ai_addrlen;
        }
        let mut cid: libc::sae_connid_t = libc::SAE_CONNID_ANY;
        // SAFETY: sa points at valid sockaddrs that outlive the call.
        let rc = unsafe {
            libc::connectx(
                fd,
                &sa,
                libc::SAE_ASSOCID_ANY,
                0,
                ptr::null(),
                0,
                ptr::null_mut(),
                &mut cid,
            )
        };

        if rc == 0 {
            if cfg.sockopts_after {
                set_common_sockopts(fd, ai.ai_family, cfg);
            }
            return Some(s);
        } else if cfg.verbose {
            warn(format!(
                "connectx to {} port {} ({}) failed",
                host.to_string_lossy(),
                port.to_string_lossy(),
                cfg.proto_name()
            ));
        }
    }
    None
}

/// Returns a socket bound to a local port (and address, if given); for TCP
/// it is also listening.
pub fn local_listen(
    host: Option<&OsStr>,
    port: Option<&OsStr>,
    hints: &Hints,
    cfg: &Config,
) -> Option<OwnedFd> {
    let mut hints = *hints;
    // Allow nodename to be null.
    hints.flags |= libc::AI_PASSIVE;
    // When binding to a wildcard address, default to IPv4.
    if host.is_none() && hints.family == libc::AF_UNSPEC {
        hints.family = libc::AF_INET;
    }

    let res = AddrInfoList::lookup_or_die(host, port, &hints);
    let one: c_int = 1;
    let mut bound = None;

    for ai in res.iter() {
        let Some(s) = socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol) else {
            continue;
        };
        let fd = s.as_raw_fd();

        if !cfg.no_reuseport && !setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one) {
            util::err_bare(1);
        }
        if !cfg.sockopts_after {
            set_common_sockopts(fd, ai.ai_family, cfg);
        }
        // SAFETY: ai.ai_addr/ai_addrlen describe a valid sockaddr.
        if unsafe { libc::bind(fd, ai.ai_addr, ai.ai_addrlen) } == 0 {
            if cfg.sockopts_after {
                set_common_sockopts(fd, ai.ai_family, cfg);
            }
            bound = Some(s);
            break;
        }
    }

    if let Some(s) = &bound
        && !cfg.udp
        // SAFETY: plain syscall on a descriptor we own.
        && unsafe { libc::listen(s.as_raw_fd(), 1) } < 0
    {
        err(1, "listen");
    }
    bound
}

fn sockaddr_un(path: &OsStr) -> Option<(libc::sockaddr_un, socklen_t)> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: an all-zero sockaddr_un is valid.
    let mut sun: libc::sockaddr_un = unsafe { mem::zeroed() };
    sun.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.len() >= sun.sun_path.len() {
        util::set_errno(libc::ENAMETOOLONG);
        return None;
    }
    for (dst, &src) in sun.sun_path.iter_mut().zip(bytes) {
        *dst = src as libc::c_char;
    }
    // SUN_LEN
    let len = mem::size_of::<libc::sockaddr_un>() - sun.sun_path.len() + bytes.len();
    sun.sun_len = len as u8;
    Some((sun, len as socklen_t))
}

/// Returns a socket connected to a local unix socket.
pub fn unix_connect(path: &OsStr) -> Option<OwnedFd> {
    let s = socket(libc::AF_UNIX, libc::SOCK_STREAM, 0)?;
    // SAFETY: plain syscall on a descriptor we own.
    unsafe { libc::fcntl(s.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    let (sun, len) = sockaddr_un(path)?;
    // SAFETY: sun is a valid sockaddr_un of length len.
    let rc = unsafe {
        libc::connect(
            s.as_raw_fd(),
            &sun as *const _ as *const libc::sockaddr,
            len,
        )
    };
    (rc == 0).then_some(s)
}

/// Create a unix domain socket and listen on it.
pub fn unix_listen(path: &OsStr) -> Option<OwnedFd> {
    let s = socket(libc::AF_UNIX, libc::SOCK_STREAM, 0)?;
    let (sun, len) = sockaddr_un(path)?;
    let fd = s.as_raw_fd();
    // SAFETY: sun is a valid sockaddr_un of length len.
    if unsafe { libc::bind(fd, &sun as *const _ as *const libc::sockaddr, len) } < 0 {
        return None;
    }
    // SAFETY: plain syscall.
    if unsafe { libc::listen(fd, 5) } < 0 {
        return None;
    }
    Some(s)
}

/// Do a few writes to see if the UDP port is there.
/// XXX - Better way of doing this? Doesn't work for IPv6.
pub fn udptest(fd: RawFd) -> bool {
    let mut ok = false;
    for _ in 0..=3 {
        // SAFETY: writing one byte from a static buffer.
        ok = unsafe { libc::write(fd, b"X".as_ptr() as *const c_void, 1) } == 1;
    }
    ok
}

/// Look up the service name for a port, like getservbyport(3).
pub fn service_name(port: &OsStr, proto: &str) -> Option<String> {
    let p = util::atoi(&port.to_string_lossy());
    let proto = CString::new(proto).unwrap();
    // getservbyport takes the port in network byte order.
    let nport = (p as u16).to_be() as c_int;
    // SAFETY: proto is NUL-terminated; the result points at static storage.
    let sv = unsafe { libc::getservbyport(nport, proto.as_ptr()) };
    if sv.is_null() {
        return None;
    }
    // SAFETY: s_name is a valid NUL-terminated string.
    Some(
        unsafe { CStr::from_ptr((*sv).s_name) }
            .to_string_lossy()
            .into_owned(),
    )
}

// ---------------------------------------------------------------------------
// Port list

fn parse_port(s: &str) -> u32 {
    let p = util::strtoul(s, 10);
    let v = p.value as i32;
    if v <= 0 || v as u32 > PORT_MAX || !p.complete {
        errx(1, "port range not valid");
    }
    v as u32
}

/// Build the list of ports to try: a single port, or an inclusive `lo-hi`
/// range (optionally shuffled with -r).
pub fn build_ports(spec: &OsStr, cfg: &Config) -> Vec<OsString> {
    let spec = spec.to_string_lossy();
    match spec.split_once('-') {
        Some((lo, hi)) => {
            if cfg.listen {
                errx(1, "Cannot use -l with multiple ports!");
            }
            let hi = parse_port(hi);
            let lo = parse_port(lo);
            let (lo, hi) = if lo > hi { (hi, lo) } else { (lo, hi) };
            let mut ports: Vec<OsString> = (lo..=hi).map(|p| p.to_string().into()).collect();
            if cfg.random_ports {
                // Fisher-Yates shuffle.
                for i in (1..ports.len()).rev() {
                    // SAFETY: plain libc call.
                    let j = unsafe { libc::arc4random_uniform(i as u32 + 1) } as usize;
                    ports.swap(i, j);
                }
            }
            ports
        }
        None => {
            parse_port(&spec);
            vec![OsString::from(spec.into_owned())]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_ranges() {
        let cfg = Config::default();
        assert_eq!(build_ports("80".as_ref(), &cfg), vec![OsString::from("80")]);
        let r = build_ports("25-22".as_ref(), &cfg);
        assert_eq!(r, ["22", "23", "24", "25"].map(OsString::from).to_vec());

        let cfg = Config {
            random_ports: true,
            ..Default::default()
        };
        let mut r = build_ports("1-50".as_ref(), &cfg);
        r.sort_by_key(|p| p.to_string_lossy().parse::<u32>().unwrap());
        assert_eq!(r.len(), 50);
        assert_eq!(r[0], "1");
        assert_eq!(r[49], "50");
        // A one-port range with -r used to divide by zero in C.
        assert_eq!(build_ports("7-7".as_ref(), &cfg), vec![OsString::from("7")]);
    }
}
