//! Command-line parsing. Mirrors the option handling in `main()` of the C
//! netcat.c, including its validation order and diagnostics.

use std::ffi::{CString, OsString};

use crate::consts::*;
use crate::getopt::{GetoptLong, HasArg, Item, LongOption, Opt};
use crate::util::{self, errx, strtol, strtoul, warnx};

pub const USAGE_TEXT: &str = include_str!("usage.txt");
pub const HELP_TEXT: &str = include_str!("help.txt");

/// Proxy protocol selected with -X.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProto {
    Socks4,
    Socks5,
    HttpConnect,
}

/// Everything the C version kept in global variables.
#[derive(Debug, Default)]
pub struct Config {
    // Classic OpenBSD options.
    pub crlf: bool,                    // -c
    pub detach_stdin: bool,            // -d
    pub interval: i32,                 // -i
    pub keep_listening: bool,          // -k
    pub listen: bool,                  // -l
    pub numeric: bool,                 // -n
    pub local_port: Option<OsString>,  // -p
    pub random_ports: bool,            // -r
    pub source_addr: Option<OsString>, // -s
    pub telnet: bool,                  // -t
    pub udp: bool,                     // -u
    pub verbose: bool,                 // -v
    pub zero_io: bool,                 // -z
    pub so_debug: bool,                // -D
    /// -w, in seconds (the shipping build uses select(2), so no ms scaling).
    pub timeout: Option<i32>,
    pub family: i32, // -4 / -6 / -U

    // Proxy (-x / -X).
    pub proxy: Option<(OsString, Option<OsString>)>,
    pub proxy_proto: Option<ProxyProto>,

    // Apple extensions.
    pub recv_anyif: bool,          // -A
    pub awdl_unrestricted: bool,   // -a
    pub intcoproc_allow: bool,     // -m
    pub boundif: Option<OsString>, // -b
    pub ifscope: u32,
    pub no_cellular: bool,           // -C
    pub no_expensive: bool,          // -E
    pub tclass: Option<i32>,         // -K
    pub use_flowadv: bool,           // cleared by -F
    pub conn_timeout: Option<i32>,   // -G
    pub keepidle: Option<i32>,       // -H
    pub keepintvl: Option<i32>,      // -I
    pub keepcnt: Option<i32>,        // -J
    pub adaptive_rtimo: Option<i32>, // -L
    pub adaptive_wtimo: Option<i32>, // -N
    pub sockopts_after: bool,        // -o
    pub use_connect: bool,           // -O (plain connect(2) instead of connectx(2))
    pub delegate_pid: Option<libc::pid_t>,
    pub delegate_uuid: Option<[u8; 16]>,
    pub ext_bk_idle: bool,
    pub nowakefromsleep: Option<i32>,
    pub ecn_mode: Option<i32>,
    pub kao: Option<i32>,
    pub tos: Option<i32>, // -T / --apple-tos
    pub tos_cmsg: bool,
    pub netsvctype: Option<(String, i32)>,
    pub no_reuseport: bool,
    pub tcp_maxseg: i32,
    pub sockev: bool,
    pub notify_ack: bool,

    // Source routing, detected from the hostname syntax.
    pub srcroute: bool,
    pub srcroute_hosts: Option<OsString>,

    // Operands.
    pub host: Option<OsString>,
    pub port: Option<OsString>,
}

impl Config {
    pub fn proto_name(&self) -> &'static str {
        if self.udp { "udp" } else { "tcp" }
    }

    pub fn socktype(&self) -> i32 {
        if self.udp {
            libc::SOCK_DGRAM
        } else {
            libc::SOCK_STREAM
        }
    }

    pub fn protocol(&self) -> i32 {
        if self.udp {
            libc::IPPROTO_UDP
        } else {
            libc::IPPROTO_TCP
        }
    }

    /// Whether ENOBUFS on a write should wait for a flow advisory.
    pub fn flowadv(&self) -> bool {
        self.udp && self.use_flowadv
    }
}

pub fn usage(exit: bool) {
    eprint!("{USAGE_TEXT}");
    if exit {
        std::process::exit(1);
    }
}

fn help() -> ! {
    usage(false);
    eprint!("{HELP_TEXT}");
    std::process::exit(1);
}

const SHORTOPTS: &str = "46AacDCb:dEhi:jFG:H:I:J:K:L:klnN:Oop:rSs:T:tUuvw:X:x:z";

macro_rules! lo {
    ($name:expr, $arg:ident, $opt:expr) => {
        LongOption {
            name: $name,
            has_arg: HasArg::$arg,
            opt: $opt,
        }
    };
}

const LONGOPTS: &[LongOption] = &[
    lo!("apple-resvd-0", No, Opt::Short(b'4')),
    lo!("apple-resvd-1", No, Opt::Short(b'6')),
    lo!("apple-recv-anyif", No, Opt::Short(b'A')),
    lo!("apple-awdl-unres", No, Opt::Short(b'a')),
    lo!("apple-boundif", Required, Opt::Short(b'b')),
    lo!("apple-no-cellular", No, Opt::Short(b'C')),
    lo!("apple-resvd-2", No, Opt::Short(b'c')),
    lo!("apple-resvd-3", No, Opt::Short(b'D')),
    lo!("apple-resvd-4", No, Opt::Short(b'd')),
    lo!("apple-no-expensive", No, Opt::Short(b'E')),
    lo!("apple-no-flowadv", No, Opt::Short(b'F')),
    lo!("apple-tcp-timeout", Required, Opt::Short(b'G')),
    lo!("apple-tcp-keepalive", Required, Opt::Short(b'H')),
    lo!("apple-resvd-5", No, Opt::Short(b'h')),
    lo!("apple-resvd-6", Required, Opt::Short(b'i')),
    lo!("apple-tcp-keepintvl", Required, Opt::Short(b'I')),
    lo!("apple-tcp-keepcnt", Required, Opt::Short(b'J')),
    lo!("apple-tclass", Required, Opt::Short(b'K')),
    lo!("apple-resvd-7", No, Opt::Short(b'k')),
    lo!("apple-resvd-8", No, Opt::Short(b'l')),
    lo!("apple-tcp-adp-rtimo", Required, Opt::Short(b'L')),
    lo!("apple-intcoproc-allow", No, Opt::Short(b'm')),
    lo!("apple-initcoproc-allow", No, Opt::Short(b'm')), // historical typo
    lo!("apple-tcp-adp-wtimo", Required, Opt::Short(b'N')),
    lo!("apple-resvd-9", No, Opt::Short(b'n')),
    lo!("apple-setsockopt-later", No, Opt::Short(b'o')),
    lo!("apple-no-connectx", No, Opt::Short(b'O')),
    lo!("apple-resvd-10", Required, Opt::Short(b'p')),
    lo!("apple-delegate-pid", Required, Opt::Long("delegate-pid")),
    lo!("apple-delegate-uuid", Required, Opt::Long("delegate-uuid")),
    lo!("apple-resvd-11", No, Opt::Short(b'r')),
    lo!("apple-resvd-12", Required, Opt::Short(b's')),
    lo!("apple-tos", Required, Opt::Short(b'T')),
    lo!("apple-tos-cmsg", No, Opt::Long("tos-cmsg")),
    lo!("apple-resvd-14", No, Opt::Short(b't')),
    lo!("apple-resvd-15", No, Opt::Short(b'U')),
    lo!("apple-resvd-16", No, Opt::Short(b'u')),
    lo!("apple-resvd-17", No, Opt::Short(b'v')),
    lo!("apple-resvd-18", Required, Opt::Short(b'w')),
    lo!("apple-resvd-19", Required, Opt::Short(b'X')),
    lo!("apple-resvd-20", Required, Opt::Short(b'x')),
    lo!("apple-resvd-21", No, Opt::Short(b'z')),
    lo!("apple-ext-bk-idle", No, Opt::Long("ext-bk-idle")),
    lo!(
        "apple-nowakefromsleep",
        Required,
        Opt::Long("nowakefromsleep")
    ),
    lo!("apple-ecn", Required, Opt::Long("ecn")),
    lo!("apple-kao", Required, Opt::Long("kao")),
    lo!("apple-sockev", No, Opt::Long("sockev")),
    lo!("apple-notify-ack", No, Opt::Long("notify-ack")),
    lo!("apple-netsvctype", Required, Opt::Long("netsvctype")),
    lo!("apple-no-reuseport", No, Opt::Long("no-reuseport")),
    lo!("apple-tcp-maxseg", Required, Opt::Long("tcp-maxseg")),
];

/// Parse a non-negative `int` option the way the C code does:
/// `(int)strtol(optarg, &endp, 10)`, rejecting negatives and trailing junk.
fn nonneg_int(arg: &str, msg: &str) -> i32 {
    let p = strtol(arg, 10);
    let v = p.value as i32;
    if v < 0 || !p.complete {
        errx(1, msg);
    }
    v
}

fn eq_ic(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Fallback for names not in a table: `(int)strtol(str, &end, 0)` or -1.
fn numeric_or_invalid(s: &str) -> i32 {
    let p = strtol(s, 0);
    if p.complete { p.value as i32 } else { -1 }
}

pub fn str2sotc(s: &str) -> i32 {
    const TABLE: &[(&str, i32)] = &[
        ("BK_SYS", SO_TC_BK_SYS),
        ("BK", SO_TC_BK),
        ("BE", SO_TC_BE),
        ("RD", SO_TC_RD),
        ("OAM", SO_TC_OAM),
        ("AV", SO_TC_AV),
        ("RV", SO_TC_RV),
        ("VI", SO_TC_VI),
        ("VO", SO_TC_VO),
        ("CTL", SO_TC_CTL),
    ];
    if s.is_empty() {
        return -1;
    }
    TABLE
        .iter()
        .find(|(n, _)| eq_ic(s, n))
        .map(|&(_, v)| v)
        .unwrap_or_else(|| numeric_or_invalid(s))
}

pub fn str2netservicetype(s: &str) -> i32 {
    const TABLE: &[(&str, i32)] = &[
        ("BK", NET_SERVICE_TYPE_BK),
        ("BE", NET_SERVICE_TYPE_BE),
        ("VI", NET_SERVICE_TYPE_VI),
        ("SIG", NET_SERVICE_TYPE_SIG),
        ("VO", NET_SERVICE_TYPE_VO),
        ("RV", NET_SERVICE_TYPE_RV),
        ("AV", NET_SERVICE_TYPE_AV),
        ("OAM", NET_SERVICE_TYPE_OAM),
        ("RD", NET_SERVICE_TYPE_RD),
    ];
    if s.is_empty() {
        return -1;
    }
    TABLE
        .iter()
        .find(|(n, _)| eq_ic(s, n))
        .map(|&(_, v)| v)
        .unwrap_or_else(|| numeric_or_invalid(s))
}

/// Parse a TOS value: a DSCP name (shifted into the upper six bits) or a
/// number 0..=255. Returns None if invalid.
pub fn str2tos(s: &str) -> Option<u8> {
    const TABLE: &[(&str, u8)] = &[
        ("DF", DSCP_DF),
        ("EF", DSCP_EF),
        ("VA", DSCP_VA),
        ("CS0", DSCP_CS0),
        ("CS1", DSCP_CS1),
        ("CS2", DSCP_CS2),
        ("CS3", DSCP_CS3),
        ("CS4", DSCP_CS4),
        ("CS5", DSCP_CS5),
        ("CS6", DSCP_CS6),
        ("CS7", DSCP_CS7),
        ("AF11", DSCP_AF11),
        ("AF12", DSCP_AF12),
        ("AF13", DSCP_AF13),
        ("AF21", DSCP_AF21),
        ("AF22", DSCP_AF22),
        ("AF23", DSCP_AF23),
        ("AF31", DSCP_AF31),
        ("AF32", DSCP_AF32),
        ("AF33", DSCP_AF33),
        ("AF41", DSCP_AF41),
        ("AF42", DSCP_AF42),
        ("AF43", DSCP_AF43),
    ];
    if s.is_empty() {
        return None;
    }
    if let Some(&(_, dscp)) = TABLE.iter().find(|(n, _)| eq_ic(s, n)) {
        // DSCP occupies the 6 upper bits of the TOS field.
        return Some(dscp << 2);
    }
    let p = strtoul(s, 0);
    if !p.complete || p.value > 255 {
        None
    } else {
        Some(p.value as u8)
    }
}

fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    unsafe extern "C" {
        fn uuid_parse(input: *const libc::c_char, uu: *mut u8) -> libc::c_int;
    }
    let c = CString::new(s).ok()?;
    let mut uu = [0u8; 16];
    // SAFETY: `c` is NUL-terminated and `uu` is a 16-byte uuid_t.
    let rc = unsafe { uuid_parse(c.as_ptr(), uu.as_mut_ptr()) };
    (rc == 0).then_some(uu)
}

/// Option arguments are parsed as text; bytes that aren't valid UTF-8
/// cannot match any keyword or number, so they map to the replacement
/// character and fail validation the same way junk does in C.
fn text(v: &Option<OsString>) -> String {
    v.as_ref()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub fn parse_args(args: Vec<OsString>) -> Config {
    let mut cfg = Config {
        family: libc::AF_UNSPEC,
        use_flowadv: true,
        ..Default::default()
    };
    let mut proxy_arg: Option<OsString> = None;
    let mut socksv = ProxyProto::Socks5;
    let mut pid_optarg: Option<String> = None;
    let mut uuid_optarg: Option<String> = None;
    let mut ecn_optarg: Option<String> = None;
    let mut netsvc_optarg: Option<String> = None;
    let mut kao_optarg: Option<String> = None;
    let mut nowake_optarg: Option<String> = None;

    let mut g = GetoptLong::new(args, SHORTOPTS, LONGOPTS);
    for item in g.by_ref() {
        let (opt, optarg) = match item {
            Item::Opt(o, a) => (o, a),
            Item::Error => {
                usage(true);
                unreachable!()
            }
        };
        let arg = text(&optarg);
        match opt {
            Opt::Short(b'4') => cfg.family = libc::AF_INET,
            Opt::Short(b'6') => cfg.family = libc::AF_INET6,
            Opt::Short(b'A') => cfg.recv_anyif = true,
            Opt::Short(b'a') => cfg.awdl_unrestricted = true,
            Opt::Short(b'U') => cfg.family = libc::AF_UNIX,
            Opt::Short(b'm') => cfg.intcoproc_allow = true,
            Opt::Short(b'X') => {
                socksv = if eq_ic(&arg, "connect") {
                    ProxyProto::HttpConnect
                } else if arg == "4" {
                    ProxyProto::Socks4
                } else if arg == "5" {
                    ProxyProto::Socks5
                } else {
                    errx(1, "unsupported proxy protocol");
                };
            }
            Opt::Short(b'c') => cfg.crlf = true,
            Opt::Short(b'C') => cfg.no_cellular = true,
            Opt::Short(b'E') => cfg.no_expensive = true,
            Opt::Short(b'b') => {
                let name = optarg.clone().unwrap_or_default();
                let c = util::cstring(&name);
                // SAFETY: `c` is a valid NUL-terminated string.
                let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
                if idx == 0 {
                    errx(1, "bad interface name");
                }
                cfg.boundif = Some(name);
                cfg.ifscope = idx;
            }
            Opt::Short(b'd') => cfg.detach_stdin = true,
            Opt::Short(b'h') => help(),
            Opt::Short(b'i') => {
                let p = strtoul(&arg, 10);
                cfg.interval = p.value as i32;
                if cfg.interval < 0 || !p.complete {
                    errx(1, "interval cannot be negative");
                }
            }
            Opt::Short(b'k') => cfg.keep_listening = true,
            Opt::Short(b'K') => {
                let tc = str2sotc(&arg);
                if tc == -1 {
                    errx(1, "invalid traffic class");
                }
                cfg.tclass = Some(tc);
            }
            Opt::Short(b'F') => cfg.use_flowadv = false,
            Opt::Short(b'G') => {
                cfg.conn_timeout = Some(nonneg_int(&arg, "invalid tcp connection timeout"))
            }
            Opt::Short(b'H') => {
                cfg.keepidle = Some(nonneg_int(&arg, "invalid tcp keep idle interval"))
            }
            Opt::Short(b'I') => cfg.keepintvl = Some(nonneg_int(&arg, "invalid tcp keep interval")),
            Opt::Short(b'J') => cfg.keepcnt = Some(nonneg_int(&arg, "invalid tcp keep count")),
            Opt::Short(b'L') => {
                cfg.adaptive_rtimo =
                    Some(nonneg_int(&arg, "invalid tcp adaptive read timeout value"))
            }
            Opt::Short(b'N') => {
                cfg.adaptive_wtimo =
                    Some(nonneg_int(&arg, "invalid tcp adaptive write timeout value"))
            }
            Opt::Short(b'l') => cfg.listen = true,
            Opt::Short(b'n') => cfg.numeric = true,
            Opt::Short(b'o') => cfg.sockopts_after = true,
            Opt::Short(b'O') => cfg.use_connect = true,
            Opt::Short(b'p') => cfg.local_port = optarg,
            Opt::Short(b'r') => cfg.random_ports = true,
            Opt::Short(b's') => cfg.source_addr = optarg,
            Opt::Short(b't') => cfg.telnet = true,
            Opt::Short(b'T') => match str2tos(&arg) {
                Some(t) => cfg.tos = Some(t as i32),
                None => errx(EX_USAGE, format!("invalid TOS value: `{arg}'")),
            },
            Opt::Short(b'u') => cfg.udp = true,
            Opt::Short(b'v') => cfg.verbose = true,
            Opt::Short(b'w') => {
                let p = strtoul(&arg, 10);
                let t = p.value as i32;
                if t < 0 || !p.complete {
                    errx(1, "timeout cannot be negative");
                }
                if t >= i32::MAX / 1000 {
                    errx(1, "timeout too large");
                }
                cfg.timeout = Some(t);
            }
            Opt::Short(b'x') => proxy_arg = optarg,
            Opt::Short(b'z') => cfg.zero_io = true,
            Opt::Short(b'D') => cfg.so_debug = true,
            Opt::Long("delegate-pid") => pid_optarg = Some(arg),
            Opt::Long("delegate-uuid") => uuid_optarg = Some(arg),
            Opt::Long("ecn") => ecn_optarg = Some(arg),
            Opt::Long("netsvctype") => netsvc_optarg = Some(arg),
            Opt::Long("kao") => kao_optarg = Some(arg),
            Opt::Long("nowakefromsleep") => nowake_optarg = Some(arg),
            Opt::Long("tcp-maxseg") => cfg.tcp_maxseg = util::atoi(&arg),
            Opt::Long("tos-cmsg") => cfg.tos_cmsg = true,
            Opt::Long("ext-bk-idle") => cfg.ext_bk_idle = true,
            Opt::Long("sockev") => cfg.sockev = true,
            Opt::Long("notify-ack") => cfg.notify_ack = true,
            Opt::Long("no-reuseport") => cfg.no_reuseport = true,
            // 'j' and 'S' are accepted by the option string but unsupported
            // on Apple platforms, so like the C code they fall to usage().
            _ => usage(true),
        }
    }
    let operands = g.operands();

    if pid_optarg.is_some() && uuid_optarg.is_some() {
        errx(
            1,
            "cannot use -apple-delegate-pid and --apple-delegate-uuid",
        );
    }
    if let Some(s) = &pid_optarg {
        let p = strtoul(s, 0);
        if !p.complete {
            errx(1, "invalid pid value");
        }
        cfg.delegate_pid = Some(p.value as libc::pid_t);
    }
    if let Some(s) = &uuid_optarg {
        match parse_uuid(s) {
            Some(u) => cfg.delegate_uuid = Some(u),
            None => errx(1, "invalid uuid value"),
        }
    }
    if let Some(s) = &ecn_optarg {
        cfg.ecn_mode = Some(match s.as_str() {
            "default" => ECN_MODE_DEFAULT,
            "enable" => ECN_MODE_ENABLE,
            "disable" => ECN_MODE_DISABLE,
            _ => {
                let p = strtol(s, 0);
                let v = p.value as i32;
                // The C code compares against (int)LONG_MAX, which is -1.
                if v == i64::MAX as i32 || !p.complete {
                    errx(1, "invalid ECN mode value");
                }
                v
            }
        });
    }
    if let Some(s) = netsvc_optarg {
        let v = str2netservicetype(&s);
        if v == -1 {
            errx(1, format!("invalid network service type {s}"));
        }
        cfg.netsvctype = Some((s, v));
    }
    if let Some(s) = &kao_optarg {
        let p = strtol(s, 0);
        let v = p.value as i32;
        if v < 0 || !p.complete {
            errx(1, "invalid kao value");
        }
        cfg.kao = Some(v);
    }
    if let Some(s) = &nowake_optarg {
        let p = strtol(s, 0);
        if !p.complete {
            errx(1, "invalid value for nowakefromsleep");
        }
        cfg.nowakefromsleep = Some(p.value as i32);
    }

    // Cruft to make sure options are clean, and used properly.
    match operands.len() {
        1 if cfg.family == libc::AF_UNIX => {
            if cfg.udp {
                errx(1, "cannot use -u and -U");
            }
            cfg.host = Some(operands[0].clone());
        }
        1 => {
            if !cfg.listen {
                warnx("missing hostname and port");
                usage(true);
            }
            cfg.port = Some(operands[0].clone());
        }
        0 => {
            if cfg.listen {
                warnx("missing port with option -l");
            }
            usage(true);
        }
        _ => {
            cfg.host = Some(operands[0].clone());
            cfg.port = Some(operands[1].clone());
        }
    }

    detect_source_route(&mut cfg);

    if cfg.srcroute && !cfg.use_connect {
        errx(1, "must use -O for source routing");
    }
    if cfg.listen && cfg.source_addr.is_some() {
        errx(1, "cannot use -s and -l");
    }
    if cfg.listen && cfg.local_port.is_some() {
        errx(1, "cannot use -p and -l");
    }
    if cfg.listen && cfg.zero_io {
        errx(1, "cannot use -z and -l");
    }
    if !cfg.listen && cfg.keep_listening {
        errx(1, "must use -l with -k");
    }

    if let Some(p) = proxy_arg {
        if cfg.udp {
            errx(1, "no proxy support for UDP mode");
        }
        if cfg.listen {
            errx(1, "no proxy support for listen");
        }
        if cfg.family == libc::AF_UNIX {
            errx(1, "no proxy support for unix sockets");
        }
        // XXX IPv6 transport to proxy would probably work
        if cfg.family == libc::AF_INET6 {
            errx(1, "no proxy support for IPv6");
        }
        if cfg.source_addr.is_some() {
            errx(1, "no proxy support for local source address");
        }
        cfg.proxy = Some(split_proxy(p));
        cfg.proxy_proto = Some(socksv);
    }

    cfg
}

/// `strsep(&proxy, ":")`: host before the first ':', port after it (if any).
fn split_proxy(p: OsString) -> (OsString, Option<OsString>) {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let b = p.as_bytes();
    match b.iter().position(|&c| c == b':') {
        Some(i) => (
            OsString::from_vec(b[..i].to_vec()),
            Some(OsString::from_vec(b[i + 1..].to_vec())),
        ),
        None => (p, None),
    }
}

/// Detect whether the hostname uses the telnet source-routing syntax
/// (`[!]@hop1@hop2...[@|:]dst`, see sourceroute.rs) and, if so, strip it
/// down to the final destination.
fn detect_source_route(cfg: &mut Config) {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let Some(full) = cfg.host.clone() else { return };
    cfg.srcroute_hosts = Some(full.clone());
    let b = full.as_bytes();
    if !(b.first() == Some(&b'@') || b.first() == Some(&b'!')) {
        return;
    }
    // INET6 is not defined in the shipping build, so ':' is always checked.
    let split = b
        .iter()
        .rposition(|&c| c == b':')
        .or_else(|| b.iter().rposition(|&c| c == b'@'));
    if let Some(i) = split {
        cfg.host = Some(OsString::from_vec(b[i + 1..].to_vec()));
        cfg.srcroute = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tos_values() {
        assert_eq!(str2tos("EF"), Some(46 << 2));
        assert_eq!(str2tos("cs1"), Some(8 << 2));
        assert_eq!(str2tos("0x10"), Some(16));
        assert_eq!(str2tos("255"), Some(255));
        assert_eq!(str2tos("256"), None);
        assert_eq!(str2tos(""), None);
        assert_eq!(str2tos("bogus"), None);
    }

    #[test]
    fn traffic_class() {
        assert_eq!(str2sotc("bk_sys"), SO_TC_BK_SYS);
        assert_eq!(str2sotc("VO"), SO_TC_VO);
        assert_eq!(str2sotc("123"), 123);
        assert_eq!(str2sotc("nope"), -1);
        assert_eq!(str2netservicetype("sig"), NET_SERVICE_TYPE_SIG);
        assert_eq!(str2netservicetype("x"), -1);
    }

    #[test]
    fn proxy_split() {
        assert_eq!(split_proxy("h:1".into()), ("h".into(), Some("1".into())));
        assert_eq!(split_proxy("h".into()), ("h".into(), None));
    }

    #[test]
    fn source_route_detection() {
        let mut c = Config {
            host: Some("@10.0.0.1@10.0.0.2:10.0.0.3".into()),
            ..Default::default()
        };
        detect_source_route(&mut c);
        assert!(c.srcroute);
        assert_eq!(c.host.as_deref(), Some("10.0.0.3".as_ref()));

        let mut c = Config {
            host: Some("example.com".into()),
            ..Default::default()
        };
        detect_source_route(&mut c);
        assert!(!c.srcroute);
    }
}
