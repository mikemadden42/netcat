//! Constants that are not exported by the `libc` crate.
//!
//! Most of these are Apple-private socket options that are absent from the
//! public macOS SDK. Their values come from the open-source XNU headers
//! (bsd/sys/socket_private.h, bsd/netinet/tcp_private.h,
//! bsd/sys/event_private.h and bsd/netinet/in_private.h).

#![allow(dead_code)]

use libc::c_int;

// --- SOL_SOCKET level (sys/socket_private.h) ---
pub const SO_RESTRICTIONS: c_int = 0x1081;
pub const SO_RESTRICT_DENY_CELLULAR: u32 = 0x4;
pub const SO_RESTRICT_DENY_EXPENSIVE: u32 = 0x8;
pub const SO_TRAFFIC_CLASS: c_int = 0x1086;
pub const SO_RECV_ANYIF: c_int = 0x1104;
pub const SO_DELEGATED: c_int = 0x1107;
pub const SO_DELEGATED_UUID: c_int = 0x1108;
pub const SO_AWDL_UNRESTRICTED: c_int = 0x1113;
pub const SO_EXTENDED_BK_IDLE: c_int = 0x1114;
pub const SO_NET_SERVICE_TYPE: c_int = 0x1116;
pub const SO_INTCOPROC_ALLOW: c_int = 0x1118;
pub const SO_WANT_KEV_SOCKET_CLOSED: c_int = 0x1124;
pub const SO_NOWAKEFROMSLEEP: c_int = 0x10000;

// Traffic classes for SO_TRAFFIC_CLASS.
pub const SO_TC_BE: c_int = 0;
pub const SO_TC_BK_SYS: c_int = 100;
pub const SO_TC_BK: c_int = 200;
pub const SO_TC_RD: c_int = 300;
pub const SO_TC_OAM: c_int = 400;
pub const SO_TC_AV: c_int = 500;
pub const SO_TC_RV: c_int = 600;
pub const SO_TC_VI: c_int = 700;
pub const SO_TC_VO: c_int = 800;
pub const SO_TC_CTL: c_int = 900;

// Network service types for SO_NET_SERVICE_TYPE (public sys/socket.h).
pub const NET_SERVICE_TYPE_BE: c_int = 0;
pub const NET_SERVICE_TYPE_BK: c_int = 1;
pub const NET_SERVICE_TYPE_SIG: c_int = 2;
pub const NET_SERVICE_TYPE_VI: c_int = 3;
pub const NET_SERVICE_TYPE_VO: c_int = 4;
pub const NET_SERVICE_TYPE_RV: c_int = 5;
pub const NET_SERVICE_TYPE_AV: c_int = 6;
pub const NET_SERVICE_TYPE_OAM: c_int = 7;
pub const NET_SERVICE_TYPE_RD: c_int = 8;

// --- IPPROTO_IP / IPPROTO_IPV6 level ---
pub const IP_OPTIONS: c_int = 1;
pub const IP_TOS: c_int = 3;
pub const IP_BOUND_IF: c_int = 25;
pub const IP_RECVTOS: c_int = 27;
pub const IPV6_RECVTCLASS: c_int = 35;
pub const IPV6_TCLASS: c_int = 36;
pub const IPV6_BOUND_IF: c_int = 125;

// IP option codes (netinet/ip.h).
pub const IPOPT_NOP: u8 = 1;
pub const IPOPT_LSRR: u8 = 131;
pub const IPOPT_SSRR: u8 = 137;
pub const IPOPT_OLEN: usize = 1;

// DSCP code points (netinet/in_private.h).
pub const DSCP_DF: u8 = 0;
pub const DSCP_CS0: u8 = 0;
pub const DSCP_CS1: u8 = 8;
pub const DSCP_CS2: u8 = 16;
pub const DSCP_CS3: u8 = 24;
pub const DSCP_CS4: u8 = 32;
pub const DSCP_CS5: u8 = 40;
pub const DSCP_CS6: u8 = 48;
pub const DSCP_CS7: u8 = 56;
pub const DSCP_EF: u8 = 46;
pub const DSCP_VA: u8 = 44;
pub const DSCP_AF11: u8 = 10;
pub const DSCP_AF12: u8 = 12;
pub const DSCP_AF13: u8 = 14;
pub const DSCP_AF21: u8 = 18;
pub const DSCP_AF22: u8 = 20;
pub const DSCP_AF23: u8 = 22;
pub const DSCP_AF31: u8 = 26;
pub const DSCP_AF32: u8 = 28;
pub const DSCP_AF33: u8 = 30;
pub const DSCP_AF41: u8 = 34;
pub const DSCP_AF42: u8 = 36;
pub const DSCP_AF43: u8 = 38;

// --- IPPROTO_TCP level ---
pub const TCP_MAXSEG: c_int = 0x02;
pub const TCP_KEEPALIVE: c_int = 0x10;
pub const TCP_CONNECTIONTIMEOUT: c_int = 0x20;
pub const TCP_KEEPINTVL: c_int = 0x101;
pub const TCP_KEEPCNT: c_int = 0x102;
pub const TCP_ADAPTIVE_READ_TIMEOUT: c_int = 0x205;
pub const TCP_ADAPTIVE_WRITE_TIMEOUT: c_int = 0x207;
pub const TCP_ECN_MODE: c_int = 0x210;
pub const TCP_KEEPALIVE_OFFLOAD: c_int = 0x211;
pub const TCP_NOTIFY_ACKNOWLEDGEMENT: c_int = 0x212;

pub const ECN_MODE_DEFAULT: c_int = 0x0;
pub const ECN_MODE_ENABLE: c_int = 0x1;
pub const ECN_MODE_DISABLE: c_int = 0x2;

pub const TCP_MAX_NOTIFY_ACK: usize = 10;

/// `struct tcp_notify_ack_complete` from netinet/tcp_private.h.
#[repr(C)]
#[derive(Default)]
pub struct TcpNotifyAckComplete {
    pub notify_pending: u32,
    pub notify_complete_count: u32,
    pub notify_complete_id: [u32; TCP_MAX_NOTIFY_ACK],
}

// --- kqueue socket events (sys/event_private.h) ---
pub const EVFILT_SOCK: i16 = -13;
pub const NOTE_CONNRESET: u32 = 0x0000_0001;
pub const NOTE_READCLOSED: u32 = 0x0000_0002;
pub const NOTE_WRITECLOSED: u32 = 0x0000_0004;
pub const NOTE_TIMEOUT: u32 = 0x0000_0008;
pub const NOTE_NOSRCADDR: u32 = 0x0000_0010;
pub const NOTE_IFDENIED: u32 = 0x0000_0020;
pub const NOTE_SUSPEND: u32 = 0x0000_0040;
pub const NOTE_RESUME: u32 = 0x0000_0080;
pub const NOTE_KEEPALIVE: u32 = 0x0000_0100;
pub const NOTE_ADAPTIVE_WTIMO: u32 = 0x0000_0200;
pub const NOTE_ADAPTIVE_RTIMO: u32 = 0x0000_0400;
pub const NOTE_CONNECTED: u32 = 0x0000_0800;
pub const NOTE_DISCONNECTED: u32 = 0x0000_1000;
pub const NOTE_CONNINFO_UPDATED: u32 = 0x0000_2000;
pub const NOTE_NOTIFY_ACK: u32 = 0x0000_4000;
pub const NOTE_WAKE_PKT: u32 = 0x0000_8000;
pub const EVFILT_SOCK_ALL_MASK: u32 = NOTE_CONNRESET
    | NOTE_READCLOSED
    | NOTE_WRITECLOSED
    | NOTE_TIMEOUT
    | NOTE_NOSRCADDR
    | NOTE_IFDENIED
    | NOTE_SUSPEND
    | NOTE_RESUME
    | NOTE_KEEPALIVE
    | NOTE_ADAPTIVE_WTIMO
    | NOTE_ADAPTIVE_RTIMO
    | NOTE_CONNECTED
    | NOTE_DISCONNECTED
    | NOTE_CONNINFO_UPDATED
    | NOTE_NOTIFY_ACK
    | NOTE_WAKE_PKT;

// --- Telnet (arpa/telnet.h) ---
pub const IAC: u8 = 255;
pub const DONT: u8 = 254;
pub const DO: u8 = 253;
pub const WONT: u8 = 252;
pub const WILL: u8 = 251;

// --- sysexits.h ---
pub const EX_USAGE: i32 = 64;
pub const EX_OSERR: i32 = 71;
