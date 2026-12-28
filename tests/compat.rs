//! Behavioral tests for the nc binary.
//!
//! Diagnostics and scan output are compared directly against the system
//! /usr/bin/nc (Apple's netcat, which this crate ports). Data-path tests use
//! std sockets on loopback as the peer.
//!
//! The README lists the places where the port deliberately differs from the
//! C code; those cases are tested against the fixed behavior instead.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const NC: &str = env!("CARGO_BIN_EXE_nc");
const SYSTEM_NC: &str = "/usr/bin/nc";
const DEADLINE: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Helpers

/// The system nc, or None to skip. Under CI a missing binary is a failure,
/// so the comparison can't silently stop running.
fn system_nc() -> Option<&'static Path> {
    let p = Path::new(SYSTEM_NC);
    if p.exists() {
        return Some(p);
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "{SYSTEM_NC} is required in CI"
    );
    eprintln!("skipping: {SYSTEM_NC} not found");
    None
}

fn spawn(bin: &Path, args: &[&str], stdin: Stdio) -> Child {
    Command::new(bin)
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn nc")
}

/// Wait for a child, killing it and failing the test after DEADLINE.
/// stdout and stderr are drained concurrently so a full pipe can't stall nc.
fn finish(mut child: Child) -> Output {
    fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = r.read_to_end(&mut buf);
            buf
        })
    }
    let stdout = drain(child.stdout.take().expect("piped stdout"));
    let stderr = drain(child.stderr.take().expect("piped stderr"));
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if start.elapsed() > DEADLINE {
            let _ = child.kill();
            let _ = child.wait();
            let err = stderr.join().unwrap();
            panic!("nc timed out; stderr: {}", String::from_utf8_lossy(&err));
        }
        thread::sleep(Duration::from_millis(10));
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

/// Run to completion with stdin from /dev/null; return (exit code, stderr).
fn run(bin: &Path, args: &[&str]) -> (i32, String) {
    let out = finish(spawn(bin, args, Stdio::null()));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn nc() -> &'static Path {
    Path::new(NC)
}

/// A loopback TCP port that is free right now.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Connect to a port nc is about to listen on, retrying until it's up.
fn connect_retry(port: u16) -> TcpStream {
    let start = Instant::now();
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => return s,
            Err(_) if start.elapsed() < DEADLINE => thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("could not connect to nc on port {port}: {e}"),
        }
    }
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nc-test-{}-{name}", std::process::id()))
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

// ---------------------------------------------------------------------------
// Diagnostics: identical stderr and exit status to the system nc

#[test]
fn diagnostics_match_system_nc() {
    let Some(sys) = system_nc() else { return };
    let cases: &[&[&str]] = &[
        &["-h"],
        &[],
        &["-q"],
        &["-w"],
        &["-l"],
        &["host"],
        &["-l", "-s", "1.2.3.4", "80"],
        &["-l", "-p", "5", "80"],
        &["-l", "-z", "80"],
        &["-k", "host", "80"],
        &["--foo"],
        &["--foo=bar"],
        &["--apple-tos"],
        &["--apple-t"],
        &["--apple-sockev=1"],
        &["-m"],
        &["-j", "h", "1"],
        &["-S", "h", "1"],
        &["-T", "bogus", "h", "1"],
        &["-K", "nope", "h", "1"],
        &["-X", "9", "h", "1"],
        &["-b", "nosuchif0", "h", "1"],
        &["-i", "-1", "h", "1"],
        &["-i", "x", "h", "1"],
        &["-w", "-1", "h", "1"],
        &["-w", "99999999", "h", "1"],
        &["-G", "-3", "h", "1"],
        &["-H", "x", "h", "1"],
        &["-I", "-1", "h", "1"],
        &["-J", "z", "h", "1"],
        &["-L", "-1", "h", "1"],
        &["-N", "q", "h", "1"],
        &[
            "--apple-delegate-pid",
            "1",
            "--apple-delegate-uuid",
            "x",
            "h",
            "1",
        ],
        &["--apple-delegate-pid", "zz", "h", "1"],
        &["--apple-ecn", "bogus", "h", "1"],
        &["--apple-ecn", "-1", "h", "1"],
        &["--apple-netsvctype", "zz", "h", "1"],
        &["--apple-kao", "-5", "h", "1"],
        &["--apple-nowakefromsleep", "q", "h", "1"],
        &["-U", "-u", "/tmp/x"],
        &["-x", "p:1", "-u", "h", "1"],
        &["-x", "p:1", "-l", "80"],
        &["-x", "p:1", "-U", "path", "h"],
        &["-x", "p:1", "-6", "h", "1"],
        &["-x", "p:1", "-s", "1.1.1.1", "h", "1"],
        &["@1.2.3.4@5.6.7.8", "80"],
        &["-n", "-z", "127.0.0.1", "0"],
        &["-n", "-z", "127.0.0.1", "70000"],
        &["-n", "-z", "127.0.0.1", "5-x"],
        &["-n", "nonexistent.invalid", "80"],
        &["-U", "-z", "/nonexistent/sock"],
    ];
    let mismatches: Vec<String> = cases
        .iter()
        .filter_map(|args| {
            let want = run(sys, args);
            let got = run(nc(), args);
            (want != got).then(|| format!("nc {args:?}\n  system: {want:?}\n  rust:   {got:?}"))
        })
        .collect();
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn zero_io_scan_matches_system_nc() {
    let Some(sys) = system_nc() else { return };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().port().to_string();
    let closed = free_port().to_string();
    // Accept and drop connections so neither scan blocks the other.
    thread::spawn(move || for _ in listener.incoming() {});

    for port in [&open, &closed] {
        for flag in ["-O", "-v"] {
            let args = ["-n", "-z", "-v", flag, "127.0.0.1", port];
            assert_eq!(run(nc(), &args), run(sys, &args), "nc {args:?}");
        }
    }
    let (code, err) = run(nc(), &["-n", "-z", "-v", "127.0.0.1", &open]);
    assert_eq!(code, 0);
    assert_eq!(
        err,
        format!("Connection to 127.0.0.1 port {open} [tcp/*] succeeded!\n")
    );
}

// ---------------------------------------------------------------------------
// Data path

/// nc as a TCP client: stdin goes to the peer, the peer's reply to stdout.
fn tcp_client_roundtrip(extra: &[&str]) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let data = pattern(256 * 1024);

    let mut args = extra.to_vec();
    args.extend(["127.0.0.1", &port]);
    let mut child = spawn(nc(), &args, Stdio::piped());
    let mut stdin = child.stdin.take().unwrap();
    let sent = data.clone();
    let writer = thread::spawn(move || stdin.write_all(&sent).unwrap());

    let (mut peer, _) = listener.accept().unwrap();
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap(); // nc shuts down writes at stdin EOF
    peer.write_all(b"reply").unwrap();
    drop(peer);
    writer.join().unwrap();

    let out = finish(child);
    assert!(
        got == data,
        "peer received {} of {} bytes",
        got.len(),
        data.len()
    );
    assert_eq!(out.stdout, b"reply");
    assert!(out.status.success());
}

#[test]
fn tcp_client_connectx() {
    tcp_client_roundtrip(&[]);
}

#[test]
fn tcp_client_connect() {
    tcp_client_roundtrip(&["-O"]);
}

#[test]
fn tcp_client_local_port() {
    let local = free_port().to_string();
    tcp_client_roundtrip(&["-O", "-p", &local]);
}

#[test]
fn tcp_listener_receives() {
    let port = free_port();
    let child = spawn(nc(), &["-l", &port.to_string()], Stdio::null());
    let data = pattern(256 * 1024);
    let mut s = connect_retry(port);
    s.write_all(&data).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let out = finish(child);
    assert!(
        out.stdout == data,
        "nc wrote {} of {} bytes",
        out.stdout.len(),
        data.len()
    );
    assert!(out.status.success());
}

#[test]
fn tcp_listener_keeps_listening() {
    let port = free_port();
    let child = spawn(nc(), &["-k", "-l", &port.to_string()], Stdio::null());
    for i in 0..3 {
        let mut s = connect_retry(port);
        s.write_all(format!("conn{i}\n").as_bytes()).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut sink = Vec::new();
        let _ = s.read_to_end(&mut sink); // wait for nc to finish with it
    }
    let mut child = child;
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.stdout, b"conn0\nconn1\nconn2\n");
}

#[test]
fn udp_client_sends_datagram() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(DEADLINE)).unwrap();
    let port = peer.local_addr().unwrap().port().to_string();
    let mut child = spawn(nc(), &["-u", "-w", "1", "127.0.0.1", &port], Stdio::piped());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"udp-hello\n")
        .unwrap();
    let mut buf = [0u8; 64];
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"udp-hello\n");
    finish(child);
}

#[test]
fn unix_socket_client() {
    let path = temp_path("client.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let mut child = spawn(nc(), &["-U", path.to_str().unwrap()], Stdio::piped());
    child.stdin.take().unwrap().write_all(b"over-unix").unwrap();
    let (mut s, _) = listener.accept().unwrap();
    let mut got = Vec::new();
    s.read_to_end(&mut got).unwrap();
    drop(s);
    finish(child);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(got, b"over-unix");
}

#[test]
fn unix_zero_io_success_exits_zero() {
    // Deliberate fix: the C code exits 1 for `-U -z` even on success.
    let path = temp_path("zero.sock");
    let _ = std::fs::remove_file(&path);
    let _listener = UnixListener::bind(&path).unwrap();
    let (code, _) = run(nc(), &["-U", "-z", path.to_str().unwrap()]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(code, 0);
}

#[test]
fn crlf_line_endings() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let mut child = spawn(nc(), &["-c", "127.0.0.1", &port], Stdio::piped());
    child.stdin.take().unwrap().write_all(b"hello\n").unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    drop(peer);
    finish(child);
    assert_eq!(got, b"hello\r\n");
}

#[test]
fn telnet_negotiation_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    // Keep stdin open so nc doesn't half-close before replying.
    let mut child = spawn(nc(), &["-t", "127.0.0.1", &port], Stdio::piped());
    let (mut peer, _) = listener.accept().unwrap();
    peer.write_all(&[255, 251, 1, 255, 253, 3, b'h', b'i'])
        .unwrap();
    let mut reply = [0u8; 6];
    peer.read_exact(&mut reply).unwrap();
    drop(peer);
    drop(child.stdin.take());
    let out = finish(child);
    assert_eq!(reply, [255, 254, 1, 255, 252, 3]); // DONT 1, WONT 3
    assert_eq!(out.stdout, [255, 251, 1, 255, 253, 3, b'h', b'i']);
}

#[test]
fn timeout_ends_idle_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let start = Instant::now();
    let child = spawn(nc(), &["-d", "-w", "1", "127.0.0.1", &port], Stdio::null());
    let (_peer, _) = listener.accept().unwrap(); // connected, but silent
    let out = finish(child);
    let elapsed = start.elapsed();
    assert!(out.status.success());
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(5),
        "took {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------
// Proxies

#[derive(Clone, Copy)]
enum Proxy {
    Http,
    Socks4,
    Socks5,
    /// SOCKS5 whose reply carries an IPv6 bound address.
    Socks5V6Reply,
}

/// A one-shot proxy: performs the handshake, connects to the requested
/// target and relays in both directions. Returns its port.
fn start_proxy(kind: Proxy) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        let mut rx = |n: usize| {
            let mut b = vec![0u8; n];
            c.read_exact(&mut b).unwrap();
            b
        };
        let target: String = match kind {
            Proxy::Http => {
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    req.extend(rx(1));
                }
                let line = String::from_utf8(req).unwrap();
                line.split_whitespace().nth(1).unwrap().to_string()
            }
            Proxy::Socks4 => {
                let h = rx(9);
                let p = u16::from_be_bytes([h[2], h[3]]);
                format!("{}.{}.{}.{}:{p}", h[4], h[5], h[6], h[7])
            }
            Proxy::Socks5 | Proxy::Socks5V6Reply => {
                rx(3);
                c.write_all(&[5, 0]).unwrap();
                let mut rx = |n: usize| {
                    let mut b = vec![0u8; n];
                    c.read_exact(&mut b).unwrap();
                    b
                };
                let head = rx(4);
                let host = match head[3] {
                    1 => {
                        let a = rx(4);
                        format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
                    }
                    3 => {
                        let n = rx(1)[0] as usize;
                        String::from_utf8(rx(n)).unwrap()
                    }
                    t => panic!("unexpected SOCKS5 address type {t}"),
                };
                let p = rx(2);
                format!("{host}:{}", u16::from_be_bytes([p[0], p[1]]))
            }
        };
        let reply: Vec<u8> = match kind {
            Proxy::Http => b"HTTP/1.0 200 Connection established\r\nX-Junk: 1\r\n\r\n".to_vec(),
            Proxy::Socks4 => vec![0, 90, 0, 0, 0, 0, 0, 0],
            Proxy::Socks5 => vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            Proxy::Socks5V6Reply => [&[5u8, 0, 0, 4][..], &[0u8; 18]].concat(),
        };
        c.write_all(&reply).unwrap();
        let upstream = TcpStream::connect(target.replace("localhost", "127.0.0.1")).unwrap();
        let (mut c2, mut u2) = (c.try_clone().unwrap(), upstream.try_clone().unwrap());
        let t = thread::spawn(move || {
            let _ = std::io::copy(&mut u2, &mut c2);
            let _ = c2.shutdown(Shutdown::Write);
        });
        let (mut c, mut u) = (c, upstream);
        let _ = std::io::copy(&mut c, &mut u);
        let _ = u.shutdown(Shutdown::Write);
        t.join().unwrap();
    });
    port
}

fn proxy_roundtrip(kind: Proxy, proto: &str, host: &str) {
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let tport = target.local_addr().unwrap().port().to_string();
    let proxy = format!("127.0.0.1:{}", start_proxy(kind));

    let mut child = spawn(
        nc(),
        &["-X", proto, "-x", &proxy, host, &tport],
        Stdio::piped(),
    );
    child.stdin.take().unwrap().write_all(b"via-proxy").unwrap();

    let (mut t, _) = target.accept().unwrap();
    let mut got = Vec::new();
    t.read_to_end(&mut got).unwrap();
    t.write_all(b"back").unwrap();
    drop(t);

    let out = finish(child);
    assert_eq!(got, b"via-proxy");
    // Nothing from the proxy handshake may leak into the data stream.
    assert_eq!(out.stdout, b"back");
}

#[test]
fn http_connect_proxy() {
    proxy_roundtrip(Proxy::Http, "connect", "127.0.0.1");
}

#[test]
fn socks4_proxy() {
    proxy_roundtrip(Proxy::Socks4, "4", "127.0.0.1");
}

#[test]
fn socks5_proxy_ipv4() {
    proxy_roundtrip(Proxy::Socks5, "5", "127.0.0.1");
}

#[test]
fn socks5_proxy_domain_name() {
    proxy_roundtrip(Proxy::Socks5, "5", "localhost");
}

#[test]
fn socks5_proxy_ipv6_reply_does_not_leak() {
    // Deliberate fix: the C code reads a fixed 10-byte reply and leaks the
    // rest of an IPv6 reply into stdout.
    proxy_roundtrip(Proxy::Socks5V6Reply, "5", "127.0.0.1");
}
