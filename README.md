# netcat

A Rust port of Apple's `nc` (netcat-56, the version in `/usr/bin/nc` on macOS),
which is the OpenBSD nc(1) rewrite extended with Apple-specific socket options.

macOS only: it uses `connectx(2)`, kqueue socket events and private XNU socket
options.

## Build

    cargo build --release
    ./target/release/nc -h

The man page is `nc.1` (`man ./nc.1`). Some options (`-a`, `--apple-kao`,
`--apple-delegate-*`) need the entitlements in `entitlements.plist` or root, just
like the system binary.

## Testing

    cargo test --locked

`tests/compat.rs` compares diagnostics and scan output against the system
`/usr/bin/nc` (skipped if it's missing, but required when `CI` is set) and
exercises TCP, UDP, unix sockets, telnet, timeouts and SOCKS/HTTP proxies over
loopback. CI (`.github/workflows/ci.yml`) runs fmt (on Linux), plus clippy with
`-Dwarnings`, the tests on Intel and Apple Silicon macOS, and the tests on the
minimum supported Rust (1.88), using two macOS runners per change.

## Compatibility

Options, diagnostics, exit codes and help text match the system `nc`. Places where
the port deliberately differs from the C code:

- `--apple-delegate-uuid` works (the C code parsed the pid argument and crashed).
- `-r` with a one-port range (`80-80`) no longer divides by zero; port shuffling
  is a proper Fisher-Yates shuffle.
- SOCKS5 replies are parsed by address type, so an IPv6 or domain-name reply no
  longer leaks stray bytes into the data stream.
- `-U -z` exits 0 when the connect succeeds (the C code always exited 1).
- A failed `-O` connect no longer prints a debug line (`error = ...`) to stdout.
- `-t` ignores truncated or non-negotiation IAC sequences instead of reading
  past the buffer or sending uninitialized bytes.
- Source routing is IPv4-only, as in the shipping build (INET6 undefined); an
  IPv6 destination is rejected rather than producing a garbage option.
- `-d` no longer busy-loops when stdin is readable.

`showconninfo()` in the C source was never called and is not ported.

## License

The port is MIT-licensed (see `LICENSE`); the original BSD notices it is derived
from are in `NOTICE`.
