//! Small helpers: BSD `err(3)`-style diagnostics, C-compatible number
//! parsing, and C string conversion.

use std::ffi::{CStr, CString, OsStr};
use std::fmt::Display;
use std::os::unix::ffi::OsStrExt;
use std::sync::OnceLock;

static PROGNAME: OnceLock<String> = OnceLock::new();

/// Record the program name (basename of argv[0]) used as the message prefix.
pub fn set_progname(argv0: &OsStr) {
    let name = std::path::Path::new(argv0)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "nc".to_string());
    let _ = PROGNAME.set(name);
}

pub fn progname() -> &'static str {
    PROGNAME.get().map(String::as_str).unwrap_or("nc")
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn set_errno(e: i32) {
    // SAFETY: __error() returns a valid pointer to this thread's errno.
    unsafe { *libc::__error() = e };
}

pub fn strerror(e: i32) -> String {
    // SAFETY: strerror returns a pointer to a NUL-terminated string.
    unsafe { CStr::from_ptr(libc::strerror(e)) }
        .to_string_lossy()
        .into_owned()
}

/// `errx(3)`: print "prog: msg" and exit.
pub fn errx(code: i32, msg: impl Display) -> ! {
    eprintln!("{}: {}", progname(), msg);
    std::process::exit(code)
}

/// `err(3)`: print "prog: msg: strerror(errno)" and exit.
pub fn err(code: i32, msg: impl Display) -> ! {
    let e = errno();
    eprintln!("{}: {}: {}", progname(), msg, strerror(e));
    std::process::exit(code)
}

/// `err(3)` with a NULL format: print "prog: strerror(errno)" and exit.
pub fn err_bare(code: i32) -> ! {
    let e = errno();
    eprintln!("{}: {}", progname(), strerror(e));
    std::process::exit(code)
}

/// `warnx(3)`.
pub fn warnx(msg: impl Display) {
    eprintln!("{}: {}", progname(), msg);
}

/// `warn(3)`.
pub fn warn(msg: impl Display) {
    let e = errno();
    eprintln!("{}: {}: {}", progname(), msg, strerror(e));
}

/// `perror(3)` (no program-name prefix).
pub fn perror(msg: impl Display) {
    let e = errno();
    eprintln!("{}: {}", msg, strerror(e));
}

pub fn cstring(s: &OsStr) -> CString {
    // Command-line arguments cannot contain interior NUL bytes.
    CString::new(s.as_bytes()).expect("argument contains NUL byte")
}

/// Result of a C `strtol`/`strtoul` call: the value and whether the whole
/// string was consumed (i.e. `*endptr == '\0'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed<T> {
    pub value: T,
    pub complete: bool,
}

/// Shared digit scanner. Returns (negative, magnitude, overflowed, complete).
fn scan(s: &str, base: u32) -> (bool, u128, bool, bool) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        i += 1;
    }
    let mut neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        neg = b[i] == b'-';
        i += 1;
    }
    let mut base = base;
    let has_hex_prefix = i + 1 < b.len()
        && b[i] == b'0'
        && (b[i + 1] | 0x20) == b'x'
        && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
    if (base == 0 || base == 16) && has_hex_prefix {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if b.get(i) == Some(&b'0') { 8 } else { 10 };
    }
    let start = i;
    let mut val: u128 = 0;
    let mut overflow = false;
    while i < b.len() {
        let d = match (b[i] as char).to_digit(base) {
            Some(d) => d,
            None => break,
        };
        val = val * base as u128 + d as u128;
        if val > u64::MAX as u128 {
            overflow = true;
            val = u64::MAX as u128;
        }
        i += 1;
    }
    if i == start {
        // No digits: endptr points at the beginning of the string.
        return (false, 0, false, s.is_empty());
    }
    (neg, val, overflow, i == b.len())
}

/// C `strtol` (64-bit `long`).
pub fn strtol(s: &str, base: u32) -> Parsed<i64> {
    let (neg, mag, overflow, complete) = scan(s, base);
    let value = if neg {
        if overflow || mag > i64::MAX as u128 + 1 {
            i64::MIN
        } else {
            (mag as i128).wrapping_neg() as i64
        }
    } else if overflow || mag > i64::MAX as u128 {
        i64::MAX
    } else {
        mag as i64
    };
    Parsed { value, complete }
}

/// C `strtoul` (64-bit `unsigned long`); a leading '-' negates modulo 2^64.
pub fn strtoul(s: &str, base: u32) -> Parsed<u64> {
    let (neg, mag, overflow, complete) = scan(s, base);
    let value = if overflow {
        u64::MAX
    } else if neg {
        (mag as u64).wrapping_neg()
    } else {
        mag as u64
    };
    Parsed { value, complete }
}

/// C `atoi`.
pub fn atoi(s: &str) -> i32 {
    strtol(s, 10).value as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtol_basics() {
        assert_eq!(
            strtol("42", 10),
            Parsed {
                value: 42,
                complete: true
            }
        );
        assert_eq!(
            strtol("  -7", 10),
            Parsed {
                value: -7,
                complete: true
            }
        );
        assert_eq!(
            strtol("0x1f", 0),
            Parsed {
                value: 31,
                complete: true
            }
        );
        assert_eq!(
            strtol("010", 0),
            Parsed {
                value: 8,
                complete: true
            }
        );
        assert_eq!(
            strtol("12abc", 10),
            Parsed {
                value: 12,
                complete: false
            }
        );
        assert_eq!(
            strtol("abc", 10),
            Parsed {
                value: 0,
                complete: false
            }
        );
        assert_eq!(
            strtol("", 10),
            Parsed {
                value: 0,
                complete: true
            }
        );
        assert_eq!(
            strtol("0x", 0),
            Parsed {
                value: 0,
                complete: false
            }
        );
        assert_eq!(strtol("99999999999999999999", 10).value, i64::MAX);
    }

    #[test]
    fn strtoul_negative_wraps() {
        assert_eq!(strtoul("-1", 10).value, u64::MAX);
        assert_eq!(strtoul("-1", 10).value as i32, -1);
        assert_eq!(
            strtoul("5", 10),
            Parsed {
                value: 5,
                complete: true
            }
        );
    }
}
