//! Black-box checks against output captured from /usr/bin/nc (netcat-56).

use std::process::{Command, Stdio};

fn nc(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_nc"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run nc");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn help_matches_system_nc() {
    let (code, err) = nc(&["-h"]);
    assert_eq!(code, 1);
    assert_eq!(err, include_str!("help.golden"));
}

#[test]
fn diagnostics() {
    assert_eq!(
        nc(&["-l", "-s", "1.2.3.4", "80"]),
        (1, "nc: cannot use -s and -l\n".into())
    );
    assert_eq!(
        nc(&["-k", "h", "1"]),
        (1, "nc: must use -l with -k\n".into())
    );
    assert_eq!(
        nc(&["-T", "bogus", "h", "1"]),
        (64, "nc: invalid TOS value: `bogus'\n".into())
    );
    let (code, err) = nc(&["--apple-t"]);
    assert_eq!(code, 1);
    assert!(err.starts_with("nc: option `--apple-t' is ambiguous\nusage: nc "));
}
