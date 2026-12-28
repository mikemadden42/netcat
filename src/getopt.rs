//! A small `getopt_long(3)` work-alike matching the BSD/macOS libc behavior
//! that nc relies on: bundled short options, attached or separate option
//! arguments, `--name=value` / `--name value` long options, unique-prefix
//! abbreviation of long options, argument permutation (operands may appear
//! between options unless POSIXLY_CORRECT is set) and `--` to end options.
//! Diagnostics use the same wording as the system libc.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use crate::util::warnx;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HasArg {
    No,
    Required,
}

/// What an option resolves to: a short option character, or a long-only
/// option identified by its key (the C code's `flag` pointer options).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Opt {
    Short(u8),
    Long(&'static str),
}

pub struct LongOption {
    pub name: &'static str,
    pub has_arg: HasArg,
    pub opt: Opt,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Item {
    Opt(Opt, Option<OsString>),
    /// An unknown option or a missing/unexpected argument. A diagnostic has
    /// already been printed (getopt's '?' return).
    Error,
}

pub struct GetoptLong<'a> {
    args: Vec<OsString>,
    idx: usize,
    /// Position inside a bundle of short options; 0 when not in a bundle.
    nextchar: usize,
    operands: Vec<OsString>,
    shortopts: &'a [u8],
    longopts: &'a [LongOption],
    posixly_correct: bool,
    done: bool,
}

impl<'a> GetoptLong<'a> {
    /// `args` excludes argv[0].
    pub fn new(args: Vec<OsString>, shortopts: &'a str, longopts: &'a [LongOption]) -> Self {
        GetoptLong {
            args,
            idx: 0,
            nextchar: 0,
            operands: Vec::new(),
            shortopts: shortopts.as_bytes(),
            longopts,
            posixly_correct: std::env::var_os("POSIXLY_CORRECT").is_some(),
            done: false,
        }
    }

    /// The non-option arguments, in their original order. Call after the
    /// iterator is exhausted.
    pub fn operands(mut self) -> Vec<OsString> {
        let rest = self.args.split_off(self.idx.min(self.args.len()));
        self.operands.extend(rest);
        self.operands
    }

    /// Some(true) if `c` takes an argument, Some(false) if not, None if unknown.
    fn short_spec(&self, c: u8) -> Option<bool> {
        if c == b':' {
            return None;
        }
        let pos = self.shortopts.iter().position(|&x| x == c)?;
        Some(self.shortopts.get(pos + 1) == Some(&b':'))
    }

    fn next_short(&mut self) -> Item {
        let arg = self.args[self.idx].as_bytes().to_vec();
        let c = arg[self.nextchar];
        self.nextchar += 1;
        let at_end = self.nextchar >= arg.len();
        let advance = |s: &mut Self| {
            s.idx += 1;
            s.nextchar = 0;
        };

        match self.short_spec(c) {
            None => {
                warnx(format!("invalid option -- {}", c as char));
                if at_end {
                    advance(self);
                }
                Item::Error
            }
            Some(false) => {
                if at_end {
                    advance(self);
                }
                Item::Opt(Opt::Short(c), None)
            }
            Some(true) => {
                if !at_end {
                    let value = OsString::from_vec(arg[self.nextchar..].to_vec());
                    advance(self);
                    return Item::Opt(Opt::Short(c), Some(value));
                }
                advance(self);
                if self.idx < self.args.len() {
                    let value = self.args[self.idx].clone();
                    self.idx += 1;
                    Item::Opt(Opt::Short(c), Some(value))
                } else {
                    warnx(format!("option requires an argument -- {}", c as char));
                    Item::Error
                }
            }
        }
    }

    fn next_long(&mut self, full: &[u8]) -> Item {
        let body = &full[2..];
        let (name, inline_val) = match body.iter().position(|&b| b == b'=') {
            Some(p) => (&body[..p], Some(&body[p + 1..])),
            None => (body, None),
        };
        let typed = String::from_utf8_lossy(name).into_owned();

        let found = match self.longopts.iter().find(|o| o.name.as_bytes() == name) {
            Some(o) => o,
            None => {
                let mut matches = self
                    .longopts
                    .iter()
                    .filter(|o| o.name.as_bytes().starts_with(name));
                let Some(first) = matches.next() else {
                    warnx(format!(
                        "unrecognized option `{}'",
                        String::from_utf8_lossy(full)
                    ));
                    return Item::Error;
                };
                if matches.any(|o| o.has_arg != first.has_arg || o.opt != first.opt) {
                    warnx(format!("option `--{typed}' is ambiguous"));
                    return Item::Error;
                }
                first
            }
        };

        match found.has_arg {
            HasArg::No => {
                if inline_val.is_some() {
                    warnx(format!("option `--{typed}' doesn't allow an argument"));
                    return Item::Error;
                }
                Item::Opt(found.opt, None)
            }
            HasArg::Required => {
                if let Some(v) = inline_val {
                    return Item::Opt(found.opt, Some(OsString::from_vec(v.to_vec())));
                }
                if self.idx < self.args.len() {
                    let value = self.args[self.idx].clone();
                    self.idx += 1;
                    Item::Opt(found.opt, Some(value))
                } else {
                    warnx(format!("option `--{typed}' requires an argument"));
                    Item::Error
                }
            }
        }
    }
}

impl Iterator for GetoptLong<'_> {
    type Item = Item;

    fn next(&mut self) -> Option<Item> {
        if self.done {
            return None;
        }
        if self.nextchar > 0 {
            return Some(self.next_short());
        }
        loop {
            let Some(arg) = self.args.get(self.idx) else {
                self.done = true;
                return None;
            };
            let bytes = arg.as_bytes();
            if bytes == b"--" {
                self.idx += 1;
                self.done = true;
                return None;
            }
            if bytes.len() > 2 && bytes.starts_with(b"--") {
                let full = bytes.to_vec();
                self.idx += 1;
                return Some(self.next_long(&full));
            }
            if bytes.len() > 1 && bytes[0] == b'-' {
                self.nextchar = 1;
                return Some(self.next_short());
            }
            // An operand.
            if self.posixly_correct {
                self.done = true;
                return None;
            }
            self.operands.push(arg.clone());
            self.idx += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: &[LongOption] = &[
        LongOption {
            name: "apple-tos",
            has_arg: HasArg::Required,
            opt: Opt::Short(b'T'),
        },
        LongOption {
            name: "apple-tos-cmsg",
            has_arg: HasArg::No,
            opt: Opt::Long("tos-cmsg"),
        },
        LongOption {
            name: "apple-intcoproc-allow",
            has_arg: HasArg::No,
            opt: Opt::Short(b'm'),
        },
        LongOption {
            name: "apple-initcoproc-allow",
            has_arg: HasArg::No,
            opt: Opt::Short(b'm'),
        },
    ];

    fn run(args: &[&str]) -> (Vec<Item>, Vec<OsString>) {
        let mut g = GetoptLong::new(args.iter().map(OsString::from).collect(), "lvw:T:m", LONG);
        g.posixly_correct = false;
        let items: Vec<_> = g.by_ref().collect();
        (items, g.operands())
    }

    fn short(c: u8, v: Option<&str>) -> Item {
        Item::Opt(Opt::Short(c), v.map(OsString::from))
    }

    #[test]
    fn bundles_and_args() {
        let (items, ops) = run(&["-lvw5", "host", "-w", "3", "80"]);
        assert_eq!(
            items,
            vec![
                short(b'l', None),
                short(b'v', None),
                short(b'w', Some("5")),
                short(b'w', Some("3"))
            ]
        );
        assert_eq!(ops, vec![OsString::from("host"), OsString::from("80")]);
    }

    #[test]
    fn double_dash_stops() {
        let (items, ops) = run(&["-l", "--", "-v", "x"]);
        assert_eq!(items, vec![short(b'l', None)]);
        assert_eq!(ops, vec![OsString::from("-v"), OsString::from("x")]);
    }

    #[test]
    fn long_options() {
        let (items, _) = run(&["--apple-tos=EF", "--apple-tos", "CS1", "--apple-tos-c"]);
        assert_eq!(
            items,
            vec![
                short(b'T', Some("EF")),
                short(b'T', Some("CS1")),
                Item::Opt(Opt::Long("tos-cmsg"), None)
            ]
        );
        // Prefix of two entries that resolve identically is not ambiguous.
        let (items, _) = run(&["--apple-in"]);
        assert_eq!(items, vec![short(b'm', None)]);
        // A real ambiguity.
        let (items, _) = run(&["--apple-t"]);
        assert_eq!(items, vec![Item::Error]);
    }

    #[test]
    fn errors() {
        assert_eq!(run(&["-q"]).0, vec![Item::Error]);
        assert_eq!(run(&["-w"]).0, vec![Item::Error]);
        assert_eq!(run(&["--nope"]).0, vec![Item::Error]);
        assert_eq!(run(&["--apple-tos-cmsg=1"]).0, vec![Item::Error]);
    }
}
