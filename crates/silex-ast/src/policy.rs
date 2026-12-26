use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FsMode {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CapPolicy {
    ProcExec(String),
    Sandbox,
    Stdio,
    Thread,
    Net,
    NetListen(String),
    NetAllowHost(String),
    Fs { mode: FsMode, root: String },
    Args,
    Clock,
    Rng,
    Crypto,
    Gpu,
    GpuConfidential,
    Alloc,
    Unsafe,
    Declassify,
}

impl fmt::Display for CapPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcExec(path) => write!(f, "Proc[Exec({path:?})]"),
            Self::NetListen(host) => write!(f, "Net[Listen({host:?})]"),
            Self::NetAllowHost(host) => write!(f, "Net[AllowHost({host:?})]"),
            Self::Fs { mode, root } => write!(f, "Fs[{mode:?}, Root({root:?})]"),
            Self::GpuConfidential => f.write_str("Gpu[Confidential]"),
            other => write!(f, "{other:?}"),
        }
    }
}

impl CapPolicy {
    pub fn as_str(&self) -> String {
        self.to_string()
    }

    /// Canonical manifest spelling. Source tokens use the same fixed mode, Root order.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "Thread" => Self::Thread,
            "Stdio" => Self::Stdio,
            "Sandbox" => Self::Sandbox,
            "Net" => Self::Net,
            "Args" => Self::Args,
            "Clock" => Self::Clock,
            "Rng" => Self::Rng,
            "Crypto" => Self::Crypto,
            "Gpu" => Self::Gpu,
            "Gpu[Confidential]" => Self::GpuConfidential,
            "Alloc" => Self::Alloc,
            "Unsafe" => Self::Unsafe,
            "Declassify" => Self::Declassify,
            _ => {
                let body = s.strip_suffix("\")]")?;
                if let Some(path) = body.strip_prefix("Proc[Exec(\"") {
                    return valid_exec_path(path).then(|| Self::ProcExec(path.into()));
                }
                if let Some(host) = body.strip_prefix("Net[Listen(\"") {
                    let policy = Self::NetListen(host.into());
                    policy.native_net()?;
                    return Some(policy);
                }
                if let Some(host) = body.strip_prefix("Net[AllowHost(\"") {
                    return Self::net_allow_host(host.into());
                }
                let (mode, raw) = body.strip_prefix("Fs[")?.split_once(", Root(\"")?;
                let mode = match mode {
                    "ReadOnly" => FsMode::ReadOnly,
                    "ReadWrite" => FsMode::ReadWrite,
                    _ => return None,
                };
                let mut root = String::new();
                let mut chars = raw.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => match chars.next()? {
                            c @ ('\\' | '"') => root.push(c),
                            _ => return None,
                        },
                        '"' => return None,
                        _ => root.push(c),
                    }
                }
                return Self::fs(mode, root);
            }
        })
    }

    /// Portless `AllowHost` remains valid for non-native capability use.
    pub fn native_net(&self) -> Option<(i64, &str)> {
        match self {
            Self::Net => Some((1, "")),
            Self::NetAllowHost(s) if valid_host(s) && s.contains(':') => Some((2, s)),
            Self::NetListen(s)
                if valid_host(s) && s.split_once(':')?.0.parse::<std::net::Ipv4Addr>().is_ok() =>
            {
                Some((3, s))
            }
            _ => None,
        }
    }

    pub fn net_allow_host(host: String) -> Option<Self> {
        valid_host(&host).then_some(Self::NetAllowHost(host))
    }

    /// WASI guest preopen names have no parent-child authority relation.
    pub fn wasi_allows(&self, grant: &Self) -> bool {
        match (self, grant) {
            (Self::ProcExec(_) | Self::Sandbox | Self::Stdio | Self::Thread, _)
            | (_, Self::ProcExec(_) | Self::Sandbox | Self::Stdio | Self::Thread) => false,
            (Self::Fs { root: a, .. }, Self::Fs { root: b, .. }) => {
                a == b && policy_subsumes(self, grant)
            }
            _ => self == grant,
        }
    }

    pub fn fs(mode: FsMode, root: String) -> Option<Self> {
        valid_fs_root(&root).then_some(Self::Fs { mode, root })
    }
}

pub fn valid_exec_path(path: &str) -> bool {
    path.len() >= 2 && !path.contains('"') && valid_fs_root(path)
}

pub fn valid_fs_root(root: &str) -> bool {
    !(root.len() > 256
        || root.contains('\\')
        || !root.starts_with('/')
        || !root.bytes().all(|b| b.is_ascii_graphic())
        || (root != "/"
            && root[1..]
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))))
}

fn valid_host(value: &str) -> bool {
    let host = if let Some((host, port)) = value.split_once(':') {
        if port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        value
    };
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let numeric = |label: &str| {
        label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    host.len() <= 253
        && !numeric(host.rsplit('.').next().unwrap_or_default())
        && host.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

pub fn policy_subsumes(narrow: &CapPolicy, wide: &CapPolicy) -> bool {
    use CapPolicy::{Fs, Net, NetAllowHost};
    match (narrow, wide) {
        (Fs { mode: m1, root: r1 }, Fs { mode: m2, root: r2 }) => {
            (*m1 == FsMode::ReadOnly || m1 == m2)
                && (r1 == r2
                    || r2 == "/"
                    || r1.strip_prefix(r2).is_some_and(|s| s.starts_with('/')))
        }
        (NetAllowHost(_) | CapPolicy::NetListen(_), Net) => true,
        _ => narrow == wide,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_hosts() {
        for host in [
            "api.example.com:443",
            "x",
            "a-b.c9",
            "0.0.0.0:1",
            "255.255.255.255:65535",
        ] {
            let text = format!("Net[AllowHost(\"{host}\")]");
            assert_eq!(CapPolicy::parse(&text).unwrap().to_string(), text);
        }
        for host in [
            "",
            "A.com",
            "x.",
            "*.com",
            "a..b",
            "-a.b",
            "a-.b",
            "x y",
            "a\nb",
            "a.1",
            "2130706433",
            "127.1",
            "0x",
            "127.0x",
            "a.0x",
            "0x:80",
            "0x7f000001",
            "01.2.3.4",
            "256.0.0.1",
            "x:",
            "x:0",
            "x:080",
            "x:65536",
            "x:+1",
            "x:1:2",
            "é",
            &"x".repeat(64),
            &"abcd.".repeat(51),
        ] {
            assert!(
                CapPolicy::parse(&format!("Net[AllowHost(\"{host}\")]")).is_none(),
                "{host}"
            );
        }
    }

    #[test]
    fn canonical_roots() {
        for path in ["/", "/var/lib/silex", "/a.b/..x"] {
            let text = format!("Fs[ReadWrite, Root(\"{path}\")]");
            assert_eq!(CapPolicy::parse(&text).unwrap().to_string(), text);
        }
        for path in [
            "", "rel", "//", "/a/", "/a//b", "/a/../b", "/./b", "/a b", "/a\0b", "/a\tb", "/\u{7f}",
        ] {
            assert!(
                CapPolicy::parse(&format!("Fs[ReadOnly, Root(\"{path}\")]")).is_none(),
                "{path}"
            );
        }
    }
}
