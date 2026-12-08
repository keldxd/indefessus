//! A free public address for the listener, using a Cloudflare quick tunnel (no account needed).
//!
//! `indefessus listen --tunnel` starts `cloudflared`, reads the address it is given and saves it
//! in the data folder. A config with `base_url = "auto"` then uses that address for the test links.
//!
//! cloudflared is started with a short allow-list of environment variables, not the terminal's
//! whole environment, so the mail passwords Indefessus reads and any other keys exported there
//! never reach it. One intentional exception: proxy settings are passed as they are, including
//! a user name and password written into one, because removing them would break the tunnel
//! behind a proxy that needs a login. When a proxy setting carries one, Indefessus says so,
//! naming the setting but never showing its value. SECURITY.md documents this for users.

use anyhow::{bail, Context, Result};
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

pub const AUTO: &str = "auto";

/// The only environment variables cloudflared receives. Everything else is withheld, including
/// every INDEFESSUS_ variable and any TUNNEL_ setting that could redirect the quick tunnel.
const KEEP: &[&str] = &[
    // finding helper programs
    "PATH",
    // cloudflared's own folder, and what Windows programs need to start and use the network
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SystemRoot",
    "windir",
    // temporary files
    "TEMP",
    "TMP",
    "TMPDIR",
    // proxies, passed unchanged (see the module notes on credentials)
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
    // custom certificate stores
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    // readable messages and times
    "LANG",
    "LC_ALL",
    "TZ",
];

/// Proxy variables whose value is an address that can carry a user name and password.
const PROXIES: &[&str] = &["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"];

/// Windows treats variable names without regard to case (PATH is often stored as "Path").
fn same_name(a: &str, b: &str) -> bool {
    if cfg!(windows) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

/// The environment cloudflared is started with: the allow-listed variables of `parent`, values unchanged.
fn child_env(parent: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    parent.into_iter().filter(|(name, _)| name.to_str().is_some_and(|n| KEEP.iter().any(|k| same_name(n, k)))).collect()
}

/// Does a proxy address carry a user name or password, as in http://user:pass@proxy:8080?
fn has_credentials(proxy: &str) -> bool {
    let rest = proxy.split_once("://").map_or(proxy, |(_, after)| after);
    rest.split(['/', '?', '#']).next().unwrap_or("").contains('@')
}

/// The names (never the values) of proxy variables in `env` that carry a user name or password.
fn proxies_with_credentials(env: &[(OsString, OsString)]) -> Vec<String> {
    env.iter()
        .filter_map(|(name, value)| {
            let name = name.to_str()?;
            let is_proxy = PROXIES.iter().any(|p| p.eq_ignore_ascii_case(name));
            (is_proxy && has_credentials(&value.to_string_lossy())).then(|| name.to_string())
        })
        .collect()
}

/// The note shown when proxy settings carry a user name or password. It names the settings and
/// never shows their values.
fn proxy_note(with_password: &[String]) -> Option<String> {
    if with_password.is_empty() {
        return None;
    }
    Some(format!(
        "Note: your proxy setting {} contains a user name and password. cloudflared is given it so it can use your proxy. It gets only a short list of other settings (PATH, your home folder, temporary folders, certificate and language settings), never Indefessus's mail passwords.",
        with_password.join(", ")
    ))
}

pub fn address_file(data_dir: &Path) -> PathBuf {
    data_dir.join("tunnel-address")
}

pub fn install_help() -> &'static str {
    "The free tunnel needs the `cloudflared` program (no account needed). Install it with:\n\
     \x20 Windows:  winget install --id Cloudflare.cloudflared\n\
     \x20 macOS:    brew install cloudflared\n\
     \x20 Linux:    see https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/\n\
     Then run `indefessus listen --tunnel` again."
}

/// Finds a quick-tunnel address such as https://words-words.trycloudflare.com in a line of output.
pub fn find_address(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest.find(|c: char| c.is_whitespace() || c == '|' || c == '"').unwrap_or(rest.len());
    let url = &rest[..end];
    if url.ends_with(".trycloudflare.com") {
        Some(url.to_string())
    } else {
        None
    }
}

/// Starts a quick tunnel to the local listener and returns the running process and its public address.
pub fn start(local_port: u16, data_dir: &Path) -> Result<(Child, String)> {
    start_with(OsStr::new("cloudflared"), std::env::vars_os(), local_port, data_dir)
}

/// `start`, with the program and the parent environment given, so tests can check what the
/// child really receives without changing the test process's own environment.
fn start_with(
    program: &OsStr,
    parent_env: impl IntoIterator<Item = (OsString, OsString)>,
    local_port: u16,
    data_dir: &Path,
) -> Result<(Child, String)> {
    let env = child_env(parent_env);
    if let Some(note) = proxy_note(&proxies_with_credentials(&env)) {
        println!("{note}");
    }
    let _ = std::fs::remove_file(address_file(data_dir));
    let mut child = match Command::new(program)
        .args(["tunnel", "--no-autoupdate", "--url", &format!("http://127.0.0.1:{local_port}")])
        .env_clear()
        .envs(env)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("{}", install_help()),
        Err(e) => return Err(e).context("could not start cloudflared"),
    };
    let stderr = child.stderr.take().context("no output from cloudflared")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut sent = false;
        for line in BufReader::new(stderr).lines().map_while(|l| l.ok()) {
            if !sent {
                if let Some(url) = find_address(&line) {
                    let _ = tx.send(url);
                    sent = true;
                }
            }
            // keep reading so cloudflared never blocks on a full pipe
        }
    });
    let address = match rx.recv_timeout(Duration::from_secs(45)) {
        Ok(a) => a,
        Err(_) => {
            let _ = child.kill();
            bail!("cloudflared did not give a tunnel address within 45 seconds. Check your internet connection and try again.");
        }
    };
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(address_file(data_dir), &address)?;
    Ok((child, address))
}

/// The tracker address to use: the configured one, or the saved tunnel address for "auto".
pub fn resolve_base_url(configured: &str, data_dir: &Path) -> Result<String> {
    if configured.trim() != AUTO {
        return Ok(configured.trim_end_matches('/').to_string());
    }
    match std::fs::read_to_string(address_file(data_dir)) {
        Ok(a) if !a.trim().is_empty() => Ok(a.trim().to_string()),
        _ => bail!("base_url is \"auto\", but no tunnel is running. In another terminal, start: indefessus listen --tunnel"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_tunnel_address() {
        let line = "2026-11-06T10:00:00Z INF |  https://brave-lion-river-tree.trycloudflare.com                    |";
        assert_eq!(find_address(line).as_deref(), Some("https://brave-lion-river-tree.trycloudflare.com"));
        assert_eq!(find_address("INF Requesting new quick Tunnel on trycloudflare.com..."), None);
        assert_eq!(find_address("see https://www.cloudflare.com/website-terms/"), None);
    }

    #[test]
    fn resolves_auto() {
        let dir = std::env::temp_dir().join(format!("idf-tunnel-{}", rand::random::<u32>()));
        assert_eq!(resolve_base_url("https://x.example/", &dir).unwrap(), "https://x.example");
        assert!(resolve_base_url("auto", &dir).is_err());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(address_file(&dir), "https://a-b.trycloudflare.com\n").unwrap();
        assert_eq!(resolve_base_url("auto", &dir).unwrap(), "https://a-b.trycloudflare.com");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn env(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs.iter().map(|(k, v)| (OsString::from(k), OsString::from(v))).collect()
    }

    fn names(env: &[(OsString, OsString)]) -> Vec<String> {
        env.iter().map(|(k, _)| k.to_string_lossy().into_owned()).collect()
    }

    #[test]
    fn child_env_drops_secrets_and_unknowns() {
        let parent = env(&[
            ("INDEFESSUS_SMTP_PASSWORD", "s1"),
            ("INDEFESSUS_TRAP_PASSWORD", "s2"),
            ("AWS_SECRET_ACCESS_KEY", "s3"),
            ("GITHUB_TOKEN", "s4"),
            ("TUNNEL_TOKEN", "s5"),
            ("TUNNEL_ORIGIN_CERT", "/tmp/cert.pem"),
            ("SOME_RANDOM_NAME_8c2f", "s6"),
            ("PATH", "/usr/bin"),
        ]);
        assert_eq!(names(&child_env(parent)), ["PATH"]);
    }

    #[test]
    fn child_env_keeps_path_proxies_and_certificates() {
        let kept = [
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/u"),
            ("TMPDIR", "/tmp"),
            ("HTTPS_PROXY", "http://user:pa55@proxy.example:3128"),
            ("https_proxy", "http://user:pa55@proxy.example:3128"),
            ("HTTP_PROXY", "http://proxy.example:3128"),
            ("http_proxy", "http://proxy.example:3128"),
            ("ALL_PROXY", "socks5://proxy.example:1080"),
            ("all_proxy", "socks5://proxy.example:1080"),
            ("NO_PROXY", "localhost,127.0.0.1"),
            ("no_proxy", "localhost,127.0.0.1"),
            ("SSL_CERT_FILE", "/etc/ssl/corp.pem"),
            ("SSL_CERT_DIR", "/etc/ssl/certs"),
            ("LANG", "en_US.UTF-8"),
            ("LC_ALL", "C"),
            ("TZ", "Africa/Nairobi"),
        ];
        // values pass unchanged, proxy credentials included: cloudflared needs them to use the proxy
        assert_eq!(child_env(env(&kept)), env(&kept));
    }

    #[test]
    fn proxy_credentials_are_named_never_shown() {
        assert!(has_credentials("http://user:pass@proxy:8080"));
        assert!(has_credentials("user:pass@proxy:8080"));
        assert!(has_credentials("socks5://user@proxy:1080"));
        assert!(!has_credentials("http://proxy:8080"));
        assert!(!has_credentials("http://proxy:8080/path@x"));
        assert!(!has_credentials(""));
        let e = env(&[
            ("HTTPS_PROXY", "http://user:pa55word@proxy:8080"),
            ("http_proxy", "http://proxy:8080"),
            ("NO_PROXY", "user@example.com"),
            ("PATH", "a@b"),
        ]);
        let found = proxies_with_credentials(&e);
        assert_eq!(found, ["HTTPS_PROXY"]);
        assert!(found.iter().all(|n| !n.contains("pa55word")));
    }

    #[test]
    fn proxy_note_names_the_setting_never_its_value() {
        let e = env(&[("HTTPS_PROXY", "http://idf-user:pr0xy-pass-31c9@proxy.example:3128"), ("http_proxy", "http://proxy.example:3128"), ("PATH", "/usr/bin")]);
        let note = proxy_note(&proxies_with_credentials(&e)).expect("a proxy with a password must be pointed out");
        assert!(note.contains("HTTPS_PROXY"), "the note must name the setting: {note}");
        for part in ["pr0xy-pass-31c9", "idf-user", "proxy.example", "http_proxy"] {
            assert!(!note.contains(part), "the note shows `{part}`: {note}");
        }
        assert_eq!(proxy_note(&proxies_with_credentials(&env(&[("HTTPS_PROXY", "http://proxy.example:3128")]))), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_names_match_in_any_case() {
        assert_eq!(names(&child_env(env(&[("Path", "C:\\Windows"), ("SYSTEMROOT", "C:\\Windows"), ("Indefessus_Smtp_Password", "s")]))), ["Path", "SYSTEMROOT"]);
    }

    /// The tests that write and start a stand-in program take turns. A program cannot be started
    /// while another thread's freshly forked child still holds it open for writing ("text file busy").
    #[cfg(unix)]
    static SPAWNING: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// A stand-in for cloudflared: a shell script with the given body.
    #[cfg(unix)]
    fn fake_cloudflared(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let fake = dir.join("fake-cloudflared");
        std::fs::write(&fake, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        fake
    }

    #[cfg(unix)]
    #[test]
    fn spawned_cloudflared_sees_only_the_allow_list() {
        assert!(
            std::env::vars_os().any(|(k, _)| k.to_string_lossy().starts_with("CARGO_")),
            "run this under cargo test: it checks that the test process's own CARGO_ variables do not reach the child"
        );
        let _turn = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("idf-tunnel-env-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let env_file = dir.join("env.txt");
        let fake = fake_cloudflared(
            &dir,
            &format!("env > '{}'\necho 'INF |  https://fake-env-test.trycloudflare.com  |' >&2\nexec sleep 30", env_file.display()),
        );
        let mut parent: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        parent.extend(env(&[("INDEFESSUS_SMTP_PASSWORD", "sentinel-7f3a91"), ("TUNNEL_TOKEN", "sentinel-7f3a91")]));
        let (mut child, address) = start_with(fake.as_os_str(), parent, 9, &dir.join("data")).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let seen = std::fs::read_to_string(&env_file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(address, "https://fake-env-test.trycloudflare.com");
        assert!(!seen.contains("sentinel-7f3a91"), "a secret reached cloudflared");
        assert!(seen.lines().any(|l| l.starts_with("PATH=")), "PATH did not reach cloudflared");
        assert!(!seen.lines().any(|l| l.starts_with("CARGO_")), "cloudflared inherited the whole environment of the process that started it");
    }

    /// Proxy credentials are the one secret cloudflared still receives, on purpose: without them
    /// the tunnel breaks behind a proxy that needs a login. They must arrive exactly as set.
    #[cfg(unix)]
    #[test]
    fn proxy_credentials_reach_cloudflared_unchanged() {
        let _turn = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("idf-tunnel-proxy-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let env_file = dir.join("env.txt");
        let fake = fake_cloudflared(
            &dir,
            &format!("env > '{}'\necho 'INF |  https://fake-proxy-test.trycloudflare.com  |' >&2\nexec sleep 30", env_file.display()),
        );
        let proxy = "http://idf-user:pr0xy-pass-31c9@proxy.example:3128";
        let mut parent = env(&[("HTTPS_PROXY", proxy), ("https_proxy", proxy), ("NO_PROXY", "localhost,127.0.0.1")]);
        parent.extend(std::env::vars_os().filter(|(k, _)| k == "PATH"));
        let (mut child, _) = start_with(fake.as_os_str(), parent, 9, &dir.join("data")).unwrap();
        let _ = child.kill();
        let _ = child.wait();
        let seen = std::fs::read_to_string(&env_file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        for line in [format!("HTTPS_PROXY={proxy}"), format!("https_proxy={proxy}"), "NO_PROXY=localhost,127.0.0.1".to_string()] {
            assert!(seen.lines().any(|l| l == line), "cloudflared did not receive `{line}` unchanged");
        }
    }

    #[test]
    fn errors_carry_no_environment() {
        let dir = std::env::temp_dir().join(format!("idf-tunnel-err-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let parent = env(&[("INDEFESSUS_TRAP_PASSWORD", "sentinel-c4d2"), ("PATH", "/nonexistent-indefessus-path"), ("HTTPS_PROXY", "http://u:sentinel-c4d2@p:1")]);
        let missing = start_with(OsStr::new("indefessus-no-such-cloudflared"), parent.clone(), 9, &dir).unwrap_err();
        let text = format!("{missing:#}");
        assert!(text.contains("winget"), "not the install help: {text}");
        assert!(!text.contains("sentinel-c4d2"));
        #[cfg(unix)]
        {
            let _turn = SPAWNING.lock().unwrap_or_else(|e| e.into_inner());
            let fake = fake_cloudflared(&dir, "exit 3");
            let text = format!("{:#}", start_with(fake.as_os_str(), parent, 9, &dir).unwrap_err());
            assert!(!text.contains("sentinel-c4d2"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
