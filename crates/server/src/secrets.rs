//! Secrets in env files, never printed.
//!
//! - `myapp secrets init`: generate the secrets we own. Only fills in missing values (or
//!   replaces the ones named by `--rotate`) and keeps every other line as it was.
//! - `myapp secrets put NAME`: store a value read from stdin, e.g. a Terraform output
//!   (`terraform output -raw tunnel_token | myapp secrets put --env-file .env TUNNEL_TOKEN`).

use anyhow::{Context, Result, bail};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The secrets this tool generates: 32 random bytes each, hex-encoded.
pub const MANAGED: [&str; 3] = ["SESSION_KEY", "INTERNAL_API_KEY", "INTERNAL_TLS_KEY"];
const KEY_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Added,
    Kept,
    Rotated,
    Replaced,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Action::Added => "added",
            Action::Kept => "kept",
            Action::Rotated => "rotated",
            Action::Replaced => "replaced",
        }
    }
}

pub struct InitArgs {
    pub env_file: PathBuf,
    pub rotate: Vec<String>,
}

pub fn init(args: InitArgs) -> Result<()> {
    for name in &args.rotate {
        if !MANAGED.contains(&name.as_str()) {
            bail!(
                "--rotate {name}: not a generated secret (one of {})",
                MANAGED.join(", ")
            );
        }
    }
    let original = read_or_empty(&args.env_file)?;
    let (updated, actions) = fill(&original, &args.rotate, random_hex)?;
    if updated != original {
        write_atomic(&args.env_file, &updated)?;
    }
    for (name, action) in &actions {
        println!("{name}: {}", action.label());
    }
    if updated == original {
        println!("{}: unchanged", args.env_file.display());
    } else {
        println!("{}: written", args.env_file.display());
    }

    Ok(())
}

/// Secrets passed as files: each file in `SECRETS_DIR` (default `/run/secrets`, where
/// Compose puts its secrets) sets the env var named by its file name in upper case, unless that
/// var is already set. This keeps the values out of the container's environment, which
/// `docker inspect` prints. Call it before any thread starts: it sets env vars.
pub fn load_files() {
    let dir = std::env::var_os("SECRETS_DIR").unwrap_or_else(|| "/run/secrets".into());
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_uppercase();
        if std::env::var_os(&name).is_some() {
            continue;
        }
        match std::fs::read_to_string(entry.path()) {
            // SAFETY: called first thing in `main`, before the runtime or any other thread.
            Ok(value) => unsafe { std::env::set_var(&name, value.trim_end_matches(['\r', '\n'])) },
            Err(e) => eprintln!("secret file for {name}: {e}"),
        }
    }
}

/// `secrets put`: sets `name` to the value on stdin (one line; a trailing newline is dropped).
pub fn put(env_file: &Path, name: &str) -> Result<()> {
    let mut value = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin().lock(), &mut value)
        .context("reading the value from stdin")?;
    let value = value.strip_suffix('\n').unwrap_or(&value);
    let value = value.strip_suffix('\r').unwrap_or(value);
    let original = read_or_empty(env_file)?;
    let (updated, action) = set(&original, name, value)?;
    if updated != original {
        write_atomic(env_file, &updated)?;
    }
    println!("{name}: {} ({})", action.label(), env_file.display());
    Ok(())
}

fn read_or_empty(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Sets `name=value`, replacing every assignment of `name` (keeping `export`), or appends it.
pub fn set(contents: &str, name: &str, value: &str) -> Result<(String, Action)> {
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        bail!("{name:?} isn't a valid variable name");
    }
    if value.is_empty() {
        bail!("{name}: empty value on stdin");
    }
    // Written unquoted, so it must mean the same to a shell (`. .env`) and to Docker's env_file.
    if let Some(c) = value
        .chars()
        .find(|c| c.is_whitespace() || "\"'`$\\#".contains(*c))
    {
        bail!("{name}: the value contains {c:?}, which an env file can't hold unquoted");
    }
    if lookup_raw(contents, name).as_deref() == Some(value) {
        return Ok((contents.to_owned(), Action::Kept));
    }
    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();
    let replaced = replace_all(&mut lines, name, value);
    if !replaced {
        lines.push(format!("{name}={value}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok((
        out,
        if replaced {
            Action::Replaced
        } else {
            Action::Added
        },
    ))
}

/// Replaces every `name=` line (keeping an `export ` prefix). Returns whether there was one.
fn replace_all(lines: &mut [String], name: &str, value: &str) -> bool {
    let mut replaced = false;
    for line in lines.iter_mut() {
        if let Some((n, _)) = parse(line)
            && n == name
        {
            let export = if line.trim_start().starts_with("export ") {
                "export "
            } else {
                ""
            };
            *line = format!("{export}{name}={value}");
            replaced = true;
        }
    }
    replaced
}

/// Fills in each managed secret that is missing or empty, and replaces the ones in `rotate`.
/// Returns the new file contents and what happened to each managed name.
pub fn fill(
    contents: &str,
    rotate: &[String],
    mut generate: impl FnMut() -> Result<String>,
) -> Result<(String, Vec<(&'static str, Action)>)> {
    let mut lines: Vec<String> = contents.lines().map(str::to_owned).collect();
    let mut actions = Vec::new();
    for name in MANAGED {
        let rotating = rotate.iter().any(|r| r == name);
        let present = lines
            .iter()
            .filter_map(|l| parse(l))
            .any(|(n, v)| n == name && !unquote(v).is_empty());
        if present && !rotating {
            actions.push((name, Action::Kept));
            continue;
        }
        let value = generate()?;
        if !replace_all(&mut lines, name, &value) {
            lines.push(format!("{name}={value}"));
        }
        actions.push((
            name,
            if present {
                Action::Rotated
            } else {
                Action::Added
            },
        ));
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    // Leave the file byte-identical when nothing changed (e.g. no trailing newline, CRLF).
    if actions.iter().all(|(_, a)| *a == Action::Kept) {
        return Ok((contents.to_owned(), actions));
    }
    Ok((out, actions))
}

/// `NAME=value` or `export NAME=value` → (NAME, raw value). Comments and other lines → None.
fn parse(line: &str) -> Option<(&str, &str)> {
    let t = line.trim_start();
    if t.starts_with('#') {
        return None;
    }
    let t = t.strip_prefix("export ").map(str::trim_start).unwrap_or(t);
    let (name, value) = t.split_once('=')?;
    let name = name.trim_end();
    let valid = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some((name, value.trim()))
}

fn unquote(v: &str) -> &str {
    for q in ['"', '\''] {
        if let Some(inner) = v.strip_prefix(q).and_then(|s| s.strip_suffix(q)) {
            return inner;
        }
    }
    v
}

/// The current value of `name` (the last assignment wins, as in a shell).
#[cfg(test)]
fn lookup(contents: &str, name: &str) -> Option<String> {
    lookup_raw(contents, name).map(|v| unquote(&v).to_owned())
}

fn lookup_raw(contents: &str, name: &str) -> Option<String> {
    contents
        .lines()
        .filter_map(parse)
        .rfind(|(n, _)| *n == name)
        .map(|(_, v)| v.to_owned())
}

pub fn random_hex() -> Result<String> {
    let mut buf = [0u8; KEY_BYTES];
    getrandom::fill(&mut buf).map_err(|e| anyhow::anyhow!("OS RNG: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn write_atomic(path: &Path, contents: &str) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = path
        .file_name()
        .context("--env-file must name a file")?
        .to_string_lossy();
    let tmp = dir.join(format!(".{file_name}.secrets-tmp"));
    let _ = std::fs::remove_file(&tmp); // a stale one could carry looser permissions
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter() -> impl FnMut() -> Result<String> {
        let mut n = 0;
        move || {
            n += 1;
            Ok(format!("v{n}"))
        }
    }

    #[test]
    fn fills_missing_and_keeps_other_lines() {
        let input = "# comment\nOTHER=abc\n\nexport INTERNAL_API_KEY=\"\"\nSESSION_KEY=keep\n";
        let (out, actions) = fill(input, &[], counter()).unwrap();
        assert_eq!(
            out,
            "# comment\nOTHER=abc\n\nexport INTERNAL_API_KEY=v1\nSESSION_KEY=keep\nINTERNAL_TLS_KEY=v2\n"
        );
        assert_eq!(
            actions,
            vec![
                ("SESSION_KEY", Action::Kept),
                ("INTERNAL_API_KEY", Action::Added),
                ("INTERNAL_TLS_KEY", Action::Added)
            ]
        );
    }

    #[test]
    fn nothing_missing_leaves_file_byte_identical() {
        let input = "SESSION_KEY='b'\r\nINTERNAL_API_KEY=c\r\nINTERNAL_TLS_KEY=d";
        let (out, actions) = fill(input, &[], counter()).unwrap();
        assert_eq!(out, input);
        assert!(actions.iter().all(|(_, a)| *a == Action::Kept));
    }

    #[test]
    fn rotate_replaces_only_the_named_secret() {
        let input = "OTHER=a\nSESSION_KEY=b\nINTERNAL_API_KEY=c\nINTERNAL_TLS_KEY=d\n";
        let (out, actions) = fill(input, &["INTERNAL_API_KEY".into()], counter()).unwrap();
        assert_eq!(
            out,
            "OTHER=a\nSESSION_KEY=b\nINTERNAL_API_KEY=v1\nINTERNAL_TLS_KEY=d\n"
        );
        assert_eq!(actions[1], ("INTERNAL_API_KEY", Action::Rotated));
    }

    #[test]
    fn commented_out_values_do_not_count() {
        let (out, _) = fill("# SESSION_KEY=old\n", &[], counter()).unwrap();
        assert!(out.starts_with("# SESSION_KEY=old\n"));
        assert_eq!(lookup(&out, "SESSION_KEY").as_deref(), Some("v1"));
    }

    #[test]
    fn put_adds_replaces_and_keeps() {
        let (out, a) = set("# c\nA=1\n", "TUNNEL_TOKEN", "eyJh/b+c=").unwrap();
        assert_eq!(
            (out.as_str(), a),
            ("# c\nA=1\nTUNNEL_TOKEN=eyJh/b+c=\n", Action::Added)
        );
        let (out, a) = set("export T=old\nB=2", "T", "new").unwrap();
        assert_eq!((out.as_str(), a), ("export T=new\nB=2\n", Action::Replaced));
        let input = "T=same\r\nB=2";
        let (out, a) = set(input, "T", "same").unwrap();
        assert_eq!((out.as_str(), a), (input, Action::Kept));
    }

    #[test]
    fn put_refuses_values_an_env_file_cant_hold() {
        for bad in ["", "a b", "a$b", "a\"b", "a#b", "a\nb"] {
            assert!(set("", "T", bad).is_err(), "{bad:?}");
        }
        for bad in ["", "1A", "A-B", "A B"] {
            assert!(set("", bad, "v").is_err(), "{bad:?}");
        }
    }

    #[test]
    fn random_hex_is_32_bytes() {
        let a = random_hex().unwrap();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, random_hex().unwrap());
    }
}
