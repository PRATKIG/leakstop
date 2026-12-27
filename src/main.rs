use leakstop::{find, Hider, Vault};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, fs};

const USAGE: &str = "\
Find API keys and personal data in text, and hide them.

Usage:
  leakstop scan [--all] PATH...   list secrets in files and folders. Exit code 1 if there are any
  leakstop hide [FILE]            print the text with placeholders in place of secrets

Options:
  --all        scan: also report email addresses, phone numbers, cards and bank accounts
  --version    show the version

A line that contains \"leakstop:ignore\" is skipped by scan.";

const SKIP: [&str; 6] = [".git", "node_modules", "target", ".venv", "dist", "__pycache__"];
const LARGEST: u64 = 5 << 20;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((command, rest)) if command == "scan" => scan(rest),
        Some((command, rest)) if command == "hide" && rest.len() < 2 => hide(rest.first()).map(|()| true),
        Some((flag, _)) if flag == "--version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE)),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn hide(file: Option<&String>) -> io::Result<()> {
    let mut input: Box<dyn BufRead> = match file {
        Some(path) if path != "-" => Box::new(BufReader::new(fs::File::open(path)?)),
        _ => Box::new(io::stdin().lock()),
    };
    let (mut vault, mut out, mut line) = (Vault::new(), io::stdout().lock(), Vec::new());
    let mut hider = Hider::new(&mut vault);
    while input.read_until(b'\n', &mut line)? > 0 {
        out.write_all(hider.push(&String::from_utf8_lossy(&line)).as_bytes())?;
        out.flush()?;
        line.clear();
    }
    out.write_all(hider.finish().as_bytes())?;
    eprintln!("values hidden: {}", vault.len());
    Ok(())
}

fn scan(args: &[String]) -> io::Result<bool> {
    let all = args.iter().any(|a| a == "--all");
    let paths: Vec<&String> = args.iter().filter(|a| *a != "--all").collect();
    if paths.is_empty() || paths.iter().any(|p| p.starts_with("--")) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, USAGE));
    }
    let mut files = Vec::new();
    for path in paths {
        collect(Path::new(path), &mut files)?;
    }
    files.sort();
    let (mut count, mut out) = (0, io::stdout().lock());
    for path in &files {
        let mut data = Vec::new();
        fs::File::open(path)?.take(LARGEST).read_to_end(&mut data)?;
        if data[..data.len().min(8000)].contains(&0) {
            continue; // not text
        }
        let text = String::from_utf8_lossy(&data);
        for f in find(&text).into_iter().filter(|f| all || f.kind.is_secret()) {
            let start = text[..f.start].rfind('\n').map_or(0, |i| i + 1);
            let line = text[start..].lines().next().unwrap_or("");
            if line.contains("leakstop:ignore") {
                continue;
            }
            count += 1;
            let number = text[..f.start].matches('\n').count() + 1;
            writeln!(out, "{}:{number}  {}  {}", path.display(), f.what, preview(&text[f.start..f.end]))?;
        }
    }
    writeln!(out, "\nfound: {count}, files checked: {}", files.len())?;
    Ok(count == 0)
}

/// Show enough to recognise a secret, never enough to use it.
fn preview(value: &str) -> String {
    let head: String = value.lines().next().unwrap_or("").chars().take(4).collect();
    format!("{head}... ({} characters)", value.chars().count())
}

fn collect(path: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    let about = fs::symlink_metadata(path)
        .map_err(|e| io::Error::new(e.kind(), format!("leakstop: {}: {e}", path.display())))?;
    if about.is_file() {
        files.push(path.to_owned());
    } else if about.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if !SKIP.iter().any(|s| entry.file_name() == *s) {
                collect(&entry.path(), files)?;
            }
        }
    }
    Ok(())
}
