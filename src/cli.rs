//! The command line. Exit codes: 0 clean, 1 findings, 2 could not run.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;
use std::{env, fs, io};

use crate::config::Config;
use crate::deny::{Denylist, entry_hashes};
use crate::sarif;
use crate::scan::{Finding, Layers, Scanner, walk};

const NAME: &str = env!("CARGO_PKG_NAME");
const CLEAN: u8 = 0;
const FOUND: u8 = 1;

fn usage() -> String {
    format!(
        "usage: {NAME} scan [directory] [options]
       {NAME} hash [--names]
       {NAME} shapes [--config <file>]

scan     report personal data and secrets in a directory
hash     read entries on stdin, print their denylist hashes
shapes   read lines on stdin, print the layers each one trips

options:
  --config <file>         allowlists and extra patterns (TOML)
  --denylist-file <file>  truncated SHA-256 hashes, one per line
  --denylist-env <name>   the same list, from an environment variable
  --only secrets          look for API keys and passwords, not for personal data
  --files-from -          scan only the NUL-separated paths on stdin
  --format text|json      default: text
  --sarif <file>          also write the findings for GitHub code scanning
  --names                 hash each entry as a person's name, in every word order
  --version, --help"
    )
}

#[derive(Default)]
struct Args {
    command: String,
    directory: Option<PathBuf>,
    config: Option<String>,
    denylist: Option<String>,
    files_from_stdin: bool,
    json: bool,
    sarif: Option<PathBuf>,
    names: bool,
    layers: Layers,
}

fn read(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{path} could not be read: {error}"))
}

fn stdin() -> Result<String, String> {
    let mut text = String::new();
    io::stdin()
        .read_to_string(&mut text)
        .map_err(|error| format!("stdin could not be read: {error}"))?;
    Ok(text)
}

impl Args {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut parsed = Self {
            command: args.next().ok_or_else(usage)?,
            ..Self::default()
        };
        while let Some(arg) = args.next() {
            let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
            match arg.as_str() {
                "--config" => parsed.config = Some(value()?),
                "--denylist-file" => parsed.denylist = Some(read(&value()?)?),
                "--denylist-env" => {
                    let name = value()?;
                    // An unset variable is an empty list, which stops the scan.
                    parsed.denylist = Some(env::var(name).unwrap_or_default());
                }
                "--only" => match value()?.as_str() {
                    "secrets" => parsed.layers = Layers::Secrets,
                    other => return Err(format!("--only takes secrets, not {other}")),
                },
                "--sarif" => parsed.sarif = Some(value()?.into()),
                "--names" => parsed.names = true,
                "--files-from" => match value()?.as_str() {
                    "-" => parsed.files_from_stdin = true,
                    _ => return Err("--files-from reads stdin only: pass -".to_owned()),
                },
                "--format" => match value()?.as_str() {
                    "json" => parsed.json = true,
                    "text" => parsed.json = false,
                    other => return Err(format!("Unknown format: {other}")),
                },
                flag if flag.starts_with('-') => return Err(format!("Unknown option: {flag}")),
                _ if parsed.directory.is_some() => return Err(format!("Unexpected: {arg}")),
                _ => parsed.directory = Some(arg.into()),
            }
        }
        Ok(parsed)
    }

    fn scanner(&self) -> Result<Scanner, String> {
        let config = match &self.config {
            Some(path) => Config::parse(&read(path)?)?,
            None => Config::default(),
        };
        let denylist = self.denylist.as_deref().map(Denylist::parse).transpose()?;
        Scanner::new(config, denylist, self.layers)
    }
}

fn print(findings: &[Finding], json: bool) -> Result<(), String> {
    if json {
        let text = serde_json::to_string(findings).map_err(|error| error.to_string())?;
        println!("{text}");
        return Ok(());
    }
    for Finding {
        file,
        line,
        layer,
        rule,
    } in findings
    {
        let rule = rule
            .as_ref()
            .map(|rule| format!(" ({rule})"))
            .unwrap_or_default();
        println!("{file}:{line}: {layer}{rule}");
    }
    Ok(())
}

fn scan(args: &Args) -> Result<u8, String> {
    let scanner = args.scanner()?;
    let root = args.directory.clone().unwrap_or_else(|| ".".into());
    let files = if args.files_from_stdin {
        let list = stdin()?;
        list.split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect()
    } else {
        walk(&root)?
    };
    let findings = scanner.scan(&root, &files)?;
    if let Some(path) = &args.sarif {
        fs::write(path, sarif::report(&findings, &root))
            .map_err(|error| format!("{} could not be written: {error}", path.display()))?;
    }
    print(&findings, args.json)?;
    eprintln!("{} finding(s) in {} files", findings.len(), files.len());
    Ok(if findings.is_empty() { CLEAN } else { FOUND })
}

fn hash(args: &Args) -> Result<u8, String> {
    let mut hashes = BTreeSet::new();
    let text = stdin()?;
    for (index, line) in text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let entry = entry_hashes(line, args.names);
        if entry.is_empty() {
            // The entry is private, so only its line number is printed.
            let problem = format!("Line {} is too short or too long to ever match.", index + 1);
            if !args.names {
                return Err(problem);
            }
            // Some people have short names, and that must not stop the list.
            eprintln!("warning: {problem}");
        }
        hashes.extend(entry);
    }
    for hash in hashes {
        println!("{hash}");
    }
    Ok(CLEAN)
}

fn shapes(args: &Args) -> Result<u8, String> {
    let scanner = args.scanner()?;
    let text = stdin()?;
    for line in text.strip_suffix('\n').unwrap_or(&text).split('\n') {
        println!("{}", scanner.shapes().layers(line, false)?.join(","));
    }
    Ok(CLEAN)
}

pub fn run(args: impl Iterator<Item = String>) -> Result<u8, String> {
    let args = Args::parse(args)?;
    match args.command.as_str() {
        "scan" => scan(&args),
        "hash" => hash(&args),
        "shapes" => shapes(&args),
        "--version" | "-V" => {
            println!("{NAME} {}", env!("CARGO_PKG_VERSION"));
            Ok(CLEAN)
        }
        "--help" | "-h" | "help" => {
            println!("{}", usage());
            Ok(CLEAN)
        }
        other => Err(format!("Unknown command: {other}\n\n{}", usage())),
    }
}
