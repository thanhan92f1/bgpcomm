use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use bgpcomm::validate::worst;
use bgpcomm::{
    check, explain, extract, Community, Dictionary, Explanation, ParseError, Pattern, Severity,
};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};

/// Parse, validate, convert and explain BGP communities.
#[derive(Parser)]
#[command(name = "bgpcomm", version, about, long_about = None)]
struct Cli {
    /// Output format.
    #[arg(long, short = 'f', value_enum, global = true, default_value_t = Format::Text)]
    format: Format,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Encoding {
    Text,
    Int,
    Hex,
    All,
}

#[derive(Subcommand)]
enum Command {
    /// Explain communities. Without arguments, communities are extracted from
    /// stdin (for example pasted `show route` output).
    Explain {
        /// Communities such as 65000:100, rt:65000:1, 64496:1:2 or no-export.
        communities: Vec<String>,
        /// Dictionary (TOML, or JSON by extension) with network-specific meanings; repeatable.
        #[arg(short, long = "dict", value_name = "FILE")]
        dict: Vec<PathBuf>,
    },
    /// Validate communities: reserved ranges, invalid encodings, private and
    /// documentation ASNs. Exits 1 if any community has an error.
    Validate {
        /// Communities to validate; read from stdin when omitted.
        communities: Vec<String>,
        /// Also exit 1 when a community has warnings.
        #[arg(long)]
        strict: bool,
    },
    /// Convert communities between textual, integer and hex encodings.
    Convert {
        /// Communities to convert; read from stdin when omitted.
        communities: Vec<String>,
        /// Target encoding.
        #[arg(long, value_enum, default_value_t = Encoding::All)]
        to: Encoding,
    },
    /// Print the communities that match a pattern such as 65000:*, 65000:100-199,
    /// 64496:1:* or rt:65000:*. Exits 1 when nothing matches.
    Match {
        /// Wildcard pattern, or a regular expression with --regex.
        pattern: String,
        /// Communities to test; extracted from stdin when omitted.
        communities: Vec<String>,
        /// Treat the pattern as a regular expression over the canonical text form.
        #[arg(long)]
        regex: bool,
        /// Print only the number of matching communities.
        #[arg(short, long)]
        count: bool,
    },
    /// Check that dictionary files load and every entry is valid.
    CheckDict {
        /// Dictionary files.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

struct Item {
    input: String,
    parsed: Result<Community, ParseError>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut out = String::new();
    let result = run(cli, &mut out);
    let mut stdout = io::stdout().lock();
    if let Err(e) = stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.flush())
    {
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("bgpcomm: {e}");
            return ExitCode::from(2);
        }
    }
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("bgpcomm: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli, out: &mut String) -> Result<u8, String> {
    let json = cli.format == Format::Json;
    match cli.command {
        Command::Explain { communities, dict } => cmd_explain(&communities, &dict, json, out),
        Command::Validate {
            communities,
            strict,
        } => cmd_validate(&communities, strict, json, out),
        Command::Convert { communities, to } => cmd_convert(&communities, to, json, out),
        Command::Match {
            pattern,
            communities,
            regex,
            count,
        } => cmd_match(&pattern, &communities, regex, count, json, out),
        Command::CheckDict { files } => cmd_check_dict(&files, json, out),
    }
}

/// Parses explicit arguments, or extracts communities from stdin.
fn gather(args: &[String]) -> Result<Vec<Item>, String> {
    if args.is_empty() || (args.len() == 1 && args[0] == "-") {
        let stdin = io::stdin();
        if args.is_empty() && stdin.is_terminal() {
            return Err(
                "no communities given: pass them as arguments or pipe text on stdin".into(),
            );
        }
        let mut text = String::new();
        stdin
            .lock()
            .read_to_string(&mut text)
            .map_err(|e| format!("reading stdin: {e}"))?;
        return Ok(extract(&text)
            .into_iter()
            .map(|c| Item {
                input: c.to_string(),
                parsed: Ok(c),
            })
            .collect());
    }
    let mut items = Vec::new();
    for arg in args {
        let t = arg.trim();
        // A BIRD tuple contains spaces; anything else may hold several communities.
        let pieces: Vec<&str> = if t.starts_with('(') {
            vec![t]
        } else {
            t.split_whitespace().collect()
        };
        for p in pieces {
            items.push(Item {
                input: p.to_string(),
                parsed: p.parse(),
            });
        }
    }
    Ok(items)
}

fn nothing_found() -> u8 {
    eprintln!("bgpcomm: no BGP communities found in the input");
    1
}

fn push_json(out: &mut String, v: &Value) {
    out.push_str(&serde_json::to_string_pretty(v).unwrap_or_default());
    out.push('\n');
}

fn error_json(e: &ParseError) -> Value {
    json!({ "input": e.input(), "error": e.reason() })
}

fn cmd_explain(
    args: &[String],
    dict_paths: &[PathBuf],
    json: bool,
    out: &mut String,
) -> Result<u8, String> {
    let dicts = dict_paths
        .iter()
        .map(Dictionary::load)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let items = gather(args)?;
    if items.is_empty() {
        return Ok(nothing_found());
    }
    let mut explanations = Vec::new();
    let mut errors = Vec::new();
    for item in items {
        match item.parsed {
            Ok(c) => explanations.push(explain(c, &item.input, &dicts)),
            Err(e) => errors.push(e),
        }
    }
    if json {
        let errs: Vec<Value> = errors.iter().map(error_json).collect();
        push_json(out, &json!({ "communities": explanations, "errors": errs }));
    } else {
        for e in &explanations {
            render_explanation(e, out);
        }
        for e in &errors {
            eprintln!("bgpcomm: {e}");
        }
    }
    Ok(u8::from(!errors.is_empty()))
}

fn render_explanation(e: &Explanation, out: &mut String) {
    let _ = writeln!(out, "{}  [{}]", e.community, e.kind.name());
    if e.input != e.community {
        let _ = writeln!(out, "  input: {}", e.input);
    }
    let _ = writeln!(out, "  {}", e.summary);
    for d in &e.details {
        let _ = writeln!(out, "    {:<22}{}", format!("{}:", d.name), d.value);
    }
    for m in &e.meanings {
        let category = m
            .category
            .as_deref()
            .map(|c| format!(" [{c}]"))
            .unwrap_or_default();
        let _ = writeln!(out, "  meaning ({}){category}: {}", m.dictionary, m.meaning);
    }
    for f in &e.findings {
        let _ = writeln!(out, "  {}: {}", f.severity, f.message);
    }
    if !e.references.is_empty() {
        let _ = writeln!(out, "  see: {}", e.references.join(", "));
    }
    out.push('\n');
}

fn cmd_validate(args: &[String], strict: bool, json: bool, out: &mut String) -> Result<u8, String> {
    let items = gather(args)?;
    if items.is_empty() {
        return Ok(nothing_found());
    }
    let mut failed = false;
    let mut rows = Vec::new();
    for item in &items {
        match &item.parsed {
            Ok(c) => {
                let findings = check(*c);
                let level = worst(&findings);
                let bad =
                    level == Some(Severity::Error) || (strict && level == Some(Severity::Warning));
                failed |= bad;
                if json {
                    rows.push(json!({
                        "input": item.input,
                        "community": c.to_string(),
                        "valid": !bad,
                        "findings": findings,
                    }));
                } else {
                    let status = match level {
                        Some(Severity::Error) => "error",
                        Some(Severity::Warning) => "warning",
                        _ => "ok",
                    };
                    let _ = writeln!(out, "{:<28} {status}", item.input);
                    for f in &findings {
                        let _ = writeln!(out, "  {}: [{}] {}", f.severity, f.code, f.message);
                    }
                }
            }
            Err(e) => {
                failed = true;
                if json {
                    rows.push(json!({
                        "input": item.input,
                        "valid": false,
                        "findings": [{ "severity": "error", "code": "parse", "message": e.reason() }],
                    }));
                } else {
                    let _ = writeln!(out, "{:<28} error", item.input);
                    let _ = writeln!(out, "  error: [parse] {}", e.reason());
                }
            }
        }
    }
    if json {
        push_json(out, &Value::Array(rows));
    }
    Ok(u8::from(failed))
}

fn cmd_convert(args: &[String], to: Encoding, json: bool, out: &mut String) -> Result<u8, String> {
    let items = gather(args)?;
    if items.is_empty() {
        return Ok(nothing_found());
    }
    let mut failed = false;
    let mut rows = Vec::new();
    for item in items {
        let c = match item.parsed {
            Ok(c) => c,
            Err(e) => {
                failed = true;
                eprintln!("bgpcomm: {e}");
                if json {
                    rows.push(error_json(&e));
                }
                continue;
            }
        };
        let (text, int, hex) = (c.to_string(), c.to_integer(), c.to_hex());
        if json {
            rows.push(json!({
                "input": item.input,
                "kind": c.kind(),
                "text": text,
                "integer": int,
                "hex": hex,
            }));
            continue;
        }
        let line = match to {
            Encoding::Text => text,
            Encoding::Int => int,
            Encoding::Hex => hex,
            Encoding::All => format!("{:<9}{text:<28}{int:<30}{hex}", c.kind().name()),
        };
        let _ = writeln!(out, "{line}");
    }
    if json {
        push_json(out, &Value::Array(rows));
    }
    Ok(u8::from(failed))
}

fn cmd_match(
    pattern: &str,
    args: &[String],
    regex: bool,
    count: bool,
    json: bool,
    out: &mut String,
) -> Result<u8, String> {
    let p = if regex {
        Pattern::regex(pattern)
    } else {
        Pattern::parse(pattern)
    }
    .map_err(|e| e.to_string())?;
    let items = gather(args)?;
    let mut had_error = false;
    let mut matches = Vec::new();
    for item in items {
        match item.parsed {
            Ok(c) if p.matches(c) => matches.push(c),
            Ok(_) => {}
            Err(e) => {
                had_error = true;
                eprintln!("bgpcomm: {e}");
            }
        }
    }
    if json {
        let list: Vec<String> = matches.iter().map(ToString::to_string).collect();
        push_json(
            out,
            &json!({ "pattern": pattern, "count": list.len(), "matches": list }),
        );
    } else if count {
        let _ = writeln!(out, "{}", matches.len());
    } else {
        for c in &matches {
            let _ = writeln!(out, "{c}");
        }
    }
    Ok(if had_error {
        2
    } else {
        u8::from(matches.is_empty())
    })
}

fn cmd_check_dict(files: &[PathBuf], json: bool, out: &mut String) -> Result<u8, String> {
    let mut failed = false;
    let mut rows = Vec::new();
    for f in files {
        match Dictionary::load(f) {
            Ok(d) => {
                if json {
                    rows.push(json!({ "file": f.display().to_string(), "ok": true, "name": d.name, "entries": d.entries.len() }));
                } else {
                    let _ = writeln!(
                        out,
                        "{}: ok, {} entries ({})",
                        f.display(),
                        d.entries.len(),
                        d.name
                    );
                }
            }
            Err(e) => {
                failed = true;
                if json {
                    rows.push(json!({ "file": f.display().to_string(), "ok": false, "error": e.to_string() }));
                } else {
                    eprintln!("bgpcomm: {e}");
                }
            }
        }
    }
    if json {
        push_json(out, &Value::Array(rows));
    }
    Ok(u8::from(failed))
}
