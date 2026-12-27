use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::Value;

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bgpcomm"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bgpcomm");
    {
        let mut input = child.stdin.take().expect("stdin");
        input.write_all(stdin.as_bytes()).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait");
    Output {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8(out.stdout).expect("utf-8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf-8 stderr"),
    }
}

fn json(out: &Output) -> Value {
    serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", out.stdout))
}

fn example(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("dictionaries")
        .join(name)
        .display()
        .to_string()
}

const JUNOS: &str = "\
203.0.113.0/24 (1 entry, 1 announced)
        *BGP    Preference: 170/-101
                AS path: 64497 I
                Communities: 64496:100 64496:3002 target:64496:1 large:65536:4:64511 no-export
";

#[test]
fn explain_well_known() {
    let out = run(&["explain", "65535:666"], "");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("BLACKHOLE"));
    assert!(out.stdout.contains("RFC 7999"));
    assert!(out.stdout.contains("0xffff029a"));
}

#[test]
fn explain_from_stdin_json() {
    let out = run(&["explain", "--format", "json"], JUNOS);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let v = json(&out);
    let list: Vec<&str> = v["communities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["community"].as_str().unwrap())
        .collect();
    assert_eq!(
        list,
        [
            "64496:100",
            "64496:3002",
            "rt:64496:1",
            "65536:4:64511",
            "65535:65281"
        ]
    );
    assert_eq!(v["communities"][2]["kind"], "extended");
    assert_eq!(v["errors"].as_array().unwrap().len(), 0);
}

#[test]
fn explain_with_dictionaries() {
    let std_dict = example("example-as64496.toml");
    let large_dict = example("example-as65536-large.toml");
    let out = run(&["explain", "-d", &std_dict, "--dict", &large_dict], JUNOS);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out
        .stdout
        .contains("meaning (example-as64496) [informational]: Learned from a customer"));
    assert!(out.stdout.contains("Prepend AS64496 2 time(s)"));
    assert!(out.stdout.contains("customer VRF 1"));
    assert!(out.stdout.contains("Action: do not announce to AS64511"));
}

#[test]
fn explain_reports_bad_arguments() {
    let out = run(&["explain", "65000:100", "70000:1"], "");
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("65000:100"));
    assert!(out.stderr.contains("70000:1"));
}

#[test]
fn explain_empty_stdin() {
    let out = run(&["explain"], "nothing to see here\n");
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("no BGP communities"));
}

#[test]
fn missing_dictionary_is_an_error() {
    let out = run(&["explain", "-d", "does-not-exist.toml", "1:1"], "");
    assert_eq!(out.code, 2);
    assert!(out.stderr.contains("does-not-exist.toml"));
}

#[test]
fn validate_exit_codes() {
    let ok = run(&["validate", "64496:1", "rt:64496:1", "65535:666"], "");
    assert_eq!(ok.code, 0, "{}", ok.stdout);
    let bad = run(&["validate", "0:666"], "");
    assert_eq!(bad.code, 1);
    assert!(bad.stdout.contains("reserved-zero-asn"));
    let warn = run(&["validate", "64512:1"], "");
    assert_eq!(warn.code, 0);
    assert!(warn.stdout.contains("private-asn"));
    let strict = run(&["validate", "--strict", "64512:1"], "");
    assert_eq!(strict.code, 1);
    let parse = run(&["validate", "1:2:3:4"], "");
    assert_eq!(parse.code, 1);
    assert!(parse.stdout.contains("[parse]"));
}

#[test]
fn validate_json() {
    let out = run(&["validate", "-f", "json", "65535:999", "100:1"], "");
    assert_eq!(out.code, 1);
    let v = json(&out);
    assert_eq!(v[0]["valid"], false);
    assert_eq!(v[0]["findings"][0]["code"], "reserved-well-known-range");
    assert_eq!(v[1]["valid"], true);
}

#[test]
fn convert_encodings() {
    let hex = run(
        &[
            "convert",
            "--to",
            "hex",
            "65000:100",
            "rt:65000:100",
            "64496:1:2",
        ],
        "",
    );
    assert_eq!(hex.code, 0);
    assert_eq!(
        hex.stdout,
        "0xfde80064\n0x0002fde800000064\n0x0000fbf00000000100000002\n"
    );
    let text = run(
        &[
            "convert",
            "--to",
            "text",
            "4259840100",
            "0x0002fde800000064",
            "NO_EXPORT",
        ],
        "",
    );
    assert_eq!(text.stdout, "65000:100\nrt:65000:100\n65535:65281\n");
    let int = run(&["convert", "--to", "int", "65000:100"], "");
    assert_eq!(int.stdout, "4259840100\n");
    let all = run(&["convert", "65000:100"], "");
    assert!(all.stdout.starts_with("standard 65000:100"));
    let j = run(&["convert", "-f", "json", "(rt, 192.0.2.1, 5)"], "");
    let v = json(&j);
    assert_eq!(v[0]["text"], "rt:192.0.2.1:5");
    assert_eq!(v[0]["hex"], "0x0102c00002010005");
}

#[test]
fn match_patterns() {
    let input = "Community: 64496:100 64496:150 64496:250 64497:100 64496:1:2 RT:64496:9";
    let out = run(&["match", "64496:100-199"], input);
    assert_eq!(out.code, 0);
    assert_eq!(out.stdout, "64496:100\n64496:150\n");
    let out = run(&["match", "--count", "*:100"], input);
    assert_eq!(out.stdout, "2\n");
    let out = run(&["match", "rt:64496:*"], input);
    assert_eq!(out.stdout, "rt:64496:9\n");
    let out = run(&["match", "--regex", r"^64496:\d+:\d+$"], input);
    assert_eq!(out.stdout, "64496:1:2\n");
    let none = run(&["match", "65000:*"], input);
    assert_eq!(none.code, 1);
    assert!(none.stdout.is_empty());
    let bad = run(&["match", "65000:9-1", "65000:1"], "");
    assert_eq!(bad.code, 2);
    let explicit = run(
        &["match", "-f", "json", "64496:*", "64496:1", "64497:1"],
        "",
    );
    let v = json(&explicit);
    assert_eq!(v["count"], 1);
    assert_eq!(v["matches"][0], "64496:1");
}

#[test]
fn check_dict() {
    let a = example("example-as64496.toml");
    let b = example("example-as65536-large.toml");
    let out = run(&["check-dict", &a, &b], "");
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(out.stdout.contains("ok, 8 entries (example-as64496)"));
    assert!(out.stdout.contains("ok, 7 entries (example-as65536-large)"));

    let dir = std::env::temp_dir().join(format!("bgpcomm-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "[[community]]\npattern = \"1:x\"\nmeaning = \"m\"\n").unwrap();
    let out = run(&["check-dict", bad.to_str().unwrap()], "");
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("entry 1"), "{}", out.stderr);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn version_and_help() {
    let out = run(&["--version"], "");
    assert_eq!(out.code, 0);
    assert!(out.stdout.starts_with("bgpcomm "));
    let out = run(&["--help"], "");
    assert!(out.stdout.contains("explain"));
    assert!(out.stdout.contains("check-dict"));
}
