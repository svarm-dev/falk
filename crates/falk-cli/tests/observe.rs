use std::io::Write;
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};

fn request() -> Value {
    json!({
        "version": 1,
        "id": "test_7-a",
        "attempt": "12345678-9abc-4def-8123-456789abcdef",
        "work_hash": "ab".repeat(32),
        "phase": "proposal",
        "elapsed_ms": 42,
        "usage": {"input_tokens": 10, "cached_input_tokens": 7, "output_tokens": 2}
    })
}

fn invoke(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_falk-observe"))
        .args(args)
        .env_clear()
        .env("FALK_CONFIG", "/no/such/falk.toml")
        .env("FALK_HARD_LIMIT", "invalid")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn accepted(args: &[&str], input: &str) -> Value {
    let output = invoke(args, input.as_bytes());
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stderr, b"");
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    let line = stdout.strip_suffix('\n').unwrap();
    assert!(!line.contains(char::is_whitespace));
    serde_json::from_str(line).unwrap()
}

fn rejected(input: &[u8]) {
    let output = invoke(&[], input);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(input)
    );
    assert_eq!(output.stdout, b"");
    assert!(output.stderr.starts_with(b"falk-observe: "));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private_fixture"));
}

#[test]
fn signals_are_advisory_and_cached_tokens_already_count_as_input() {
    for (args, signal) in [
        (&[][..], "observed"),
        (&["--max-tokens", "13"], "observed"),
        (&["--max-tokens", "12"], "token_limit"),
        (&["--max-tokens", "1"], "token_limit"),
    ] {
        let mut expected = request();
        let actual = accepted(args, &format!("{expected}\n"));
        expected["observer"] = json!("falk");
        expected["total_tokens"] = json!(12);
        expected["estimated_usd"] = Value::Null;
        expected["signal"] = json!(signal);
        assert_eq!(actual, expected);
    }
}

#[test]
fn null_usage_is_distinct_from_zero_and_missing_usage() {
    let mut data = request();
    data["phase"] = json!("review");
    data["elapsed_ms"] = json!(0);
    data["usage"] = Value::Null;
    let actual = accepted(&["--max-tokens", "1"], &data.to_string());
    data["observer"] = json!("falk");
    data["total_tokens"] = Value::Null;
    data["estimated_usd"] = Value::Null;
    data["signal"] = json!("usage_unknown");
    assert_eq!(actual, data);

    let mut zero = request();
    zero["usage"] = json!({"input_tokens": 0, "cached_input_tokens": 0, "output_tokens": 0});
    let actual = accepted(&[], &zero.to_string());
    assert_eq!(actual["signal"], "observed");
    assert_eq!(actual["total_tokens"], 0);

    let mut missing = request();
    missing.as_object_mut().unwrap().remove("usage");
    rejected(missing.to_string().as_bytes());
}

#[test]
fn maximum_counts_sum_without_overflow() {
    let mut data = request();
    data["id"] = json!("9".repeat(64));
    data["elapsed_ms"] = json!(86_400_000);
    for value in data["usage"].as_object_mut().unwrap().values_mut() {
        *value = json!(2_147_483_647);
    }
    let actual = accepted(&["--max-tokens", "4294967294"], &data.to_string());
    assert_eq!(actual["total_tokens"], 4_294_967_294_u64);
    assert_eq!(actual["signal"], "token_limit");
}

#[test]
fn rejects_invalid_fields_and_non_object_encodings() {
    for (key, bad) in [
        ("version", json!(2)),
        ("version", json!(1.0)),
        ("id", json!("")),
        ("id", json!("-abc")),
        ("id", json!("aB")),
        ("id", json!("a".repeat(65))),
        ("attempt", json!("12345678-9abc-1def-8123-456789abcdef")),
        ("attempt", json!("12345678-9abc-4def-7123-456789abcdef")),
        ("attempt", json!("12345678-9ABC-4def-8123-456789abcdef")),
        ("work_hash", json!("A".repeat(64))),
        ("work_hash", json!("f".repeat(63))),
        ("phase", json!("run")),
        ("phase", json!({"proposal": null})),
        ("elapsed_ms", json!(-1)),
        ("elapsed_ms", json!(86_400_001)),
        ("elapsed_ms", json!(1.5)),
        ("usage", json!([10, 7, 2])),
        ("usage", json!({"input_tokens": 10, "output_tokens": 2})),
        ("private_fixture", json!(true)),
    ] {
        let mut data = request();
        data[key] = bad;
        rejected(data.to_string().as_bytes());
    }
    for (key, bad) in [
        ("input_tokens", json!(2_147_483_648_u64)),
        ("cached_input_tokens", json!(11)),
        ("output_tokens", json!(2_147_483_648_u64)),
        ("output_tokens", json!(1.0)),
        ("output_tokens", json!(-1)),
        ("output_tokens", json!("2")),
        ("private_fixture", json!(true)),
    ] {
        let mut data = request();
        data["usage"][key] = bad;
        rejected(data.to_string().as_bytes());
    }
    let data = request();
    let array = json!([
        1,
        data["id"],
        data["attempt"],
        data["work_hash"],
        "proposal",
        42,
        data["usage"]
    ]);
    rejected(array.to_string().as_bytes());
}

#[test]
fn rejects_duplicates_malformed_data_and_extra_lines() {
    let data = request().to_string();
    for invalid in [
        data.replace(r#""version":1"#, r#""version":1,"version":1"#),
        data.replace(
            r#""input_tokens":10"#,
            r#""input_tokens":10,"input_tokens":10"#,
        ),
        format!("{data}\n{data}\n"),
        format!("{data}\n\n"),
        format!("{data} {data}"),
        data.replace(',', ",\n"),
        String::from(r#"{"private_fixture":"#),
        String::new(),
    ] {
        rejected(invalid.as_bytes());
    }
    rejected(&[0xff]);
}

#[test]
fn bounds_the_entire_input_including_the_line_ending() {
    let data = format!("{:<4095}\n", request().to_string());
    assert_eq!(accepted(&[], &data)["total_tokens"], 12);
    rejected(format!(" {data}").as_bytes());
}

#[test]
fn rejects_invalid_limits_and_commands() {
    for args in [
        &["--max-tokens", "0"][..],
        &["--max-tokens", "-1"],
        &["--max-tokens", "1.5"],
        &["--max-tokens"],
        &["--", "echo"],
    ] {
        let output = invoke(args, b"");
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stdout, b"");
    }
}
