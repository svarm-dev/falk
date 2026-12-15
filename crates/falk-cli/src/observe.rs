use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::process::ExitCode;

use clap::Parser;
use regex::Regex;
use serde::{Deserialize, Serialize};

const MAX_BYTES: usize = 4096;
const MAX_TOKEN_COUNT: u32 = 2_147_483_647;
const INVALID: &str = "invalid observation";

/// Read one JSON observation from stdin through EOF and print its advisory signal.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Report token_limit when input plus output reaches N.
    #[arg(long, value_name = "N")]
    max_tokens: Option<NonZeroU64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u8,
    id: String,
    attempt: String,
    work_hash: String,
    phase: String,
    elapsed_ms: u32,
    usage: Usage,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
enum Usage {
    Known {
        input_tokens: u32,
        cached_input_tokens: u32,
        output_tokens: u32,
    },
    Unknown,
}

#[derive(Serialize)]
struct Observation {
    #[serde(flatten)]
    request: Request,
    observer: &'static str,
    total_tokens: Option<u64>,
    estimated_usd: (),
    signal: &'static str,
}

fn observe(line: &str, max_tokens: Option<NonZeroU64>) -> Result<Observation, &'static str> {
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if line.contains(['\n', '\r']) || !line.trim_start().starts_with('{') {
        return Err(INVALID);
    }
    let request: Request = serde_json::from_str(line).map_err(|_| INVALID)?;
    if request.version != 1
        || !Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$")
            .unwrap()
            .is_match(&request.id)
        || !Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
            .unwrap()
            .is_match(&request.attempt)
        || !Regex::new(r"^[0-9a-f]{64}$")
            .unwrap()
            .is_match(&request.work_hash)
        || !matches!(request.phase.as_str(), "proposal" | "review")
        || request.elapsed_ms > 86_400_000
    {
        return Err(INVALID);
    }

    let total_tokens = match request.usage {
        Usage::Unknown => None,
        Usage::Known {
            input_tokens,
            cached_input_tokens,
            output_tokens,
        } => {
            if cached_input_tokens > input_tokens
                || input_tokens.max(output_tokens) > MAX_TOKEN_COUNT
            {
                return Err(INVALID);
            }
            Some(u64::from(input_tokens) + u64::from(output_tokens))
        }
    };
    let signal = match (total_tokens, max_tokens) {
        (None, _) => "usage_unknown",
        (Some(total), Some(limit)) if total >= limit.get() => "token_limit",
        _ => "observed",
    };
    Ok(Observation {
        request,
        observer: "falk",
        total_tokens,
        estimated_usd: (),
        signal,
    })
}

fn run(cli: Cli) -> Result<(), &'static str> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut line)
        .map_err(|_| "cannot read observation")?;
    if line.len() > MAX_BYTES {
        return Err("observation exceeds 4096 bytes");
    }
    let observation = observe(&line, cli.max_tokens)?;
    let json = serde_json::to_string(&observation).map_err(|_| "cannot encode observation")?;
    writeln!(io::stdout().lock(), "{json}").map_err(|_| "cannot write observation")
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("falk-observe: {message}");
            ExitCode::from(2)
        }
    }
}
