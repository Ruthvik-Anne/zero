//! `zero factory`: run one full-scale SWE factory loop against a workspace
//! using the local Ollama provider (PRV-03) and the `zero-agent` harness.

use std::path::PathBuf;
use std::process::ExitCode;

use zero_agent::factory::{
    run_factory, FactoryOptions, DEFAULT_FACTORY_MODEL, DEFAULT_OLLAMA_URL,
    DEFAULT_PROVIDER_TIMEOUT_MS,
};
use zero_policy::Mode;

pub fn factory(args: &[String], data_dir: PathBuf) -> ExitCode {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return ExitCode::SUCCESS;
    }
    let Some(workspace) = take_value(args, "--workspace") else {
        eprintln!("factory: --workspace DIR is required");
        eprintln!("run `zero factory --help` for usage");
        return ExitCode::from(2);
    };
    let Some(goal) = take_value(args, "--goal") else {
        eprintln!("factory: --goal TEXT is required");
        eprintln!("run `zero factory --help` for usage");
        return ExitCode::from(2);
    };
    let task = take_value(args, "--task").unwrap_or_else(|| goal.clone());
    let model = take_value(args, "--model")
        .or_else(|| std::env::var("ZERO_FACTORY_MODEL").ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_FACTORY_MODEL.to_string());
    let base_url = take_value(args, "--base-url")
        .or_else(|| std::env::var("OLLAMA_HOST").ok().filter(|v| !v.trim().is_empty()))
        .map(|value| normalize_base_url(&value))
        .unwrap_or_else(|| DEFAULT_OLLAMA_URL.to_string());
    let mode = match take_value(args, "--mode") {
        Some(value) => match Mode::parse(&value) {
            Some(mode) => mode,
            None => {
                eprintln!("factory: --mode must be one of plan, manual, semi-auto, auto, headless");
                return ExitCode::from(2);
            }
        },
        None => Mode::Auto,
    };
    let max_turns = match parse_u32(args, "--max-turns") {
        Ok(Some(value)) if value > 0 => value,
        Ok(_) => default_max_turns(),
        Err(error) => {
            eprintln!("factory: --max-turns: {error}");
            return ExitCode::from(2);
        }
    };
    let max_output_tokens = match parse_u32(args, "--max-output-tokens") {
        Ok(value) => value,
        Err(error) => {
            eprintln!("factory: --max-output-tokens: {error}");
            return ExitCode::from(2);
        }
    };
    let timeout_ms = match parse_u64(args, "--timeout-secs") {
        Ok(Some(secs)) if secs > 0 => secs.saturating_mul(1000),
        Ok(_) => DEFAULT_PROVIDER_TIMEOUT_MS,
        Err(error) => {
            eprintln!("factory: --timeout-secs: {error}");
            return ExitCode::from(2);
        }
    };
    let max_wall_ms = match parse_u64(args, "--max-wall-secs") {
        Ok(Some(secs)) => secs.saturating_mul(1000),
        Ok(None) => 0,
        Err(error) => {
            eprintln!("factory: --max-wall-secs: {error}");
            return ExitCode::from(2);
        }
    };
    let max_total_tokens = match parse_u64(args, "--max-total-tokens") {
        Ok(value) => value.unwrap_or(0),
        Err(error) => {
            eprintln!("factory: --max-total-tokens: {error}");
            return ExitCode::from(2);
        }
    };

    let mut options = FactoryOptions::new(&workspace, &goal);
    options.task = task;
    options.model = model;
    options.base_url = base_url;
    options.timeout_ms = timeout_ms;
    options.max_turns = max_turns;
    options.max_output_tokens = max_output_tokens;
    options.max_wall_ms = max_wall_ms;
    options.max_total_tokens = max_total_tokens;
    options.mode = mode;
    options.data_dir = data_dir;
    options.session_name = take_value(args, "--session");
    options.resume = args.iter().any(|a| a == "--resume");
    options.delegate = !args.iter().any(|a| a == "--no-delegate");

    match run_factory(&options) {
        Ok(run) => {
            if args.iter().any(|a| a == "--json") {
                match std::fs::read_to_string(&run.summary_path) {
                    Ok(summary) => println!("{summary}"),
                    Err(error) => {
                        eprintln!("factory: cannot read {}: {error}", run.summary_path.display());
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!("factory: {}", run.name);
                println!("session: {}", run.session_path.display());
                println!("summary: {}", run.summary_path.display());
                println!(
                    "turns: {}  input_tokens: {}  output_tokens: {}  elapsed_ms: {}",
                    run.outcome.turns.len(),
                    run.outcome.usage.input_tokens,
                    run.outcome.usage.output_tokens,
                    run.elapsed_ms
                );
                println!(
                    "stopped_early: {}  cancelled: {}  uncertain: {}",
                    run.outcome.stopped_early,
                    run.outcome.cancelled,
                    run.outcome.uncertain.len()
                );
                if !run.outcome.final_text.is_empty() {
                    println!("final:\n{}", run.outcome.final_text);
                }
            }
            if run.outcome.stopped_early || run.outcome.cancelled {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("error {}: {}", error.code().as_str(), error.message());
            eprintln!("  {}", error.code().remediation());
            ExitCode::FAILURE
        }
    }
}

fn default_max_turns() -> u32 {
    zero_agent::LoopConfig::swe_factory(DEFAULT_FACTORY_MODEL).max_turns
}

fn normalize_base_url(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

fn parse_u32(args: &[String], flag: &str) -> Result<Option<u32>, String> {
    match take_value(args, flag) {
        Some(value) => value
            .parse::<u32>()
            .map(Some)
            .map_err(|error| format!("`{value}`: {error}")),
        None => Ok(None),
    }
}

fn parse_u64(args: &[String], flag: &str) -> Result<Option<u64>, String> {
    match take_value(args, flag) {
        Some(value) => value
            .parse::<u64>()
            .map(Some)
            .map_err(|error| format!("`{value}`: {error}")),
        None => Ok(None),
    }
}

fn take_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn print_help() {
    println!(
        "zero factory — run a full-scale SWE agent loop against a workspace with Ollama

usage: zero factory --workspace DIR --goal TEXT [options]

required:
  --workspace DIR          repository/workspace the tools are confined to
  --goal TEXT              final goal, pinned on every turn and across compaction

options:
  --task TEXT              current task (defaults to the goal)
  --model ID               Ollama model (default: {DEFAULT_FACTORY_MODEL})
  --base-url URL           Ollama server (default: {DEFAULT_OLLAMA_URL} or OLLAMA_HOST)
  --mode MODE              plan|manual|semi-auto|auto|headless (default: auto)
  --max-turns N            turn ceiling (default: 128)
  --max-output-tokens N    cap one provider response
  --timeout-secs N         per-request provider timeout (default: 3600)
  --max-wall-secs N        wall-clock budget (0 = unlimited)
  --max-total-tokens N     token budget (0 = unlimited)
  --session NAME           fixed session name (enables resume with --resume)
  --resume                 continue an existing session log
  --no-delegate            do not register the subagent `delegate` tool
  --json                   print the run summary JSON
  --data-dir DIR           data root for sessions, journals, and run summaries

Artifacts: <data-dir>/sessions/<name>.jsonl, <name>.journal.jsonl, and
<data-dir>/runs/<name>.json. The loop logs turns, tokens, latency, retries,
stalls/recoveries, checkpoints, and the run summary in the session log."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_normalizes_bare_host_ports() {
        assert_eq!(normalize_base_url("127.0.0.1:11434/"), "http://127.0.0.1:11434");
        assert_eq!(normalize_base_url("http://localhost:11434"), "http://localhost:11434");
    }

    #[test]
    fn numeric_flags_reject_garbage() {
        let args = vec!["--max-turns".to_string(), "lots".to_string()];
        assert!(parse_u32(&args, "--max-turns").is_err());
    }
}
