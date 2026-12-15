//! Compaction (SES-03): cut-point rules, hooks, and retained recent state.
//!
//! Cutting never orphans a tool result: if the cut would start at a `tool`
//! message, it moves back to the assistant message that made the call.

use zero_model::Message;
use zero_store::session::{Entry, Record, Role, SessionLog};
use zero_types::error::Result;

/// State key for the current task under the pinned goal. The loop persists it
/// through `AgentLoop::set_task` and re-states it in every compaction summary.
/// The goal itself uses `autonomy::GOAL_KEY`, which is already retained by
/// compaction (`visible_slice` keeps every `State` entry).
pub const TASK_STATE_KEY: &str = "factory.task";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionConfig {
    /// Recent user/assistant messages to keep verbatim.
    pub keep_recent_messages: usize,
    /// Do not compact when fewer entries would be removed.
    pub min_removed: usize,
}

impl Default for CompactionConfig {
    fn default() -> Self {
        Self { keep_recent_messages: 8, min_removed: 2 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionOutcome {
    pub compacted: bool,
    pub removed_entries: u64,
    pub kept_messages: usize,
    pub keep_from_seq: u64,
    pub generation: u64,
    pub reason: String,
}

/// Hooks run around the compaction marker. Each may append entries (for example
/// a custom "compaction.note") and returns whether it did.
pub trait CompactionHook {
    fn before(&mut self, _log: &mut SessionLog, _records: &[Record]) -> Result<()> {
        Ok(())
    }
    fn after(&mut self, _log: &mut SessionLog, _outcome: &CompactionOutcome) -> Result<()> {
        Ok(())
    }
}

fn is_message(entry: &Entry) -> bool {
    matches!(entry, Entry::Message { .. })
}

/// Compute the seq to keep from, or None when there is nothing to cut.
pub fn cut_point(records: &[Record], config: CompactionConfig) -> Option<usize> {
    let message_indices: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| is_message(&r.entry))
        .map(|(i, _)| i)
        .collect();
    if message_indices.len() <= config.keep_recent_messages {
        return None;
    }
    let mut cut = message_indices[message_indices.len() - config.keep_recent_messages];
    // Never start the retained tail with a tool result.
    loop {
        let starts_with_tool = matches!(
            &records.get(cut).map(|r| &r.entry),
            Some(Entry::Message { role: Role::Tool, .. })
        );
        if !starts_with_tool {
            break;
        }
        if cut == 0 {
            return None;
        }
        cut -= 1;
    }
    let removed = records[..cut].iter().filter(|r| is_message(&r.entry)).count();
    if removed < config.min_removed {
        return None;
    }
    Some(cut)
}

pub fn compact(
    log: &mut SessionLog,
    summary: &str,
    config: CompactionConfig,
    hooks: &mut [&mut dyn CompactionHook],
    now_ms: i64,
) -> Result<CompactionOutcome> {
    let records = log.records()?;
    let Some(cut) = cut_point(&records, config) else {
        return Ok(CompactionOutcome {
            compacted: false,
            removed_entries: 0,
            kept_messages: records.iter().filter(|r| is_message(&r.entry)).count(),
            keep_from_seq: 0,
            generation: log.meta().generation,
            reason: "not enough messages before the cut point".into(),
        });
    };
    let keep_from_seq = records[cut].seq;
    let removed_entries = records[..cut].iter().filter(|r| is_message(&r.entry)).count() as u64;
    let kept_messages = records[cut..].iter().filter(|r| is_message(&r.entry)).count();

    for hook in hooks.iter_mut() {
        hook.before(log, &records)?;
    }
    log.append(
        now_ms,
        Entry::Compaction {
            summary: summary.to_string(),
            keep_from_seq,
            removed_entries,
        },
    )?;
    let generation = log.bump_generation()?;
    let outcome = CompactionOutcome {
        compacted: true,
        removed_entries,
        kept_messages,
        keep_from_seq,
        generation,
        reason: format!("kept the last {kept_messages} messages"),
    };
    for hook in hooks.iter_mut() {
        hook.after(log, &outcome)?;
    }
    Ok(outcome)
}

/// Rough token estimate for a transcript: about four bytes per token plus a
/// small per-message overhead. Deliberately conservative: the loop compacts
/// slightly early rather than letting a short-context model overflow.
pub fn estimate_tokens(messages: &[Message]) -> usize {
    messages
        .iter()
        .map(|message| {
            let calls: usize = message
                .tool_calls
                .iter()
                .map(|call| {
                    call.name.len().div_ceil(4) + call.arguments.to_string().len().div_ceil(4)
                })
                .sum();
            4 + message.content.len().div_ceil(4) + calls
        })
        .sum()
}

/// The latest value for a `state` key in a transcript (newest wins).
pub fn latest_state<'a>(records: &'a [Record], key: &str) -> Option<&'a serde_json::Value> {
    records.iter().rev().find_map(|record| match &record.entry {
        Entry::State { key: entry_key, value } if entry_key == key => Some(value),
        _ => None,
    })
}

/// Truncate to at most `cap` bytes on a UTF-8 boundary and say how much was
/// removed. `cap == 0` disables the cap. Slow local models read a capped tool
/// result far faster than a full one, and the loop records the reduction.
pub fn cap_bytes(text: &str, cap: usize) -> String {
    if cap == 0 || text.len() <= cap {
        return text.to_string();
    }
    let mut end = cap;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let removed = text.len() - end;
    format!("{}\n[... truncated {removed} bytes to keep the context small ...]", &text[..end])
}

/// Inputs for a deterministic compaction summary. No provider call is made:
/// a slow local model must not spend a turn summarising itself.
pub struct SummaryInput<'a> {
    pub goal: Option<&'a str>,
    pub task: Option<&'a str>,
    pub recent: &'a [String],
}

/// Render a compaction summary that always keeps the final goal and the
/// current task, so a short-context model can resume without the old turns.
pub fn render_summary(input: &SummaryInput<'_>) -> String {
    let mut out = String::from("Durable state carried through compaction.\n");
    if let Some(goal) = input.goal {
        out.push_str(&format!("Final goal (never lose it): {goal}\n"));
    }
    if let Some(task) = input.task {
        out.push_str(&format!("Current task: {task}\n"));
    }
    if !input.recent.is_empty() {
        out.push_str("Last messages before the cut:\n");
        for line in input.recent {
            out.push_str("- ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_store::session::{SessionMeta, ENTRY_SCHEMA_VERSION};

    fn new_log(dir: &std::path::Path) -> SessionLog {
        SessionLog::create(
            dir.join("s.jsonl"),
            SessionMeta {
                schema: ENTRY_SCHEMA_VERSION,
                generation: 1,
                created_ts: 0,
                name: "compact".into(),
                project: None,
                parent: None,
            },
        )
        .unwrap()
    }

    fn msg(role: Role, text: &str) -> Entry {
        Entry::Message { role, text: text.into(), tool_calls: vec![], tool_call_id: None }
    }

    struct CountingHook {
        before_calls: u32,
        after_calls: u32,
    }

    impl CompactionHook for CountingHook {
        fn before(&mut self, log: &mut SessionLog, _records: &[Record]) -> Result<()> {
            self.before_calls += 1;
            log.append(0, Entry::Custom { name: "hook.before".into(), data: serde_json::json!({}) })?;
            Ok(())
        }
        fn after(&mut self, log: &mut SessionLog, outcome: &CompactionOutcome) -> Result<()> {
            self.after_calls += 1;
            log.append(0, Entry::Custom { name: "hook.after".into(), data: serde_json::json!(outcome.generation) })?;
            Ok(())
        }
    }

    #[test]
    fn long_session_compacts_without_losing_the_visible_tail_or_kernel_state() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = new_log(dir.path());
        for i in 0..100 {
            let role = if i % 2 == 0 { Role::User } else { Role::Assistant };
            log.append(1000 + i, msg(role, &format!("m{i}"))).unwrap();
        }
        log.append(2000, Entry::State { key: "kernel.var.counter".into(), value: serde_json::json!(42) })
            .unwrap();

        let mut hook = CountingHook { before_calls: 0, after_calls: 0 };
        let outcome = compact(
            &mut log,
            "goal: keep going",
            CompactionConfig { keep_recent_messages: 8, min_removed: 2 },
            &mut [&mut hook],
            3000,
        )
        .unwrap();

        assert!(outcome.compacted);
        assert_eq!(outcome.removed_entries, 92);
        assert_eq!(outcome.kept_messages, 8);
        assert_eq!(outcome.generation, 2);
        assert_eq!(hook.before_calls, 1);
        assert_eq!(hook.after_calls, 1);

        let visible = log.visible_records().unwrap();
        let texts: Vec<&str> = visible.iter().filter_map(|r| r.entry.message_text()).collect();
        assert_eq!(texts, vec!["m92", "m93", "m94", "m95", "m96", "m97", "m98", "m99"]);
        assert!(visible.iter().any(|r| matches!(&r.entry, Entry::State { key, .. } if key == "kernel.var.counter")));
        assert!(visible.iter().any(|r| matches!(r.entry, Entry::Compaction { .. })));
        assert!(visible.iter().any(|r| matches!(&r.entry, Entry::Custom { name, .. } if name == "hook.before")));
        assert!(visible.iter().any(|r| matches!(&r.entry, Entry::Custom { name, .. } if name == "hook.after")));
    }

    #[test]
    fn cut_never_orphans_a_tool_result() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = new_log(dir.path());
        for i in 0..8 {
            log.append(i, msg(Role::User, &format!("u{i}"))).unwrap();
        }
        log.append(8, msg(Role::Assistant, "calling")).unwrap();
        log.append(9, msg(Role::Tool, "result")).unwrap();

        let records = log.records().unwrap();
        let cut = cut_point(&records, CompactionConfig { keep_recent_messages: 1, min_removed: 2 }).unwrap();
        let first_kept = &records[cut];
        assert!(
            !matches!(&first_kept.entry, Entry::Message { role: Role::Tool, .. }),
            "retained tail must not start with a tool result"
        );
        // It moved back to the assistant message that called the tool.
        assert_eq!(first_kept.entry.message_text(), Some("calling"));
    }

    #[test]
    fn short_sessions_do_not_compact() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = new_log(dir.path());
        log.append(0, msg(Role::User, "one")).unwrap();
        log.append(1, msg(Role::Assistant, "two")).unwrap();
        let outcome = compact(
            &mut log,
            "s",
            CompactionConfig::default(),
            &mut [],
            2,
        )
        .unwrap();
        assert!(!outcome.compacted);
        assert_eq!(outcome.removed_entries, 0);
        assert_eq!(log.meta().generation, 1);
    }

    #[test]
    fn token_estimate_is_conservative_and_counts_tool_calls() {
        assert_eq!(estimate_tokens(&[]), 0);
        let plain = vec![Message::user("12345678")]; // 8 bytes -> 2 tokens + 4 header
        assert_eq!(estimate_tokens(&plain), 6);
        let with_call = vec![Message {
            role: zero_model::Role::Assistant,
            content: "hi".into(),
            tool_calls: vec![zero_model::ToolCall {
                id: "c1".into(),
                name: "echo".into(),
                arguments: serde_json::json!({"text": "abcdefgh"}),
            }],
            tool_call_id: None,
        }];
        assert!(estimate_tokens(&with_call) > estimate_tokens(&plain));
    }

    #[test]
    fn cap_bytes_truncates_on_a_utf8_boundary_and_reports_the_loss() {
        assert_eq!(cap_bytes("short", 100), "short");
        assert_eq!(cap_bytes("short", 0), "short");

        // 200 ASCII bytes: cap at 50 keeps 50 and reports 150 removed.
        let text = "x".repeat(200);
        let capped = cap_bytes(&text, 50);
        assert!(capped.starts_with(&"x".repeat(50)));
        assert!(capped.contains("truncated 150 bytes"), "{capped}");

        // Multibyte content never splits a codepoint.
        let emoji = "é".repeat(60); // 120 bytes
        let capped = cap_bytes(&emoji, 7); // 7 is not a boundary
        assert!(capped.starts_with(&"é".repeat(3)));
        assert!(std::str::from_utf8(capped.as_bytes()).is_ok());
    }

    #[test]
    fn summary_always_keeps_the_goal_and_the_current_task() {
        let recent = vec!["fixed the parser".to_string()];
        let summary = render_summary(&SummaryInput {
            goal: Some("ship the delta factory"),
            task: Some("wire the ollama provider"),
            recent: &recent,
        });
        assert!(summary.contains("Final goal (never lose it): ship the delta factory"));
        assert!(summary.contains("Current task: wire the ollama provider"));
        assert!(summary.contains("- fixed the parser"));

        let bare = render_summary(&SummaryInput { goal: None, task: None, recent: &[] });
        assert!(!bare.contains("Final goal"));
        assert!(!bare.contains("Current task"));
    }

    #[test]
    fn latest_state_returns_the_newest_value_for_a_key() {
        let records = vec![
            Record { seq: 0, ts: 0, entry: Entry::State { key: TASK_STATE_KEY.into(), value: serde_json::json!("first") } },
            Record { seq: 1, ts: 0, entry: Entry::State { key: "other".into(), value: serde_json::json!("x") } },
            Record { seq: 2, ts: 0, entry: Entry::State { key: TASK_STATE_KEY.into(), value: serde_json::json!("second") } },
        ];
        assert_eq!(latest_state(&records, TASK_STATE_KEY), Some(&serde_json::json!("second")));
        assert_eq!(latest_state(&records, "missing"), None);
    }
}
