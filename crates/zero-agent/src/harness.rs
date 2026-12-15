//! Harness scaffolding that covers a slow or weak model's shortfalls.
//!
//! The loop must stay in motion when the model repeats itself or goes quiet,
//! and it must leave a durable record of why. This module owns the pure parts:
//! stall detection over consecutive turns, and the recovery directive the loop
//! injects after a stall. The loop owns the side effects and the log entries.

use serde::{Deserialize, Serialize};

/// Consecutive identical turns before a stall is declared. Three matches the
/// existing P0-6 convergence guard, so the harness preserves that contract.
pub const DEFAULT_STALL_THRESHOLD: u32 = 3;

/// Why the harness believes the model is no longer making progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StallReason {
    /// The same byte-identical tool calls repeated across turns.
    RepeatedToolCalls { turns: u32 },
    /// The same assistant text repeated across turns.
    RepeatedText { turns: u32 },
    /// The watchdog cancelled a provider call because it made no progress.
    WatchdogTimeout { elapsed_ms: u64 },
}

impl StallReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            StallReason::RepeatedToolCalls { .. } => "repeated_tool_calls",
            StallReason::RepeatedText { .. } => "repeated_text",
            StallReason::WatchdogTimeout { .. } => "watchdog_timeout",
        }
    }

    /// One line for a log entry or a status message.
    pub fn describe(&self) -> String {
        match self {
            StallReason::RepeatedToolCalls { turns } => {
                format!("the same tool calls repeated for {turns} consecutive turns")
            }
            StallReason::RepeatedText { turns } => {
                format!("the same assistant text repeated for {turns} consecutive turns")
            }
            StallReason::WatchdogTimeout { elapsed_ms } => {
                format!("the provider made no progress for {elapsed_ms} ms")
            }
        }
    }
}

/// Detects consecutive repeated turns. The loop calls [`observe`] once per
/// completed turn and [`reset`] after injecting a recovery directive.
#[derive(Debug, Clone)]
pub struct StallDetector {
    threshold: u32,
    last_calls: Option<u64>,
    repeated_calls: u32,
    last_text: Option<String>,
    repeated_text: u32,
}

impl StallDetector {
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(2),
            last_calls: None,
            repeated_calls: 0,
            last_text: None,
            repeated_text: 0,
        }
    }

    pub fn reset(&mut self) {
        self.last_calls = None;
        self.repeated_calls = 0;
        self.last_text = None;
        self.repeated_text = 0;
    }

    /// Observe one completed turn and return a stall when it repeats too often.
    ///
    /// `calls_digest` is `None` for a turn with no tool calls. Empty text never
    /// counts as a repeated-text stall: a reasoning-only turn is not a loop.
    pub fn observe(&mut self, text: &str, calls_digest: Option<u64>) -> Option<StallReason> {
        match calls_digest {
            Some(digest) if self.last_calls == Some(digest) => {
                self.repeated_calls += 1;
                self.last_calls = Some(digest);
            }
            Some(digest) => {
                self.last_calls = Some(digest);
                self.repeated_calls = 0;
            }
            None => {
                self.last_calls = None;
                self.repeated_calls = 0;
            }
        }

        if calls_digest.is_none() {
            // Repeated prose only means a loop when the model is not acting.
            // The same preamble before different tool calls is normal.
            if text.is_empty() {
                self.last_text = None;
                self.repeated_text = 0;
            } else if self.last_text.as_deref() == Some(text) {
                self.repeated_text += 1;
            } else {
                self.last_text = Some(text.to_string());
                self.repeated_text = 0;
            }
        } else {
            self.last_text = None;
            self.repeated_text = 0;
        }

        if self.repeated_calls + 1 >= self.threshold {
            return Some(StallReason::RepeatedToolCalls { turns: self.repeated_calls + 1 });
        }
        if self.repeated_text + 1 >= self.threshold {
            return Some(StallReason::RepeatedText { turns: self.repeated_text + 1 });
        }
        None
    }
}

impl Default for StallDetector {
    fn default() -> Self {
        Self::new(DEFAULT_STALL_THRESHOLD)
    }
}

/// The directive the loop appends after a stall. It restates the goal and the
/// current task, names the repetition, and demands a changed approach with a
/// verification step. Deterministic: no provider call is spent writing it.
pub fn recovery_prompt(reason: &StallReason, goal: Option<&str>, task: Option<&str>) -> String {
    let mut out = String::from(
        "HARNESS RECOVERY: the previous turns stalled. Do not repeat the same action.\n",
    );
    out.push_str(&format!("Stall: {}.\n", reason.describe()));
    if let Some(goal) = goal {
        out.push_str(&format!("Final goal: {goal}\n"));
    }
    if let Some(task) = task {
        out.push_str(&format!("Current task: {task}\n"));
    }
    out.push_str(
        "Recovery procedure:\n\
         1. State in one sentence what the repeated action was trying to achieve.\n\
         2. Explain why it did not work, using the tool result or error you already have.\n\
         3. Choose a different, smaller next action (a different file, a narrower search, or a new hypothesis).\n\
         4. After acting, verify the result before claiming progress.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_identical_tool_calls_are_a_stall() {
        let mut detector = StallDetector::new(3);
        assert_eq!(detector.observe("working", Some(7)), None);
        assert_eq!(detector.observe("working", Some(7)), None);
        assert_eq!(
            detector.observe("working", Some(7)),
            Some(StallReason::RepeatedToolCalls { turns: 3 })
        );
    }

    #[test]
    fn distinct_tool_calls_never_stall() {
        let mut detector = StallDetector::new(3);
        for digest in [1, 2, 3, 4, 5] {
            assert_eq!(detector.observe("working", Some(digest)), None);
        }
    }

    #[test]
    fn repeated_text_is_a_stall_even_without_tool_calls() {
        let mut detector = StallDetector::new(3);
        assert_eq!(detector.observe("I will inspect it.", None), None);
        assert_eq!(detector.observe("I will inspect it.", None), None);
        assert_eq!(
            detector.observe("I will inspect it.", None),
            Some(StallReason::RepeatedText { turns: 3 })
        );
    }

    #[test]
    fn empty_text_and_mixed_turns_reset_the_text_counter() {
        let mut detector = StallDetector::new(3);
        assert_eq!(detector.observe("same", Some(1)), None);
        assert_eq!(detector.observe("", None), None);
        assert_eq!(detector.observe("same", Some(1)), None);
        assert_eq!(detector.observe("different", Some(2)), None);
    }

    #[test]
    fn reset_clears_the_repetition_state() {
        let mut detector = StallDetector::new(3);
        detector.observe("same", Some(1));
        detector.observe("same", Some(1));
        detector.reset();
        assert_eq!(detector.observe("same", Some(1)), None);
        assert_eq!(detector.observe("same", Some(1)), None);
        assert_eq!(
            detector.observe("same", Some(1)),
            Some(StallReason::RepeatedToolCalls { turns: 3 })
        );
    }

    #[test]
    fn the_recovery_prompt_names_the_stall_goal_and_task() {
        let prompt = recovery_prompt(
            &StallReason::RepeatedToolCalls { turns: 3 },
            Some("ship the factory"),
            Some("fix the parser"),
        );
        assert!(prompt.contains("Do not repeat"));
        assert!(prompt.contains("same tool calls repeated for 3"));
        assert!(prompt.contains("Final goal: ship the factory"));
        assert!(prompt.contains("Current task: fix the parser"));
        assert!(prompt.contains("verify the result"));
    }
}
