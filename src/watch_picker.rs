//! Live recording status and provider selection for `snoop watch`.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::BTreeSet;

use crate::watch::{Candidate, RecordingFeedback, WatchEndpoint, WatchState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Keep running.
    Continue,
    /// Apply the selection (empty selection = disable all).
    Apply,
    /// Restart the countdown now (selection is applied too).
    ResetTimer,
    /// Disable every endpoint now.
    DisableAll,
    /// Exit without applying pending changes.
    Quit,
}

pub struct Picker {
    pub rows: Vec<Candidate>,
    pub cursor: usize,
    pub selected: BTreeSet<String>,
}

impl Picker {
    pub fn new(rows: Vec<Candidate>, watched: &BTreeSet<String>) -> Self {
        let selected: BTreeSet<String> = rows
            .iter()
            .filter(|r| watched.contains(&r.provider))
            .map(|r| r.provider.clone())
            .collect();
        Self {
            rows,
            cursor: 0,
            selected,
        }
    }

    pub fn handle(&mut self, key: KeyEvent) -> Outcome {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Outcome::Quit;
        }
        let n = self.rows.len();
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                if n > 0 {
                    self.cursor = (self.cursor + n - 1) % n;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if n > 0 {
                    self.cursor = (self.cursor + 1) % n;
                }
            }
            KeyCode::PageUp => {
                self.cursor = self.cursor.saturating_sub(10);
            }
            KeyCode::PageDown => {
                if n > 0 {
                    self.cursor = (self.cursor + 10).min(n - 1);
                }
            }
            KeyCode::Home | KeyCode::Char('g') => {
                self.cursor = 0;
            }
            KeyCode::End | KeyCode::Char('G') => {
                if n > 0 {
                    self.cursor = n - 1;
                }
            }
            KeyCode::Char(' ') => {
                if let Some(row) = self.rows.get(self.cursor) {
                    let id = row.provider.clone();
                    if !self.selected.remove(&id) {
                        self.selected.insert(id);
                    }
                }
            }
            KeyCode::Char('a') => {
                if self.selected.len() == n {
                    self.selected.clear();
                } else {
                    self.selected = self.rows.iter().map(|r| r.provider.clone()).collect();
                }
            }
            KeyCode::Enter => return Outcome::Apply,
            KeyCode::Char('r') => return Outcome::ResetTimer,
            KeyCode::Char('X') => return Outcome::DisableAll,
            KeyCode::Char('q') | KeyCode::Esc => return Outcome::Quit,
            _ => {}
        }
        Outcome::Continue
    }

    fn selection_line(&self, saved: &BTreeSet<String>) -> String {
        let total = self.selected.len();
        let added = self.selected.difference(saved).count();
        let removed = saved.difference(&self.selected).count();
        if added == 0 && removed == 0 {
            format!("snoop watch  ·  {total} selected")
        } else {
            format!("snoop watch  ·  {total} selected  ·  pending +{added}/-{removed}")
        }
    }

    /// Endpoints for the current selection, in row order.
    pub fn endpoints(&self) -> Vec<WatchEndpoint> {
        self.rows
            .iter()
            .filter(|r| self.selected.contains(&r.provider))
            .map(|r| WatchEndpoint {
                provider: r.provider.clone(),
                hosts: r.hosts.clone(),
            })
            .collect()
    }
}

pub struct PickerStatus {
    timer: String,
    saved: BTreeSet<String>,
    active: bool,
    feedback: RecordingFeedback,
    capture_glob: String,
}

impl PickerStatus {
    pub fn new(
        state: &WatchState,
        hours: u64,
        now: chrono::DateTime<chrono::Utc>,
        feedback: RecordingFeedback,
        capture_glob: String,
    ) -> Self {
        let next_window = if hours == 0 {
            "no limit".into()
        } else {
            format!("{hours}h")
        };
        Self {
            timer: format!(
                "Timer: {} (new window: {next_window})",
                state.describe_window(now)
            ),
            saved: state.providers(),
            active: state.is_active(now),
            feedback,
            capture_glob,
        }
    }
}

/// Preview selection changes immediately; apply only on an explicit action.
/// The screen stays open after applying so the recorder can be observed live.
pub fn run(
    picker: &mut Picker,
    mut read_status: impl FnMut() -> anyhow::Result<PickerStatus>,
    mut apply: impl FnMut(Vec<WatchEndpoint>, bool) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    use crossterm::{
        cursor,
        event::{self, Event},
        execute, queue,
        style::{Attribute, Print, SetAttribute},
        terminal::{self, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
    };
    use std::io::Write;
    use std::time::{Duration, Instant};

    let tick = Duration::from_secs(3);
    let mut status = read_status()?;
    let mut next_check = Instant::now() + tick;

    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = terminal::disable_raw_mode();
            let _ = execute!(std::io::stdout(), cursor::Show, LeaveAlternateScreen);
        }
    }

    terminal::enable_raw_mode()?;
    let mut out = std::io::stdout();
    execute!(out, EnterAlternateScreen, cursor::Hide)?;
    let _guard = Guard;

    let mut scroll_top = 0usize;
    let mut action_note = None;
    loop {
        if Instant::now() >= next_check {
            let fresh = read_status()?;
            if picker.selected == status.saved {
                picker.selected.clone_from(&fresh.saved);
            }
            status = fresh;
            next_check = Instant::now() + tick;
        }
        let (cols, rows_avail) = terminal::size().unwrap_or((120, 40));
        let max_cols = cols as usize;
        let max_rows = rows_avail as usize;

        queue!(out, cursor::MoveTo(0, 0), terminal::Clear(ClearType::All))?;
        let mut line = 0usize;
        let put_row = |out: &mut std::io::Stdout,
                       line: &mut usize,
                       text: &str,
                       bold: bool|
         -> std::io::Result<()> {
            if *line >= max_rows {
                return Ok(());
            }
            let clipped: String = text
                .chars()
                .filter(|c| !c.is_control())
                .take(max_cols)
                .collect();
            queue!(out, cursor::MoveTo(0, *line as u16))?;
            if bold {
                queue!(out, SetAttribute(Attribute::Bold))?;
            }
            queue!(out, Print(clipped))?;
            if bold {
                queue!(out, SetAttribute(Attribute::Reset))?;
            }
            queue!(out, terminal::Clear(ClearType::UntilNewLine))?;
            *line += 1;
            Ok(())
        };

        put_row(
            &mut out,
            &mut line,
            &picker.selection_line(&status.saved),
            true,
        )?;
        put_row(&mut out, &mut line, &status.timer, false)?;
        let saved_line = format!(
            "Saved: {} · {}",
            status.saved.len(),
            status.feedback.route.description()
        );
        // On a six-line terminal reserve one line for the list and two for keys.
        let recorder_line = if max_rows < 7 {
            action_note
                .as_deref()
                .filter(|note: &&str| note.starts_with("Could not"))
                .unwrap_or(&saved_line)
        } else {
            &saved_line
        };
        put_row(&mut out, &mut line, recorder_line, false)?;
        if max_rows >= 7 {
            if let Some(note) = action_note.as_deref() {
                put_row(&mut out, &mut line, note, false)?;
            } else if max_rows >= 12 && status.active {
                put_row(
                    &mut out,
                    &mut line,
                    "To verify: make a request in your client; saved exchanges appear here.",
                    false,
                )?;
            }
        }
        if max_rows >= 12 {
            put_row(
                &mut out,
                &mut line,
                &format!("Files: {}", status.capture_glob),
                false,
            )?;
            put_row(&mut out, &mut line, "", false)?;
        }

        // Reserve two lines for keys even when the terminal is short.
        let bottom_base = if max_rows >= 12 { 3 } else { 2 };
        let avail_before_scroll = max_rows.saturating_sub(line + bottom_base).max(1);
        let show_scroll_hint = avail_before_scroll > 1 && picker.rows.len() > avail_before_scroll;
        let list_rows_avail = if show_scroll_hint {
            avail_before_scroll.saturating_sub(1).max(1)
        } else {
            avail_before_scroll
        };

        if picker.rows.is_empty() {
            put_row(
                &mut out,
                &mut line,
                "  (no watchable providers known)",
                false,
            )?;
        } else {
            if picker.cursor < scroll_top {
                scroll_top = picker.cursor;
            } else if picker.cursor >= scroll_top + list_rows_avail {
                scroll_top = picker.cursor + 1 - list_rows_avail;
            }
            let max_top = picker.rows.len().saturating_sub(list_rows_avail);
            if scroll_top > max_top {
                scroll_top = max_top;
            }
            let end = (scroll_top + list_rows_avail).min(picker.rows.len());
            for (i, row) in picker.rows[scroll_top..end].iter().enumerate() {
                let idx = scroll_top + i;
                let selected = picker.selected.contains(&row.provider);
                let saved = status.saved.contains(&row.provider);
                let mark = if selected { "[x]" } else { "[ ]" };
                let pointer = if idx == picker.cursor { ">" } else { " " };
                let activity = match (saved, selected) {
                    (true, true) => status.feedback.provider_status(&row.provider),
                    (true, false) => "pending stop".to_string(),
                    (false, true) => "pending start".to_string(),
                    (false, false) => row.auth.clone(),
                };
                let text = format!(
                    "{pointer} {mark} {:<23} {:<24} {}",
                    row.provider,
                    activity,
                    row.hosts.join(", ")
                );
                put_row(&mut out, &mut line, &text, idx == picker.cursor)?;
            }
            if show_scroll_hint {
                let up = if scroll_top > 0 { "↑ " } else { "" };
                let down = if end < picker.rows.len() { " ↓" } else { "" };
                put_row(
                    &mut out,
                    &mut line,
                    &format!(
                        "  {up}showing {}-{} of {} (PgUp/PgDn/Home/End){down}",
                        scroll_top + 1,
                        end,
                        picker.rows.len()
                    ),
                    false,
                )?;
            }
        }
        if max_rows >= 12 {
            put_row(&mut out, &mut line, "", false)?;
        }
        put_row(
            &mut out,
            &mut line,
            "Space toggle  a all/none  X stop all  q quit",
            false,
        )?;
        put_row(
            &mut out,
            &mut line,
            "Enter apply  r apply + reset timer",
            false,
        )?;
        out.flush()?;

        if !event::poll(next_check.saturating_duration_since(Instant::now()))? {
            continue;
        }
        if let Event::Key(key) = event::read()? {
            if key.kind != crossterm::event::KeyEventKind::Press {
                continue;
            }
            let (endpoints, reset) = match picker.handle(key) {
                Outcome::Continue => {
                    if matches!(key.code, KeyCode::Char(' ' | 'a')) {
                        action_note = None;
                    }
                    continue;
                }
                Outcome::Quit => return Ok(()),
                Outcome::Apply => (picker.endpoints(), false),
                Outcome::ResetTimer => (picker.endpoints(), true),
                Outcome::DisableAll => (Vec::new(), false),
            };
            let note = if endpoints.is_empty() {
                "Recording stopped"
            } else if reset {
                "Selection applied; timer reset"
            } else {
                "Selection applied"
            };
            let result = apply(endpoints, reset);
            status = read_status()?;
            next_check = Instant::now() + tick;
            action_note = Some(match result {
                Ok(()) => {
                    picker.selected.clone_from(&status.saved);
                    note.into()
                }
                Err(err) => format!("Could not finish applying: {err:#}"),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(p: &str) -> Candidate {
        Candidate {
            provider: p.into(),
            name: None,
            hosts: vec![format!("{p}.example")],
            auth: "oauth".into(),
        }
    }

    fn key(c: KeyCode) -> KeyEvent {
        KeyEvent::new(c, KeyModifiers::NONE)
    }

    #[test]
    fn starts_from_the_watched_set_and_toggles() {
        let watched: BTreeSet<String> = ["b".to_string()].into();
        let mut p = Picker::new(vec![cand("a"), cand("b"), cand("c")], &watched);
        assert_eq!(p.selected, watched);
        assert!(!p.selection_line(&watched).contains("pending"));
        assert_eq!(p.handle(key(KeyCode::Char(' '))), Outcome::Continue);
        assert!(p.selected.contains("a"));
        assert!(
            p.selection_line(&watched)
                .contains("2 selected  ·  pending +1/-0")
        );
        p.handle(key(KeyCode::Down));
        p.handle(key(KeyCode::Char(' ')));
        assert!(!p.selected.contains("b"));
        assert_ne!(p.selected, watched);
        assert!(
            p.selection_line(&watched)
                .contains("1 selected  ·  pending +1/-1")
        );
        let eps: Vec<_> = p.endpoints().into_iter().map(|e| e.provider).collect();
        assert_eq!(eps, ["a"]);
    }

    #[test]
    fn page_navigation_updates_cursor_and_uppercase_r_does_nothing() {
        let watched: BTreeSet<String> = ["a".to_string()].into();
        let rows: Vec<_> = (0..15).map(|i| cand(&format!("p{i:02}"))).collect();
        let mut p = Picker::new(rows, &watched);
        assert_eq!(p.handle(key(KeyCode::Char('R'))), Outcome::Continue);
        assert_eq!(p.cursor, 0);
        assert_eq!(p.handle(key(KeyCode::PageDown)), Outcome::Continue);
        assert_eq!(p.cursor, 10);
        assert_eq!(p.handle(key(KeyCode::End)), Outcome::Continue);
        assert_eq!(p.cursor, 14);
        assert_eq!(p.handle(key(KeyCode::PageUp)), Outcome::Continue);
        assert_eq!(p.cursor, 4);
        assert_eq!(p.handle(key(KeyCode::Home)), Outcome::Continue);
        assert_eq!(p.cursor, 0);
    }

    #[test]
    fn cursor_wraps_and_all_toggles_everything() {
        let mut p = Picker::new(vec![cand("a"), cand("b")], &BTreeSet::new());
        p.handle(key(KeyCode::Up));
        assert_eq!(p.cursor, 1);
        p.handle(key(KeyCode::Char('j')));
        assert_eq!(p.cursor, 0);
        p.handle(key(KeyCode::Char('a')));
        assert_eq!(p.selected.len(), 2);
        p.handle(key(KeyCode::Char('a')));
        assert!(p.selected.is_empty());
    }

    #[test]
    fn hotkeys_map_to_outcomes() {
        let mut p = Picker::new(vec![cand("a")], &BTreeSet::new());
        assert_eq!(p.handle(key(KeyCode::Enter)), Outcome::Apply);
        assert_eq!(p.handle(key(KeyCode::Char('r'))), Outcome::ResetTimer);
        assert_eq!(p.handle(key(KeyCode::Char('X'))), Outcome::DisableAll);
        assert_eq!(p.handle(key(KeyCode::Char('x'))), Outcome::Continue);
        assert_eq!(p.handle(key(KeyCode::Esc)), Outcome::Quit);
        assert_eq!(
            p.handle(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Outcome::Quit
        );
    }

    #[test]
    fn empty_list_does_not_panic() {
        let mut p = Picker::new(vec![], &BTreeSet::new());
        p.handle(key(KeyCode::Down));
        p.handle(key(KeyCode::Char(' ')));
        assert!(p.endpoints().is_empty());
    }
}
