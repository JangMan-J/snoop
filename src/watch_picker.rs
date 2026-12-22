//! Interactive picker for `snoop watch`.
//!
//! `Picker` is the pure model (rows, cursor, selection, key handling) and is
//! unit-tested; `run` draws it with crossterm and applies the outcome.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::BTreeSet;

use crate::watch::{Candidate, RecordingFeedback, WatchState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Keep running.
    Continue,
    /// Write the selection (empty selection = disable all) and exit.
    Apply,
    /// Restart the countdown now (selection is applied too).
    ResetTimer,
    /// Disable every endpoint now and exit.
    DisableAll,
    /// Exit without changing anything.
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

    /// Endpoints for the current selection, in row order.
    pub fn endpoints(&self) -> Vec<crate::watch::WatchEndpoint> {
        self.rows
            .iter()
            .filter(|r| self.selected.contains(&r.provider))
            .map(|r| crate::watch::WatchEndpoint {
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
}

impl PickerStatus {
    pub fn new(
        state: &WatchState,
        hours: u64,
        now: chrono::DateTime<chrono::Utc>,
        feedback: RecordingFeedback,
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
        }
    }
}

/// Draw the pending selection alongside the periodically refreshed saved state.
pub fn run(
    picker: &mut Picker,
    mut read_status: impl FnMut() -> anyhow::Result<PickerStatus>,
) -> anyhow::Result<Outcome> {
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
    loop {
        if Instant::now() >= next_check {
            status = read_status()?;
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

        let title = if picker.selected != status.saved {
            "snoop watch  (unsaved changes)"
        } else {
            "snoop watch"
        };
        put_row(&mut out, &mut line, title, true)?;
        put_row(&mut out, &mut line, &status.timer, false)?;
        put_row(
            &mut out,
            &mut line,
            &format!("Saved: {}", status.feedback.route.description()),
            false,
        )?;
        if max_rows >= 12 {
            if status.active {
                put_row(
                    &mut out,
                    &mut line,
                    "To verify: make a request in your client; saved exchanges appear here.",
                    false,
                )?;
            }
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
            match picker.handle(key) {
                Outcome::Continue => {}
                other => return Ok(other),
            }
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
        assert_eq!(p.handle(key(KeyCode::Char(' '))), Outcome::Continue);
        assert!(p.selected.contains("a"));
        p.handle(key(KeyCode::Down));
        p.handle(key(KeyCode::Char(' ')));
        assert!(!p.selected.contains("b"));
        assert_ne!(p.selected, watched);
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
