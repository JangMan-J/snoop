//! Interactive picker for `snoop watch`.
//!
//! `Picker` is the pure model (rows, cursor, selection, key handling) and is
//! unit-tested; `run` draws it with crossterm and applies the outcome.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::BTreeSet;

use crate::watch::Candidate;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Keep running.
    Continue,
    /// Refresh the provider endpoint catalog and keep running.
    Refresh,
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
    initial: BTreeSet<String>,
    pub status_note: Option<String>,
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
            initial: selected.clone(),
            selected,
            status_note: None,
        }
    }

    pub fn set_rows(&mut self, rows: Vec<Candidate>) {
        self.rows = rows;
        if self.rows.is_empty() {
            self.cursor = 0;
        } else if self.cursor >= self.rows.len() {
            self.cursor = self.rows.len() - 1;
        }
    }

    pub fn dirty(&self) -> bool {
        self.selected != self.initial
    }

    pub fn handle(&mut self, key: KeyEvent) -> Outcome {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Outcome::Quit;
        }
        self.status_note = None;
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
            KeyCode::Char('R') => return Outcome::Refresh,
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

/// Draw and drive the picker until an outcome other than `Continue` or `Refresh`.
pub fn run(picker: &mut Picker, header: &str, footer: &str) -> anyhow::Result<Outcome> {
    run_with_refresh(picker, header, footer, |_| Ok(String::new()))
}

pub fn run_with_refresh<F>(
    picker: &mut Picker,
    header: &str,
    footer: &str,
    mut on_refresh: F,
) -> anyhow::Result<Outcome>
where
    F: FnMut(&mut Picker) -> anyhow::Result<String>,
{
    use crossterm::{
        cursor,
        event::{self, Event},
        execute, queue,
        style::{Attribute, Print, SetAttribute},
        terminal::{self, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
    };
    use std::io::Write;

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
            let clipped: String = text.chars().take(max_cols).collect();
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

        let footer_lines: Vec<&str> = footer.lines().collect();
        let dirty = if picker.dirty() {
            "  (unsaved changes)"
        } else {
            ""
        };
        let note = picker
            .status_note
            .as_deref()
            .map(|n| format!("  [{n}]"))
            .unwrap_or_default();
        let keybar = format!(
            "space toggle  a all/none  enter apply  r reset timer  R refresh  X disable all  q quit{dirty}{note}"
        );
        // Reserve: blank + scroll indicator (when needed) + footer lines + keybar.
        let header_lines: Vec<&str> = header.lines().collect();
        let bottom_base = footer_lines.len() + 2; // blank + footer + keybar

        put_row(
            &mut out,
            &mut line,
            "snoop watch: providers snoop knows",
            true,
        )?;
        // Keep header concise on tight terminals so list rows never vanish.
        let header_budget = max_rows
            .saturating_sub(bottom_base + 7)
            .min(header_lines.len());
        for hline in header_lines.iter().take(header_budget) {
            put_row(&mut out, &mut line, hline, false)?;
        }
        put_row(&mut out, &mut line, "", false)?;

        let avail_before_scroll = max_rows.saturating_sub(line + bottom_base).max(1);
        let needs_scroll = picker.rows.len() > avail_before_scroll;
        let list_rows_avail = if needs_scroll {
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
                let mark = if picker.selected.contains(&row.provider) {
                    "[x]"
                } else {
                    "[ ]"
                };
                let pointer = if idx == picker.cursor { ">" } else { " " };
                let text = format!(
                    "{pointer} {mark} {:<16} {:<10} {}",
                    row.provider,
                    row.auth,
                    row.hosts.join(", ")
                );
                put_row(&mut out, &mut line, &text, idx == picker.cursor)?;
            }
            if needs_scroll {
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
        put_row(&mut out, &mut line, "", false)?;
        for fline in &footer_lines {
            put_row(&mut out, &mut line, fline, false)?;
        }
        put_row(&mut out, &mut line, &keybar, false)?;
        out.flush()?;

        if let Event::Key(key) = event::read()? {
            if key.kind != crossterm::event::KeyEventKind::Press {
                continue;
            }
            match picker.handle(key) {
                Outcome::Continue => {}
                Outcome::Refresh => {
                    picker.status_note = Some("refreshing catalog...".to_string());
                    let msg = match on_refresh(picker) {
                        Ok(m) if !m.is_empty() => m,
                        Ok(_) => "catalog unchanged".to_string(),
                        Err(e) => format!("refresh failed: {e}"),
                    };
                    picker.status_note = Some(msg);
                }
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
        assert!(!p.dirty());
        assert_eq!(p.handle(key(KeyCode::Char(' '))), Outcome::Continue);
        assert!(p.selected.contains("a"));
        p.handle(key(KeyCode::Down));
        p.handle(key(KeyCode::Char(' ')));
        assert!(!p.selected.contains("b"));
        assert!(p.dirty());
        let eps: Vec<_> = p.endpoints().into_iter().map(|e| e.provider).collect();
        assert_eq!(eps, ["a"]);
    }

    #[test]
    fn refresh_key_and_page_navigation_update_cursor() {
        let watched: BTreeSet<String> = ["a".to_string()].into();
        let rows: Vec<_> = (0..15).map(|i| cand(&format!("p{i:02}"))).collect();
        let mut p = Picker::new(rows, &watched);
        assert_eq!(p.handle(key(KeyCode::Char('R'))), Outcome::Refresh);
        assert_eq!(p.handle(key(KeyCode::PageDown)), Outcome::Continue);
        assert_eq!(p.cursor, 10);
        assert_eq!(p.handle(key(KeyCode::End)), Outcome::Continue);
        assert_eq!(p.cursor, 14);
        assert_eq!(p.handle(key(KeyCode::PageUp)), Outcome::Continue);
        assert_eq!(p.cursor, 4);
        assert_eq!(p.handle(key(KeyCode::Home)), Outcome::Continue);
        assert_eq!(p.cursor, 0);
        p.set_rows(vec![cand("only")]);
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
