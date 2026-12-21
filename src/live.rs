//! Live TUI terminal monitor for snoop capture streams.
//!
//! Provides the interactive terminal lifecycle (`TerminalGuard`), crossterm event loop,
//! and hardware painting, delegating data tailing to [`LogStreamer`] and scene
//! layout to [`crate::viewport`].

use anyhow::Result;
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyModifiers, MouseButton, MouseEventKind},
    execute,
    terminal::{self, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::collections::HashMap;
use std::io::stdout;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub use crate::log_streamer::{
    LogStreamer, StreamEvent, find_all_jsonl_logs, find_inspectable_jsonl_logs,
    find_latest_jsonl_log, is_inspectable_log, load_file_records,
};
use crate::models::CaptureRecord;
pub use crate::viewport::{
    ClickTargetRect, HeaderMeta, MouseClick, RenderScene, Section, TuiState, ViewportDimensions,
    file_uri_for, render_packet_scene, render_packet_scene_with_meta, render_standby_scene,
    render_standby_scene_with_meta,
};

pub struct TerminalGuard;

impl TerminalGuard {
    pub fn new() -> Result<Self> {
        terminal::enable_raw_mode()?;
        execute!(
            stdout(),
            EnterAlternateScreen,
            event::EnableMouseCapture,
            cursor::Hide
        )?;
        Ok(TerminalGuard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(
            stdout(),
            cursor::Show,
            event::DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

fn clear_screen() -> Result<()> {
    execute!(
        stdout(),
        cursor::MoveTo(0, 0),
        terminal::Clear(ClearType::FromCursorDown)
    )?;
    Ok(())
}

fn paint_scene(scene: &RenderScene) -> Result<()> {
    clear_screen()?;
    for line in &scene.lines {
        println!("{line}");
    }
    Ok(())
}

/// Backward-compatible test shim for rendering a packet display.
pub fn render_tui_packet_display(
    rec: &CaptureRecord,
    state: &TuiState,
    log_path: &Path,
) -> Result<HashMap<u16, Section>> {
    let (term_width, term_height) = terminal::size().unwrap_or((100, 35));
    let dims = ViewportDimensions {
        width: term_width,
        height: term_height,
    };
    let json_log_path = log_path.to_str().unwrap_or("").replace(".jsonl", ".json");
    let (_, osc8_link) = file_uri_for(Path::new(&json_log_path), dims.width);

    let scene = render_packet_scene(rec, state, &osc8_link, dims);
    paint_scene(&scene)?;
    Ok(scene.click_map)
}

pub fn normalize_source_label(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "" | "default" | "unknown" => String::new(),
        "codex" | "openai-codex" => "Codex".to_string(),
        "agy" | "antigravity" => "Antigravity".to_string(),
        "claude" | "claude-code" => "Claude".to_string(),
        "kimi" | "kimi-code" => "Kimi".to_string(),
        "muse" | "muse-code" | "meta" => "Muse".to_string(),
        "grok" | "grok-build" => "Grok".to_string(),
        "pi" => "Pi".to_string(),
        "openai" => "OpenAI".to_string(),
        "openrouter" => "OpenRouter".to_string(),
        "google" | "google-gemini" => "Google".to_string(),
        "google-vertex" => "Vertex".to_string(),
        "opencode" => "OpenCode".to_string(),
        _ => trimmed
            .split(['-', '_'])
            .filter(|part| !part.is_empty())
            .map(|part| {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => {
                        format!(
                            "{}{}",
                            first.to_ascii_uppercase(),
                            chars.as_str().to_ascii_lowercase()
                        )
                    }
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
    }
}

fn source_label_from_path(path: &Path) -> String {
    let channel = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("default");
    let norm = normalize_source_label(channel);
    if !norm.is_empty() {
        return norm;
    }
    let port = path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if port.eq_ignore_ascii_case("stdio") {
        "Stdio".to_string()
    } else if !port.is_empty() {
        format!("Port {port}")
    } else {
        "Standby".to_string()
    }
}

/// Launch the interactive live TUI packet inspector over a log directory.
pub fn live_view(log_dir: &str) -> Result<()> {
    let _guard = TerminalGuard::new()?;
    let mut streamer = LogStreamer::new_inspectable(log_dir);
    let mut available_logs = find_inspectable_jsonl_logs(log_dir);
    let mut selected_log_idx: usize = 0;
    let mut pinned = false;
    let mut current_log_path: Option<PathBuf> = available_logs.first().cloned();
    let mut records_in_file: Vec<CaptureRecord> = current_log_path
        .as_deref()
        .map(load_file_records)
        .unwrap_or_default();
    let mut record_idx: usize = records_in_file.len().saturating_sub(1);
    let mut state = TuiState::default();
    let mut click_map: HashMap<u16, Section> = HashMap::new();
    let mut click_targets: Vec<ClickTargetRect> = Vec::new();
    let mut last_click_time = Instant::now() - Duration::from_secs(1);
    // Render immediately on launch rather than waiting for a new append.
    let mut initial_paint = true;

    loop {
        let mut dirty = initial_paint;
        initial_paint = false;

        // Poll incremental log updates
        match streamer.poll()? {
            StreamEvent::NewRecord(rec) => {
                records_in_file.push(*rec);
                record_idx = records_in_file.len().saturating_sub(1);
                state.reset_scroll();
                dirty = true;
            }
            StreamEvent::Rotated { path } => {
                available_logs = find_inspectable_jsonl_logs(log_dir);
                if is_inspectable_log(&path) {
                    if let Some(pos) = available_logs.iter().position(|p| p == &path) {
                        selected_log_idx = pos;
                    }
                    current_log_path = Some(path.clone());
                    records_in_file = load_file_records(&path);
                    record_idx = records_in_file.len().saturating_sub(1);
                    state.reset_scroll();
                    dirty = true;
                }
            }
            StreamEvent::Standby { path } => {
                available_logs = find_inspectable_jsonl_logs(log_dir);
                if current_log_path.is_none() {
                    current_log_path = path;
                }
                if records_in_file.is_empty() {
                    dirty = true;
                }
            }
            StreamEvent::NoChange => {}
        }

        // Input & keyboard polling
        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key_event) => {
                    let mut state_changed = true;
                    match key_event.code {
                        KeyCode::Char('q') | KeyCode::Esc => break,
                        KeyCode::Char('c')
                            if key_event.modifiers.contains(KeyModifiers::CONTROL) =>
                        {
                            break;
                        }
                        KeyCode::Tab | KeyCode::BackTab => {
                            available_logs = find_inspectable_jsonl_logs(log_dir);
                            if !available_logs.is_empty() {
                                if key_event.code == KeyCode::BackTab {
                                    selected_log_idx = if selected_log_idx == 0 {
                                        available_logs.len() - 1
                                    } else {
                                        selected_log_idx - 1
                                    };
                                } else {
                                    selected_log_idx =
                                        (selected_log_idx + 1) % available_logs.len();
                                }
                                pinned = true;
                                let chosen = available_logs[selected_log_idx].clone();
                                streamer.set_pinned_path(Some(chosen.clone()));
                                current_log_path = Some(chosen.clone());
                                records_in_file = load_file_records(&chosen);
                                record_idx = records_in_file.len().saturating_sub(1);
                                state.reset_scroll();
                            }
                        }
                        KeyCode::Left | KeyCode::Char('[') => {
                            let prev = record_idx;
                            record_idx = record_idx.saturating_sub(1);
                            if record_idx != prev {
                                state.reset_scroll();
                            }
                        }
                        KeyCode::Right | KeyCode::Char(']') => {
                            if record_idx + 1 < records_in_file.len() {
                                record_idx += 1;
                                state.reset_scroll();
                            }
                        }
                        KeyCode::Char('d') => {
                            state.focused = state.focused.next();
                        }
                        KeyCode::Char('D') => {
                            state.focused = state.focused.prev();
                        }
                        KeyCode::Up | KeyCode::Char('k') => {
                            state.scroll_focused(-1);
                        }
                        KeyCode::Down | KeyCode::Char('j') => {
                            state.scroll_focused(1);
                        }
                        KeyCode::PageUp => {
                            state.scroll_focused(-4);
                        }
                        KeyCode::PageDown => {
                            state.scroll_focused(4);
                        }
                        KeyCode::Home => {
                            state.scroll_offsets[state.focused.index()] = 0;
                        }
                        KeyCode::Char('1') => {
                            state.focused = Section::Overview;
                            state.overview_open = !state.overview_open;
                        }
                        KeyCode::Char('2') => {
                            state.focused = Section::ReqHeaders;
                            state.req_headers_open = !state.req_headers_open;
                        }
                        KeyCode::Char('3') => {
                            state.focused = Section::KnownParams;
                            state.known_params_open = !state.known_params_open;
                        }
                        KeyCode::Char('t') | KeyCode::Char('T') => {
                            state.focused = Section::KnownParams;
                            state.tools_open = !state.tools_open;
                        }
                        KeyCode::Char('4') => {
                            state.focused = Section::UnknownParams;
                            state.unknown_params_open = !state.unknown_params_open;
                        }
                        KeyCode::Char('5') => {
                            state.focused = Section::RespHeaders;
                            state.resp_headers_open = !state.resp_headers_open;
                        }
                        KeyCode::Char('6') => {
                            state.focused = Section::ResponsePayload;
                            state.response_open = !state.response_open;
                        }
                        KeyCode::Char('a') | KeyCode::Char('A') => {
                            let all_open = state.overview_open
                                && state.req_headers_open
                                && state.tools_open
                                && state.resp_headers_open;
                            state.overview_open = !all_open;
                            state.req_headers_open = !all_open;
                            state.known_params_open = !all_open;
                            state.tools_open = !all_open;
                            state.unknown_params_open = !all_open;
                            state.resp_headers_open = !all_open;
                            state.response_open = !all_open;
                        }
                        _ => {
                            state_changed = false;
                        }
                    }
                    if state_changed {
                        dirty = true;
                    }
                }
                Event::Mouse(mouse_event) => match mouse_event.kind {
                    MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                        let delta = if matches!(mouse_event.kind, MouseEventKind::ScrollUp) {
                            -1
                        } else {
                            1
                        };
                        let hovered = click_targets
                            .iter()
                            .find(|t| {
                                mouse_event.row >= t.start_row && mouse_event.row <= t.end_row
                            })
                            .and_then(|t| Section::from_index(t.section_index))
                            .unwrap_or(state.focused);
                        state.focused = hovered;
                        state.scroll_section(hovered, delta);
                        dirty = true;
                    }
                    MouseEventKind::Down(MouseButton::Left)
                    | MouseEventKind::Up(MouseButton::Left)
                        if last_click_time.elapsed() >= Duration::from_millis(250) =>
                    {
                        let click_row = mouse_event.row;
                        let section = click_map
                            .get(&click_row)
                            .or_else(|| click_map.get(&click_row.saturating_sub(1)))
                            .or_else(|| click_map.get(&(click_row + 1)))
                            .or_else(|| click_map.get(&click_row.saturating_sub(2)))
                            .or_else(|| click_map.get(&(click_row + 2)));

                        if let Some(&sec) = section {
                            last_click_time = Instant::now();
                            state.focused = sec;
                            state.toggle_section(sec);
                            dirty = true;
                        }
                    }
                    _ => {}
                },
                Event::Resize(_, _) => {
                    dirty = true;
                }
                _ => {}
            }
        }

        if dirty {
            let (term_width, term_height) = terminal::size().unwrap_or((100, 35));
            let dims = ViewportDimensions {
                width: term_width,
                height: term_height,
            };
            let log_pos = if available_logs.is_empty() {
                None
            } else {
                Some(format!("{}/{}", selected_log_idx + 1, available_logs.len()))
            };
            let path_label = current_log_path
                .as_deref()
                .map(source_label_from_path)
                .unwrap_or_else(|| "Standby".to_string());

            if let Some(rec) = records_in_file.get(record_idx) {
                let target_path = current_log_path
                    .as_deref()
                    .unwrap_or_else(|| Path::new("capture.json"));
                let json_path = target_path
                    .to_str()
                    .unwrap_or("")
                    .replace(".jsonl", ".json");
                let (_, osc8_link) = file_uri_for(Path::new(&json_path), dims.width);
                let label = [rec.channel.as_str(), rec.request.harness.as_str()]
                    .into_iter()
                    .map(normalize_source_label)
                    .find(|s| !s.is_empty())
                    .unwrap_or(path_label);
                let meta = HeaderMeta {
                    label,
                    log_pos,
                    rec_pos: Some(format!("{}/{}", record_idx + 1, records_in_file.len())),
                    status: if pinned {
                        "status: pinned".to_string()
                    } else {
                        "status: listening".to_string()
                    },
                };
                let scene = render_packet_scene_with_meta(rec, &state, &osc8_link, dims, &meta);
                for (i, max_off) in scene.max_offsets.iter().enumerate() {
                    state.scroll_offsets[i] = state.scroll_offsets[i].min(*max_off);
                }
                click_map = scene.click_map.clone();
                click_targets = scene.click_targets.clone();
                paint_scene(&scene)?;
            } else {
                let target_path = current_log_path
                    .as_deref()
                    .unwrap_or_else(|| Path::new("No active log file yet"));
                let (_, osc8_link) = file_uri_for(target_path, dims.width);
                let meta = HeaderMeta {
                    label: path_label,
                    log_pos,
                    rec_pos: None,
                    status: "status: listening".to_string(),
                };
                let scene = render_standby_scene_with_meta(&osc8_link, dims, &meta);
                paint_scene(&scene)?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{KnownParams, RequestLogRecord, ResponseLogRecord};
    use std::collections::BTreeMap;

    #[test]
    fn test_render_tui_packet_display_backward_compat() {
        let req = RequestLogRecord {
            method: "POST".to_string(),
            target_url: "https://api.anthropic.com/v1/messages".to_string(),
            target_host: "api.anthropic.com".to_string(),
            path: "/v1/messages".to_string(),
            headers: BTreeMap::new(),
            harness: "pi".to_string(),
            model: "claude-3-5-sonnet-20241022".to_string(),
            known_params: KnownParams::default(),
            unknown_params: BTreeMap::new(),
            raw_body_json: None,
            body_ref: None,
            body_shape: None,
            carving: None,
            ..Default::default()
        };

        let resp = ResponseLogRecord {
            status: 200,
            headers: BTreeMap::new(),
            body_preview: String::new(),
            bytes_len: 128,
            sse_events_count: 5,
            sse_event_counts: BTreeMap::new(),
            body_ref: None,
            timing_ref: None,
            raw_body_json: None,
            carving: None,
            ..Default::default()
        };

        let rec = CaptureRecord {
            evidence: Default::default(),
            exchange_id: String::new(),
            timestamp: "2026-07-26T00:00:00Z".to_string(),
            duration_ms: 150,
            request: req,
            response: resp,
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: String::new(),
            probe_id: None,
            transport_flags: vec![],
        };

        let state = TuiState::default();
        let path = Path::new("/tmp/test_capture.jsonl");

        let res = render_tui_packet_display(&rec, &state, path);
        assert!(res.is_ok());
    }

    #[test]
    fn source_labels_normalize_consistently() {
        assert_eq!(normalize_source_label("codex"), "Codex");
        assert_eq!(normalize_source_label("Codex"), "Codex");
        assert_eq!(normalize_source_label("openai-codex"), "Codex");
        assert_eq!(normalize_source_label("agy"), "Antigravity");
        assert_eq!(normalize_source_label("antigravity"), "Antigravity");
        assert_eq!(normalize_source_label("claude-code"), "Claude");
        assert_eq!(normalize_source_label("openai"), "OpenAI");
        assert_eq!(normalize_source_label("default"), "");
    }
}
