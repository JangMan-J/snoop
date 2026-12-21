//! Viewport & TUI Scene Rendering Engine.
//!
//! Pure, headless terminal UI layout and ANSI scene generation.
//! Zero hardware or crossterm execution dependencies, fully unit testable in memory.

use std::collections::HashMap;
use std::path::Path;

use crate::models::CaptureRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportDimensions {
    pub width: u16,
    pub height: u16,
}

impl Default for ViewportDimensions {
    fn default() -> Self {
        Self {
            width: 100,
            height: 35,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseClick {
    pub column: u16,
    pub row: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClickTargetRect {
    pub section_index: usize,
    pub start_row: u16,
    pub end_row: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    Overview,
    ReqHeaders,
    KnownParams,
    UnknownParams,
    RespHeaders,
    ResponsePayload,
}

impl Section {
    pub const ALL: [Section; 6] = [
        Section::Overview,
        Section::ReqHeaders,
        Section::KnownParams,
        Section::UnknownParams,
        Section::RespHeaders,
        Section::ResponsePayload,
    ];

    pub fn index(self) -> usize {
        match self {
            Section::Overview => 0,
            Section::ReqHeaders => 1,
            Section::KnownParams => 2,
            Section::UnknownParams => 3,
            Section::RespHeaders => 4,
            Section::ResponsePayload => 5,
        }
    }

    pub fn from_index(idx: usize) -> Option<Self> {
        Self::ALL.get(idx).copied()
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Debug, Clone)]
pub struct TuiState {
    pub overview_open: bool,
    pub req_headers_open: bool,
    pub known_params_open: bool,
    pub tools_open: bool,
    pub unknown_params_open: bool,
    pub resp_headers_open: bool,
    pub response_open: bool,
    pub focused: Section,
    pub scroll_offsets: [usize; 6],
}

impl Default for TuiState {
    fn default() -> Self {
        TuiState {
            overview_open: true,
            req_headers_open: true,
            known_params_open: true,
            tools_open: true,
            unknown_params_open: true,
            resp_headers_open: true,
            response_open: true,
            focused: Section::ReqHeaders,
            scroll_offsets: [0; 6],
        }
    }
}

impl TuiState {
    pub fn scroll_focused(&mut self, delta: isize) {
        self.scroll_section(self.focused, delta);
    }

    pub fn scroll_section(&mut self, sec: Section, delta: isize) {
        let idx = sec.index();
        if delta < 0 {
            self.scroll_offsets[idx] = self.scroll_offsets[idx].saturating_sub((-delta) as usize);
        } else {
            self.scroll_offsets[idx] = self.scroll_offsets[idx].saturating_add(delta as usize);
        }
    }

    pub fn reset_scroll(&mut self) {
        self.scroll_offsets = [0; 6];
    }

    pub fn toggle_section(&mut self, sec: Section) {
        match sec {
            Section::Overview => self.overview_open = !self.overview_open,
            Section::ReqHeaders => self.req_headers_open = !self.req_headers_open,
            Section::KnownParams => self.known_params_open = !self.known_params_open,
            Section::UnknownParams => self.unknown_params_open = !self.unknown_params_open,
            Section::RespHeaders => self.resp_headers_open = !self.resp_headers_open,
            Section::ResponsePayload => self.response_open = !self.response_open,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HeaderMeta {
    /// Display source label, e.g. `"Antigravity"`, `"OpenAI"`, `"Default"`.
    pub label: String,
    /// Log selector position, e.g. `"1/4"`.
    pub log_pos: Option<String>,
    /// Record position inside the active log, e.g. `"3/12"`.
    pub rec_pos: Option<String>,
    /// Status badge, e.g. `"status: listening"` or `"status: pinned"`.
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct RenderScene {
    pub lines: Vec<String>,
    pub click_targets: Vec<ClickTargetRect>,
    pub click_map: HashMap<u16, Section>,
    pub max_offsets: [usize; 6],
}

/// Compute file URI and OSC-8 hyperlink string for a file path.
pub fn file_uri_for(path: &Path, term_width: u16) -> (String, String) {
    let abs_path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let abs_str = abs_path.to_str().unwrap_or("");
    let file_uri = if abs_str.starts_with('/') {
        format!("file://{}", abs_str)
    } else {
        format!("file:///{}", abs_str)
    };

    let max_link_len = (term_width as usize).saturating_sub(35).max(16);
    let char_count = abs_str.chars().count();
    let display_link_text = if char_count > max_link_len {
        let keep = max_link_len.saturating_sub(3);
        format!("{}...", abs_str.chars().take(keep).collect::<String>())
    } else {
        abs_str.to_string()
    };
    let osc8_link = format!(
        "\x1b]8;;{}\x1b\\{}\x1b]8;;\x1b\\",
        file_uri, display_link_text
    );
    (file_uri, osc8_link)
}

/// Wrap `text` cleanly to lines of at most `max_w` characters, breaking on spaces
/// or punctuation when possible and hard-splitting unbroken tokens so no line
/// ever overflows its box width.
pub fn wrap_chars(text: &str, max_w: usize) -> Vec<String> {
    let max_w = max_w.max(8);
    let clean = text.replace(['\r', '\n'], " ");
    let chars: Vec<char> = clean.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        let remaining = chars.len() - start;
        if remaining <= max_w {
            out.push(
                chars[start..]
                    .iter()
                    .collect::<String>()
                    .trim_start()
                    .to_string(),
            );
            break;
        }
        let window = &chars[start..start + max_w];
        let break_pos = window
            .iter()
            .rposition(|c| matches!(c, ' ' | ',' | ';' | '/'))
            .filter(|&p| p > max_w / 3);
        let split_at = match break_pos {
            Some(p) if window[p] == ' ' => p,
            Some(p) => p + 1,
            None => max_w,
        };
        let chunk: String = chars[start..start + split_at].iter().collect();
        out.push(chunk.trim_end().to_string());
        start += split_at;
        while start < chars.len() && chars[start] == ' ' {
            start += 1;
        }
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

fn format_banner(meta: &HeaderMeta, box_width: usize) -> Vec<String> {
    let dashes = "─".repeat(box_width.saturating_sub(2));
    let label = if meta.label.is_empty() {
        "Waiting".to_string()
    } else {
        meta.label.clone()
    };
    let cycle = match &meta.log_pos {
        Some(pos) => format!("press Tab to cycle ({pos})"),
        None => "press Tab to cycle".to_string(),
    };
    let rec_hint = meta
        .rec_pos
        .as_deref()
        .map(|p| format!(" | msg {p}"))
        .unwrap_or_default();
    let status = if meta.status.is_empty() {
        "status: listening"
    } else {
        meta.status.as_str()
    };

    let left_plain = format!("Snoop: {label} | {cycle}{rec_hint}");
    let inner_w = box_width.saturating_sub(6); // "│  " + "  │"
    let gap = inner_w.saturating_sub(left_plain.chars().count() + status.chars().count());
    let pad = " ".repeat(gap.max(2));

    vec![
        format!("\x1b[38;2;97;175;239m┌{dashes}┐\x1b[0m\r"),
        format!(
            "\x1b[38;2;97;175;239m│\x1b[0m  \x1b[1;37mSnoop:\x1b[0m \x1b[1;38;2;229;192;123m{label}\x1b[0m \x1b[38;2;97;175;239m|\x1b[0m \x1b[38;2;171;178;191m{cycle}{rec_hint}\x1b[0m{pad}\x1b[38;2;152;195;121m{status}\x1b[0m  \x1b[38;2;97;175;239m│\x1b[0m\r"
        ),
        format!("\x1b[38;2;97;175;239m└{dashes}┘\x1b[0m\r"),
    ]
}

/// Pure rendering of the standby scene.
pub fn render_standby_scene(osc8_link: &str, dims: ViewportDimensions) -> RenderScene {
    render_standby_scene_with_meta(
        osc8_link,
        dims,
        &HeaderMeta {
            label: "Standby".to_string(),
            log_pos: None,
            rec_pos: None,
            status: "status: listening".to_string(),
        },
    )
}

pub fn render_standby_scene_with_meta(
    osc8_link: &str,
    dims: ViewportDimensions,
    meta: &HeaderMeta,
) -> RenderScene {
    let box_width = (dims.width as usize).saturating_sub(2).max(40);
    let mut lines = format_banner(meta, box_width);
    lines.push("\r".to_string());
    lines.push(format!(
        "  \x1b[38;2;229;192;123m○ Active JSONL Log Target:\x1b[0m \x1b[4;38;2;97;175;239m{}\x1b[0m\r\n",
        osc8_link
    ));
    lines.push(
        "  \x1b[38;2;97;175;239m○ Waiting for live model requests... (Press 'Tab' to cycle logs, 'D' focus, '↑/↓' scroll, '1'-'6'/'T'/'A' sections, 'q' exit)\x1b[0m\r\n".to_string(),
    );

    RenderScene {
        lines,
        click_targets: Vec::new(),
        click_map: HashMap::new(),
        max_offsets: [0; 6],
    }
}

#[allow(clippy::too_many_arguments)]
fn push_wrapped_kv_lines(
    key: &str,
    val: &str,
    key_color: &str,
    val_color: &str,
    key_col_w: usize,
    val_max_w: usize,
    border_color: &str,
    out: &mut Vec<String>,
) {
    let is_secret = key.contains("authorization") || key.contains("token") || key.contains("key");
    let raw_val = if is_secret && val.chars().count() > 32 {
        format!("{}...", val.chars().take(32).collect::<String>())
    } else {
        val.to_string()
    };
    let disp_key: String = if key.chars().count() > key_col_w {
        format!(
            "{}...",
            key.chars()
                .take(key_col_w.saturating_sub(3))
                .collect::<String>()
        )
    } else {
        key.to_string()
    };

    for (idx, chunk) in wrap_chars(&raw_val, val_max_w).into_iter().enumerate() {
        if idx == 0 {
            out.push(format!(
                " {border_color}│\x1b[0m  {key_color}{disp_key:<key_col_w$}\x1b[0m {val_color}{chunk}\x1b[0m\r"
            ));
        } else {
            out.push(format!(
                " {border_color}│\x1b[0m  {:<key_col_w$} {val_color}{chunk}\x1b[0m\r",
                ""
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_section_box(
    section: Section,
    num: usize,
    title: &str,
    subtitle: &str,
    title_color: &str,
    open: bool,
    focused: bool,
    offset: usize,
    max_lines: usize,
    box_width: usize,
    body_lines: Vec<String>,
    max_body_row: u16,
    lines: &mut Vec<String>,
    click_targets: &mut Vec<ClickTargetRect>,
    click_map: &mut HashMap<u16, Section>,
    max_offsets: &mut [usize; 6],
    line_counter: &mut u16,
) {
    let border_color = if focused {
        "\x1b[38;2;229;192;123m"
    } else {
        "\x1b[38;2;97;175;239m"
    };
    let focus_mark = if focused { "▸ " } else { "" };
    let btn_plain = if open { "[ − ]" } else { "[ + ]" };
    let btn = if open {
        "\x1b[1;38;2;229;192;123m[ − ]\x1b[0m"
    } else {
        "\x1b[1;38;2;97;175;239m[ + ]\x1b[0m"
    };

    let total = body_lines.len();
    let max_off = if open && max_lines > 0 {
        total.saturating_sub(max_lines)
    } else {
        0
    };
    max_offsets[section.index()] = max_off;
    let clamped_offset = offset.min(max_off);
    let scroll_badge_plain = if open && total > max_lines && max_lines > 0 {
        let end = (clamped_offset + max_lines).min(total);
        let up = if clamped_offset > 0 { "↑ " } else { "" };
        let dn = if end < total { " ↓" } else { "" };
        format!(" [{up}{}-{end}/{total}{dn}]", clamped_offset + 1)
    } else {
        String::new()
    };

    let left_plain =
        format!("┌── {btn_plain} {focus_mark}{num}. {title}{subtitle}{scroll_badge_plain} ");
    let dash_fill = box_width
        .saturating_sub(1 + left_plain.chars().count() + 1)
        .max(1);
    let right_dashes = "─".repeat(dash_fill);

    let start_row = *line_counter;
    click_map.insert(*line_counter, section);
    if *line_counter < max_body_row {
        lines.push(format!(
            " {border_color}┌──\x1b[0m {btn} \x1b[1;38;2;229;192;123m{focus_mark}{num}.\x1b[0m \x1b[1;{title_color}{title}\x1b[0m\x1b[38;2;209;154;102m{subtitle}\x1b[0m\x1b[38;2;86;182;194m{scroll_badge_plain}\x1b[0m {border_color}{right_dashes}┐\x1b[0m\r"
        ));
        *line_counter += 1;
    }

    if open {
        let take_n = max_lines.min(total.saturating_sub(clamped_offset));
        for row_line in body_lines.into_iter().skip(clamped_offset).take(take_n) {
            if *line_counter < max_body_row {
                lines.push(row_line);
                *line_counter += 1;
            }
        }
    }

    let bottom_dashes = "─".repeat(box_width.saturating_sub(2));
    if *line_counter < max_body_row {
        lines.push(format!(" {border_color}└{bottom_dashes}┘\x1b[0m\r"));
        *line_counter += 1;
    }
    let end_row = line_counter.saturating_sub(1).max(start_row);
    click_targets.push(ClickTargetRect {
        section_index: section.index(),
        start_row,
        end_row,
    });
}

/// Pure rendering of a captured packet inspection scene.
pub fn render_packet_scene(
    rec: &CaptureRecord,
    state: &TuiState,
    osc8_link: &str,
    dims: ViewportDimensions,
) -> RenderScene {
    let label = if !rec.channel.is_empty() && rec.channel != "default" {
        rec.channel.clone()
    } else if !rec.request.harness.is_empty() && rec.request.harness != "unknown" {
        rec.request.harness.clone()
    } else if !rec.request.target_host.is_empty() {
        rec.request.target_host.clone()
    } else {
        "Capture".to_string()
    };
    render_packet_scene_with_meta(
        rec,
        state,
        osc8_link,
        dims,
        &HeaderMeta {
            label,
            log_pos: None,
            rec_pos: None,
            status: "status: listening".to_string(),
        },
    )
}

pub fn render_packet_scene_with_meta(
    rec: &CaptureRecord,
    state: &TuiState,
    osc8_link: &str,
    dims: ViewportDimensions,
    meta: &HeaderMeta,
) -> RenderScene {
    let mut lines = Vec::new();
    let mut click_targets = Vec::new();
    let mut click_map = HashMap::new();
    let mut max_offsets = [0usize; 6];

    let box_width = (dims.width as usize).saturating_sub(2).max(40);
    let box_dashes = "─".repeat(box_width.saturating_sub(2));
    let key_col_w = 28usize;
    // " │  " (4) + key_col_w + " " (1) + right margin (2)
    let val_max_w = box_width.saturating_sub(key_col_w + 7).max(16);
    let inner_line_w = box_width.saturating_sub(6).max(20);
    let max_body_row = dims.height.saturating_sub(3);

    // Bounded per-section heights so all expanded sections always fit comfortably.
    let sec_limit = ((dims.height as usize).saturating_sub(24) / 5).clamp(3, 8);
    let overview_limit = 6usize;

    let status_color = if rec.response.status >= 200 && rec.response.status < 300 {
        "\x1b[38;2;152;195;121m"
    } else if rec.response.status >= 400 {
        "\x1b[38;2;224;108;117m"
    } else {
        "\x1b[38;2;229;192;123m"
    };

    let mut line_counter: u16 = 0;

    // Header Banner
    for b in format_banner(meta, box_width) {
        if line_counter < max_body_row {
            lines.push(b);
            line_counter += 1;
        }
    }
    if line_counter < max_body_row {
        lines.push(format!(
            "  \x1b[38;2;229;192;123m○ Active JSON Log File:\x1b[0m \x1b[4;38;2;97;175;239m{}\x1b[0m\r",
            osc8_link
        ));
        line_counter += 1;
    }

    // --- 1. REQUEST OVERVIEW ---
    let ov_focused = state.focused == Section::Overview;
    let ov_border = if ov_focused {
        "\x1b[38;2;229;192;123m"
    } else {
        "\x1b[38;2;97;175;239m"
    };
    let mut ov_lines = Vec::new();
    if state.overview_open {
        ov_lines.push(format!(
            " {ov_border}│\x1b[0m  \x1b[38;2;229;192;123mTimestamp:\x1b[0m {:<28} | \x1b[38;2;229;192;123mDuration:\x1b[0m \x1b[38;2;209;154;102m{}ms\x1b[0m | \x1b[38;2;229;192;123mStatus:\x1b[0m {}HTTP {}\x1b[0m\r",
            rec.timestamp, rec.duration_ms, status_color, rec.response.status
        ));
        let endpoint_w = inner_line_w
            .saturating_sub(12 + rec.request.method.len())
            .max(16);
        for (i, chunk) in wrap_chars(&rec.request.target_url, endpoint_w)
            .into_iter()
            .enumerate()
        {
            if i == 0 {
                ov_lines.push(format!(
                    " {ov_border}│\x1b[0m  \x1b[38;2;229;192;123mEndpoint:\x1b[0m  \x1b[1;38;2;198;120;221m{}\x1b[0m \x1b[38;2;152;195;121m{}\x1b[0m\r",
                    rec.request.method, chunk
                ));
            } else {
                ov_lines.push(format!(
                    " {ov_border}│\x1b[0m             \x1b[38;2;152;195;121m{}\x1b[0m\r",
                    chunk
                ));
            }
        }
        let meta_line = format!(
            "Harness: {} | Model: {} | Target Host: {}",
            rec.request.harness, rec.request.model, rec.request.target_host
        );
        for chunk in wrap_chars(&meta_line, inner_line_w) {
            ov_lines.push(format!(
                " {ov_border}│\x1b[0m  \x1b[38;2;171;178;191m{}\x1b[0m\r",
                chunk
            ));
        }
    }
    render_section_box(
        Section::Overview,
        1,
        "REQUEST OVERVIEW",
        "",
        "38;2;97;175;239m",
        state.overview_open,
        ov_focused,
        state.scroll_offsets[Section::Overview.index()],
        overview_limit,
        box_width,
        ov_lines,
        max_body_row,
        &mut lines,
        &mut click_targets,
        &mut click_map,
        &mut max_offsets,
        &mut line_counter,
    );

    // --- 2. REQUEST HEADERS ---
    let req_focused = state.focused == Section::ReqHeaders;
    let req_border = if req_focused {
        "\x1b[38;2;229;192;123m"
    } else {
        "\x1b[38;2;97;175;239m"
    };
    let mut req_lines = Vec::new();
    if state.req_headers_open {
        for (k, v) in &rec.request.headers {
            push_wrapped_kv_lines(
                k,
                v,
                "\x1b[38;2;171;178;191m",
                "\x1b[38;2;152;195;121m",
                key_col_w,
                val_max_w,
                req_border,
                &mut req_lines,
            );
        }
        if req_lines.is_empty() {
            req_lines.push(format!(" {req_border}│\x1b[0m  \x1b[30m(none)\x1b[0m\r"));
        }
    }
    render_section_box(
        Section::ReqHeaders,
        2,
        "ALL REQUEST HEADERS",
        &format!(" ({} items)", rec.request.headers.len()),
        "38;2;97;175;239m",
        state.req_headers_open,
        req_focused,
        state.scroll_offsets[Section::ReqHeaders.index()],
        sec_limit,
        box_width,
        req_lines,
        max_body_row,
        &mut lines,
        &mut click_targets,
        &mut click_map,
        &mut max_offsets,
        &mut line_counter,
    );

    // --- 3. KNOWN PARAMETERS ---
    let kp = &rec.request.known_params;
    let kp_focused = state.focused == Section::KnownParams;
    let kp_border = if kp_focused {
        "\x1b[38;2;229;192;123m"
    } else {
        "\x1b[38;2;97;175;239m"
    };
    let mut kp_lines = Vec::new();
    if state.known_params_open {
        let summary = format!(
            "max_tokens: {:?} | temperature: {:?} | system: {} chars | messages: {} | tools: {}",
            kp.max_tokens.unwrap_or(0),
            kp.temperature.unwrap_or(1.0),
            kp.system_prompt_len,
            kp.messages_count,
            kp.tools_count
        );
        for chunk in wrap_chars(&summary, inner_line_w) {
            kp_lines.push(format!(
                " {kp_border}│\x1b[0m  \x1b[38;2;209;154;102m{chunk}\x1b[0m\r"
            ));
        }
        if let Some(th) = &kp.thinking {
            push_wrapped_kv_lines(
                "thinking / reasoning:",
                &th.to_string(),
                "\x1b[38;2;86;182;194m",
                "\x1b[38;2;198;120;221m",
                key_col_w,
                val_max_w,
                kp_border,
                &mut kp_lines,
            );
        }
        if state.tools_open && !kp.tools_list.is_empty() {
            let cols_per_row = (inner_line_w / 30).max(1);
            let mut row_buf = String::new();
            for (idx, tool) in kp.tools_list.iter().enumerate() {
                let clipped: String = if tool.chars().count() > 27 {
                    format!("{}...", tool.chars().take(24).collect::<String>())
                } else {
                    tool.clone()
                };
                row_buf.push_str(&format!("\x1b[38;2;152;195;121m{:<28}\x1b[0m ", clipped));
                if (idx + 1) % cols_per_row == 0 || idx + 1 == kp.tools_list.len() {
                    kp_lines.push(format!(" {kp_border}│\x1b[0m    {row_buf}\r"));
                    row_buf.clear();
                }
            }
        }
    }
    render_section_box(
        Section::KnownParams,
        3,
        "KNOWN PARAMETERS",
        "",
        "38;2;198;120;221m",
        state.known_params_open,
        kp_focused,
        state.scroll_offsets[Section::KnownParams.index()],
        sec_limit,
        box_width,
        kp_lines,
        max_body_row,
        &mut lines,
        &mut click_targets,
        &mut click_map,
        &mut max_offsets,
        &mut line_counter,
    );

    // --- 4. CUSTOM PARAMETERS ---
    let unk_focused = state.focused == Section::UnknownParams;
    let unk_border = if unk_focused {
        "\x1b[38;2;229;192;123m"
    } else {
        "\x1b[38;2;97;175;239m"
    };
    let mut unk_lines = Vec::new();
    if state.unknown_params_open {
        if !rec.request.unknown_params.is_empty() {
            for (k, v) in &rec.request.unknown_params {
                push_wrapped_kv_lines(
                    k,
                    &v.to_string(),
                    "\x1b[38;2;209;154;102m",
                    "\x1b[38;2;86;182;194m",
                    key_col_w,
                    val_max_w,
                    unk_border,
                    &mut unk_lines,
                );
            }
        } else {
            unk_lines.push(format!(
                " {unk_border}│\x1b[0m  \x1b[30mNone detected (all payload fields matched standard LLM API spec)\x1b[0m\r"
            ));
        }
    }
    render_section_box(
        Section::UnknownParams,
        4,
        "CUSTOM PARAMETERS",
        &format!(" ({} items)", rec.request.unknown_params.len()),
        "38;2;224;108;117m",
        state.unknown_params_open,
        unk_focused,
        state.scroll_offsets[Section::UnknownParams.index()],
        sec_limit,
        box_width,
        unk_lines,
        max_body_row,
        &mut lines,
        &mut click_targets,
        &mut click_map,
        &mut max_offsets,
        &mut line_counter,
    );

    // --- 5. RESPONSE HEADERS ---
    let rh_focused = state.focused == Section::RespHeaders;
    let rh_border = if rh_focused {
        "\x1b[38;2;229;192;123m"
    } else {
        "\x1b[38;2;97;175;239m"
    };
    let mut rh_lines = Vec::new();
    if state.resp_headers_open {
        for (k, v) in &rec.response.headers {
            push_wrapped_kv_lines(
                k,
                v,
                "\x1b[38;2;198;120;221m",
                "\x1b[38;2;97;175;239m",
                key_col_w,
                val_max_w,
                rh_border,
                &mut rh_lines,
            );
        }
        if rh_lines.is_empty() {
            rh_lines.push(format!(" {rh_border}│\x1b[0m  \x1b[30m(none)\x1b[0m\r"));
        }
    }
    render_section_box(
        Section::RespHeaders,
        5,
        "ALL RESPONSE HEADERS",
        &format!(" ({} items)", rec.response.headers.len()),
        "38;2;152;195;121m",
        state.resp_headers_open,
        rh_focused,
        state.scroll_offsets[Section::RespHeaders.index()],
        sec_limit,
        box_width,
        rh_lines,
        max_body_row,
        &mut lines,
        &mut click_targets,
        &mut click_map,
        &mut max_offsets,
        &mut line_counter,
    );

    // --- 6. RESPONSE PAYLOAD SUMMARY & LIVE SSE STREAM ---
    let rp_focused = state.focused == Section::ResponsePayload;
    let rp_border = if rp_focused {
        "\x1b[38;2;229;192;123m"
    } else {
        "\x1b[38;2;97;175;239m"
    };
    let mut rp_lines = Vec::new();
    if state.response_open {
        rp_lines.push(format!(
            " {rp_border}│\x1b[0m  \x1b[38;2;171;178;191mPayload Size:\x1b[0m \x1b[38;2;209;154;102m{} bytes\x1b[0m | \x1b[38;2;171;178;191mSSE Events:\x1b[0m \x1b[38;2;209;154;102m{}\x1b[0m\r",
            rec.response.bytes_len, rec.response.sse_events_count
        ));
        let preview_w = inner_line_w.saturating_sub(11).max(20);
        for (i, chunk) in wrap_chars(&rec.response.body_preview, preview_w)
            .into_iter()
            .enumerate()
        {
            if i == 0 {
                rp_lines.push(format!(
                    " {rp_border}│\x1b[0m  \x1b[38;2;171;178;191mPreview:\x1b[0m \x1b[38;2;152;195;121m{}\x1b[0m\r",
                    chunk
                ));
            } else {
                rp_lines.push(format!(
                    " {rp_border}│\x1b[0m           \x1b[38;2;152;195;121m{}\x1b[0m\r",
                    chunk
                ));
            }
        }
    }
    render_section_box(
        Section::ResponsePayload,
        6,
        "RESPONSE PAYLOAD SUMMARY & LIVE SSE STREAM",
        "",
        "38;2;97;175;239m",
        state.response_open,
        rp_focused,
        state.scroll_offsets[Section::ResponsePayload.index()],
        sec_limit,
        box_width,
        rp_lines,
        max_body_row,
        &mut lines,
        &mut click_targets,
        &mut click_map,
        &mut max_offsets,
        &mut line_counter,
    );

    // Remaining vertical space
    while line_counter < max_body_row {
        lines.push("\r".to_string());
        line_counter += 1;
    }

    // Help Bar
    let controls_plain = "Controls: [Tab] Logs | [←/→] Msg | [D] Focus Section | [↑/↓] Scroll | [1-6/T/A] Collapse | [Q] Quit";
    let pad_controls = " ".repeat(box_width.saturating_sub(controls_plain.chars().count() + 4));
    lines.push(format!("\x1b[38;2;97;175;239m┌{box_dashes}┐\x1b[0m\r"));
    lines.push(format!(
        "\x1b[38;2;97;175;239m│\x1b[0m \x1b[1;38;2;229;192;123mControls:\x1b[0m [\x1b[1mTab\x1b[0m] Logs | [\x1b[1m←/→\x1b[0m] Msg | [\x1b[1mD\x1b[0m] Focus Section | [\x1b[1m↑/↓\x1b[0m] Scroll | [\x1b[1m1-6/T/A\x1b[0m] Collapse | [\x1b[1mQ\x1b[0m] Quit{pad_controls}\x1b[38;2;97;175;239m│\x1b[0m\r"
    ));
    lines.push(format!("\x1b[38;2;97;175;239m└{box_dashes}┘\x1b[0m\r"));

    RenderScene {
        lines,
        click_targets,
        click_map,
        max_offsets,
    }
}

/// Backward compatibility adapter for ViewportLayoutEngine.
#[derive(Debug, Clone)]
pub struct ViewportLayoutEngine {
    pub open_sections: [bool; 6],
}

impl ViewportLayoutEngine {
    pub fn new() -> Self {
        Self {
            open_sections: [true, true, true, false, false, true],
        }
    }

    pub fn toggle_section(&mut self, section_idx: usize) {
        if section_idx < 6 {
            self.open_sections[section_idx] = !self.open_sections[section_idx];
        }
    }

    pub fn toggle_all(&mut self) {
        let any_closed = self.open_sections.iter().any(|&open| !open);
        self.open_sections.fill(any_closed);
    }

    pub fn compute_layout(&self, record: &CaptureRecord, dims: ViewportDimensions) -> RenderScene {
        let state = TuiState {
            overview_open: self.open_sections[0],
            req_headers_open: self.open_sections[1],
            known_params_open: self.open_sections[2],
            tools_open: true,
            unknown_params_open: self.open_sections[3],
            resp_headers_open: self.open_sections[4],
            response_open: self.open_sections[5],
            focused: Section::ReqHeaders,
            scroll_offsets: [0; 6],
        };
        render_packet_scene(record, &state, "file:///tmp/capture.json", dims)
    }

    pub fn handle_click(
        &mut self,
        click: MouseClick,
        targets: &[ClickTargetRect],
    ) -> Option<usize> {
        for target in targets {
            if click.row >= target.start_row && click.row <= target.end_row {
                self.toggle_section(target.section_index);
                return Some(target.section_index);
            }
        }
        None
    }
}

impl Default for ViewportLayoutEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{KnownParams, RequestLogRecord, ResponseLogRecord};
    use std::collections::BTreeMap;

    #[test]
    fn test_viewport_layout_engine_toggle_and_click() {
        let mut engine = ViewportLayoutEngine::new();
        assert!(engine.open_sections[0]);

        engine.toggle_section(0);
        assert!(!engine.open_sections[0]);

        let targets = vec![ClickTargetRect {
            section_index: 0,
            start_row: 1,
            end_row: 5,
        }];

        let toggled = engine.handle_click(MouseClick { column: 10, row: 3 }, &targets);
        assert_eq!(toggled, Some(0));
        assert!(engine.open_sections[0]);
    }

    #[test]
    fn test_render_packet_scene_pure_deterministic() {
        let req = RequestLogRecord {
            method: "POST".to_string(),
            target_url: "https://api.anthropic.com/v1/messages".to_string(),
            target_host: "api.anthropic.com".to_string(),
            path: "/v1/messages".to_string(),
            headers: BTreeMap::new(),
            harness: "pi".to_string(),
            model: "claude-3-5-sonnet-20241022".to_string(),
            known_params: KnownParams {
                thinking: Some(serde_json::json!("test thinking")),
                ..Default::default()
            },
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
            body_preview: "response preview".to_string(),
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
        let dims = ViewportDimensions {
            width: 100,
            height: 35,
        };

        let scene1 = render_packet_scene(&rec, &state, "file:///tmp/capture.json", dims);
        let scene2 = render_packet_scene(&rec, &state, "file:///tmp/capture.json", dims);

        assert_eq!(scene1.lines, scene2.lines);
        assert!(!scene1.lines.is_empty());
        assert!(scene1.lines.iter().any(|l| l.contains("REQUEST OVERVIEW")));
        assert!(
            scene1
                .lines
                .iter()
                .any(|l| l.contains("thinking / reasoning:"))
        );
    }

    #[test]
    fn wrap_chars_breaks_unbroken_tokens_and_wide_boxes_scale() {
        let long_unbroken = "a".repeat(95);
        let wrapped = wrap_chars(&long_unbroken, 40);
        assert_eq!(wrapped.len(), 3);
        assert!(wrapped.iter().all(|w| w.chars().count() <= 40));

        let mut headers = BTreeMap::new();
        for i in 0..10 {
            headers.insert(format!("x-h-{i}"), "z".repeat(120));
        }
        let rec = CaptureRecord {
            evidence: Default::default(),
            exchange_id: String::new(),
            timestamp: "2026-11-23T00:00:00Z".to_string(),
            duration_ms: 42,
            request: RequestLogRecord {
                method: "POST".into(),
                target_url: "https://daily-cloudcode-pa.googleapis.com/v1/projects/abc/locations/us-central1".into(),
                target_host: "daily-cloudcode-pa.googleapis.com".into(),
                path: "/v1".into(),
                headers: headers.clone(),
                harness: "antigravity".into(),
                model: "gemini".into(),
                ..Default::default()
            },
            response: ResponseLogRecord {
                status: 200,
                headers,
                body_preview: "x".repeat(400),
                bytes_len: 400,
                ..Default::default()
            },
            provenance: None,
            recorder: None,
            ws: None,
            stdio: None,
            channel: "antigravity".into(),
            probe_id: None,
            transport_flags: vec![],
        };
        let dims = ViewportDimensions {
            width: 180,
            height: 60,
        };
        let meta = HeaderMeta {
            label: "Antigravity".into(),
            log_pos: Some("1/3".into()),
            rec_pos: Some("2/5".into()),
            status: "status: listening".into(),
        };

        let mut state = TuiState::default();
        assert_eq!(state.focused, Section::ReqHeaders);
        let s1 = render_packet_scene_with_meta(&rec, &state, "file:///tmp/c.json", dims, &meta);
        let joined1 = s1.lines.join("\n");
        assert!(joined1.contains("▸ 2."));
        assert!(joined1.contains("[1-7/"));
        // Wide box uses terminal width (> 108 cols)
        assert!(s1.lines[0].contains(&"─".repeat(150)));

        // Scroll down inside ReqHeaders without changing box height
        let count_before = s1.lines.len();
        state.scroll_focused(3);
        let s2 = render_packet_scene_with_meta(&rec, &state, "file:///tmp/c.json", dims, &meta);
        assert_eq!(s2.lines.len(), count_before);
        assert!(s2.lines.join("\n").contains("[↑ 4-10/"));

        // Focus moves via next()
        state.focused = state.focused.next();
        assert_eq!(state.focused, Section::KnownParams);
    }
}
