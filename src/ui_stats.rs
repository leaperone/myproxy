//! Historical traffic statistics, timeline, ranking, and connection replay page (`Page::Stats`).

use std::cell::Cell;
use std::ops::Range;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::component::button::{Button, ButtonGroup, ButtonVariants as _};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{
    h_flex, v_flex, ActiveTheme, Disableable, Selectable, Sizable, StyledExt, Theme,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use myproxy::controller;
use myproxy::theme_ext;
use myproxy::traffic::model::{
    civil_from_unix, floor_div, now_unix_secs, AgentKind, ConnectionRecord, ConnectionSort,
    GroupBy, Inbound, SummaryRow, TimeRange, Timeline, TrafficFilter,
};
use myproxy::traffic::store::TrafficReader;

use super::{empty_hint, empty_hint_action, outline_pill, surface, AppView};

const AUTO_REFRESH_INTERVAL: Duration = Duration::from_secs(10);
const RANKING_LIMIT: usize = 50;
const REPLAY_CONNECTIONS_LIMIT: usize = 200;
const TIMELINE_TOP_N: usize = 5;
const NARROW_LAYOUT_BREAKPOINT: f32 = 780.0;
const MIN_FILL_VIEWPORT_HEIGHT: f32 = 580.0;
const CHART_HEIGHT_PX: f32 = 144.0;
const RANKING_ROW_HEIGHT_PX: f32 = 56.0;
const REPLAY_ROW_HEIGHT_PX: f32 = 54.0;

pub(super) const MISSING_DATA_COPY: &str =
    "还没有统计数据。代理连接后，myproxy 会在后台记录各应用的流量。";
pub(super) const ERROR_DATA_COPY: &str = "统计数据暂时无法读取，稍后会自动重试。";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum StatsRange {
    Hour,
    #[default]
    Day,
    Week,
    Month,
}

impl StatsRange {
    pub(super) const ALL: [Self; 4] = [Self::Hour, Self::Day, Self::Week, Self::Month];

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Hour => "1 小时",
            Self::Day => "24 小时",
            Self::Week => "7 天",
            Self::Month => "30 天",
        }
    }

    pub(super) const fn span_secs(self) -> i64 {
        match self {
            Self::Hour => 3_600,
            Self::Day => 86_400,
            Self::Week => 7 * 86_400,
            Self::Month => 30 * 86_400,
        }
    }

    pub(super) const fn bucket_secs(self) -> i64 {
        match self {
            Self::Hour => 60,
            Self::Day => 300,
            Self::Week => 3_600,
            Self::Month => 21_600,
        }
    }

    pub(super) const fn bucket_label(self) -> &'static str {
        match self {
            Self::Hour => "每 1 分钟",
            Self::Day => "每 5 分钟",
            Self::Week => "每 1 小时",
            Self::Month => "每 6 小时",
        }
    }

    pub(super) const fn includes_date(self) -> bool {
        matches!(self, Self::Week | Self::Month)
    }

    pub(super) fn from_index(idx: usize) -> Option<Self> {
        Self::ALL.get(idx).copied()
    }
}

const STATS_GROUPS: [GroupBy; 4] = [GroupBy::App, GroupBy::Agent, GroupBy::Host, GroupBy::Chain];

fn group_label(group: GroupBy) -> &'static str {
    match group {
        GroupBy::App => "应用",
        GroupBy::Agent => "Agent",
        GroupBy::Host => "主机",
        GroupBy::Chain => "出站",
        GroupBy::Inbound => "入口",
    }
}

fn display_item_label(group: GroupBy, key: &str, raw_label: &str) -> String {
    if key == "other" && raw_label.eq_ignore_ascii_case("other") {
        return "其他".to_string();
    }
    if group == GroupBy::Agent && key == "none" {
        return "非 Agent".to_string();
    }
    if key == "unknown" && raw_label.eq_ignore_ascii_case("unknown") {
        return "未知应用".to_string();
    }
    if raw_label.trim().is_empty() {
        key.to_string()
    } else {
        raw_label.to_string()
    }
}

pub(super) fn should_show_agent_tag(label: &str, agent: Option<AgentKind>) -> Option<AgentKind> {
    let agent = agent?;
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case(agent.as_str())
        || trimmed.eq_ignore_ascii_case(agent.label())
    {
        None
    } else {
        Some(agent)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RefreshKind {
    Auto,
    Interactive,
    Manual,
}

#[derive(Clone, Debug)]
pub(super) struct PreparedTimeline {
    pub bucket_secs: i64,
    pub offset_secs: i64,
    pub include_date: bool,
    pub max_bytes: u64,
    pub buckets: Arc<Vec<i64>>,
    /// Per-bucket stacked bar segments: `(bytes, palette_slot)` with `palette_slot` in `0..=5`.
    pub segments: Arc<Vec<Vec<(u64, u8)>>>,
    /// Precomputed single-line readout per bucket so hover does zero formatting or sorting.
    pub bucket_readouts: Arc<Vec<SharedString>>,
    /// Precomputed X-axis tick labels (right end is "现在").
    pub tick_labels: Vec<SharedString>,
    /// Precomputed legend entries: `(label, formatted_bytes, palette_slot)`.
    pub legend_items: Vec<(SharedString, SharedString, u8)>,
}

impl PreparedTimeline {
    pub(super) fn build(
        timeline: &Timeline,
        ranking: &[SummaryRow],
        range: StatsRange,
        group: GroupBy,
        offset_secs: i64,
    ) -> Self {
        let bucket_count = timeline.buckets.len();
        let include_date = range_needs_date(&timeline.buckets, offset_secs, range);
        let max_bytes = bucket_max_bytes(timeline);

        let series_slots: Vec<u8> = timeline
            .series
            .iter()
            .map(|s| color_slot_for_key(ranking, &s.key))
            .collect();
        let series_labels: Vec<String> = timeline
            .series
            .iter()
            .map(|s| display_item_label(group, &s.key, &s.label))
            .collect();

        let mut segments = Vec::with_capacity(bucket_count);
        let mut bucket_readouts = Vec::with_capacity(bucket_count);
        for (i, &bucket_ts) in timeline.buckets.iter().enumerate() {
            let mut segs = Vec::new();
            let mut parts: Vec<(&str, u64)> = Vec::new();
            let mut total = 0u64;
            for (s_idx, s) in timeline.series.iter().enumerate() {
                if let Some(pt) = s.points.get(i) {
                    let bytes = pt.up.saturating_add(pt.down);
                    if bytes > 0 {
                        segs.push((bytes, series_slots[s_idx]));
                        parts.push((series_labels[s_idx].as_str(), bytes));
                        total = total.saturating_add(bytes);
                    }
                }
            }
            segments.push(segs);
            bucket_readouts.push(SharedString::from(format_bucket_readout(
                bucket_ts,
                timeline.bucket_secs,
                offset_secs,
                include_date,
                total,
                &mut parts,
            )));
        }

        let tick_labels = build_axis_labels(&timeline.buckets, offset_secs, range)
            .into_iter()
            .map(SharedString::from)
            .collect();
        let legend_items = timeline
            .series
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let bytes = controller::format_bytes(s.total_up.saturating_add(s.total_down));
                (
                    SharedString::from(series_labels[i].clone()),
                    SharedString::from(bytes),
                    series_slots[i],
                )
            })
            .collect();

        Self {
            bucket_secs: timeline.bucket_secs,
            offset_secs,
            include_date,
            max_bytes,
            buckets: Arc::new(timeline.buckets.clone()),
            segments: Arc::new(segments),
            bucket_readouts: Arc::new(bucket_readouts),
            tick_labels,
            legend_items,
        }
    }

    pub(super) fn bucket_index(&self, ts: i64) -> Option<usize> {
        self.buckets.binary_search(&ts).ok()
    }
}

#[derive(Clone, Debug)]
pub(super) struct StatsData {
    pub query_range: TimeRange,
    pub ranking: Vec<SummaryRow>,
    pub ranking_truncated: bool,
    pub prepared: Arc<PreparedTimeline>,
    pub connections: Vec<ConnectionRecord>,
    pub total_up: u64,
    pub total_down: u64,
    pub unattributed_up: u64,
    pub unattributed_down: u64,
    pub filtered: bool,
}

impl StatsData {
    pub(super) fn total_bytes(&self) -> u64 {
        self.total_up.saturating_add(self.total_down)
    }

    pub(super) fn unattributed_bytes(&self) -> u64 {
        self.unattributed_up.saturating_add(self.unattributed_down)
    }
}

#[derive(Clone, Debug, Default)]
pub(super) enum StatsLoad {
    #[default]
    Idle,
    Loading(Option<StatsData>),
    Ready(StatsData),
    Missing,
    Error,
}

impl StatsLoad {
    pub(super) fn data(&self) -> Option<&StatsData> {
        match self {
            Self::Ready(data) => Some(data),
            Self::Loading(Some(data)) => Some(data),
            Self::Idle | Self::Loading(None) | Self::Missing | Self::Error => None,
        }
    }

    pub(super) fn is_loading(&self) -> bool {
        matches!(self, Self::Loading(_))
    }

    pub(super) fn begin_loading(&mut self) {
        let prev = match std::mem::replace(self, Self::Idle) {
            Self::Ready(data) | Self::Loading(Some(data)) => Some(data),
            Self::Idle | Self::Loading(None) | Self::Missing | Self::Error => None,
        };
        *self = Self::Loading(prev);
    }
}

pub(super) struct StatsState {
    pub range: StatsRange,
    pub group: GroupBy,
    pub selected_key: Option<String>,
    pub replay_window: Option<(i64, i64)>,
    pub load: StatsLoad,
    pub generation: u64,
    pub manual_busy: bool,
    /// Shared with `StatsTimelineView` so hover/drag updates repaint only the chart
    /// while `should_auto_refresh` still observes active drags synchronously.
    pub hovered_bucket_ts: Rc<Cell<Option<i64>>>,
    pub drag_anchor_ts: Rc<Cell<Option<i64>>>,
    pub last_loaded_at: Option<Instant>,
}

impl Default for StatsState {
    fn default() -> Self {
        Self {
            range: StatsRange::Day,
            group: GroupBy::App,
            selected_key: None,
            replay_window: None,
            load: StatsLoad::Idle,
            generation: 0,
            manual_busy: false,
            hovered_bucket_ts: Rc::new(Cell::new(None)),
            drag_anchor_ts: Rc::new(Cell::new(None)),
            last_loaded_at: None,
        }
    }
}

impl StatsState {
    pub(super) fn range_ends_at_now(&self) -> bool {
        // Preset ranges always end at "now"; replay_window is an overlaid slice
        // inspected without shifting the user's selected timestamp bounds.
        true
    }

    pub(super) fn is_dragging(&self) -> bool {
        self.drag_anchor_ts.get().is_some()
    }

    pub(super) fn is_manual_loading(&self) -> bool {
        self.manual_busy && self.load.is_loading()
    }

    pub(super) fn should_auto_refresh(&self, now: Instant) -> bool {
        if !self.range_ends_at_now() || self.load.is_loading() || self.is_dragging() {
            return false;
        }
        match self.last_loaded_at {
            None => true,
            Some(prev) => now.saturating_duration_since(prev) >= AUTO_REFRESH_INTERVAL,
        }
    }

    pub(super) fn set_range(&mut self, range: StatsRange) -> bool {
        if self.range == range {
            return false;
        }
        self.range = range;
        self.replay_window = None;
        self.hovered_bucket_ts.set(None);
        self.drag_anchor_ts.set(None);
        true
    }

    pub(super) fn set_group(&mut self, group: GroupBy) -> bool {
        if self.group == group {
            return false;
        }
        self.group = group;
        self.selected_key = None;
        true
    }

    pub(super) fn toggle_selected_key(&mut self, key: String) {
        if self.selected_key.as_deref() == Some(key.as_str()) {
            self.selected_key = None;
        } else {
            self.selected_key = Some(key);
        }
    }

    pub(super) fn toggle_bucket_replay(&mut self, bucket_ts: i64, bucket_secs: i64) {
        let bucket_end = bucket_ts.saturating_add(bucket_secs - 1);
        let inside_existing = self
            .replay_window
            .is_some_and(|(start, end)| bucket_ts <= end && bucket_end >= start);
        if inside_existing {
            self.replay_window = None;
        } else {
            self.replay_window = Some((bucket_ts, bucket_end));
        }
    }

    pub(super) fn set_bucket_span_replay(
        &mut self,
        start_bucket_ts: i64,
        end_bucket_ts: i64,
        bucket_secs: i64,
    ) {
        let lo = start_bucket_ts.min(end_bucket_ts);
        let hi = start_bucket_ts.max(end_bucket_ts);
        if lo == hi {
            self.toggle_bucket_replay(lo, bucket_secs);
        } else {
            self.replay_window = Some((lo, hi.saturating_add(bucket_secs - 1)));
        }
    }

    pub(super) fn clear_filters(&mut self) -> bool {
        let changed = self.selected_key.is_some() || self.replay_window.is_some();
        self.selected_key = None;
        self.replay_window = None;
        changed
    }

    pub(super) fn next_generation(&mut self, kind: RefreshKind) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.manual_busy = kind == RefreshKind::Manual;
        self.load.begin_loading();
        self.generation
    }

    pub(super) fn apply_load(&mut self, generation: u64, result: StatsLoad, now: Instant) -> bool {
        if self.generation != generation {
            return false;
        }
        self.load = result;
        self.manual_busy = false;
        self.last_loaded_at = Some(now);
        true
    }

    fn selected_label(&self, data: &StatsData) -> Option<String> {
        let key = self.selected_key.as_deref()?;
        if let Some(row) = data.ranking.iter().find(|row| row.key == key) {
            return Some(display_item_label(self.group, &row.key, &row.label));
        }
        Some(display_item_label(self.group, key, key))
    }
}

/// Child view isolating hover/drag repaints to the timeline panel so mouse movement
/// over bars never rebuilds `AppView`, summary cards, ranking rows, or connections.
pub(super) struct StatsTimelineView {
    parent: WeakEntity<AppView>,
    range: StatsRange,
    replay_window: Option<(i64, i64)>,
    prepared: Option<Arc<PreparedTimeline>>,
    hovered_bucket_ts: Rc<Cell<Option<i64>>>,
    drag_anchor_ts: Rc<Cell<Option<i64>>>,
    chart_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
}

impl StatsTimelineView {
    pub(super) fn new(parent: WeakEntity<AppView>, state: &StatsState) -> Self {
        Self {
            parent,
            range: state.range,
            replay_window: state.replay_window,
            prepared: state.load.data().map(|d| Arc::clone(&d.prepared)),
            hovered_bucket_ts: Rc::clone(&state.hovered_bucket_ts),
            drag_anchor_ts: Rc::clone(&state.drag_anchor_ts),
            chart_bounds: Rc::new(Cell::new(None)),
        }
    }

    pub(super) fn sync(&mut self, state: &StatsState) {
        self.range = state.range;
        self.replay_window = state.replay_window;
        self.prepared = state.load.data().map(|d| Arc::clone(&d.prepared));
    }
}

impl Render for StatsTimelineView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let Some(prepared) = self.prepared.as_ref() else {
            return div().into_any_element();
        };
        let is_dark = theme.is_dark();
        let palette = series_palette(is_dark);
        let muted_fg = theme.muted_foreground;
        let mono = theme.mono_font_family.clone();

        let hovered_ts = self.hovered_bucket_ts.get();
        let drag_anchor_ts = self.drag_anchor_ts.get();
        let hovered_idx = hovered_ts.and_then(|ts| prepared.bucket_index(ts));
        let drag_ts_range = match (drag_anchor_ts, hovered_ts) {
            (Some(a), Some(b)) => Some((a.min(b), a.max(b))),
            (Some(a), None) => Some((a, a)),
            _ => None,
        };

        let readout: SharedString = if let Some(idx) = hovered_idx {
            prepared
                .bucket_readouts
                .get(idx)
                .cloned()
                .unwrap_or_default()
        } else if self.replay_window.is_some() {
            SharedString::from("悬停柱子查看分桶明细，再次点击回放区或 × 取消")
        } else {
            SharedString::from("点击或拖动柱子选择回放时段，悬停查看分桶明细")
        };

        let replay_badge = self.replay_window.map(|(start, end)| {
            format!(
                "回放 {}",
                format_window_with_offset(start, end, prepared.offset_secs, prepared.include_date)
            )
        });

        let bucket_secs = prepared.bucket_secs;
        let max_bytes = prepared.max_bytes;
        let replay_window = self.replay_window;
        let chart_bounds_cell = Rc::clone(&self.chart_bounds);
        let grid_color = theme.border.opacity(0.45);
        let hover_band = theme_ext::row_hover(&theme).opacity(0.75);
        let replay_band = theme.primary.opacity(0.14);
        let replay_hover_band = theme.primary.opacity(0.18);
        let replay_tick = theme.primary;

        let chart_canvas = canvas(
            {
                let bounds_cell = Rc::clone(&chart_bounds_cell);
                move |bounds, _window, _cx| {
                    bounds_cell.set(Some(bounds));
                }
            },
            {
                let segments = Arc::clone(&prepared.segments);
                let buckets = Arc::clone(&prepared.buckets);
                move |bounds, _, window, _cx| {
                    let width = f32::from(bounds.size.width);
                    let height = f32::from(bounds.size.height);
                    if width <= 0.0 || height <= 0.0 {
                        return;
                    }
                    let top_pad = 8.0_f32;
                    let bottom_pad = 4.0_f32;
                    let plot_h = (height - top_pad - bottom_pad).max(1.0);
                    let base_y = f32::from(bounds.origin.y) + top_pad + plot_h;

                    // Horizontal hairline gridlines at 0%, 50%, 100%.
                    for frac in [0.0_f32, 0.5, 1.0] {
                        let y = base_y - plot_h * frac;
                        window.paint_quad(fill(
                            Bounds {
                                origin: point(bounds.origin.x, px(y)),
                                size: size(bounds.size.width, px(1.0)),
                            },
                            grid_color,
                        ));
                    }

                    let count = segments.len();
                    if count == 0 {
                        return;
                    }
                    let slot_w = width / count as f32;
                    let gap = if slot_w >= 6.0 {
                        1.5
                    } else if slot_w >= 3.0 {
                        1.0
                    } else {
                        0.0
                    };
                    let bar_w = (slot_w - gap).max(1.0);
                    let denom = max_bytes.max(1) as f64;

                    for (i, segs) in segments.iter().enumerate() {
                        let slot_x = f32::from(bounds.origin.x) + i as f32 * slot_w;
                        let bar_x = slot_x + (slot_w - bar_w) * 0.5;
                        let ts = buckets[i];
                        let b_end = ts.saturating_add(bucket_secs - 1);

                        let in_drag = drag_ts_range.is_some_and(|(lo, hi)| ts >= lo && ts <= hi);
                        let in_replay =
                            replay_window.is_some_and(|(start, end)| ts <= end && b_end >= start);

                        if in_drag || in_replay {
                            window.paint_quad(fill(
                                Bounds {
                                    origin: point(px(slot_x), bounds.origin.y),
                                    size: size(px(slot_w.max(1.0)), bounds.size.height),
                                },
                                replay_band,
                            ));
                            window.paint_quad(fill(
                                Bounds {
                                    origin: point(px(slot_x), bounds.origin.y),
                                    size: size(px(slot_w.max(1.0)), px(2.0)),
                                },
                                replay_tick,
                            ));
                        }
                        if hovered_idx == Some(i) {
                            window.paint_quad(fill(
                                Bounds {
                                    origin: point(px(slot_x), bounds.origin.y),
                                    size: size(px(slot_w.max(1.0)), bounds.size.height),
                                },
                                if in_drag || in_replay {
                                    replay_hover_band
                                } else {
                                    hover_band
                                },
                            ));
                        }

                        if segs.is_empty() || max_bytes == 0 {
                            continue;
                        }
                        let total_bytes: u64 =
                            segs.iter().fold(0u64, |acc, (b, _)| acc.saturating_add(*b));
                        let total_h = ((total_bytes as f64 / denom) as f32 * plot_h)
                            .max(2.0)
                            .min(plot_h);
                        let mut cur_y = base_y;
                        let seg_len = segs.len();
                        for (s_pos, &(bytes, slot)) in segs.iter().enumerate() {
                            let color = palette[usize::from(slot).min(palette.len() - 1)];
                            let is_top = s_pos + 1 == seg_len;
                            let seg_h = if is_top {
                                (cur_y - (base_y - total_h)).max(1.0)
                            } else {
                                ((bytes as f64 / total_bytes.max(1) as f64) as f32 * total_h)
                                    .max(1.0)
                            };
                            let seg_y = (cur_y - seg_h).max(base_y - plot_h);
                            let actual_h = (cur_y - seg_y).max(1.0);
                            let mut q = fill(
                                Bounds {
                                    origin: point(px(bar_x), px(seg_y)),
                                    size: size(px(bar_w), px(actual_h)),
                                },
                                color,
                            );
                            if is_top && bar_w >= 3.0 {
                                q.corner_radii = Corners {
                                    top_left: px(2.0),
                                    top_right: px(2.0),
                                    bottom_left: px(0.0),
                                    bottom_right: px(0.0),
                                };
                            }
                            window.paint_quad(q);
                            cur_y = seg_y;
                        }
                    }
                }
            },
        )
        .size_full();

        let buckets_for_move = Arc::clone(&prepared.buckets);
        let buckets_for_down = Arc::clone(&prepared.buckets);
        let buckets_for_up = Arc::clone(&prepared.buckets);
        let interactive_chart = div()
            .id("stats-timeline-chart")
            .relative()
            .w_full()
            .h(px(CHART_HEIGHT_PX))
            .cursor_pointer()
            .on_hover(cx.listener(|this, hovered: &bool, _window, cx| {
                if !*hovered
                    && this.drag_anchor_ts.get().is_none()
                    && this.hovered_bucket_ts.get().is_some()
                {
                    this.hovered_bucket_ts.set(None);
                    cx.notify();
                }
            }))
            .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _window, cx| {
                let ts = hit_test_bucket(
                    event.position.x,
                    this.chart_bounds.get(),
                    buckets_for_move.len(),
                )
                .and_then(|idx| buckets_for_move.get(idx).copied());
                if this.hovered_bucket_ts.get() != ts {
                    this.hovered_bucket_ts.set(ts);
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, _window, cx| {
                    if let Some(ts) = hit_test_bucket(
                        event.position.x,
                        this.chart_bounds.get(),
                        buckets_for_down.len(),
                    )
                    .and_then(|idx| buckets_for_down.get(idx).copied())
                    {
                        this.drag_anchor_ts.set(Some(ts));
                        this.hovered_bucket_ts.set(Some(ts));
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseUpEvent, _window, cx| {
                    let Some(anchor_ts) = this.drag_anchor_ts.take() else {
                        return;
                    };
                    let end_ts = hit_test_bucket(
                        event.position.x,
                        this.chart_bounds.get(),
                        buckets_for_up.len(),
                    )
                    .and_then(|idx| buckets_for_up.get(idx).copied())
                    .or_else(|| this.hovered_bucket_ts.get())
                    .unwrap_or(anchor_ts);
                    if let Some(parent) = this.parent.upgrade() {
                        parent.update(cx, |app_view, cx| {
                            app_view
                                .stats
                                .set_bucket_span_replay(anchor_ts, end_ts, bucket_secs);
                            app_view.refresh_stats_interactive(cx);
                        });
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(move |this, _event: &MouseUpEvent, _window, cx| {
                    let Some(anchor_ts) = this.drag_anchor_ts.take() else {
                        return;
                    };
                    let end_ts = this.hovered_bucket_ts.get().unwrap_or(anchor_ts);
                    if let Some(parent) = this.parent.upgrade() {
                        parent.update(cx, |app_view, cx| {
                            app_view
                                .stats
                                .set_bucket_span_replay(anchor_ts, end_ts, bucket_secs);
                            app_view.refresh_stats_interactive(cx);
                        });
                    }
                }),
            )
            .child(chart_canvas);

        let parent_for_pill = self.parent.clone();

        surface(&theme)
            .id("stats-timeline-panel")
            .w_full()
            .flex_shrink_0()
            .p_3()
            .gap(px(6.))
            .child(
                h_flex()
                    .w_full()
                    .h(px(22.))
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .min_w_0()
                            .items_center()
                            .gap_2()
                            .child(div().flex_shrink_0().text_sm().font_semibold().child("流量时间线"))
                            .child(outline_pill(&theme, self.range.bucket_label()))
                            .when_some(replay_badge, |this, badge| {
                                let parent = parent_for_pill.clone();
                                this.child(
                                    h_flex()
                                        .id("stats-replay-pill")
                                        .flex_shrink_0()
                                        .items_center()
                                        .gap_1()
                                        .px_2()
                                        .py(px(2.))
                                        .rounded(px(999.))
                                        .bg(theme_ext::chip_bg(&theme))
                                        .border_1()
                                        .border_color(theme.primary.opacity(0.32))
                                        .text_color(theme_ext::chip_fg(&theme))
                                        .text_xs()
                                        .font_medium()
                                        .cursor_pointer()
                                        .hover(|s| s.opacity(0.8))
                                        .tooltip(|window, cx| {
                                            Tooltip::new("清除回放时段").build(window, cx)
                                        })
                                        .on_click(move |_, _, app| {
                                            if let Some(parent) = parent.upgrade() {
                                                parent.update(app, |app_view, cx| {
                                                    app_view.stats.replay_window = None;
                                                    app_view.refresh_stats_interactive(cx);
                                                });
                                            }
                                        })
                                        .child(badge)
                                        .child(div().text_color(muted_fg).child("×")),
                                )
                            }),
                    )
                    .when(max_bytes > 0, |this| {
                        this.child(
                            div()
                                .flex_shrink_0()
                                .text_xs()
                                .font_family(mono.clone())
                                .text_color(muted_fg)
                                .child(format!("峰值 {}", controller::format_bytes(max_bytes))),
                        )
                    }),
            )
            .child(
                div()
                    .w_full()
                    .h(px(18.))
                    .min_w_0()
                    .overflow_hidden()
                    .whitespace_nowrap()
                    .text_ellipsis()
                    .text_xs()
                    .font_family(mono.clone())
                    .text_color(if hovered_idx.is_some() {
                        theme.foreground
                    } else {
                        muted_fg
                    })
                    .child(readout),
            )
            .child(interactive_chart)
            .when(!prepared.tick_labels.is_empty(), |this| {
                this.child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .children(prepared.tick_labels.iter().map(|label| {
                            div()
                                .text_xs()
                                .font_family(mono.clone())
                                .text_color(muted_fg)
                                .child(label.clone())
                        })),
                )
            })
            .when(!prepared.legend_items.is_empty(), |this| {
                this.child(
                    h_flex()
                        .w_full()
                        .gap_3()
                        .flex_wrap()
                        .children(prepared.legend_items.iter().map(|(label, bytes, slot)| {
                            let color = palette[usize::from(*slot).min(palette.len() - 1)];
                            h_flex()
                                .items_center()
                                .gap_1()
                                .child(div().size_2().rounded_full().bg(color))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.foreground)
                                        .child(label.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family(mono.clone())
                                        .text_color(muted_fg)
                                        .child(bytes.clone()),
                                )
                        })),
                )
            })
            .into_any_element()
    }
}

pub(super) fn build_filter(group: GroupBy, selected_key: Option<&str>) -> TrafficFilter {
    let Some(key) = selected_key.map(str::trim).filter(|s| !s.is_empty()) else {
        return TrafficFilter::default();
    };
    match group {
        GroupBy::App => TrafficFilter {
            app: Some(key.to_string()),
            ..TrafficFilter::default()
        },
        GroupBy::Agent => {
            if key == "none" {
                TrafficFilter {
                    non_agent: true,
                    ..TrafficFilter::default()
                }
            } else if let Some(kind) = AgentKind::from_str_loose(key) {
                TrafficFilter {
                    agent: Some(kind),
                    ..TrafficFilter::default()
                }
            } else {
                TrafficFilter::default()
            }
        }
        GroupBy::Host => TrafficFilter {
            host: Some(key.to_string()),
            ..TrafficFilter::default()
        },
        GroupBy::Chain => TrafficFilter {
            chain: Some(key.to_string()),
            ..TrafficFilter::default()
        },
        GroupBy::Inbound => TrafficFilter {
            inbound: Inbound::from_str_loose(key),
            ..TrafficFilter::default()
        },
    }
}

pub(super) fn load_stats_snapshot(
    db_path: Option<&Path>,
    range: StatsRange,
    group: GroupBy,
    selected_key: Option<&str>,
    replay_window: Option<(i64, i64)>,
    now_unix: i64,
) -> StatsLoad {
    let reader = match db_path {
        Some(path) => TrafficReader::open(path),
        None => TrafficReader::open_default(),
    };
    let reader = match reader {
        Ok(Some(reader)) => reader,
        Ok(None) => return StatsLoad::Missing,
        Err(err) => {
            myproxy::log::warn("stats", format!("open traffic db failed: {err:#}"));
            return StatsLoad::Error;
        }
    };

    match load_with_reader(&reader, range, group, selected_key, replay_window, now_unix) {
        Ok(load) => load,
        Err(err) => {
            myproxy::log::warn("stats", format!("load traffic stats failed: {err:#}"));
            StatsLoad::Error
        }
    }
}

fn load_with_reader(
    reader: &TrafficReader,
    range: StatsRange,
    group: GroupBy,
    selected_key: Option<&str>,
    replay_window: Option<(i64, i64)>,
    now_unix: i64,
) -> anyhow::Result<StatsLoad> {
    if !reader.has_any_data()? {
        return Ok(StatsLoad::Missing);
    }

    let bucket_secs = range.bucket_secs();
    let from = floor_div(now_unix.saturating_sub(range.span_secs()), bucket_secs);
    let query_range = TimeRange::new(from, now_unix.max(from))?;

    let mut ranking = reader.summary(
        query_range,
        group,
        &TrafficFilter::default(),
        Some(RANKING_LIMIT + 1),
    )?;
    let ranking_truncated = ranking.len() > RANKING_LIMIT;
    ranking.truncate(RANKING_LIMIT);

    let filter = build_filter(group, selected_key);
    let filtered = !filter.is_empty();

    let timeline = reader.timeline(query_range, bucket_secs, group, TIMELINE_TOP_N, &filter)?;
    let conn_range = replay_window
        .and_then(|(start, end)| TimeRange::new(start, end).ok())
        .unwrap_or(query_range);
    let connections = reader.connections(
        conn_range,
        &filter,
        ConnectionSort::BytesDesc,
        Some(REPLAY_CONNECTIONS_LIMIT),
    )?;

    let (total_up, total_down, unattributed_up, unattributed_down) =
        compute_scoped_totals(&timeline, replay_window, filtered);

    let offset_secs = local_utc_offset_secs(query_range.to);
    let prepared = Arc::new(PreparedTimeline::build(
        &timeline,
        &ranking,
        range,
        group,
        offset_secs,
    ));

    Ok(StatsLoad::Ready(StatsData {
        query_range,
        ranking,
        ranking_truncated,
        prepared,
        connections,
        total_up,
        total_down,
        unattributed_up,
        unattributed_down,
        filtered,
    }))
}

fn compute_scoped_totals(
    timeline: &Timeline,
    replay_window: Option<(i64, i64)>,
    filtered: bool,
) -> (u64, u64, u64, u64) {
    let mut attr_up = 0u64;
    let mut attr_down = 0u64;
    let mut unattr_up = 0u64;
    let mut unattr_down = 0u64;

    match replay_window {
        None => {
            for s in &timeline.series {
                attr_up = attr_up.saturating_add(s.total_up);
                attr_down = attr_down.saturating_add(s.total_down);
            }
            if !filtered {
                for pt in &timeline.unattributed {
                    unattr_up = unattr_up.saturating_add(pt.up);
                    unattr_down = unattr_down.saturating_add(pt.down);
                }
            }
        }
        Some((start, end)) => {
            for (idx, &ts) in timeline.buckets.iter().enumerate() {
                let b_end = ts.saturating_add(timeline.bucket_secs - 1);
                if ts <= end && b_end >= start {
                    for s in &timeline.series {
                        if let Some(pt) = s.points.get(idx) {
                            attr_up = attr_up.saturating_add(pt.up);
                            attr_down = attr_down.saturating_add(pt.down);
                        }
                    }
                    if !filtered {
                        if let Some(pt) = timeline.unattributed.get(idx) {
                            unattr_up = unattr_up.saturating_add(pt.up);
                            unattr_down = unattr_down.saturating_add(pt.down);
                        }
                    }
                }
            }
        }
    }

    (
        attr_up.saturating_add(unattr_up),
        attr_down.saturating_add(unattr_down),
        unattr_up,
        unattr_down,
    )
}

/// 5 clearly separated hues around the wheel (blue, emerald, amber, rose, fuchsia)
/// plus 1 neutral slate for "其他". Every entry exceeds WCAG 3:1 non-text contrast
/// against both Default Light (`#f5f5f5`) and Default Dark (`#0a0a0a`) card surfaces.
pub(super) fn series_palette(is_dark: bool) -> [Hsla; 6] {
    if is_dark {
        [
            rgb(0x60a5fa).into(), // blue-400 (~213°)
            rgb(0x34d399).into(), // emerald-400 (~158°)
            rgb(0xfbbf24).into(), // amber-400 (~43°)
            rgb(0xfb7185).into(), // rose-400 (~351°)
            rgb(0xe879f9).into(), // fuchsia-400 (~292°)
            rgb(0x94a3b8).into(), // slate-400 ("其他")
        ]
    } else {
        [
            rgb(0x2563eb).into(), // blue-600 (~221°)
            rgb(0x059669).into(), // emerald-600 (~161°)
            rgb(0x9a7400).into(), // warm gold / ochre (~45°)
            rgb(0xe11d48).into(), // rose-600 (~347°)
            rgb(0xa21caf).into(), // fuchsia-700 (~292°)
            rgb(0x64748b).into(), // slate-500 ("其他")
        ]
    }
}

fn color_slot_for_key(ranking: &[SummaryRow], key: &str) -> u8 {
    if key == "other" {
        return 5;
    }
    match ranking.iter().position(|row| row.key == key) {
        Some(rank) if rank < TIMELINE_TOP_N => rank as u8,
        _ => 5,
    }
}

fn hit_test_bucket(x: Pixels, bounds: Option<Bounds<Pixels>>, count: usize) -> Option<usize> {
    let bounds = bounds?;
    if count == 0 {
        return None;
    }
    let width = f32::from(bounds.size.width);
    if width <= 0.0 {
        return None;
    }
    let rel = f32::from(x - bounds.origin.x);
    if rel < 0.0 || rel > width {
        return None;
    }
    let idx = ((rel / width) * count as f32).floor() as usize;
    Some(idx.min(count - 1))
}

#[cfg(unix)]
fn local_utc_offset_secs(ts: i64) -> i64 {
    unsafe {
        let t = ts as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            0
        } else {
            tm.tm_gmtoff as i64
        }
    }
}

#[cfg(not(unix))]
fn local_utc_offset_secs(_ts: i64) -> i64 {
    0
}

fn range_needs_date(buckets: &[i64], offset_secs: i64, range: StatsRange) -> bool {
    if range.includes_date() {
        return true;
    }
    let (Some(&first), Some(&last)) = (buckets.first(), buckets.last()) else {
        return false;
    };
    let (y1, m1, d1, _, _, _) = civil_from_unix(first.saturating_add(offset_secs));
    let (y2, m2, d2, _, _, _) = civil_from_unix(last.saturating_add(offset_secs));
    (y1, m1, d1) != (y2, m2, d2)
}

pub(super) fn build_axis_labels(
    buckets: &[i64],
    offset_secs: i64,
    range: StatsRange,
) -> Vec<String> {
    let bucket_count = buckets.len();
    if bucket_count == 0 {
        return Vec::new();
    }
    let include_date = range_needs_date(buckets, offset_secs, range);
    let ticks = 5usize.min(bucket_count);
    (0..ticks)
        .map(|t| {
            if t + 1 == ticks {
                "现在".to_string()
            } else {
                let idx = t * (bucket_count - 1) / (ticks - 1);
                format_clock_with_offset(buckets[idx], offset_secs, include_date, false)
            }
        })
        .collect()
}

fn format_clock_with_offset(
    ts: i64,
    offset_secs: i64,
    include_date: bool,
    include_secs: bool,
) -> String {
    let (_, m, d, hh, mm, ss) = civil_from_unix(ts.saturating_add(offset_secs));
    match (include_date, include_secs) {
        (true, true) => format!("{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"),
        (true, false) => format!("{m:02}-{d:02} {hh:02}:{mm:02}"),
        (false, true) => format!("{hh:02}:{mm:02}:{ss:02}"),
        (false, false) => format!("{hh:02}:{mm:02}"),
    }
}

fn format_window_with_offset(
    start: i64,
    end_inclusive: i64,
    offset_secs: i64,
    include_date: bool,
) -> String {
    let end_display = end_inclusive.saturating_add(1);
    let (_, m1, d1, h1, min1, _) = civil_from_unix(start.saturating_add(offset_secs));
    let (_, m2, d2, h2, min2, _) = civil_from_unix(end_display.saturating_add(offset_secs));
    if include_date || (m1, d1) != (m2, d2) {
        if (m1, d1) == (m2, d2) {
            format!("{m1:02}-{d1:02} {h1:02}:{min1:02}–{h2:02}:{min2:02}")
        } else {
            format!("{m1:02}-{d1:02} {h1:02}:{min1:02} – {m2:02}-{d2:02} {h2:02}:{min2:02}")
        }
    } else {
        format!("{h1:02}:{min1:02}–{h2:02}:{min2:02}")
    }
}

fn format_duration_zh(started_at: i64, ended_at: Option<i64>, now_unix: i64) -> String {
    match ended_at {
        None => {
            let secs = now_unix.saturating_sub(started_at).max(0) as u64;
            format!("进行中 · {}", format_secs_zh(secs))
        }
        Some(end) => {
            let secs = end.saturating_sub(started_at).max(0) as u64;
            format_secs_zh(secs)
        }
    }
}

fn format_secs_zh(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}秒")
    } else if secs < 3600 {
        format!("{}分{:02}秒", secs / 60, secs % 60)
    } else {
        format!("{}小时{:02}分", secs / 3600, (secs % 3600) / 60)
    }
}

fn bucket_max_bytes(timeline: &Timeline) -> u64 {
    let mut max_total = 0u64;
    for i in 0..timeline.buckets.len() {
        let mut sum = 0u64;
        for s in &timeline.series {
            if let Some(pt) = s.points.get(i) {
                sum = sum.saturating_add(pt.up).saturating_add(pt.down);
            }
        }
        if sum > max_total {
            max_total = sum;
        }
    }
    max_total
}

fn format_bucket_readout(
    bucket_ts: i64,
    bucket_secs: i64,
    offset_secs: i64,
    include_date: bool,
    total: u64,
    parts: &mut [(&str, u64)],
) -> String {
    let win = format_window_with_offset(
        bucket_ts,
        bucket_ts.saturating_add(bucket_secs - 1),
        offset_secs,
        include_date,
    );
    if total == 0 {
        return format!("{win} · 无流量");
    }
    parts.sort_by(|a, b| b.1.cmp(&a.1));
    let breakdown = parts
        .iter()
        .map(|(label, bytes)| format!("{label} {}", controller::format_bytes(*bytes)))
        .collect::<Vec<_>>()
        .join(" · ");
    format!(
        "{win} · 合计 {}（{breakdown}）",
        controller::format_bytes(total)
    )
}

pub(super) fn stats_scope_caption(
    range: StatsRange,
    selected_label: Option<&str>,
    replay_window: Option<(i64, i64)>,
    offset_secs: i64,
    include_date: bool,
) -> String {
    match (replay_window, selected_label) {
        (Some((start, end)), Some(label)) => format!(
            "回放：{} · 筛选：{label}",
            format_window_with_offset(start, end, offset_secs, include_date)
        ),
        (Some((start, end)), None) => format!(
            "回放：{}",
            format_window_with_offset(start, end, offset_secs, include_date)
        ),
        (None, Some(label)) => format!("最近 {} · 筛选：{label}", range.label()),
        (None, None) => format!("最近 {}", range.label()),
    }
}

fn connections_scope_text(
    range: StatsRange,
    selected_label: Option<&str>,
    replay_window: Option<(i64, i64)>,
    offset_secs: i64,
    include_date: bool,
) -> String {
    match (replay_window, selected_label) {
        (Some((start, end)), Some(label)) => format!(
            "回放 {} · 筛选 {label} · 按流量降序",
            format_window_with_offset(start, end, offset_secs, include_date)
        ),
        (Some((start, end)), None) => format!(
            "回放 {} · 按流量降序",
            format_window_with_offset(start, end, offset_secs, include_date)
        ),
        (None, Some(label)) => format!("最近 {} · 筛选 {label} · 按流量降序", range.label()),
        (None, None) => format!("最近 {} · 按流量降序", range.label()),
    }
}

impl AppView {
    pub(super) fn refresh_stats_auto(&mut self, cx: &mut Context<Self>) {
        self.refresh_stats_with_kind(cx, RefreshKind::Auto);
    }

    pub(super) fn refresh_stats_interactive(&mut self, cx: &mut Context<Self>) {
        self.refresh_stats_with_kind(cx, RefreshKind::Interactive);
    }

    pub(super) fn refresh_stats_manual(&mut self, cx: &mut Context<Self>) {
        self.refresh_stats_with_kind(cx, RefreshKind::Manual);
    }

    fn sync_stats_timeline(&self, cx: &mut Context<Self>) {
        self.stats_timeline.update(cx, |timeline, cx| {
            timeline.sync(&self.stats);
            cx.notify();
        });
    }

    fn refresh_stats_with_kind(&mut self, cx: &mut Context<Self>, kind: RefreshKind) {
        let had_data = self.stats.load.data().is_some();
        let generation = self.stats.next_generation(kind);
        let range = self.stats.range;
        let group = self.stats.group;
        let selected_key = self.stats.selected_key.clone();
        let replay_window = self.stats.replay_window;

        // Auto-refresh with data already on screen stays completely silent until data arrives.
        if kind != RefreshKind::Auto || !had_data {
            self.sync_stats_timeline(cx);
            cx.notify();
        }

        cx.spawn(async move |this, cx| {
            let loaded = cx
                .background_executor()
                .spawn(async move {
                    myproxy::process::set_thread_utility_qos();
                    load_stats_snapshot(
                        None,
                        range,
                        group,
                        selected_key.as_deref(),
                        replay_window,
                        now_unix_secs(),
                    )
                })
                .await;
            this.update(cx, |this, cx| {
                if this.stats.apply_load(generation, loaded, Instant::now()) {
                    this.sync_stats_timeline(cx);
                    cx.notify();
                }
            })
            .ok();
        })
        .detach();
    }

    pub(super) fn stats_page(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
        theme: &Theme,
    ) -> impl IntoElement {
        let entity = cx.entity();
        let is_manual_busy = self.stats.is_manual_loading();
        let viewport = window.viewport_size();
        let sidebar_w = if self.sidebar_compact { 64.0 } else { 216.0 };
        let content_w = (f32::from(viewport.width) - sidebar_w - 56.0).max(320.0);
        let viewport_h = f32::from(viewport.height);
        let narrow = content_w < NARROW_LAYOUT_BREAKPOINT;
        let fill_viewport = !narrow && viewport_h >= MIN_FILL_VIEWPORT_HEIGHT;

        let root = v_flex()
            .id("stats-page")
            .flex_1()
            .w_full()
            .min_w_0()
            .min_h_0()
            .gap(px(10.));
        let root = if fill_viewport {
            root.overflow_hidden()
        } else {
            root.overflow_y_scroll().overflow_x_hidden()
        };

        root.child(self.page_title(
            cx,
            theme,
            "统计",
            "统计说明",
            "这里记录经由 myproxy 代理的历史流量，按应用、Agent、目标主机或出站分组统计。点击或拖动时间线柱子可回放该时段的连接明细，点击排名项可联动过滤。「未归属」指代理核心统计的总流量中无法对应到已采样连接的部分（如在采样间隔内关闭的短连接）；「未知应用」指已记录到连接但未能识别所属进程。",
        ))
        .child(self.stats_toolbar(entity.clone(), theme, is_manual_busy))
        .child(match &self.stats.load {
            StatsLoad::Idle | StatsLoad::Loading(None) => {
                empty_hint(theme, "正在读取统计数据…").into_any_element()
            }
            StatsLoad::Missing => empty_hint(theme, MISSING_DATA_COPY).into_any_element(),
            StatsLoad::Error => empty_hint_action(
                theme,
                ERROR_DATA_COPY,
                Button::new("stats-retry")
                    .primary()
                    .small()
                    .label("重试")
                    .on_click({
                        let entity = entity.clone();
                        move |_, _, app| {
                            entity.update(app, |this, cx| {
                                this.refresh_stats_manual(cx);
                            });
                        }
                    }),
            )
            .into_any_element(),
            StatsLoad::Ready(data) | StatsLoad::Loading(Some(data)) => self
                .stats_content(cx, theme, data, narrow, fill_viewport)
                .into_any_element(),
        })
    }

    fn stats_toolbar(
        &self,
        entity: Entity<AppView>,
        theme: &Theme,
        is_manual_busy: bool,
    ) -> impl IntoElement {
        let range = self.stats.range;
        let group = self.stats.group;
        let mut range_group = ButtonGroup::new("stats-range").compact().outline().small();
        for item in StatsRange::ALL {
            range_group = range_group.child(
                Button::new(SharedString::from(format!("stats-range-{}", item.label())))
                    .label(item.label())
                    .selected(range == item),
            );
        }
        let range_group = range_group.on_click({
            let entity = entity.clone();
            move |indices, _, app| {
                let Some(next) = indices.first().copied().and_then(StatsRange::from_index) else {
                    return;
                };
                entity.update(app, |this, cx| {
                    if this.stats.set_range(next) {
                        this.refresh_stats_interactive(cx);
                    }
                });
            }
        });

        let mut group_buttons = ButtonGroup::new("stats-group").compact().outline().small();
        for item in STATS_GROUPS {
            group_buttons = group_buttons.child(
                Button::new(SharedString::from(format!("stats-group-{}", item.as_str())))
                    .label(group_label(item))
                    .selected(group == item),
            );
        }
        let group_buttons = group_buttons.on_click({
            let entity = entity.clone();
            move |indices, _, app| {
                let Some(&next) = indices.first().and_then(|&idx| STATS_GROUPS.get(idx)) else {
                    return;
                };
                entity.update(app, |this, cx| {
                    if this.stats.set_group(next) {
                        this.refresh_stats_interactive(cx);
                    }
                });
            }
        });

        h_flex()
            .w_full()
            .flex_shrink_0()
            .items_center()
            .justify_between()
            .gap_3()
            .flex_wrap()
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .flex_wrap()
                    .child(range_group)
                    .child(group_buttons),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .when(is_manual_busy && self.stats.load.data().is_some(), |this| {
                        this.child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("更新中…"),
                        )
                    })
                    .when(
                        self.stats.selected_key.is_some() || self.stats.replay_window.is_some(),
                        |this| {
                            let entity = entity.clone();
                            this.child(
                                Button::new("stats-clear-all")
                                    .small()
                                    .ghost()
                                    .label("清除筛选")
                                    .on_click(move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            if this.stats.clear_filters() {
                                                this.refresh_stats_interactive(cx);
                                            }
                                        });
                                    }),
                            )
                        },
                    )
                    .child(
                        Button::new("stats-refresh")
                            .small()
                            .label("刷新")
                            .disabled(is_manual_busy)
                            .on_click(move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    this.refresh_stats_manual(cx);
                                });
                            }),
                    ),
            )
    }

    fn stats_content(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        data: &StatsData,
        narrow: bool,
        fill_viewport: bool,
    ) -> impl IntoElement {
        let up_text = controller::format_bytes(data.total_up);
        let down_text = controller::format_bytes(data.total_down);
        let total_text = controller::format_bytes(data.total_bytes());
        let unattr_text = if data.filtered {
            "—".to_string()
        } else {
            controller::format_bytes(data.unattributed_bytes())
        };
        let unattr_reason = data.filtered.then_some("仅未筛选时统计");
        let selected_label = self.stats.selected_label(data);
        let scope_caption = stats_scope_caption(
            self.stats.range,
            selected_label.as_deref(),
            self.stats.replay_window,
            data.prepared.offset_secs,
            data.prepared.include_date,
        );

        let no_data_in_range =
            data.ranking.is_empty() && data.total_bytes() == 0 && data.connections.is_empty();

        let container = v_flex().w_full().min_w_0().gap(px(10.));
        let container = if fill_viewport && !no_data_in_range {
            container.flex_1().min_h_0()
        } else {
            container
        };

        container
            .child(stats_summary_bar(
                theme,
                &up_text,
                &down_text,
                &total_text,
                &unattr_text,
                unattr_reason,
                &scope_caption,
            ))
            .when(no_data_in_range, |this| {
                this.child(empty_hint(
                    theme,
                    &format!(
                        "最近 {} 内暂无流量记录，可切换到更长的时间范围查看。",
                        self.stats.range.label()
                    ),
                ))
            })
            .when(!no_data_in_range, |this| {
                this.child(self.stats_timeline.clone()).child(
                    self.stats_bottom_section(cx, theme, data, narrow, fill_viewport),
                )
            })
    }

    fn stats_bottom_section(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        data: &StatsData,
        narrow: bool,
        fill_viewport: bool,
    ) -> impl IntoElement {
        let ranking_panel = self.stats_ranking_panel(cx, theme, data, narrow, fill_viewport);
        let replay_panel = self.stats_replay_panel(cx, theme, data, fill_viewport);

        if narrow {
            v_flex()
                .w_full()
                .min_w_0()
                .gap_3()
                .child(ranking_panel)
                .child(replay_panel)
                .into_any_element()
        } else {
            let row = h_flex().w_full().min_w_0().gap_3();
            let row = if fill_viewport {
                row.flex_1().min_h_0().items_stretch()
            } else {
                row.items_start()
            };
            row.child(ranking_panel)
                .child(replay_panel)
                .into_any_element()
        }
    }

    fn stats_ranking_panel(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        data: &StatsData,
        narrow: bool,
        fill_viewport: bool,
    ) -> impl IntoElement {
        let entity = cx.entity();
        let muted_fg = theme.muted_foreground;
        let selected_label = self.stats.selected_label(data);
        let ranking_count = data.ranking.len();
        let count_text = if data.ranking_truncated {
            format!("仅显示前 {RANKING_LIMIT} 项")
        } else {
            format!("{ranking_count} 项")
        };

        let container = if narrow {
            surface(theme).w_full().min_w_0()
        } else {
            surface(theme).w(px(320.)).min_w(px(264.)).flex_shrink_0()
        };
        let container = if fill_viewport {
            container.h_full().min_h_0()
        } else {
            container
        };

        let fallback_list_h =
            px(((ranking_count as f32) * (RANKING_ROW_HEIGHT_PX + 6.0)).clamp(120.0, 300.0));

        container
            .id("stats-ranking-panel")
            .p_3()
            .gap_2()
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .min_w_0()
                            .items_center()
                            .gap_2()
                            .child(div().flex_shrink_0().text_sm().font_semibold().child("流量排名"))
                            .child(
                                div()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .text_color(muted_fg)
                                    .child(count_text),
                            ),
                    )
                    .when_some(selected_label, |this, label| {
                        let entity = entity.clone();
                        this.child(
                            Button::new("stats-clear-key")
                                .small()
                                .ghost()
                                .label(format!("取消 {label}"))
                                .on_click(move |_, _, app| {
                                    entity.update(app, |this, cx| {
                                        this.stats.selected_key = None;
                                        this.refresh_stats_interactive(cx);
                                    });
                                }),
                        )
                    }),
            )
            .when(data.ranking.is_empty(), |this| {
                this.child(
                    div()
                        .py_3()
                        .text_xs()
                        .text_color(muted_fg)
                        .child("该时间范围内没有可归属的分组数据。"),
                )
            })
            .when(!data.ranking.is_empty(), |this| {
                let list = uniform_list(
                    "stats-ranking-rows",
                    ranking_count,
                    cx.processor(move |this, range: Range<usize>, _window, cx| {
                        let theme = cx.theme().clone();
                        let entity = cx.entity();
                        let Some(data) = this.stats.load.data() else {
                            return Vec::new();
                        };
                        let group = this.stats.group;
                        let selected_key = this.stats.selected_key.as_deref();
                        let max_row_bytes = data
                            .ranking
                            .first()
                            .map(SummaryRow::total_bytes)
                            .unwrap_or(0)
                            .max(1);
                        range
                            .filter_map(|rank| {
                                data.ranking.get(rank).map(|row| {
                                    render_ranking_row(
                                        entity.clone(),
                                        &theme,
                                        group,
                                        rank,
                                        row,
                                        max_row_bytes,
                                        selected_key == Some(row.key.as_str()),
                                    )
                                })
                            })
                            .collect::<Vec<_>>()
                    }),
                )
                .w_full();
                let list = if fill_viewport {
                    list.flex_1().min_h(px(120.))
                } else {
                    list.h(fallback_list_h)
                };
                this.child(list)
            })
    }

    fn stats_replay_panel(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        data: &StatsData,
        fill_viewport: bool,
    ) -> impl IntoElement {
        let entity = cx.entity();
        let muted_fg = theme.muted_foreground;
        let include_date = data.prepared.include_date;
        let offset_secs = data.prepared.offset_secs;
        let now_unix = data.query_range.to;
        let conn_count = data.connections.len();
        let count_text = if conn_count >= REPLAY_CONNECTIONS_LIMIT {
            format!("前 {REPLAY_CONNECTIONS_LIMIT} 条")
        } else {
            format!("共 {conn_count} 条")
        };

        let selected_label = self.stats.selected_label(data);
        let scope_text = connections_scope_text(
            self.stats.range,
            selected_label.as_deref(),
            self.stats.replay_window,
            offset_secs,
            include_date,
        );

        let fallback_list_h =
            px(((conn_count as f32) * (REPLAY_ROW_HEIGHT_PX + 6.0)).clamp(120.0, 320.0));

        let panel = surface(theme)
            .id("stats-replay-panel")
            .flex_1()
            .min_w_0()
            .w_full()
            .p_3()
            .gap_2();
        let panel = if fill_viewport {
            panel.h_full().min_h_0()
        } else {
            panel
        };

        panel
            .child(
                h_flex()
                    .w_full()
                    .flex_shrink_0()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .items_center()
                            .gap_2()
                            .child(div().text_sm().font_semibold().child("连接明细"))
                            .child(div().text_xs().text_color(muted_fg).child(count_text)),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .text_color(muted_fg)
                            .child(scope_text),
                    ),
            )
            .when(conn_count == 0, |this| {
                let has_filter =
                    self.stats.selected_key.is_some() || self.stats.replay_window.is_some();
                if has_filter {
                    let entity = entity.clone();
                    this.child(empty_hint_action(
                        theme,
                        "当前筛选或回放时段内没有匹配的连接。",
                        Button::new("stats-replay-clear-empty")
                            .small()
                            .label("清除筛选")
                            .on_click(move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    if this.stats.clear_filters() {
                                        this.refresh_stats_interactive(cx);
                                    }
                                });
                            }),
                    ))
                } else {
                    this.child(empty_hint(theme, "该时间范围内没有可回放的连接记录。"))
                }
            })
            .when(conn_count > 0, |this| {
                let list = uniform_list(
                    "stats-replay-rows",
                    conn_count,
                    cx.processor(move |this, range: Range<usize>, _window, cx| {
                        let theme = cx.theme().clone();
                        let Some(data) = this.stats.load.data() else {
                            return Vec::new();
                        };
                        range
                            .filter_map(|ix| {
                                data.connections.get(ix).map(|conn| {
                                    render_replay_connection_row(
                                        &theme,
                                        conn,
                                        offset_secs,
                                        include_date,
                                        now_unix,
                                    )
                                })
                            })
                            .collect::<Vec<_>>()
                    }),
                )
                .w_full();
                let list = if fill_viewport {
                    list.flex_1().min_h(px(120.))
                } else {
                    list.h(fallback_list_h)
                };
                this.child(list)
            })
    }
}

fn stats_summary_bar(
    theme: &Theme,
    up: &str,
    down: &str,
    total: &str,
    unattributed: &str,
    unattributed_reason: Option<&str>,
    scope_caption: &str,
) -> impl IntoElement {
    let muted_fg = theme.muted_foreground;
    let divider_color = theme.border.opacity(0.5);

    surface(theme)
        .w_full()
        .flex_shrink_0()
        .px_3()
        .py_2()
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_3()
                .flex_wrap()
                .child(
                    h_flex()
                        .items_center()
                        .gap_4()
                        .flex_wrap()
                        .child(inline_metric(theme, "上传", up, None))
                        .child(div().w(px(1.)).h(px(24.)).bg(divider_color))
                        .child(inline_metric(theme, "下载", down, None))
                        .child(div().w(px(1.)).h(px(24.)).bg(divider_color))
                        .child(inline_metric(theme, "合计", total, None))
                        .child(div().w(px(1.)).h(px(24.)).bg(divider_color))
                        .child(inline_metric(
                            theme,
                            "未归属",
                            unattributed,
                            unattributed_reason,
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(muted_fg)
                        .child(scope_caption.to_string()),
                ),
        )
}

fn inline_metric(
    theme: &Theme,
    label: &str,
    value: &str,
    note: Option<&str>,
) -> impl IntoElement {
    let muted_fg = theme.muted_foreground;
    let mono = theme.mono_font_family.clone();
    v_flex()
        .gap(px(2.))
        .child(div().text_xs().text_color(muted_fg).child(label.to_string()))
        .child(
            h_flex()
                .items_baseline()
                .gap(px(6.))
                .child(
                    div()
                        .text_sm()
                        .font_semibold()
                        .font_family(mono)
                        .child(value.to_string()),
                )
                .when_some(note, |this, note| {
                    this.child(div().text_xs().text_color(muted_fg).child(note.to_string()))
                }),
        )
}

fn render_ranking_row(
    entity: Entity<AppView>,
    theme: &Theme,
    group: GroupBy,
    rank: usize,
    row: &SummaryRow,
    max_row_bytes: u64,
    is_selected: bool,
) -> impl IntoElement {
    let is_dark = theme.is_dark();
    let muted_fg = theme.muted_foreground;
    let hover = theme_ext::row_hover(theme);
    let selected_border = theme_ext::selection_border(theme);
    let mono = theme.mono_font_family.clone();
    let palette = series_palette(is_dark);
    let color = if rank < TIMELINE_TOP_N {
        palette[rank]
    } else {
        palette[5]
    };
    let label = display_item_label(group, &row.key, &row.label);
    let tooltip_label = label.clone();
    let agent_tag = should_show_agent_tag(&label, row.agent);
    let ratio = (row.total_bytes() as f32 / max_row_bytes as f32).clamp(0.02, 1.0);
    let key = row.key.clone();

    div().pb(px(6.)).w_full().child(
        v_flex()
            .id(SharedString::from(format!("stats-rank-{rank}")))
            .w_full()
            .h(px(RANKING_ROW_HEIGHT_PX))
            .justify_center()
            .px_3()
            .py_1()
            .gap(px(4.))
            .rounded(theme.radius)
            .border_1()
            .border_color(if is_selected {
                selected_border
            } else {
                theme.border.opacity(0.65)
            })
            .bg(if is_selected {
                selected_border.opacity(0.08)
            } else {
                theme.group_box
            })
            .cursor_pointer()
            .hover(move |style| style.bg(hover))
            .on_click(move |_, _, app| {
                entity.update(app, |this, cx| {
                    this.stats.toggle_selected_key(key.clone());
                    this.refresh_stats_interactive(cx);
                });
            })
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .items_center()
                            .gap_2()
                            .child(div().size_2().flex_shrink_0().rounded_full().bg(color))
                            .child(
                                div()
                                    .id(SharedString::from(format!("stats-rank-label-{rank}")))
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .font_semibold()
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(tooltip_label.clone()).build(window, cx)
                                    })
                                    .child(label),
                            )
                            .when_some(agent_tag, |this, agent| {
                                this.child(outline_pill(theme, agent.as_str()))
                            }),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .font_semibold()
                            .font_family(mono.clone())
                            .child(controller::format_bytes(row.total_bytes())),
                    ),
            )
            .child(
                div()
                    .w_full()
                    .h(px(4.))
                    .rounded_full()
                    .bg(theme.secondary)
                    .overflow_hidden()
                    .child(
                        div()
                            .h_full()
                            .w(relative(ratio))
                            .rounded_full()
                            .bg(color),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_family(mono)
                            .text_color(muted_fg)
                            .child(format!(
                                "↑{}  ↓{}",
                                controller::format_bytes(row.up),
                                controller::format_bytes(row.down)
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(muted_fg)
                            .child(format!("{} 条连接", row.connections)),
                    ),
            ),
    )
}

fn render_replay_connection_row(
    theme: &Theme,
    conn: &ConnectionRecord,
    offset_secs: i64,
    include_date: bool,
    now_unix: i64,
) -> impl IntoElement {
    let muted_fg = theme.muted_foreground;
    let hover = theme_ext::row_hover(theme);
    let mono = theme.mono_font_family.clone();
    let started = format_clock_with_offset(conn.started_at, offset_secs, include_date, true);
    let app_label = display_item_label(GroupBy::App, &conn.app, &conn.app_label);
    let app_tooltip = app_label.clone();
    let agent_tag = should_show_agent_tag(&app_label, conn.agent);
    let host = if conn.host.trim().is_empty() {
        conn.dest.clone()
    } else {
        conn.host.clone()
    };
    let host_tooltip = host.clone();
    let chain = conn.chain.clone();
    let chain_tooltip = chain.clone();
    let up = controller::format_bytes(conn.up);
    let down = controller::format_bytes(conn.down);
    let dur = format_duration_zh(conn.started_at, conn.ended_at, now_unix);

    div().pb(px(6.)).w_full().child(
        v_flex()
            .id(SharedString::from(format!("stats-conn-{}", conn.id)))
            .w_full()
            .h(px(REPLAY_ROW_HEIGHT_PX))
            .justify_center()
            .px_3()
            .py_1()
            .gap(px(4.))
            .rounded(theme.radius)
            .border_1()
            .border_color(theme.border.opacity(0.65))
            .bg(theme.group_box)
            .hover(move |style| style.bg(hover))
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .font_family(mono.clone())
                            .text_color(muted_fg)
                            .child(started),
                    )
                    .child(
                        h_flex()
                            .max_w(px(176.))
                            .min_w_0()
                            .flex_shrink_0()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .id(SharedString::from(format!("stats-conn-app-{}", conn.id)))
                                    .min_w_0()
                                    .overflow_hidden()
                                    .whitespace_nowrap()
                                    .text_ellipsis()
                                    .text_xs()
                                    .font_semibold()
                                    .tooltip(move |window, cx| {
                                        Tooltip::new(app_tooltip.clone()).build(window, cx)
                                    })
                                    .child(app_label),
                            )
                            .when_some(agent_tag, |this, agent| {
                                this.child(outline_pill(theme, agent.as_str()))
                            }),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("stats-conn-host-{}", conn.id)))
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .font_family(mono.clone())
                            .text_color(theme.foreground)
                            .tooltip(move |window, cx| {
                                Tooltip::new(host_tooltip.clone()).build(window, cx)
                            })
                            .child(host),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .id(SharedString::from(format!("stats-conn-chain-{}", conn.id)))
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .text_xs()
                            .text_color(muted_fg)
                            .tooltip(move |window, cx| {
                                Tooltip::new(chain_tooltip.clone()).build(window, cx)
                            })
                            .child(chain),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_xs()
                            .font_family(mono)
                            .text_color(muted_fg)
                            .child(format!("↑{up} ↓{down} · {dur}")),
                    ),
            ),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        build_axis_labels, connections_scope_text, format_clock_with_offset, format_duration_zh,
        format_window_with_offset, hit_test_bucket, load_stats_snapshot, series_palette,
        should_show_agent_tag, stats_scope_caption, PreparedTimeline, RefreshKind, StatsData,
        StatsLoad, StatsRange, StatsState, RANKING_LIMIT,
    };
    use gpui_kit::{point, px, rgb, size, Bounds, Hsla};
    use myproxy::theme_ext;
    use myproxy::traffic::model::{
        AgentKind, AppIdentity, GroupBy, Inbound, TimeRange, Timeline, TimelinePoint,
        TimelineSeries,
    };
    use myproxy::traffic::store::{BucketDelta, ConnectionUpsert, TickWrite, TrafficStore};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn temp_db(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "myproxy-ui-stats-{name}-{}-{}.sqlite3",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ))
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    fn dummy_stats_data() -> StatsData {
        let timeline = Timeline::empty(300);
        let prepared = Arc::new(PreparedTimeline::build(
            &timeline,
            &[],
            StatsRange::Day,
            GroupBy::App,
            0,
        ));
        StatsData {
            query_range: TimeRange::new(1000, 2000).unwrap(),
            ranking: vec![],
            ranking_truncated: false,
            prepared,
            connections: vec![],
            total_up: 100,
            total_down: 200,
            unattributed_up: 10,
            unattributed_down: 20,
            filtered: false,
        }
    }

    #[test]
    fn stats_state_transitions_preserve_data_reject_stale_gen_and_track_manual_busy() {
        let mut state = StatsState::default();
        assert_eq!(state.range, StatsRange::Day);
        assert_eq!(state.group, GroupBy::App);
        assert!(state.should_auto_refresh(Instant::now()));

        // Auto-refresh does NOT set manual busy.
        let g1 = state.next_generation(RefreshKind::Auto);
        assert!(state.load.is_loading());
        assert!(!state.is_manual_loading());
        assert!(state.load.data().is_none());
        assert!(!state.should_auto_refresh(Instant::now()));

        let dummy = dummy_stats_data();
        let t0 = Instant::now();
        assert!(state.apply_load(g1, StatsLoad::Ready(dummy.clone()), t0));
        assert_eq!(state.load.data().unwrap().total_bytes(), 300);
        assert!(!state.should_auto_refresh(t0 + Duration::from_secs(5)));
        assert!(state.should_auto_refresh(t0 + Duration::from_secs(10)));

        // Dragging suppresses auto-refresh even after interval elapses.
        state.drag_anchor_ts.set(Some(1_800_000_000));
        assert!(state.is_dragging());
        assert!(!state.should_auto_refresh(t0 + Duration::from_secs(15)));
        state.drag_anchor_ts.set(None);
        assert!(state.should_auto_refresh(t0 + Duration::from_secs(15)));

        // Starting a manual refresh keeps previous data visible and sets manual busy.
        let g2 = state.next_generation(RefreshKind::Manual);
        assert!(state.load.is_loading());
        assert!(state.is_manual_loading());
        assert_eq!(state.load.data().unwrap().total_bytes(), 300);

        // Stale generation is ignored.
        assert!(!state.apply_load(g1, StatsLoad::Missing, t0 + Duration::from_secs(16)));
        assert!(state.load.is_loading());
        assert!(state.is_manual_loading());

        // Current generation applies cleanly and clears manual busy.
        assert!(state.apply_load(g2, StatsLoad::Ready(dummy), t0 + Duration::from_secs(17)));
        assert!(!state.load.is_loading());
        assert!(!state.is_manual_loading());
    }

    #[test]
    fn stats_state_timestamp_anchors_and_multi_bar_replay_click_clear() {
        let mut state = StatsState::default();
        state.toggle_selected_key("claude".into());
        assert_eq!(state.selected_key.as_deref(), Some("claude"));
        state.toggle_selected_key("claude".into());
        assert_eq!(state.selected_key, None);

        // Single-bar click selects and clicking again clears.
        state.toggle_bucket_replay(1800, 300);
        assert_eq!(state.replay_window, Some((1800, 2099)));
        state.toggle_bucket_replay(1800, 300);
        assert_eq!(state.replay_window, None);

        // Drag across multiple buckets selects the full span.
        state.set_bucket_span_replay(2400, 1800, 300);
        assert_eq!(state.replay_window, Some((1800, 2699)));

        // Clicking ANY bar inside the multi-bar replay span clears it.
        state.set_bucket_span_replay(2100, 2100, 300);
        assert_eq!(state.replay_window, None);

        // Clicking outside an active span replaces it.
        state.set_bucket_span_replay(1800, 2400, 300);
        state.set_bucket_span_replay(3000, 3000, 300);
        assert_eq!(state.replay_window, Some((3000, 3299)));

        // Changing group clears selected_key but keeps replay_window.
        state.toggle_selected_key("claude".into());
        assert!(state.set_group(GroupBy::Host));
        assert_eq!(state.selected_key, None);
        assert_eq!(state.replay_window, Some((3000, 3299)));

        // Changing range clears replay_window and timestamp anchors.
        state.hovered_bucket_ts.set(Some(3000));
        state.drag_anchor_ts.set(Some(3000));
        assert!(state.set_range(StatsRange::Hour));
        assert_eq!(state.replay_window, None);
        assert_eq!(state.hovered_bucket_ts.get(), None);
        assert_eq!(state.drag_anchor_ts.get(), None);
    }

    #[test]
    fn prepared_timeline_resolves_shifted_buckets_by_timestamp_and_lists_all_series() {
        let mk_series = |key: &str, bytes: u64| TimelineSeries {
            key: key.into(),
            label: key.into(),
            agent: None,
            total_up: 0,
            total_down: bytes,
            points: vec![
                TimelinePoint {
                    ts: 1800,
                    up: 0,
                    down: bytes,
                },
                TimelinePoint {
                    ts: 2100,
                    up: 0,
                    down: 0,
                },
            ],
        };
        let tl1 = Timeline {
            bucket_secs: 300,
            buckets: vec![1800, 2100],
            series: vec![
                mk_series("a", 500),
                mk_series("b", 400),
                mk_series("c", 300),
                mk_series("d", 200),
                mk_series("e", 100),
            ],
            unattributed: vec![
                TimelinePoint { ts: 1800, up: 0, down: 0 },
                TimelinePoint { ts: 2100, up: 0, down: 0 },
            ],
        };
        let p1 = PreparedTimeline::build(&tl1, &[], StatsRange::Hour, GroupBy::App, 0);
        assert_eq!(p1.bucket_index(1800), Some(0));
        assert_eq!(p1.bucket_index(2100), Some(1));
        // Readout includes all 5 non-zero series, not just top 3.
        let readout = &p1.bucket_readouts[0];
        for name in ["a ", "b ", "c ", "d ", "e "] {
            assert!(
                readout.contains(name),
                "expected {name:?} in readout: {readout}"
            );
        }

        // After refresh shifts the window right by 1 bucket, timestamp 2100 resolves to index 0.
        let tl2 = Timeline {
            bucket_secs: 300,
            buckets: vec![2100, 2400],
            series: vec![],
            unattributed: vec![],
        };
        let p2 = PreparedTimeline::build(&tl2, &[], StatsRange::Hour, GroupBy::App, 0);
        assert_eq!(p2.bucket_index(1800), None);
        assert_eq!(p2.bucket_index(2100), Some(0));
    }

    #[test]
    fn series_palette_passes_non_text_contrast_and_hue_separation() {
        let light_surface: Hsla = rgb(0xf5f5f5).into();
        let dark_surface: Hsla = rgb(0x0a0a0a).into();
        for (is_dark, surface) in [(false, light_surface), (true, dark_surface)] {
            let palette = series_palette(is_dark);
            for (idx, color) in palette.into_iter().enumerate() {
                let ratio = theme_ext::contrast_ratio(color, surface);
                assert!(
                    ratio >= 3.0,
                    "palette(dark={is_dark})[{idx}] contrast {ratio:.2} < 3.0"
                );
            }
            // Verify the 5 chromatic series hues are well separated (>= 50° apart).
            for i in 0..5 {
                for j in (i + 1)..5 {
                    let diff = (palette[i].h - palette[j].h).abs();
                    let circular_deg = diff.min(1.0 - diff) * 360.0;
                    assert!(
                        circular_deg >= 50.0,
                        "palette(dark={is_dark})[{i}] vs [{j}] hue gap {circular_deg:.1}° < 50°"
                    );
                }
            }
        }
    }

    #[test]
    fn agent_tag_dedupe_hides_matching_labels_case_insensitively() {
        assert_eq!(should_show_agent_tag("claude", Some(AgentKind::Claude)), None);
        assert_eq!(should_show_agent_tag("Claude", Some(AgentKind::Claude)), None);
        assert_eq!(should_show_agent_tag("  CLAUDE ", Some(AgentKind::Claude)), None);
        assert_eq!(
            should_show_agent_tag("Antigravity", Some(AgentKind::Antigravity)),
            None
        );
        assert_eq!(
            should_show_agent_tag("agy", Some(AgentKind::Antigravity)),
            None
        );
        assert_eq!(
            should_show_agent_tag("node", Some(AgentKind::Claude)),
            Some(AgentKind::Claude)
        );
        assert_eq!(
            should_show_agent_tag("Cursor Helper", Some(AgentKind::Cursor)),
            Some(AgentKind::Cursor)
        );
        assert_eq!(should_show_agent_tag("Safari", None), None);
    }

    #[test]
    fn axis_labels_mark_right_end_now_and_include_dates_across_day_boundary() {
        let offset = 8 * 3600;
        // 24h ending 2026-12-26 00:35 +08:00 (spans 12-25 and 12-26).
        let end_24h = 1_798_216_500i64; // 2026-12-25T16:35:00Z = 2026-12-26 00:35 +08
        let buckets_24h: Vec<i64> = (0..=288).map(|i| end_24h - 86_400 + i * 300).collect();
        let labels_24h = build_axis_labels(&buckets_24h, offset, StatsRange::Day);
        assert_eq!(labels_24h.len(), 5);
        assert_eq!(labels_24h[0], "12-25 00:35");
        assert_eq!(labels_24h[4], "现在");
        assert_ne!(labels_24h[0], labels_24h[4]);

        // 1h within the same day (13:35..14:35 +08) omits MM-DD and ends with "现在".
        let end_1h = 1_798_266_900i64; // 2026-12-26T06:35:00Z = 2026-12-26 14:35 +08
        let buckets_1h: Vec<i64> = (0..=60).map(|i| end_1h - 3600 + i * 60).collect();
        let labels_1h = build_axis_labels(&buckets_1h, offset, StatsRange::Hour);
        assert_eq!(labels_1h.len(), 5);
        assert_eq!(labels_1h[0], "13:35");
        assert_eq!(labels_1h[4], "现在");

        // Single bucket still labels "现在".
        assert_eq!(build_axis_labels(&[end_1h], offset, StatsRange::Hour), vec!["现在"]);
    }

    #[test]
    fn scope_and_connections_captions_stay_consistent_in_replay_and_filter_modes() {
        let ts = 1_798_210_800i64; // 2026-12-25 23:00 +08
        let offset = 8 * 3600;
        assert_eq!(
            stats_scope_caption(StatsRange::Day, None, None, offset, false),
            "最近 24 小时"
        );
        assert_eq!(
            stats_scope_caption(StatsRange::Day, Some("claude"), None, offset, false),
            "最近 24 小时 · 筛选：claude"
        );
        assert_eq!(
            stats_scope_caption(StatsRange::Day, None, Some((ts, ts + 299)), offset, false),
            "回放：23:00–23:05"
        );
        assert_eq!(
            connections_scope_text(StatsRange::Day, None, Some((ts, ts + 299)), offset, false),
            "回放 23:00–23:05 · 按流量降序"
        );
        assert_eq!(
            connections_scope_text(
                StatsRange::Day,
                Some("claude"),
                Some((ts, ts + 299)),
                offset,
                false
            ),
            "回放 23:00–23:05 · 筛选 claude · 按流量降序"
        );
    }

    #[test]
    fn hit_test_and_time_format_helpers_are_accurate() {
        let bounds = Bounds {
            origin: point(px(100.0), px(20.0)),
            size: size(px(200.0), px(160.0)),
        };
        assert_eq!(hit_test_bucket(px(99.0), Some(bounds), 10), None);
        assert_eq!(hit_test_bucket(px(100.0), Some(bounds), 10), Some(0));
        assert_eq!(hit_test_bucket(px(199.9), Some(bounds), 10), Some(4));
        assert_eq!(hit_test_bucket(px(299.0), Some(bounds), 10), Some(9));
        assert_eq!(hit_test_bucket(px(301.0), Some(bounds), 10), None);

        // 2026-12-25T15:00:00Z +08:00 = 23:00:00
        let ts = 1_798_210_800i64;
        assert_eq!(
            format_clock_with_offset(ts, 8 * 3600, false, true),
            "23:00:00"
        );
        assert_eq!(
            format_window_with_offset(ts, ts + 299, 8 * 3600, false),
            "23:00–23:05"
        );
        assert_eq!(format_duration_zh(1000, Some(1045), 2000), "45秒");
        assert_eq!(format_duration_zh(1000, Some(1125), 2000), "2分05秒");
        assert_eq!(format_duration_zh(1000, None, 1090), "进行中 · 1分30秒");
    }

    #[test]
    fn load_stats_snapshot_handles_missing_empty_seeded_filtered_replay_and_ranking_cap() {
        let missing = temp_db("missing");
        assert!(matches!(
            load_stats_snapshot(
                Some(&missing),
                StatsRange::Day,
                GroupBy::App,
                None,
                None,
                1_800_000_000
            ),
            StatsLoad::Missing
        ));

        let path = temp_db("seeded");
        let mut store = TrafficStore::open_writer(&path).unwrap();
        // Empty schema DB -> Missing
        assert!(matches!(
            load_stats_snapshot(
                Some(&path),
                StatsRange::Day,
                GroupBy::App,
                None,
                None,
                1_800_000_000
            ),
            StatsLoad::Missing
        ));

        let now = 1_800_000_000i64; // divisible by 3600
        let claude = AppIdentity {
            key: "/Users/alice/.local/share/claude".into(),
            label: "claude".into(),
            path: "/Users/alice/.local/share/claude".into(),
            agent: Some(AgentKind::Claude),
        };
        let safari = AppIdentity {
            key: "/Applications/Safari.app".into(),
            label: "Safari".into(),
            path: "/Applications/Safari.app".into(),
            agent: None,
        };
        store
            .record_tick(&TickWrite {
                minute: now - 600,
                now_unix: now - 590,
                bucket_deltas: vec![BucketDelta {
                    app: claude.key.clone(),
                    host: "api.anthropic.com".into(),
                    chain: "PROXY → JP".into(),
                    inbound: Inbound::Mixed,
                    up: 1000,
                    down: 4000,
                }],
                total_up_delta: 1300,
                total_down_delta: 4700,
                apps: vec![claude.clone(), safari.clone()],
                upserts: vec![ConnectionUpsert {
                    id: "c-claude".into(),
                    app: claude.key.clone(),
                    host: "api.anthropic.com".into(),
                    dest: "api.anthropic.com:443".into(),
                    network: "TCP".into(),
                    chain: "PROXY → JP".into(),
                    rule: "MATCH".into(),
                    inbound: Inbound::Mixed,
                    started_at: now - 595,
                    ended_at: Some(now - 550),
                    up: 1000,
                    down: 4000,
                }],
                closes: vec![],
            })
            .unwrap();
        store
            .record_tick(&TickWrite {
                minute: now - 120,
                now_unix: now - 100,
                bucket_deltas: vec![BucketDelta {
                    app: safari.key.clone(),
                    host: "apple.com".into(),
                    chain: "DIRECT".into(),
                    inbound: Inbound::Extension,
                    up: 200,
                    down: 800,
                }],
                total_up_delta: 200,
                total_down_delta: 800,
                apps: vec![],
                upserts: vec![ConnectionUpsert {
                    id: "c-safari".into(),
                    app: safari.key.clone(),
                    host: "apple.com".into(),
                    dest: "apple.com:443".into(),
                    network: "TCP".into(),
                    chain: "DIRECT".into(),
                    rule: "MATCH".into(),
                    inbound: Inbound::Extension,
                    started_at: now - 100,
                    ended_at: None,
                    up: 200,
                    down: 800,
                }],
                closes: vec![],
            })
            .unwrap();

        // Unfiltered load
        let loaded =
            load_stats_snapshot(Some(&path), StatsRange::Hour, GroupBy::App, None, None, now);
        let StatsLoad::Ready(data) = loaded else {
            panic!("expected Ready");
        };
        assert_eq!(data.ranking.len(), 2);
        assert!(!data.ranking_truncated);
        assert_eq!(data.total_up, 1500);
        assert_eq!(data.total_down, 5500);
        assert_eq!(data.unattributed_bytes(), 1000);
        assert_eq!(data.connections.len(), 2);

        // Filtered by non-agent in Agent group
        let non_agent = load_stats_snapshot(
            Some(&path),
            StatsRange::Hour,
            GroupBy::Agent,
            Some("none"),
            None,
            now,
        );
        let StatsLoad::Ready(na_data) = non_agent else {
            panic!("expected Ready for non-agent");
        };
        assert!(na_data.filtered);
        assert_eq!(na_data.total_up, 200);
        assert_eq!(na_data.total_down, 800);
        assert_eq!(na_data.connections.len(), 1);
        assert_eq!(na_data.connections[0].id, "c-safari");

        // Replay window narrowing to c-claude bucket: summary cards follow replay window too.
        let replay = load_stats_snapshot(
            Some(&path),
            StatsRange::Hour,
            GroupBy::App,
            None,
            Some((now - 600, now - 541)),
            now,
        );
        let StatsLoad::Ready(rep_data) = replay else {
            panic!("expected Ready for replay");
        };
        assert_eq!(rep_data.connections.len(), 1);
        assert_eq!(rep_data.connections[0].id, "c-claude");
        assert_eq!(rep_data.total_up, 1300);
        assert_eq!(rep_data.total_down, 4700);
        assert_eq!(rep_data.unattributed_bytes(), 1000);

        // Verify ranking cap at RANKING_LIMIT (50) while preserving exact total across all items.
        let extra_deltas: Vec<BucketDelta> = (0..55)
            .map(|i| BucketDelta {
                app: format!("/Applications/App{i:02}.app"),
                host: format!("host{i}.example.com"),
                chain: "DIRECT".into(),
                inbound: Inbound::Mixed,
                up: 10,
                down: 20,
            })
            .collect();
        let extra_apps: Vec<AppIdentity> = (0..55)
            .map(|i| AppIdentity {
                key: format!("/Applications/App{i:02}.app"),
                label: format!("App{i:02}"),
                path: format!("/Applications/App{i:02}.app"),
                agent: None,
            })
            .collect();
        store
            .record_tick(&TickWrite {
                minute: now - 180,
                now_unix: now - 170,
                bucket_deltas: extra_deltas,
                total_up_delta: 55 * 10,
                total_down_delta: 55 * 20,
                apps: extra_apps,
                upserts: vec![],
                closes: vec![],
            })
            .unwrap();

        let capped =
            load_stats_snapshot(Some(&path), StatsRange::Hour, GroupBy::App, None, None, now);
        let StatsLoad::Ready(cap_data) = capped else {
            panic!("expected Ready for capped");
        };
        assert_eq!(cap_data.ranking.len(), RANKING_LIMIT);
        assert!(cap_data.ranking_truncated);
        assert_eq!(cap_data.total_up, 1500 + 55 * 10);
        assert_eq!(cap_data.total_down, 5500 + 55 * 20);

        // Corrupt DB file produces StatsLoad::Error without leaking raw error details.
        let bad_path = temp_db("corrupt");
        std::fs::write(&bad_path, b"not a sqlite file").unwrap();
        assert!(matches!(
            load_stats_snapshot(Some(&bad_path), StatsRange::Hour, GroupBy::App, None, None, now),
            StatsLoad::Error
        ));

        cleanup(&path);
        cleanup(&bad_path);
    }
}
