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

use super::{empty_hint, empty_hint_action, metric, outline_pill, pill, surface, AppView};

const AUTO_REFRESH_INTERVAL: Duration = Duration::from_secs(10);
const REPLAY_CONNECTIONS_LIMIT: usize = 200;
const TIMELINE_TOP_N: usize = 5;
const NARROW_LAYOUT_BREAKPOINT: f32 = 780.0;
const CHART_HEIGHT_PX: f32 = 164.0;
const REPLAY_ROW_HEIGHT_PX: f32 = 58.0;

pub(super) const MISSING_DATA_COPY: &str =
    "还没有统计数据。代理连接后，myproxy 会在后台记录各应用的流量。";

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

#[derive(Clone, Debug)]
pub(super) struct StatsData {
    pub query_range: TimeRange,
    pub bucket_secs: i64,
    pub ranking: Vec<SummaryRow>,
    pub timeline: Timeline,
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
    Error(String),
}

impl StatsLoad {
    pub(super) fn data(&self) -> Option<&StatsData> {
        match self {
            Self::Ready(data) => Some(data),
            Self::Loading(Some(data)) => Some(data),
            Self::Idle | Self::Loading(None) | Self::Missing | Self::Error(_) => None,
        }
    }

    pub(super) fn is_loading(&self) -> bool {
        matches!(self, Self::Loading(_))
    }

    pub(super) fn begin_loading(&mut self) {
        let prev = match std::mem::replace(self, Self::Idle) {
            Self::Ready(data) | Self::Loading(Some(data)) => Some(data),
            Self::Idle | Self::Loading(None) | Self::Missing | Self::Error(_) => None,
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
    pub hovered_bucket: Option<usize>,
    pub drag_anchor: Option<usize>,
    pub chart_bounds: Rc<Cell<Option<Bounds<Pixels>>>>,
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
            hovered_bucket: None,
            drag_anchor: None,
            chart_bounds: Rc::new(Cell::new(None)),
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

    pub(super) fn should_auto_refresh(&self, now: Instant) -> bool {
        if !self.range_ends_at_now() || self.load.is_loading() {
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
        self.hovered_bucket = None;
        self.drag_anchor = None;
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
        let window = (bucket_ts, bucket_ts.saturating_add(bucket_secs - 1));
        if self.replay_window == Some(window) {
            self.replay_window = None;
        } else {
            self.replay_window = Some(window);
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

    pub(super) fn next_generation(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.load.begin_loading();
        self.generation
    }

    pub(super) fn apply_load(&mut self, generation: u64, result: StatsLoad, now: Instant) -> bool {
        if self.generation != generation {
            return false;
        }
        self.load = result;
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
        Err(err) => return StatsLoad::Error(format!("{err:#}")),
    };

    match load_with_reader(&reader, range, group, selected_key, replay_window, now_unix) {
        Ok(load) => load,
        Err(err) => StatsLoad::Error(format!("{err:#}")),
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

    let ranking = reader.summary(query_range, group, &TrafficFilter::default(), None)?;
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

    let (total_up, total_down, unattributed_up, unattributed_down) = if !filtered {
        let attr_up = ranking.iter().fold(0u64, |acc, r| acc.saturating_add(r.up));
        let attr_down = ranking
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.down));
        let unattr_up = timeline
            .unattributed
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.up));
        let unattr_down = timeline
            .unattributed
            .iter()
            .fold(0u64, |acc, p| acc.saturating_add(p.down));
        (
            attr_up.saturating_add(unattr_up),
            attr_down.saturating_add(unattr_down),
            unattr_up,
            unattr_down,
        )
    } else {
        let up = timeline
            .series
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.total_up));
        let down = timeline
            .series
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.total_down));
        (up, down, 0, 0)
    };

    Ok(StatsLoad::Ready(StatsData {
        query_range,
        bucket_secs,
        ranking,
        timeline,
        connections,
        total_up,
        total_down,
        unattributed_up,
        unattributed_down,
        filtered,
    }))
}

/// 5 distinct hues for top series + 1 neutral tone for "其他".
/// Every entry exceeds WCAG 3:1 non-text contrast against both Default Light and Default Dark card surfaces.
pub(super) fn series_palette(is_dark: bool) -> [Hsla; 6] {
    if is_dark {
        [
            rgb(0x60a5fa).into(), // blue-400
            rgb(0x34d399).into(), // emerald-400
            rgb(0xfbbf24).into(), // amber-400
            rgb(0xa78bfa).into(), // violet-400
            rgb(0x22d3ee).into(), // cyan-400
            rgb(0x94a3b8).into(), // slate-400 ("其他")
        ]
    } else {
        [
            rgb(0x2563eb).into(), // blue-600
            rgb(0x059669).into(), // emerald-600
            rgb(0xc25e00).into(), // darkened amber for >=3.5:1 on #f5f5f5
            rgb(0x7c3aed).into(), // violet-600
            rgb(0x0891b2).into(), // cyan-600
            rgb(0x64748b).into(), // slate-500 ("其他")
        ]
    }
}

fn color_for_key(ranking: &[SummaryRow], key: &str, is_dark: bool) -> Hsla {
    let palette = series_palette(is_dark);
    if key == "other" {
        return palette[5];
    }
    match ranking.iter().position(|row| row.key == key) {
        Some(rank) if rank < TIMELINE_TOP_N => palette[rank],
        _ => palette[5],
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

fn format_clock_with_offset(ts: i64, offset_secs: i64, include_date: bool, include_secs: bool) -> String {
    let (_, m, d, hh, mm, ss) = civil_from_unix(ts.saturating_add(offset_secs));
    match (include_date, include_secs) {
        (true, true) => format!("{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}"),
        (true, false) => format!("{m:02}-{d:02} {hh:02}:{mm:02}"),
        (false, true) => format!("{hh:02}:{mm:02}:{ss:02}"),
        (false, false) => format!("{hh:02}:{mm:02}"),
    }
}

fn format_window_with_offset(start: i64, end_inclusive: i64, offset_secs: i64, include_date: bool) -> String {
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

fn bucket_readout_text(
    data: &StatsData,
    group: GroupBy,
    idx: usize,
    offset_secs: i64,
    include_date: bool,
) -> String {
    let Some(&bucket_ts) = data.timeline.buckets.get(idx) else {
        return String::new();
    };
    let win = format_window_with_offset(
        bucket_ts,
        bucket_ts.saturating_add(data.bucket_secs - 1),
        offset_secs,
        include_date,
    );
    let mut total = 0u64;
    let mut parts: Vec<(String, u64)> = Vec::new();
    for series in &data.timeline.series {
        if let Some(pt) = series.points.get(idx) {
            let bytes = pt.up.saturating_add(pt.down);
            if bytes > 0 {
                total = total.saturating_add(bytes);
                parts.push((
                    display_item_label(group, &series.key, &series.label),
                    bytes,
                ));
            }
        }
    }
    parts.sort_by(|a, b| b.1.cmp(&a.1));
    if total == 0 {
        return format!("{win} · 无流量");
    }
    let breakdown = parts
        .iter()
        .take(3)
        .map(|(label, bytes)| format!("{label} {}", controller::format_bytes(*bytes)))
        .collect::<Vec<_>>()
        .join(" · ");
    format!(
        "{win} · 合计 {}（{breakdown}）",
        controller::format_bytes(total)
    )
}

fn window_total_bytes(data: &StatsData, start: i64, end_inclusive: i64) -> u64 {
    let mut total = 0u64;
    for (idx, &ts) in data.timeline.buckets.iter().enumerate() {
        let bucket_end = ts.saturating_add(data.bucket_secs - 1);
        if ts <= end_inclusive && bucket_end >= start {
            for s in &data.timeline.series {
                if let Some(pt) = s.points.get(idx) {
                    total = total.saturating_add(pt.up).saturating_add(pt.down);
                }
            }
        }
    }
    total
}

impl AppView {
    pub(super) fn refresh_stats(&mut self, cx: &mut Context<Self>) {
        let generation = self.stats.next_generation();
        let range = self.stats.range;
        let group = self.stats.group;
        let selected_key = self.stats.selected_key.clone();
        let replay_window = self.stats.replay_window;
        cx.notify();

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
        let is_loading = self.stats.load.is_loading();
        let sidebar_w = if self.sidebar_compact { 64.0 } else { 216.0 };
        let content_w = (f32::from(window.viewport_size().width) - sidebar_w - 56.0).max(320.0);
        let narrow = content_w < NARROW_LAYOUT_BREAKPOINT;

        v_flex()
            .id("stats-page")
            .w_full()
            .min_w_0()
            .gap_4()
            .child(self.page_title(
                cx,
                theme,
                "统计",
                "统计说明",
                "这里记录经由 myproxy 代理的历史流量，按应用、Agent、目标主机或出站分组统计。点击或拖动时间线柱子可回放该时段的连接明细，点击排名项可联动过滤。",
            ))
            .child(self.stats_toolbar(entity.clone(), theme, is_loading))
            .child(match &self.stats.load {
                StatsLoad::Idle | StatsLoad::Loading(None) => empty_hint(
                    theme,
                    "正在读取统计数据…",
                )
                .into_any_element(),
                StatsLoad::Missing => empty_hint(theme, MISSING_DATA_COPY).into_any_element(),
                StatsLoad::Error(msg) => empty_hint_action(
                    theme,
                    &format!("读取统计数据失败：{msg}"),
                    Button::new("stats-retry")
                        .primary()
                        .small()
                        .label("重试")
                        .on_click({
                            let entity = entity.clone();
                            move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    this.refresh_stats(cx);
                                });
                            }
                        }),
                )
                .into_any_element(),
                StatsLoad::Ready(data) | StatsLoad::Loading(Some(data)) => self
                    .stats_content(cx, theme, data, narrow)
                    .into_any_element(),
            })
    }

    fn stats_toolbar(
        &self,
        entity: Entity<AppView>,
        theme: &Theme,
        is_loading: bool,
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
                        this.refresh_stats(cx);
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
                        this.refresh_stats(cx);
                    }
                });
            }
        });

        h_flex()
            .w_full()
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
                    .when(is_loading && self.stats.load.data().is_some(), |this| {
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
                                                this.refresh_stats(cx);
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
                            .disabled(is_loading)
                            .on_click(move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    this.refresh_stats(cx);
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
    ) -> impl IntoElement {
        let up_text = controller::format_bytes(data.total_up);
        let down_text = controller::format_bytes(data.total_down);
        let total_text = controller::format_bytes(data.total_bytes());
        let unattr_text = if data.filtered {
            "—".to_string()
        } else {
            controller::format_bytes(data.unattributed_bytes())
        };

        let no_data_in_range =
            data.ranking.is_empty() && data.total_bytes() == 0 && data.connections.is_empty();

        v_flex()
            .w_full()
            .min_w_0()
            .gap_4()
            .child(
                h_flex()
                    .gap_3()
                    .flex_wrap()
                    .child(metric(theme, "上传", &up_text))
                    .child(metric(theme, "下载", &down_text))
                    .child(metric(theme, "合计", &total_text))
                    .child(metric(theme, "未归属", &unattr_text)),
            )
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
                this.child(self.stats_timeline_panel(cx, theme, data))
                    .child(self.stats_bottom_section(cx, theme, data, narrow))
            })
    }

    fn stats_timeline_panel(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        data: &StatsData,
    ) -> impl IntoElement {
        let entity = cx.entity();
        let is_dark = theme.is_dark();
        let muted_fg = theme.muted_foreground;
        let mono = theme.mono_font_family.clone();
        let include_date = self.stats.range.includes_date();
        let offset_secs = local_utc_offset_secs(data.query_range.to);
        let bucket_count = data.timeline.buckets.len();
        let max_bytes = bucket_max_bytes(&data.timeline);

        let readout = if let Some(idx) = self.stats.hovered_bucket {
            bucket_readout_text(data, self.stats.group, idx, offset_secs, include_date)
        } else if let Some((start, end)) = self.stats.replay_window {
            let win = format_window_with_offset(start, end, offset_secs, include_date);
            let bytes = window_total_bytes(data, start, end);
            format!(
                "已选回放时段 {win} · 合计 {}",
                controller::format_bytes(bytes)
            )
        } else {
            "点击或拖动柱子选择回放时段，再次点击取消".to_string()
        };

        let replay_badge = self.stats.replay_window.map(|(start, end)| {
            format!(
                "回放 · {}",
                format_window_with_offset(start, end, offset_secs, include_date)
            )
        });

        // Precompute stacked bar segments per bucket for O(n) canvas painting.
        let series_colors: Vec<Hsla> = data
            .timeline
            .series
            .iter()
            .map(|s| color_for_key(&data.ranking, &s.key, is_dark))
            .collect();
        let per_bucket_segments: Arc<Vec<Vec<(u64, Hsla)>>> = Arc::new(
            (0..bucket_count)
                .map(|i| {
                    let mut segs = Vec::new();
                    for (s_idx, s) in data.timeline.series.iter().enumerate() {
                        if let Some(pt) = s.points.get(i) {
                            let bytes = pt.up.saturating_add(pt.down);
                            if bytes > 0 {
                                segs.push((bytes, series_colors[s_idx]));
                            }
                        }
                    }
                    segs
                })
                .collect(),
        );
        let buckets_arc: Arc<Vec<i64>> = Arc::new(data.timeline.buckets.clone());
        let bucket_secs = data.bucket_secs;
        let replay_window = self.stats.replay_window;
        let hovered_bucket = self.stats.hovered_bucket;
        let drag_range = match (self.stats.drag_anchor, self.stats.hovered_bucket) {
            (Some(a), Some(b)) => Some((a.min(b), a.max(b))),
            (Some(a), None) => Some((a, a)),
            _ => None,
        };
        let chart_bounds_cell = Rc::clone(&self.stats.chart_bounds);
        let grid_color = theme.border.opacity(0.45);
        let hover_band = theme_ext::row_hover(theme).opacity(0.75);
        let replay_band = theme.primary.opacity(0.14);
        let replay_tick = theme.primary;

        let chart_canvas = canvas(
            {
                let bounds_cell = Rc::clone(&chart_bounds_cell);
                move |bounds, _window, _cx| {
                    bounds_cell.set(Some(bounds));
                }
            },
            {
                let segments = Arc::clone(&per_bucket_segments);
                let buckets = Arc::clone(&buckets_arc);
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

                        let in_drag = drag_range.is_some_and(|(lo, hi)| i >= lo && i <= hi);
                        let in_replay = replay_window.is_some_and(|(start, end)| {
                            let ts = buckets[i];
                            let b_end = ts.saturating_add(bucket_secs - 1);
                            ts <= end && b_end >= start
                        });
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
                        } else if hovered_bucket == Some(i) {
                            window.paint_quad(fill(
                                Bounds {
                                    origin: point(px(slot_x), bounds.origin.y),
                                    size: size(px(slot_w.max(1.0)), bounds.size.height),
                                },
                                hover_band,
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
                        for (s_pos, &(bytes, color)) in segs.iter().enumerate() {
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

        // Build up to 5 evenly spaced X-axis time labels.
        let tick_labels: Vec<String> = if bucket_count == 0 {
            Vec::new()
        } else {
            let ticks = 5usize.min(bucket_count);
            (0..ticks)
                .map(|t| {
                    let idx = if ticks <= 1 {
                        0
                    } else {
                        t * (bucket_count - 1) / (ticks - 1)
                    };
                    format_clock_with_offset(
                        data.timeline.buckets[idx],
                        offset_secs,
                        include_date,
                        false,
                    )
                })
                .collect()
        };

        let legend_items: Vec<(String, String, Hsla)> = data
            .timeline
            .series
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let label = display_item_label(self.stats.group, &s.key, &s.label);
                let bytes = controller::format_bytes(s.total_up.saturating_add(s.total_down));
                (label, bytes, series_colors[i])
            })
            .collect();

        let interactive_chart = div()
            .id("stats-timeline-chart")
            .relative()
            .w_full()
            .h(px(CHART_HEIGHT_PX))
            .cursor_pointer()
            .on_hover(cx.listener(|this, hovered: &bool, _window, cx| {
                if !*hovered && this.stats.drag_anchor.is_none() && this.stats.hovered_bucket.is_some() {
                    this.stats.hovered_bucket = None;
                    cx.notify();
                }
            }))
            .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _window, cx| {
                let idx = hit_test_bucket(
                    event.position.x,
                    this.stats.chart_bounds.get(),
                    bucket_count,
                );
                if this.stats.hovered_bucket != idx {
                    this.stats.hovered_bucket = idx;
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, event: &MouseDownEvent, _window, cx| {
                    if let Some(idx) = hit_test_bucket(
                        event.position.x,
                        this.stats.chart_bounds.get(),
                        bucket_count,
                    ) {
                        this.stats.drag_anchor = Some(idx);
                        this.stats.hovered_bucket = Some(idx);
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener({
                    let buckets = Arc::clone(&buckets_arc);
                    move |this, event: &MouseUpEvent, _window, cx| {
                        let Some(anchor) = this.stats.drag_anchor.take() else {
                            return;
                        };
                        let end = hit_test_bucket(
                            event.position.x,
                            this.stats.chart_bounds.get(),
                            buckets.len(),
                        )
                        .or(this.stats.hovered_bucket)
                        .unwrap_or(anchor);
                        if let (Some(&start_ts), Some(&end_ts)) =
                            (buckets.get(anchor), buckets.get(end))
                        {
                            this.stats
                                .set_bucket_span_replay(start_ts, end_ts, bucket_secs);
                            this.refresh_stats(cx);
                        }
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener({
                    let buckets = Arc::clone(&buckets_arc);
                    move |this, _event: &MouseUpEvent, _window, cx| {
                        let Some(anchor) = this.stats.drag_anchor.take() else {
                            return;
                        };
                        let end = this.stats.hovered_bucket.unwrap_or(anchor);
                        if let (Some(&start_ts), Some(&end_ts)) =
                            (buckets.get(anchor), buckets.get(end))
                        {
                            this.stats
                                .set_bucket_span_replay(start_ts, end_ts, bucket_secs);
                            this.refresh_stats(cx);
                        }
                    }
                }),
            )
            .child(chart_canvas)
            .when(max_bytes > 0, |this| {
                this.child(
                    div()
                        .absolute()
                        .top(px(2.))
                        .right(px(4.))
                        .px_1()
                        .rounded(px(4.))
                        .bg(theme.group_box.opacity(0.85))
                        .text_xs()
                        .font_family(mono.clone())
                        .text_color(muted_fg)
                        .child(controller::format_bytes(max_bytes)),
                )
            });

        surface(theme)
            .id("stats-timeline-panel")
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .flex_wrap()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .flex_wrap()
                            .child(div().text_sm().font_semibold().child("流量时间线"))
                            .child(outline_pill(theme, self.stats.range.bucket_label()))
                            .when_some(replay_badge, |this, badge| {
                                let entity = entity.clone();
                                this.child(pill(theme, &badge, theme.primary)).child(
                                    Button::new("stats-clear-replay-top")
                                        .small()
                                        .ghost()
                                        .label("清除回放")
                                        .on_click(move |_, _, app| {
                                            entity.update(app, |this, cx| {
                                                this.stats.replay_window = None;
                                                this.refresh_stats(cx);
                                            });
                                        }),
                                )
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_family(mono.clone())
                            .text_color(if self.stats.hovered_bucket.is_some() {
                                theme.foreground
                            } else {
                                muted_fg
                            })
                            .child(readout),
                    ),
            )
            .child(interactive_chart)
            .when(!tick_labels.is_empty(), |this| {
                this.child(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .children(tick_labels.into_iter().map(|label| {
                            div()
                                .text_xs()
                                .font_family(mono.clone())
                                .text_color(muted_fg)
                                .child(label)
                        })),
                )
            })
            .when(!legend_items.is_empty(), |this| {
                this.child(
                    h_flex()
                        .w_full()
                        .gap_3()
                        .flex_wrap()
                        .children(legend_items.into_iter().map(|(label, bytes, color)| {
                            h_flex()
                                .items_center()
                                .gap_1()
                                .child(div().size_2().rounded_full().bg(color))
                                .child(div().text_xs().text_color(theme.foreground).child(label))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family(mono.clone())
                                        .text_color(muted_fg)
                                        .child(bytes),
                                )
                        })),
                )
            })
    }

    fn stats_bottom_section(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        data: &StatsData,
        narrow: bool,
    ) -> impl IntoElement {
        let ranking_panel = self.stats_ranking_panel(cx, theme, data, narrow);
        let replay_panel = self.stats_replay_panel(cx, theme, data);

        if narrow {
            v_flex()
                .w_full()
                .min_w_0()
                .gap_4()
                .child(ranking_panel)
                .child(replay_panel)
                .into_any_element()
        } else {
            h_flex()
                .w_full()
                .min_w_0()
                .items_start()
                .gap_4()
                .child(ranking_panel)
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
    ) -> impl IntoElement {
        let entity = cx.entity();
        let is_dark = theme.is_dark();
        let muted_fg = theme.muted_foreground;
        let hover = theme_ext::row_hover(theme);
        let selected_border = theme_ext::selection_border(theme);
        let mono = theme.mono_font_family.clone();
        let max_row_bytes = data
            .ranking
            .first()
            .map(SummaryRow::total_bytes)
            .unwrap_or(0)
            .max(1);
        let selected_label = self.stats.selected_label(data);

        let container = if narrow {
            surface(theme).w_full().min_w_0()
        } else {
            surface(theme).w(px(336.)).min_w(px(280.)).flex_shrink_0()
        };

        container
            .id("stats-ranking-panel")
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_sm().font_semibold().child("流量排名"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(muted_fg)
                                    .child(format!("{} 项", data.ranking.len())),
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
                                        this.refresh_stats(cx);
                                    });
                                }),
                        )
                    }),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(muted_fg)
                    .child("点击一项可过滤时间线与连接明细，再次点击取消。"),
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
                this.child(
                    v_flex()
                        .id("stats-ranking-list")
                        .w_full()
                        .max_h(px(420.))
                        .overflow_y_scroll()
                        .gap_2()
                        .children(data.ranking.iter().enumerate().map(|(rank, row)| {
                            let is_selected =
                                self.stats.selected_key.as_deref() == Some(row.key.as_str());
                            let color = if rank < TIMELINE_TOP_N {
                                series_palette(is_dark)[rank]
                            } else {
                                series_palette(is_dark)[5]
                            };
                            let label =
                                display_item_label(self.stats.group, &row.key, &row.label);
                            let tooltip_label = label.clone();
                            let ratio =
                                (row.total_bytes() as f32 / max_row_bytes as f32).clamp(0.02, 1.0);
                            let key = row.key.clone();
                            let entity = entity.clone();

                            v_flex()
                                .id(SharedString::from(format!("stats-rank-{rank}")))
                                .w_full()
                                .px_3()
                                .py_2()
                                .gap_1()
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
                                        this.refresh_stats(cx);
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
                                                .child(
                                                    div()
                                                        .size_2()
                                                        .flex_shrink_0()
                                                        .rounded_full()
                                                        .bg(color),
                                                )
                                                .child(
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "stats-rank-label-{rank}"
                                                        )))
                                                        .min_w_0()
                                                        .overflow_hidden()
                                                        .whitespace_nowrap()
                                                        .text_ellipsis()
                                                        .text_xs()
                                                        .font_semibold()
                                                        .tooltip(move |window, cx| {
                                                            Tooltip::new(tooltip_label.clone())
                                                                .build(window, cx)
                                                        })
                                                        .child(label),
                                                )
                                                .when_some(row.agent, |this, agent| {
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
                                                .font_family(mono.clone())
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
                                )
                        })),
                )
            })
    }

    fn stats_replay_panel(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        data: &StatsData,
    ) -> impl IntoElement {
        let entity = cx.entity();
        let muted_fg = theme.muted_foreground;
        let include_date = self.stats.range.includes_date();
        let offset_secs = local_utc_offset_secs(data.query_range.to);
        let now_unix = data.query_range.to;
        let conn_count = data.connections.len();
        let count_text = if conn_count >= REPLAY_CONNECTIONS_LIMIT {
            format!("前 {REPLAY_CONNECTIONS_LIMIT} 条（按流量排序）")
        } else {
            format!("共 {conn_count} 条")
        };

        let scope_text = match (self.stats.replay_window, self.stats.selected_label(data)) {
            (Some((start, end)), Some(label)) => format!(
                "回放 {} · 筛选 {}",
                format_window_with_offset(start, end, offset_secs, include_date),
                label
            ),
            (Some((start, end)), None) => format!(
                "回放时段 {}",
                format_window_with_offset(start, end, offset_secs, include_date)
            ),
            (None, Some(label)) => format!("最近 {} · 筛选 {label}", self.stats.range.label()),
            (None, None) => format!("最近 {} · 按总流量降序", self.stats.range.label()),
        };

        let list_h = px(((conn_count as f32) * (REPLAY_ROW_HEIGHT_PX + 6.0)).clamp(120.0, 420.0));

        surface(theme)
            .id("stats-replay-panel")
            .flex_1()
            .min_w_0()
            .w_full()
            .p_4()
            .gap_3()
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .flex_wrap()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_sm().font_semibold().child("连接明细"))
                            .child(div().text_xs().text_color(muted_fg).child(count_text)),
                    )
                    .child(div().text_xs().text_color(muted_fg).child(scope_text)),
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
                                        this.refresh_stats(cx);
                                    }
                                });
                            }),
                    ))
                } else {
                    this.child(empty_hint(theme, "该时间范围内没有可回放的连接记录。"))
                }
            })
            .when(conn_count > 0, |this| {
                this.child(
                    uniform_list(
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
                    .h(list_h)
                    .w_full(),
                )
            })
    }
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
            .gap_1()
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
                            .when_some(conn.agent, |this, agent| {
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
        format_clock_with_offset, format_duration_zh, format_window_with_offset, hit_test_bucket,
        load_stats_snapshot, series_palette, StatsData, StatsLoad, StatsRange, StatsState,
    };
    use gpui_kit::{point, px, rgb, size, Bounds, Hsla};
    use myproxy::theme_ext;
    use myproxy::traffic::model::{AgentKind, AppIdentity, GroupBy, Inbound, TimeRange, Timeline};
    use myproxy::traffic::store::{BucketDelta, ConnectionUpsert, TickWrite, TrafficStore};
    use std::path::Path;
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

    #[test]
    fn stats_state_transitions_preserve_previous_data_while_loading_and_reject_stale_gen() {
        let mut state = StatsState::default();
        assert_eq!(state.range, StatsRange::Day);
        assert_eq!(state.group, GroupBy::App);
        assert!(state.should_auto_refresh(Instant::now()));

        let g1 = state.next_generation();
        assert!(state.load.is_loading());
        assert!(state.load.data().is_none());
        assert!(!state.should_auto_refresh(Instant::now()));

        let dummy = StatsData {
            query_range: TimeRange::new(1000, 2000).unwrap(),
            bucket_secs: 300,
            ranking: vec![],
            timeline: Timeline::empty(300),
            connections: vec![],
            total_up: 100,
            total_down: 200,
            unattributed_up: 10,
            unattributed_down: 20,
            filtered: false,
        };
        let t0 = Instant::now();
        assert!(state.apply_load(g1, StatsLoad::Ready(dummy.clone()), t0));
        assert_eq!(state.load.data().unwrap().total_bytes(), 300);
        assert!(!state.should_auto_refresh(t0 + Duration::from_secs(5)));
        assert!(state.should_auto_refresh(t0 + Duration::from_secs(10)));

        // Starting a refresh keeps previous data visible.
        let g2 = state.next_generation();
        assert!(state.load.is_loading());
        assert_eq!(state.load.data().unwrap().total_bytes(), 300);

        // Stale generation is ignored.
        assert!(!state.apply_load(g1, StatsLoad::Missing, t0 + Duration::from_secs(11)));
        assert!(state.load.is_loading());

        // Current generation applies cleanly.
        assert!(state.apply_load(g2, StatsLoad::Ready(dummy), t0 + Duration::from_secs(12)));
        assert!(!state.load.is_loading());
    }

    #[test]
    fn stats_state_toggles_selection_replay_and_resets_across_range_and_group() {
        let mut state = StatsState::default();
        state.toggle_selected_key("claude".into());
        assert_eq!(state.selected_key.as_deref(), Some("claude"));
        state.toggle_selected_key("claude".into());
        assert_eq!(state.selected_key, None);

        state.toggle_bucket_replay(1800, 300);
        assert_eq!(state.replay_window, Some((1800, 2099)));
        state.toggle_bucket_replay(1800, 300);
        assert_eq!(state.replay_window, None);

        state.set_bucket_span_replay(2400, 1800, 300);
        assert_eq!(state.replay_window, Some((1800, 2699)));

        // Changing group clears selected_key but keeps replay_window.
        state.toggle_selected_key("claude".into());
        assert!(state.set_group(GroupBy::Host));
        assert_eq!(state.selected_key, None);
        assert_eq!(state.replay_window, Some((1800, 2699)));

        // Changing range clears replay_window.
        assert!(state.set_range(StatsRange::Hour));
        assert_eq!(state.replay_window, None);
    }

    #[test]
    fn series_palette_passes_non_text_contrast_in_light_and_dark() {
        let light_surface: Hsla = rgb(0xf5f5f5).into();
        let dark_surface: Hsla = rgb(0x0a0a0a).into();
        for (idx, color) in series_palette(false).into_iter().enumerate() {
            let ratio = theme_ext::contrast_ratio(color, light_surface);
            assert!(
                ratio >= 3.0,
                "light palette[{idx}] contrast {ratio:.2} < 3.0"
            );
        }
        for (idx, color) in series_palette(true).into_iter().enumerate() {
            let ratio = theme_ext::contrast_ratio(color, dark_surface);
            assert!(
                ratio >= 3.0,
                "dark palette[{idx}] contrast {ratio:.2} < 3.0"
            );
        }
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
    fn load_stats_snapshot_handles_missing_empty_seeded_filtered_and_replay() {
        let missing = temp_db("missing");
        assert!(matches!(
            load_stats_snapshot(Some(&missing), StatsRange::Day, GroupBy::App, None, None, 1_800_000_000),
            StatsLoad::Missing
        ));

        let path = temp_db("seeded");
        let mut store = TrafficStore::open_writer(&path).unwrap();
        // Empty schema DB -> Missing
        assert!(matches!(
            load_stats_snapshot(Some(&path), StatsRange::Day, GroupBy::App, None, None, 1_800_000_000),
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
                bucket_deltas: vec![
                    BucketDelta {
                        app: claude.key.clone(),
                        host: "api.anthropic.com".into(),
                        chain: "PROXY → JP".into(),
                        inbound: Inbound::Mixed,
                        up: 1000,
                        down: 4000,
                    },
                    BucketDelta {
                        app: safari.key.clone(),
                        host: "apple.com".into(),
                        chain: "DIRECT".into(),
                        inbound: Inbound::Extension,
                        up: 200,
                        down: 800,
                    },
                ],
                total_up_delta: 1500,
                total_down_delta: 5500,
                apps: vec![claude.clone(), safari.clone()],
                upserts: vec![
                    ConnectionUpsert {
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
                    },
                    ConnectionUpsert {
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
                    },
                ],
                closes: vec![],
            })
            .unwrap();

        // Unfiltered load
        let loaded = load_stats_snapshot(Some(&path), StatsRange::Hour, GroupBy::App, None, None, now);
        let StatsLoad::Ready(data) = loaded else {
            panic!("expected Ready");
        };
        assert_eq!(data.ranking.len(), 2);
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

        // Replay window narrowing to c-claude only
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

        cleanup(&path);
    }
}
