use crate::runtime_client::RuntimeClient;
use crate::runtime_labels::{automatic_proxy_status, runtime_dns_label};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use gpui_kit::component::button::{
    Button, ButtonGroup, ButtonVariant, ButtonVariants as _, Toggle, ToggleGroup,
    ToggleVariants as _,
};
use gpui_kit::component::dialog::{Cancel, Confirm, DialogButtonProps, DialogFooter};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::menu::{ContextMenuExt, DropdownMenu, PopupMenu, PopupMenuItem};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{
    h_flex, v_flex, ActiveTheme, Colorize, Disableable, Icon, IconName, Root, Selectable, Sizable,
    StyledExt, Theme, TitleBar, WindowExt,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::KeyDownEvent;
use gpui_kit::*;
use myproxy::catalog::{self, Catalog};
use myproxy::controller::{
    self, ConnectionColumn, ConnectionFilters, LiveGroup, LiveNeed, TrafficSnapshot, TrafficTotals,
};
use myproxy::host_control::UiStateSnapshot;
use myproxy::log;
use myproxy::network_extension::{Phase, RuntimeStatus};
use myproxy::setup::{self, SetupNext};
use myproxy::strategy::{
    join_list, parse_list, Group, InboundMode, Matcher, RoutingProfile, RuleSet, Strategy,
    Subscription as StrategySubscription, SubscriptionPatch, GLOBAL_GROUP,
};
use myproxy::supervisor::{CoreHealth, OperationState, RuntimeIdentity};
use myproxy::tailscale::TailscaleState;
use myproxy::theme_ext;
use myproxy::updates::{self, UpdateChannel};

use crate::appearance::Appearance;

#[path = "ui_stats.rs"]
mod stats;

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleDraftKind {
    App,
    Exact,
    Suffix,
    Keyword,
    Cidr,
}

impl RuleDraftKind {
    const ALL: [Self; 5] = [
        Self::App,
        Self::Exact,
        Self::Suffix,
        Self::Keyword,
        Self::Cidr,
    ];

    fn from_matcher(matcher: &Matcher) -> Self {
        match matcher.kind.as_str() {
            "app" => Self::App,
            "keyword" => Self::Keyword,
            "domain" => Self::Exact,
            "cidr" => Self::Cidr,
            _ => Self::Suffix,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::App => "进程",
            Self::Exact => "域名",
            Self::Suffix => "后缀",
            Self::Keyword => "关键字",
            Self::Cidr => "网段",
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            Self::App => "进程名，例如 Arc",
            Self::Exact => "apple.com",
            Self::Suffix => "apple.com，匹配其子域",
            Self::Keyword => "关键字，例如 google",
            Self::Cidr => "149.154.160.0/20",
        }
    }

    fn into_matcher(self, match_value: String) -> Matcher {
        match self {
            Self::App => Matcher::app(match_value),
            Self::Exact => Matcher::domain(match_value),
            Self::Suffix => Matcher::suffix(match_value),
            Self::Keyword => Matcher::keyword(match_value),
            Self::Cidr => Matcher::cidr(match_value),
        }
    }
}

#[derive(Clone)]
struct ViaChoice {
    value: String,
    label: String,
    section: u8,
}

const REGION_PRESETS: &[(&str, &[&str])] = &[
    ("JP", &["jp", "日", "tokyo", "东京"]),
    ("US", &["us", "美"]),
    ("HK", &["hk", "港"]),
    ("TW", &["tw", "台"]),
];

use myproxy::endpoints::MAX_MIXED_PORT;

struct GroupEditor {
    parent: Entity<AppView>,
    edit_id: Option<String>,
    notice: String,
    all_nodes: bool,
    kind: String,
    name: Entity<InputState>,
    sources: Entity<InputState>,
    contains: Entity<InputState>,
    excludes: Entity<InputState>,
    include: Vec<String>,
    blocked: Vec<String>,
    selected: String,
    member_query: Entity<InputState>,
    member_limit: usize,
    advanced_expanded: bool,
}

impl GroupEditor {
    fn new(
        parent: Entity<AppView>,
        existing: Option<Group>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let edit_id = existing.as_ref().map(|g| g.id.clone());
        let all_nodes = existing.as_ref().map(|g| g.all_nodes).unwrap_or(false);
        let kind = existing
            .as_ref()
            .map(|g| match g.kind.as_str() {
                "url-test" => "url-test",
                "fallback" => "fallback",
                _ => "select",
            })
            .unwrap_or("select")
            .to_string();
        let include = existing
            .as_ref()
            .map(|g| g.include.clone())
            .unwrap_or_default();
        let blocked = existing
            .as_ref()
            .map(|g| g.exclude.clone())
            .unwrap_or_default();
        let name = existing
            .as_ref()
            .map(|g| g.name.clone())
            .unwrap_or_default();
        let sources = existing
            .as_ref()
            .map(|g| join_list(&g.sources))
            .unwrap_or_default();
        let contains = existing
            .as_ref()
            .map(|g| join_list(&g.name_contains))
            .unwrap_or_default();
        let excludes = existing
            .as_ref()
            .map(|g| join_list(&g.name_excludes))
            .unwrap_or_default();
        let selected = existing
            .as_ref()
            .map(|g| g.selected.clone())
            .unwrap_or_default();
        let advanced_expanded = existing.as_ref().is_some_and(|group| {
            !group.sources.is_empty()
                || !group.name_contains.is_empty()
                || !group.name_excludes.is_empty()
        });
        let name = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("组名")
                .default_value(name)
        });
        let sources = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("来源：空=任意订阅")
                .default_value(sources)
        });
        let contains = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("名称含：jp, tokyo, 日 或 JP*")
                .default_value(contains)
        });
        let excludes = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("名称不含：IEPL, x0.1")
                .default_value(excludes)
        });
        cx.observe(&sources, |_, _, cx| cx.notify()).detach();
        cx.observe(&contains, |_, _, cx| cx.notify()).detach();
        cx.observe(&excludes, |_, _, cx| cx.notify()).detach();
        let member_query = cx.new(|cx| InputState::new(window, cx).placeholder("搜索预览节点…"));
        cx.observe(&member_query, |this, _, cx| {
            this.member_limit = 80;
            cx.notify();
        })
        .detach();
        Self {
            member_query,
            member_limit: 80,
            advanced_expanded,
            parent,
            edit_id,
            notice: String::new(),
            all_nodes,
            kind,
            name,
            sources,
            contains,
            excludes,
            include,
            blocked,
            selected,
        }
    }

    fn set_list_value(
        input: &Entity<InputState>,
        parts: &[String],
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let text = join_list(parts);
        input.update(cx, |i, cx| {
            i.set_value(text, window, cx);
        });
    }

    fn draft(&self, cx: &App) -> Group {
        Group {
            id: self.edit_id.clone().unwrap_or_default(),
            name: self.name.read(cx).value().trim().to_string(),
            kind: self.kind.clone(),
            all_nodes: self.all_nodes,
            sources: parse_list(&self.sources.read(cx).value()),
            name_contains: parse_list(&self.contains.read(cx).value()),
            name_excludes: parse_list(&self.excludes.read(cx).value()),
            include: self.include.clone(),
            exclude: self.blocked.clone(),
            selected: self.selected.clone(),
            filter: String::new(),
        }
    }

    fn commit(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let mut next = self.draft(cx);
        if next.name.is_empty() {
            self.notice = "需要组名。".into();
            self.name.read(cx).focus_handle(cx).focus(window, cx);
            cx.notify();
            return false;
        }
        let edit_id = self.edit_id.clone();
        let result = self.parent.update(cx, |parent, cx| {
            let previous = parent.strategy.clone();
            if let Some(id) = &edit_id {
                parent
                    .strategy
                    .update_group(id, next)
                    .map_err(|err| format!("保存失败：{err}"))?;
            } else {
                next.id = uuid::Uuid::new_v4().to_string();
                parent.strategy.add_group(next);
            }
            if parent.persist_and_apply(cx) {
                parent.group_modal_open = false;
                parent.group_edit_id = None;
                parent.status = if edit_id.is_some() {
                    "节点组已保存，正在应用…".into()
                } else {
                    "节点组已添加，正在应用…".into()
                };
                cx.notify();
                Ok(())
            } else {
                parent.strategy = previous;
                Err(parent.status.clone())
            }
        });
        match result {
            Ok(()) => true,
            Err(msg) => {
                self.notice = msg;
                cx.notify();
                false
            }
        }
    }

    fn toggle_source(&mut self, name: &str, window: &mut Window, cx: &mut Context<Self>) {
        let mut sources = parse_list(&self.sources.read(cx).value());
        if sources.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            sources.retain(|s| !s.eq_ignore_ascii_case(name));
        } else {
            sources.push(name.to_string());
        }
        Self::set_list_value(&self.sources, &sources, window, cx);
    }

    fn remove_token(
        input: &Entity<InputState>,
        token: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut parts = parse_list(&input.read(cx).value());
        parts.retain(|p| p != token);
        Self::set_list_value(input, &parts, window, cx);
    }

    fn append_contains(&mut self, tokens: &[&str], window: &mut Window, cx: &mut Context<Self>) {
        let mut parts = parse_list(&self.contains.read(cx).value());
        for token in tokens {
            if !parts.iter().any(|p| p.eq_ignore_ascii_case(token)) {
                parts.push((*token).to_string());
            }
        }
        self.all_nodes = false;
        Self::set_list_value(&self.contains, &parts, window, cx);
    }

    fn pin_member(&mut self, name: &str) {
        self.blocked.retain(|n| n != name);
        if !self.include.iter().any(|n| n == name) {
            self.include.push(name.to_string());
        }
        self.notice = format!("已钉住 {name}。保存后生效。");
    }

    fn block_member(&mut self, name: &str) {
        self.include.retain(|n| n != name);
        if !self.blocked.iter().any(|n| n == name) {
            self.blocked.push(name.to_string());
        }
        self.notice = format!("已排除 {name}。保存后生效。");
    }

    fn unpin_member(&mut self, name: &str) {
        self.include.retain(|n| n != name);
        self.notice = format!("取消钉住 {name}。");
    }

    fn move_pin(&mut self, name: &str, delta: i32) {
        let Some(ix) = self.include.iter().position(|n| n == name) else {
            return;
        };
        let to = ix as i32 + delta;
        if to < 0 || to >= self.include.len() as i32 {
            return;
        }
        let item = self.include.remove(ix);
        self.include.insert(to as usize, item);
        self.notice = "已调整钉住优先度。保存后生效。".into();
    }

    fn unblock_member(&mut self, name: &str) {
        self.blocked.retain(|n| n != name);
        self.notice = format!("取消排除 {name}。");
    }
}

// Group resolution already removes every exact exclusion, including pins.
fn group_preview<'a>(
    members: &'a [String],
    blocked: &'a [String],
    fallback: bool,
    query: &str,
    limit: usize,
) -> (Vec<(&'a String, bool, Option<usize>)>, usize) {
    let mut matches = members
        .iter()
        .enumerate()
        .map(|(ix, name)| (name, false, fallback.then_some(ix + 1)))
        .chain(blocked.iter().map(|name| (name, true, None)))
        .filter(|(name, _, _)| query.is_empty() || name.to_lowercase().contains(query));
    let visible: Vec<_> = matches.by_ref().take(limit).collect();
    let total = if query.is_empty() {
        members.len() + blocked.len()
    } else {
        visible.len() + matches.count()
    };
    (visible, total)
}

impl Render for GroupEditor {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let entity = cx.entity();
        let parent = self.parent.read(cx);
        let theme = cx.theme().clone();
        let draft = self.draft(cx);
        let started = Instant::now();
        let members = catalog::resolve_group_members(&draft, &parent.catalog);
        let resolve_ms = started.elapsed().as_millis();
        if resolve_ms >= 8 {
            log::debug(
                "ui",
                format!(
                    "group preview resolve {} members in {resolve_ms}ms",
                    members.len()
                ),
            );
        }
        let contains = &draft.name_contains;
        let excludes = &draft.name_excludes;
        let sources = &draft.sources;
        let muted_fg = theme.muted_foreground;
        let border = theme.border;
        let radius = theme.radius;
        let group_box = theme.group_box;
        let subscriptions = &parent.strategy.subscriptions;
        let query = self.member_query.read(cx).value().trim().to_lowercase();
        let (preview, total) = group_preview(
            &members,
            &self.blocked,
            self.kind == "fallback",
            &query,
            self.member_limit,
        );

        v_flex()
            .gap_3()
            .when(!self.notice.is_empty(), |this| {
                this.child(
                    div()
                        .text_xs()
                        .text_color(theme_ext::warning_text(&theme))
                        .child(self.notice.clone()),
                )
            })
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(v_flex().gap_1().w(px(160.)).child(div().text_xs().child("组名")).child(Input::new(&self.name)))
                    .child({
                        let entity = entity.clone();
                        let mut group = ButtonGroup::new("group-mode").compact().outline().small();
                        group = group
                            .child(
                                Button::new("group-mode-match")
                                    .small()
                                    .label("按筛选")
                                    .selected(!self.all_nodes),
                            )
                            .child(
                                Button::new("group-mode-all")
                                    .small()
                                    .label("全部")
                                    .selected(self.all_nodes),
                            );
                        group.on_click(move |ixs, _, app| {
                            let Some(&ix) = ixs.first() else {
                                return;
                            };
                            entity.update(app, |this, cx| {
                                this.all_nodes = ix == 1;
                                cx.notify();
                            });
                        })
                    }),
            )
            .child({
                let entity = entity.clone();
                Button::new("toggle-group-filters")
                    .small()
                    .secondary()
                    .label(if self.advanced_expanded {
                        "收起筛选条件"
                    } else {
                        "更多筛选条件"
                    })
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.advanced_expanded = !this.advanced_expanded;
                            cx.notify();
                        });
                    })
            })
            .child(
                h_flex()
                    .gap_1()
                    .items_center()
                    .flex_wrap()
                    .child(div().text_xs().text_color(muted_fg).child("策略"))
                    .child({
                        let entity = entity.clone();
                        let mut group = ButtonGroup::new("group-kind").compact().outline().small();
                        group = group
                            .child(
                                Button::new("group-kind-select")
                                    .small()
                                    .label("手动选择")
                                    .selected(self.kind != "fallback" && self.kind != "url-test"),
                            )
                            .child(
                                Button::new("group-kind-fallback")
                                    .small()
                                    .label("自动切换（不可用则下一个）")
                                    .selected(self.kind == "fallback"),
                            )
                            .child(
                                Button::new("group-kind-url")
                                    .small()
                                    .label("延迟最低")
                                    .selected(self.kind == "url-test"),
                            );
                        group.on_click(move |ixs, _, app| {
                            let Some(&ix) = ixs.first() else {
                                return;
                            };
                            entity.update(app, |this, cx| {
                                this.kind = match ix {
                                    1 => "fallback".into(),
                                    2 => "url-test".into(),
                                    _ => "select".into(),
                                };
                                cx.notify();
                            });
                        })
                    }),
            )
            .when(self.advanced_expanded, |this| this.child(
                h_flex()
                    .gap_1()
                    .items_center()
                    .flex_wrap()
                    .child(div().text_xs().text_color(muted_fg).child("来源"))
                    .child({
                        let entity = entity.clone();
                        Button::new("src-any")
                            .small()
                            .label("任意")
                            .selected(sources.is_empty())
                            .on_click(move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    GroupEditor::set_list_value(&this.sources, &[], window, cx);
                                    cx.notify();
                                });
                            })
                    })
                    .children(subscriptions.iter().map(|sub| {
                        let entity = entity.clone();
                        let name = sub.name.clone();
                        let selected = sources.iter().any(|s| s.eq_ignore_ascii_case(&name));
                        Button::new(SharedString::from(format!("src-{name}")))
                            .small()
                            .label(name.clone())
                            .selected(selected)
                            .on_click(move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    this.toggle_source(&name, window, cx);
                                    cx.notify();
                                });
                            })
                    })),
            ))
            .when(self.advanced_expanded, |this| this.child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(v_flex().gap_1().flex_1().min_w_0().child(div().text_xs().child("名称包含")).child(Input::new(&self.contains)))
                    .children(REGION_PRESETS.iter().map(|(label, tokens)| {
                        let entity = entity.clone();
                        let tokens: Vec<String> = tokens.iter().map(|t| (*t).to_string()).collect();
                        Button::new(SharedString::from(format!("region-{label}")))
                            .small()
                            .label(*label)
                            .on_click(move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    let refs: Vec<&str> =
                                        tokens.iter().map(String::as_str).collect();
                                    this.append_contains(&refs, window, cx);
                                    cx.notify();
                                });
                            })
                    })),
            ))
            .when(self.advanced_expanded && !contains.is_empty(), |this| {
                this.child(chip_row(
                    entity.clone(),
                    "contains",
                    ChipField::Contains,
                    contains,
                ))
            })
            .when(self.advanced_expanded, |this| this.child(v_flex().gap_1().child(div().text_xs().child("名称不含（仅自动匹配）")).child(Input::new(&self.excludes))))
            .when(self.advanced_expanded && !excludes.is_empty(), |this| {
                this.child(chip_row(
                    entity.clone(),
                    "excludes",
                    ChipField::Excludes,
                    excludes,
                ))
            })
            .child(div().text_xs().text_color(muted_fg).child(format!(
                "预览 · {} 个节点 · {} · {}",
                members.len(),
                draft.kind_setting_label(),
                draft.policy_label()
            )))
            .when(!draft.all_nodes && draft.name_contains.is_empty(), |this| {
                this.child(div().text_xs().text_color(muted_fg).child("仅选择来源不会自动加入节点；请添加名称条件或钉住节点。空组保持不可用，不会直连。"))
            })
            .child(v_flex().gap_1().child(div().text_xs().child("搜索预览成员（含排除项）")).child(Input::new(&self.member_query)))
            .child(
                v_flex().id("group-preview").max_h(px(240.)).overflow_y_scroll()
                    .rounded(radius).border_1().border_color(border).bg(group_box)
                    .when(preview.is_empty(), |this| this.child(div().p_3().text_xs().text_color(muted_fg).child(
                        if parent.catalog.nodes.is_empty() { "目录为空，请到订阅页刷新。" }
                        else if !query.is_empty() { "没有匹配搜索的成员。" }
                        else { "没有成员。请添加名称条件或钉住节点。" })))
                    .children(preview.into_iter().map(|(name, blocked, rank)| {
                        render_member_row(entity.clone(), &theme, name, self.include.contains(name), blocked, rank)
                    }))
                    .when(total > self.member_limit, |this| {
                        let entity = entity.clone();
                        this.child(Button::new("group-preview-more").small()
                            .label(format!("继续显示（已显示 {} / {}）", self.member_limit, total))
                            .on_click(move |_, _, app| { entity.update(app, |this, cx| { this.member_limit += 80; cx.notify(); }); }))
                    }),
            )
    }
}

struct RuleSetEditor {
    parent: Entity<AppView>,
    edit_id: Option<String>,
    notice: String,
    name: Entity<InputState>,
    via: String,
    dns_ipv4_only: bool,
    matchers: Vec<Matcher>,
    draft_kind: RuleDraftKind,
    match_input: Entity<InputState>,
    via_query: Entity<InputState>,
    help_expanded: bool,
}

impl RuleSetEditor {
    fn new(
        parent: Entity<AppView>,
        existing: Option<RuleSet>,
        fallback_via: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let via = existing
            .as_ref()
            .map(|s| s.via.clone())
            .unwrap_or(fallback_via);
        let dns_ipv4_only = existing
            .as_ref()
            .is_some_and(|s| s.dns_ipv4_only);
        let name = existing
            .as_ref()
            .map(|s| s.name.clone())
            .unwrap_or_default();
        let matchers = existing
            .as_ref()
            .map(|s| s.matchers.clone())
            .unwrap_or_default();
        let draft_kind = matchers
            .last()
            .map(RuleDraftKind::from_matcher)
            .unwrap_or(RuleDraftKind::Suffix);
        let name = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("规则名，例如 Cursor")
                .default_value(name)
        });
        let match_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(draft_kind.placeholder()));
        let via_query = cx.new(|cx| InputState::new(window, cx).placeholder("搜索出口…"));
        cx.observe(&via_query, |_, _, cx| cx.notify()).detach();
        Self {
            parent,
            edit_id: existing.as_ref().map(|s| s.id.clone()),
            notice: String::new(),
            name,
            via,
            dns_ipv4_only,
            matchers,
            draft_kind,
            match_input,
            via_query,
            help_expanded: false,
        }
    }

    fn draft(&self, cx: &App) -> RuleSet {
        RuleSet {
            id: self.edit_id.clone().unwrap_or_default(),
            name: self.name.read(cx).value().trim().to_string(),
            via: self.via.trim().to_string(),
            dns_ipv4_only: self.dns_ipv4_only,
            matchers: self.matchers.clone(),
        }
    }

    fn add_matchers(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.match_input.read(cx).value();
        let parts = myproxy::strategy::parse_matcher_list(&raw);
        if parts.is_empty() {
            self.notice = format!("填写{}。", self.draft_kind.placeholder());
            cx.notify();
            return;
        }
        let matchers: Vec<_> = parts
            .into_iter()
            .map(|part| self.draft_kind.into_matcher(part))
            .collect();
        if let Some(error) = matchers.iter().find_map(|matcher| matcher.validate().err()) {
            self.notice = format!("匹配值无效：{error}");
            self.match_input.read(cx).focus_handle(cx).focus(window, cx);
            cx.notify();
            return;
        }
        for matcher in matchers {
            if !self.matchers.iter().any(|m| m.same_as(&matcher)) {
                self.matchers.push(matcher);
            }
        }
        self.match_input.update(cx, |input, cx| {
            input.set_value("", window, cx);
        });
        self.notice.clear();
        cx.notify();
    }

    fn commit(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if !self.match_input.read(cx).value().trim().is_empty() {
            self.add_matchers(window, cx);
            if !self.match_input.read(cx).value().trim().is_empty() {
                return false;
            }
        }
        let mut next = self.draft(cx);
        if next.name.is_empty() {
            self.notice = "需要规则名。".into();
            self.name.read(cx).focus_handle(cx).focus(window, cx);
            cx.notify();
            return false;
        }
        if next.matchers.is_empty() {
            self.notice = "至少加一条匹配。".into();
            cx.notify();
            return false;
        }
        if next.via.is_empty() {
            self.notice = "请选择出口：直连、拒绝、节点组、受限网站，或一个节点。".into();
            cx.notify();
            return false;
        }
        let edit_id = self.edit_id.clone();
        let result = self.parent.update(cx, |parent, cx| {
            let previous = parent.strategy.clone();
            if let Some(id) = &edit_id {
                if !parent.strategy.update_rule_set(id, next) {
                    return Err("保存失败：规则已不存在。".to_string());
                }
            } else if parent
                .strategy
                .rule_sets
                .iter()
                .any(|set| set.name.eq_ignore_ascii_case(&next.name))
            {
                return Err("规则名称已存在，请编辑已有规则。".into());
            } else {
                next.id = uuid::Uuid::new_v4().to_string();
                parent.strategy.add_rule_set(next);
            }
            if parent.persist_and_apply(cx) {
                parent.rule_modal_open = false;
                parent.rule_edit_id = None;
                parent.status = if edit_id.is_some() {
                    "规则已保存，正在应用…".into()
                } else {
                    "规则已添加，正在应用…".into()
                };
                cx.notify();
                Ok(())
            } else {
                parent.strategy = previous;
                Err(parent.status.clone())
            }
        });
        match result {
            Ok(()) => true,
            Err(msg) => {
                self.notice = msg;
                cx.notify();
                false
            }
        }
    }
}

impl Render for RuleSetEditor {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let entity = cx.entity();
        let parent = self.parent.read(cx);
        let theme = cx.theme().clone();
        let muted_fg = theme.muted_foreground;
        let via = self.via.clone();
        let via_query = self.via_query.read(cx).value().trim().to_lowercase();
        let choices: Vec<_> = via_choices(&parent.strategy, &parent.catalog, Some(&via))
            .into_iter()
            .filter(|choice| {
                via_query.is_empty()
                    || choice.label.to_lowercase().contains(&via_query)
                    || choice.value.to_lowercase().contains(&via_query)
            })
            .collect();
        let dns_matcher_available = self
            .matchers
            .iter()
            .any(|matcher| matches!(matcher.kind.as_str(), "domain" | "suffix"));
        let dns_ipv4_available = dns_matcher_available && self.via.eq_ignore_ascii_case("DIRECT");

        v_flex()
            .gap_3()
            .when(!self.notice.is_empty(), |this| {
                this.child(
                    div()
                        .text_xs()
                        .text_color(theme_ext::warning_text(&theme))
                        .child(self.notice.clone()),
                )
            })
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(v_flex().flex_1().gap_1().child(div().text_xs().child("规则名称")).child(Input::new(&self.name)))
                    .child(
                        v_flex()
                            .w(px(240.))
                            .gap_1()
                            .child(div().text_xs().child("出口"))
                            .child(
                                h_flex()
                                    .gap_1()
                    .child({
                        let entity = entity.clone();
                        Button::new("rule-via")
                            .small()
                            .label(via_label(&via))
                            .icon(IconName::ChevronDown)
                                            .flex_1()
                            .dropdown_menu({
                                let entity = entity.clone();
                                move |menu, _, _| {
                                    let entity = entity.clone();
                                    via_menu(menu, &choices, &via, move |app, value| {
                                        entity.update(app, |this, cx| {
                                            this.via = value;
                                            cx.notify();
                                        });
                                    })
                                }
                            })
                                    })
                                    .child(Input::new(&self.via_query)),
                            ),
                    ),
            )
            .when(dns_ipv4_available || self.dns_ipv4_only, |this| {
                this.child({
                let entity = entity.clone();
                Switch::new("rule-dns-ipv4-only")
                    .small()
                    .label("网站解析仅用 IPv4")
                    .checked(self.dns_ipv4_only)
                    .disabled(!dns_ipv4_available && !self.dns_ipv4_only)
                    .accessibility_label("这条直连规则的网站解析仅用 IPv4")
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.dns_ipv4_only = !this.dns_ipv4_only;
                            cx.notify();
                        });
                    })
            })
            .child(
                div()
                    .text_xs()
                    .text_color(muted_fg)
                    .child("仅对这条直连规则中的域名生效；其他规则不受影响。"),
            )
            })
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child({
                        let entity = entity.clone();
                        let mut group = ButtonGroup::new("rule-kind").compact().outline().small();
                        for kind in RuleDraftKind::ALL {
                            group = group.child(
                                Button::new(SharedString::from(format!(
                                    "rule-kind-{}",
                                    kind.label()
                                )))
                                .small()
                                .label(kind.label())
                                .selected(self.draft_kind == kind),
                            );
                        }
                        group.on_click(move |ixs, window, app| {
                            let Some(&ix) = ixs.first() else {
                                return;
                            };
                            let Some(kind) = RuleDraftKind::ALL.get(ix).copied() else {
                                return;
                            };
                            entity.update(app, |this, cx| {
                                this.draft_kind = kind;
                                this.match_input.update(cx, |input, cx| {
                                    input.set_placeholder(kind.placeholder(), window, cx);
                                });
                                cx.notify();
                            });
                        })
                    })
                    .child(v_flex().flex_1().gap_1().child(div().text_xs().child("匹配值")).child(Input::new(&self.match_input)))
                    .child({
                        let entity = entity.clone();
                        Button::new("add-matcher").small().label("加入").on_click(
                            move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    this.add_matchers(window, cx);
                                });
                            },
                        )
                    }),
            )
            .child({
                let entity = entity.clone();
                explanation_button("rule-help", "填写说明", self.help_expanded)
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.help_expanded = !this.help_expanded;
                            cx.notify();
                        });
                    })
            })
            .child(
                div()
                    .text_xs()
                    .text_color(muted_fg)
                    .child("匹配条件按 OR 处理：任一条件命中即生效。"),
            )
            .when(self.help_expanded, |this| this.child(
                div()
                    .text_xs()
                    .text_color(muted_fg)
                    .child("逗号分隔可一次加入多个条件；受限网站仅在选择对应出口时参与判断。"),
            ))
            .when(self.matchers.is_empty(), |this| {
                this.child(div().text_xs().text_color(muted_fg).child("还没有匹配项。"))
            })
            .child(
                h_flex()
                    .gap_1()
                    .flex_wrap()
                    .children(self.matchers.iter().enumerate().map(|(index, matcher)| {
                        let entity = entity.clone();
                        let id = SharedString::from(format!(
                            "matcher-{}-{}-{index}",
                            matcher.kind, matcher.value
                        ));
                        Button::new(id)
                            .small()
                            .label(format!(
                                "{} {} ×",
                                matcher.kind_label(),
                                matcher.display_value()
                            ))
                            .on_click(move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    if index < this.matchers.len() {
                                        this.matchers.remove(index);
                                    }
                                    cx.notify();
                                });
                            })
                    })),
            )
    }
}

struct SubscriptionEditor {
    parent: Entity<AppView>,
    edit_id: String,
    name: Entity<InputState>,
    url: Entity<InputState>,
    notice: String,
    help_expanded: bool,
}

impl SubscriptionEditor {
    fn new(
        parent: Entity<AppView>,
        existing: StrategySubscription,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let name = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("订阅名")
                .default_value(existing.name)
        });
        let url = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("https://…/clash.yaml")
                .default_value(existing.url)
        });
        Self {
            parent,
            edit_id: existing.id,
            name,
            url,
            notice: String::new(),
            help_expanded: false,
        }
    }

    fn commit(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> bool {
        let name = self.name.read(cx).value().to_string();
        let url = self.url.read(cx).value().to_string();
        let patch = match SubscriptionPatch::new(Some(name), Some(url)) {
            Ok(patch) => patch,
            Err(err) => {
                self.notice = err.to_string();
                cx.notify();
                return false;
            }
        };
        let edit_id = self.edit_id.clone();
        let result = self.parent.update(cx, |parent, cx| {
            let previous = parent.strategy.clone();
            let edit = parent
                .strategy
                .update_subscription(&edit_id, patch)
                .map_err(|e| format!("保存失败：{e}"))?;
            if !edit.changed() {
                parent.close_subscription_modal("订阅未变更。", cx);
                return Ok(());
            }
            if parent.persist() {
                parent.close_subscription_modal(&edit.status_zh(), cx);
                Ok(())
            } else {
                parent.strategy = previous;
                Err(parent.status.clone())
            }
        });
        match result {
            Ok(()) => true,
            Err(msg) => {
                self.notice = msg;
                cx.notify();
                false
            }
        }
    }
}

impl Render for SubscriptionEditor {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let entity = cx.entity();
        let theme = cx.theme().clone();
        v_flex()
            .gap_3()
            .when(!self.notice.is_empty(), |this| {
                this.child(
                    div()
                        .text_xs()
                        .text_color(theme_ext::warning_text(&theme))
                        .child(self.notice.clone()),
                )
            })
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_xs().child("订阅名"))
                    .child(Input::new(&self.name)),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_xs().child("订阅地址"))
                    .child(Input::new(&self.url)),
            )
            .child(
                explanation_button("subscription-help", "编辑说明", self.help_expanded)
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.help_expanded = !this.help_expanded;
                            cx.notify();
                        });
                    }),
            )
            .when(self.help_expanded, |this| this.child(
                div()
                    .text_xs()
                    .text_color(theme.muted_foreground)
                    .child("改名会同步节点组来源与钉住节点；保存后需刷新订阅并应用。"),
            ))
    }
}

fn default_via(strategy: &Strategy) -> String {
    strategy
        .groups
        .iter()
        .find(|g| g.name == "PROXY")
        .or_else(|| strategy.groups.first())
        .map(|g| g.name.clone())
        .unwrap_or_else(|| "DIRECT".into())
}

fn via_label(via: &str) -> String {
    let via = via.trim();
    if let Some(group) = myproxy::gfw::gfw_group(via) {
        return format!("受限网站 → {}", via_label(group));
    }
    match via.to_ascii_lowercase().as_str() {
        "direct" => "直连".into(),
        "reject" => "拒绝".into(),
        _ => via.strip_prefix("node:").unwrap_or(via).to_string(),
    }
}

fn inbound_mode_label(mode: InboundMode) -> &'static str {
    match mode {
        InboundMode::Rule => "按规则",
        InboundMode::Proxy => "默认出口",
        InboundMode::Global => "全局出口",
        InboundMode::Direct => "直连",
    }
}

fn routing_profile_label(profile: RoutingProfile) -> &'static str {
    match profile {
        RoutingProfile::Allowlist => "未命中直连",
        RoutingProfile::Gfwlist => "受限网站",
        RoutingProfile::Group => "指定出口",
        RoutingProfile::Chinadirect => "国内直连",
    }
}

fn via_choices(strategy: &Strategy, catalog: &Catalog, extra: Option<&str>) -> Vec<ViaChoice> {
    let mut out: Vec<ViaChoice> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |value: String, label: String, section: u8| {
        if seen.insert(value.to_ascii_lowercase()) {
            out.push(ViaChoice {
                value,
                label,
                section,
            });
        }
    };
    push("DIRECT".into(), "直连".into(), 0);
    push("REJECT".into(), "拒绝".into(), 0);
    for group in &strategy.groups {
        push(group.name.clone(), group.name.clone(), 1);
    }
    for group in &strategy.groups {
        push(
            format!("gfw:{}", group.name),
            format!("受限网站 → {}", group.name),
            2,
        );
    }
    let group_names: HashSet<&str> = strategy.groups.iter().map(|g| g.name.as_str()).collect();
    for node in &catalog.nodes {
        let value = if group_names.contains(node.name.as_str()) {
            format!("node:{}", node.name)
        } else {
            node.name.clone()
        };
        push(value, node.name.clone(), 3);
    }
    if let Some(via) = extra.map(str::trim).filter(|s| !s.is_empty()) {
        push(via.to_string(), via_label(via), 3);
    }
    out
}

fn via_menu(
    mut menu: PopupMenu,
    choices: &[ViaChoice],
    current: &str,
    on_pick: impl Fn(&mut App, String) + Clone + 'static,
) -> PopupMenu {
    let mut last_section = 0u8;
    menu = menu.scrollable(true).min_w(px(200.));
    for choice in choices {
        if choice.section != last_section {
            menu = menu.separator();
            last_section = choice.section;
        }
        let value = choice.value.clone();
        let checked = current.eq_ignore_ascii_case(&choice.value);
        let on_pick = on_pick.clone();
        menu = menu.item(
            PopupMenuItem::new(choice.label.clone())
                .checked(checked)
                .on_click(move |_, _, app| on_pick(app, value.clone())),
        );
    }
    menu
}

enum LivePageJob {
    Rows(RuntimeIdentity, u64, bool),
    Snapshot(RuntimeIdentity, u64, LiveNeed, bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Page {
    Overview,
    Connections,
    Stats,
    Subscriptions,
    Groups,
    Rules,
    Settings,
}

fn page_from_env_str(raw: &str) -> Page {
    match raw {
        "connections" | "traffic" | "conn" => Page::Connections,
        "stats" => Page::Stats,
        "subscriptions" | "subs" => Page::Subscriptions,
        "groups" => Page::Groups,
        "rules" => Page::Rules,
        "settings" => Page::Settings,
        _ => Page::Overview,
    }
}

fn initial_page() -> Page {
    page_from_env_str(&std::env::var("MYPROXY_PAGE").unwrap_or_default())
}

pub struct AppView {
    page: Page,
    expanded_page_help: HashSet<Page>,
    overview_seen: bool,
    sidebar_compact: bool,
    strategy: Strategy,
    saved: Strategy,
    applied: Strategy,
    catalog: Catalog,
    status: String,
    health_note: Option<String>,
    connected: bool,
    wanted: bool,
    busy: bool,
    cli_installed: bool,
    external_change_pending: bool,
    strategy_stamp: Option<SystemTime>,
    runtime_client: RuntimeClient,
    host_local_op: Option<OperationState>,
    url_input: Entity<InputState>,
    name_input: Entity<InputState>,
    group_modal_open: bool,
    group_edit_id: Option<String>,
    rule_modal_open: bool,
    rule_edit_id: Option<String>,
    subscription_modal_open: bool,
    rule_query: Entity<InputState>,
    global_query: Entity<InputState>,
    filter_input: Entity<InputState>,
    port_input: Entity<InputState>,
    pending_filter_input: Option<String>,
    pending_port_input: Option<String>,
    appearance: Appearance,
    _appearance_observer: Subscription,
    _activation_observer: Subscription,
    external_busy: bool,
    traffic: TrafficSnapshot,
    traffic_up: u64,
    traffic_down: u64,
    traffic_has_rate: bool,
    traffic_error: Option<String>,
    traffic_prev: Option<(Instant, u64, u64)>,
    proxy_groups: Vec<LiveGroup>,
    proxy_error: Option<String>,
    delaying: HashSet<String>,
    window_active: bool,
    log_generation: u64,
    log_lines: Vec<String>,
    file_dialog_pending: bool,
    connection_filters: ConnectionFilters,
    cached_domestic_candidates: Vec<controller::DomesticCandidate>,
    cached_unresolved_ip_candidates: Vec<controller::DomesticCandidate>,
    ignored_domestic: HashSet<String>,
    runtime: Option<RuntimeIdentity>,
    operation: OperationState,
    extension_status: RuntimeStatus,
    tailscale: TailscaleState,
    live_revision: u64,
    member_query: Entity<InputState>,
    member_limits: HashMap<String, usize>,
    global_limit: usize,
    global_expanded: bool,
    advanced_settings_expanded: bool,
    system_options_expanded: bool,
    routing_expanded: bool,
    stats: stats::StatsState,
    stats_timeline: Entity<stats::StatsTimelineView>,
}

impl AppView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>, runtime_client: RuntimeClient) -> Self {
        let appearance = Appearance::load();
        appearance.apply(Some(window), cx);
        let strategy = match Strategy::load() {
            Ok(strategy) => strategy,
            Err(err) => {
                log::error("ui", format!("load strategy failed: {err:#}"));
                Strategy::default()
            }
        };
        let catalog = Catalog::load().unwrap_or_default();
        log::set_developer(strategy.developer_mode);
        log::info(
            "ui",
            format!(
                "window ready nodes={} groups={} rule_sets={} remote={}",
                catalog.nodes.len(),
                strategy.groups.len(),
                strategy.rule_sets.len(),
                runtime_client.is_remote()
            ),
        );
        let strategy_path = myproxy::paths::strategy_path().ok();
        let catalog_path = myproxy::paths::catalog_path().ok();
        let initial_strategy_stamp = strategy_path.as_deref().and_then(file_stamp);
        runtime_client.set_ui_visible(true);
        cx.spawn(async move |this, cx| {
            let mut catalog_stamp = catalog_path.as_deref().and_then(file_stamp);
            let mut first = true;
            loop {
                if !first {
                    let Ok(wait_ms) = this.update(cx, |this, _| this.live_poll_ms()) else {
                        break;
                    };
                    cx.background_executor()
                        .timer(Duration::from_millis(wait_ms))
                        .await;
                }
                first = false;

                let tick_input = this
                    .update(cx, |this, _| {
                        let local_busy =
                            this.busy || this.runtime_client.local_operation_state().is_some();
                        (
                            this.runtime_client.clone(),
                            this.live_revision,
                            local_busy,
                            this.window_active,
                            this.strategy_stamp,
                            catalog_stamp,
                            this.page == Page::Settings
                                && this.advanced_settings_expanded
                                && this.window_active,
                            this.log_generation,
                        )
                    })
                    .ok();
                let Some((
                    client,
                    revision,
                    local_busy,
                    window_active,
                    prev_strategy_stamp,
                    prev_catalog_stamp,
                    want_logs,
                    prev_log_gen,
                )) = tick_input
                else {
                    break;
                };

                // Offload all health observation, file metadata checks, FFI/IPC
                // status reads, and log tailing onto a single background task at
                // Utility QoS so the UI main thread never blocks on flock, stat,
                // Unix socket IPC, or Swift FFI.
                let sp = strategy_path.clone();
                let cp = catalog_path.clone();
                let live_client = client.clone();
                let bg = cx
                    .background_executor()
                    .spawn(async move {
                        myproxy::process::set_thread_utility_qos();
                        let observe = window_active && !local_busy;
                        let snap = client.snapshot(observe);
                        let ext_busy = snap.as_ref().is_ok_and(|s| s.busy);
                        let strategy_reload = if !local_busy && !ext_busy {
                            sp.as_deref().and_then(|path| {
                                let stamp = file_stamp(path);
                                if stamp != prev_strategy_stamp && stamp.is_some() {
                                    Some((stamp, Strategy::load().map_err(|e| format!("{e:#}"))))
                                } else {
                                    None
                                }
                            })
                        } else {
                            None
                        };
                        let catalog_reload = if !local_busy && !ext_busy {
                            cp.as_deref().and_then(|path| {
                                let stamp = file_stamp(path);
                                if stamp != prev_catalog_stamp {
                                    Some((stamp, Catalog::load().map_err(|e| format!("{e:#}"))))
                                } else {
                                    None
                                }
                            })
                        } else {
                            None
                        };
                        let fetched_logs = if want_logs {
                            let stamp = log::stamp();
                            (stamp != prev_log_gen).then(|| (stamp, log::recent(80)))
                        } else {
                            None
                        };
                        (snap, strategy_reload, catalog_reload, fetched_logs)
                    })
                    .await;
                let (snap, strategy_reload, catalog_reload, fetched_logs) = bg;

                if let Some((stamp, _)) = &catalog_reload {
                    catalog_stamp = *stamp;
                }

                let live_job = match this.update(cx, |this, cx| {
                    let started = Instant::now();
                    let mut dirty = false;
                    match snap {
                        Ok(snap) => {
                            let snap_busy = snap.busy;
                            let health = snap.health.clone();
                            if this.apply_ui_snapshot(snap) {
                                dirty = true;
                            }
                            if !local_busy
                                && !snap_busy
                                && !this.is_busy()
                                && this.live_revision == revision
                                && this.apply_health_without_sync(health)
                            {
                                dirty = true;
                            }
                        }
                        Err(err) => {
                            log::debug("ui", format!("host snapshot failed: {err:#}"));
                        }
                    }
                    if !this.is_busy() && !this.wanted && this.connected {
                        this.connected = false;
                        this.clear_live();
                        dirty = true;
                    }
                    let editing =
                        this.group_modal_open || this.rule_modal_open || this.subscription_modal_open;
                    if !this.is_busy() {
                        if let Some((stamp, loaded)) = strategy_reload {
                            // Only apply the background reload if no local save
                            // updated `strategy_stamp` while the tick was in flight.
                            if this.strategy_stamp == prev_strategy_stamp {
                                this.strategy_stamp = stamp;
                                match loaded {
                                    Err(err) => {
                                        log::warn("ui", format!("reload strategy.json failed: {err}"));
                                        this.status =
                                            format!("外部策略文件无法读取，界面保留当前配置：{err}");
                                        dirty = true;
                                    }
                                    Ok(strategy) => {
                                        log::set_developer(strategy.developer_mode);
                                        let local_inputs_dirty = this.port_input.read(cx).value().trim()
                                            != this.strategy.mixed_port.to_string()
                                            || this.filter_input.read(cx).value().to_string()
                                                != this.strategy.exclude_filter;
                                        if editing || this.strategy != this.saved || local_inputs_dirty {
                                            this.external_change_pending = true;
                                            this.status = if editing {
                                                "编辑期间检测到外部策略变更。请取消编辑后再决定是否应用覆盖。"
                                            } else {
                                                "检测到外部策略变更。点击「覆盖并应用」保留本地配置，或重新打开窗口放弃本地修改。"
                                            }
                                            .into();
                                        } else {
                                            this.strategy = strategy.clone();
                                            this.saved = strategy.clone();
                                            this.applied.update_channel = strategy.update_channel;
                                            this.runtime_client.set_update_channel(
                                                strategy.update_channel.unwrap_or_default(),
                                            );
                                            this.pending_port_input =
                                                Some(strategy.mixed_port.to_string());
                                            this.pending_filter_input =
                                                Some(strategy.exclude_filter.clone());
                                            this.external_change_pending = false;
                                        }
                                        dirty = true;
                                        log::debug("ui", "reload strategy.json");
                                    }
                                }
                            }
                        }
                        if let Some((_, loaded)) = catalog_reload {
                            match loaded {
                                Err(err) => {
                                    log::warn("ui", format!("reload catalog.json failed: {err}"));
                                }
                                Ok(catalog) => {
                                    log::debug(
                                        "ui",
                                        format!(
                                            "reload catalog.json nodes={}",
                                            catalog.nodes.len()
                                        ),
                                    );
                                    this.catalog = catalog;
                                    dirty = true;
                                }
                            }
                        }
                    }
                    if let Some((stamp, lines)) = fetched_logs {
                        this.log_generation = stamp;
                        this.log_lines = lines;
                        dirty = true;
                    }
                    let job = if !this.connected {
                        if this.clear_live() {
                            dirty = true;
                        }
                        None
                    } else {
                        this.live_page_job()
                    };
                    if this.page == Page::Stats
                        && this.window_active
                        && this.stats.should_auto_refresh(Instant::now())
                    {
                        this.refresh_stats_auto(cx);
                    }
                    if dirty {
                        cx.notify();
                    }
                    let ms = started.elapsed().as_millis();
                    if ms >= 8 {
                        log::trace("ui", format!("poll {ms}ms dirty={dirty}"));
                    }
                    job
                }) {
                    Ok(job) => job,
                    Err(_) => break,
                };

                match live_job {
                    Some(LivePageJob::Rows(identity, revision, join_activity)) => {
                        let result = cx
                            .background_executor()
                            .spawn(async move {
                                myproxy::process::set_thread_utility_qos();
                                live_client
                                    .fetch_connections(identity.mixed_port, join_activity)
                                    .map_err(|err| err.to_string())
                            })
                            .await;
                        if this
                            .update(cx, |this, cx| {
                                if this.accepts_live(identity, revision) && this.apply_traffic(result) {
                                    cx.notify();
                                }
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Some(LivePageJob::Snapshot(identity, revision, need, system_extension)) => {
                        let result = cx
                            .background_executor()
                            .spawn(async move {
                                myproxy::process::set_thread_utility_qos();
                                live_client
                                    .fetch_live(identity.mixed_port, need, system_extension)
                                    .map_err(|err| err.to_string())
                            })
                            .await;
                        if this
                            .update(cx, |this, cx| {
                                if this.accepts_live(identity, revision) && this.apply_live_snapshot(result) {
                                    cx.notify();
                                }
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    None => {}
                }
            }
        })
        .detach();

        let initial_snap = if runtime_client.is_remote() {
            None
        } else {
            runtime_client.snapshot(false).ok()
        };
        let wanted = initial_snap.as_ref().is_some_and(|s| s.wanted);
        let applied = initial_snap
            .as_ref()
            .and_then(|s| s.applied.clone())
            .unwrap_or_else(|| strategy.clone());
        let initial_extension = initial_snap
            .as_ref()
            .map(|s| s.extension.clone())
            .unwrap_or_else(|| runtime_client.initial_extension_status());
        let initial_tailscale = initial_snap
            .as_ref()
            .map(|s| s.tailscale.clone())
            .unwrap_or(TailscaleState::Off);
        let initial_runtime = initial_snap.as_ref().and_then(|s| s.runtime);
        let initial_operation = initial_snap
            .as_ref()
            .map(|s| s.operation)
            .unwrap_or(OperationState::Idle);
        let appearance_observer = cx.observe_window_appearance(window, |this, window, cx| {
            if this.appearance == Appearance::System {
                Theme::sync_system_appearance(Some(window), cx);
                cx.notify();
            }
        });
        let rule_query = cx.new(|cx| InputState::new(window, cx).placeholder("筛选规则…"));
        let global_query = cx.new(|cx| InputState::new(window, cx).placeholder("搜索出口…"));
        let member_query =
            cx.new(|cx| InputState::new(window, cx).placeholder("搜索所有组的节点…"));
        cx.observe(&rule_query, |_, _, cx| cx.notify()).detach();
        cx.observe(&global_query, |_, _, cx| cx.notify()).detach();
        cx.subscribe(&global_query, |this, _, event: &InputEvent, _| {
            if matches!(event, InputEvent::Change) {
                this.global_limit = 36;
            }
        })
        .detach();
        cx.observe(&member_query, |_, _, cx| cx.notify()).detach();
        cx.subscribe(&member_query, |this, _, event: &InputEvent, _| {
            if matches!(event, InputEvent::Change) {
                this.member_limits.clear();
            }
        })
        .detach();
        let activation_observer = cx.observe_window_activation(window, |this, window, cx| {
            let active = window.is_window_active();
            if this.window_active == active {
                return;
            }
            this.window_active = active;
            this.runtime_client.set_ui_visible(active);
            if active {
                this.sync_runtime_async(cx);
                if this.connected {
                    this.refresh_live(cx);
                }
                if this.page == Page::Stats && this.stats.should_auto_refresh(Instant::now()) {
                    this.refresh_stats_auto(cx);
                }
            } else {
                this.live_revision = this.live_revision.wrapping_add(1);
                this.traffic_has_rate = false;
                this.traffic_prev = None;
                // Release transient snapshot buffers while the window is unfocused
                // so background memory stays minimal during long uptime.
                this.traffic.connections.clear();
                this.traffic.connections.shrink_to_fit();
                this.cached_domestic_candidates.clear();
                this.cached_domestic_candidates.shrink_to_fit();
                this.cached_unresolved_ip_candidates.clear();
                this.cached_unresolved_ip_candidates.shrink_to_fit();
                if this.page != Page::Settings || !this.advanced_settings_expanded {
                    this.log_lines.clear();
                    this.log_lines.shrink_to_fit();
                    this.log_generation = 0;
                }
            }
            cx.notify();
        });
        let stats = stats::StatsState::default();
        let stats_parent = cx.entity().downgrade();
        let stats_timeline =
            cx.new(|_| stats::StatsTimelineView::new(stats_parent, &stats));
        let this = Self {
            page: initial_page(),
            expanded_page_help: HashSet::new(),
            overview_seen: crate::onboard::overview_seen_for(
                strategy.subscriptions.len(),
                catalog.nodes.len(),
            ),
            sidebar_compact: false,
            health_note: None,
            status: if catalog.nodes.is_empty() {
                "策略已加载。先添加订阅并刷新，再连接。".into()
            } else {
                "策略已加载。在总览连接；改端口或过滤器后点「应用」。".into()
            },
            connected: false,
            wanted,
            busy: false,
            cli_installed: myproxy::cli_install::is_installed(),
            external_change_pending: false,
            strategy_stamp: initial_strategy_stamp,
            runtime_client,
            host_local_op: None,
            url_input: cx.new(|cx| InputState::new(window, cx).placeholder("https://…/clash.yaml")),
            name_input: cx.new(|cx| InputState::new(window, cx).placeholder("订阅名")),
            group_modal_open: false,
            group_edit_id: None,
            rule_modal_open: false,
            rule_edit_id: None,
            subscription_modal_open: false,
            rule_query,
            global_query,
            filter_input: cx.new(|cx| {
                InputState::new(window, cx).default_value(strategy.exclude_filter.clone())
            }),
            port_input: cx.new(|cx| {
                InputState::new(window, cx).default_value(strategy.mixed_port.to_string())
            }),
            strategy: strategy.clone(),
            saved: strategy.clone(),
            applied,
            catalog,
            appearance,
            _appearance_observer: appearance_observer,
            _activation_observer: activation_observer,
            external_busy: false,
            traffic: TrafficSnapshot::default(),
            traffic_up: 0,
            traffic_down: 0,
            traffic_has_rate: false,
            traffic_error: None,
            traffic_prev: None,
            proxy_groups: Vec::new(),
            proxy_error: None,
            delaying: HashSet::new(),
            window_active: true,
            log_generation: 0,
            log_lines: Vec::new(),
            file_dialog_pending: false,
            pending_port_input: None,
            pending_filter_input: None,
            connection_filters: ConnectionFilters::default(),
            cached_domestic_candidates: Vec::new(),
            cached_unresolved_ip_candidates: Vec::new(),
            ignored_domestic: HashSet::new(),
            runtime: initial_runtime,
            operation: initial_operation,
            extension_status: initial_extension,
            tailscale: initial_tailscale,
            live_revision: 0,
            member_query,
            member_limits: HashMap::new(),
            global_limit: 36,
            global_expanded: false,
            advanced_settings_expanded: false,
            system_options_expanded: false,
            routing_expanded: false,
            stats,
            stats_timeline,
        };
        let mut this = this;
        if this.page == Page::Stats {
            this.refresh_stats_auto(cx);
        }
        this
    }

    fn set_appearance(
        &self,
        cx: &mut Context<Self>,
    ) -> impl Fn(&Vec<bool>, &mut Window, &mut App) + 'static {
        let entity = cx.entity();
        move |checks, window, app| {
            entity.update(app, |this, cx| {
                let current = [
                    this.appearance == Appearance::Light,
                    this.appearance == Appearance::Dark,
                    this.appearance == Appearance::System,
                ];
                let appearance = if checks.first() != Some(&current[0]) {
                    Appearance::Light
                } else if checks.get(1) != Some(&current[1]) {
                    Appearance::Dark
                } else if checks.get(2) != Some(&current[2]) {
                    Appearance::System
                } else {
                    return;
                };
                if this.appearance == appearance {
                    return;
                }
                this.appearance = appearance;
                this.appearance.save();
                this.appearance.apply(Some(window), cx);
                cx.notify();
            });
        }
    }

    fn is_busy(&self) -> bool {
        self.busy
            || self.external_busy
            || self.host_local_op.is_some()
            || self.runtime_client.local_operation_state().is_some()
    }

    fn show_status(&self) -> bool {
        self.is_busy() || self.external_change_pending || !self.status.starts_with("策略已加载")
    }

    fn operation_label(&self) -> &str {
        match self
            .runtime_client
            .local_operation_state()
            .or(self.host_local_op)
            .unwrap_or(self.operation)
        {
            OperationState::Connecting => "正在连接…",
            OperationState::Applying => "正在应用…",
            OperationState::Disconnecting => "正在断开…",
            _ if self.busy => &self.status,
            _ => self.connected_label(),
        }
    }

    fn mixed_endpoint(&self) -> String {
        self.runtime
            .map(|runtime| {
                if runtime.mixed_lan {
                    format!("局域网地址:{}", runtime.mixed_port)
                } else {
                    format!("127.0.0.1:{}", runtime.mixed_port)
                }
            })
            .unwrap_or_else(|| "未监听".into())
    }

    fn dns_display_label(&self) -> &'static str {
        runtime_dns_label(
            &self.extension_status,
            self.applied.system_extension,
            self.applied.tun,
            self.strategy.tun != self.applied.tun
                || self.strategy.system_extension != self.applied.system_extension,
            self.connected,
        )
    }

    fn tun_display_label(&self) -> &'static str {
        if self.strategy.tun != self.applied.tun {
            "待应用"
        } else if self.applied.tun && self.connected {
            "已开启"
        } else if self.applied.tun {
            "等待连接"
        } else {
            "未开启"
        }
    }

    fn sync_runtime_async(&mut self, cx: &mut Context<Self>) {
        let client = self.runtime_client.clone();
        cx.spawn(async move |this, cx| {
            let snap = cx
                .background_executor()
                .spawn(async move {
                    myproxy::process::set_thread_utility_qos();
                    client.snapshot(false)
                })
                .await;
            if let Ok(snap) = snap {
                this.update(cx, |this, cx| {
                    let health = snap.health.clone();
                    let mut dirty = this.apply_ui_snapshot(snap);
                    if !this.is_busy() && this.apply_health_without_sync(health) {
                        dirty = true;
                    }
                    if dirty {
                        cx.notify();
                    }
                })
                .ok();
            }
        })
        .detach();
    }

    fn apply_ui_snapshot(&mut self, snap: UiStateSnapshot) -> bool {
        let mut changed = self.external_busy != snap.busy
            || self.host_local_op != snap.local_operation
            || self.runtime != snap.runtime
            || self.operation != snap.operation
            || self.extension_status != snap.extension
            || self.tailscale != snap.tailscale;
        self.external_busy = snap.busy;
        self.host_local_op = snap.local_operation;
        if self.runtime != snap.runtime {
            self.live_revision = self.live_revision.wrapping_add(1);
            self.clear_live();
        }
        if snap.runtime.is_some() {
            if let Some(applied) = snap.applied {
                if self.applied != applied {
                    self.applied = applied;
                    changed = true;
                }
            }
        }
        self.runtime = snap.runtime;
        self.operation = snap.operation;
        self.extension_status = snap.extension;
        self.tailscale = snap.tailscale;
        if self.strategy.system_extension {
            match self.extension_status.phase {
                Phase::WaitingApproval => {
                    self.status =
                        "自动代理等待授权。请在系统设置 › 通用 › 登录项与扩展中允许 myproxy。"
                            .into();
                }
                Phase::RequiresReboot => {
                    self.status = "自动代理需要重启后才能生效。".into();
                }
                _ => {}
            }
        }
        changed
    }

    fn accepts_live(&self, identity: RuntimeIdentity, revision: u64) -> bool {
        self.connected
            && !self.is_busy()
            && self.live_revision == revision
            && self.runtime == Some(identity)
    }

    fn persist(&mut self) -> bool {
        self.persist_with_override(false)
    }

    fn persist_with_override(&mut self, overwrite_external: bool) -> bool {
        if self.is_busy() {
            self.status = "正在处理上一项操作。".into();
            return false;
        }
        // Check at the write boundary too: the watcher may not have polled yet.
        let disk = match myproxy::paths::strategy_path()
            .and_then(|path| myproxy::strategy::load_from(&path))
        {
            Ok(strategy) => strategy,
            Err(err) => {
                self.status = format!("无法读取磁盘策略，未保存：{err}");
                return false;
            }
        };
        if !overwrite_external && (self.external_change_pending || disk != self.saved) {
            self.external_change_pending = true;
            self.status =
                "检测到外部策略变更。点击「覆盖并应用」保留本地配置，或重新打开窗口放弃本地修改。"
                    .into();
            return false;
        }
        match self.strategy.save() {
            Ok(()) => {
                if let Ok(path) = myproxy::paths::strategy_path() {
                    self.strategy_stamp = file_stamp(&path);
                }
                self.saved = self.strategy.clone();
                self.applied.update_channel = self.strategy.update_channel;
                self.runtime_client
                    .set_update_channel(self.strategy.update_channel.unwrap_or_default());
                self.external_change_pending = false;
                self.status = "已保存策略。".into();
                true
            }
            Err(err) => {
                log::error("ui", format!("save strategy failed: {err:#}"));
                self.status = format!("保存失败: {err:#}");
                false
            }
        }
    }

    fn persist_and_apply(&mut self, cx: &mut Context<Self>) -> bool {
        if self.is_busy() {
            self.status = "正在处理上一项操作。".into();
            return false;
        }
        if !self.persist() {
            return false;
        }
        self.start_apply(cx)
    }

    fn start_apply(&mut self, cx: &mut Context<Self>) -> bool {
        self.start_apply_with_refresh(false, cx)
    }

    fn start_apply_with_refresh(&mut self, refresh: bool, cx: &mut Context<Self>) -> bool {
        if self.is_busy() {
            self.status = "正在处理上一项操作。".into();
            return false;
        }
        let strategy = self.strategy.clone();
        let refresh = refresh || !self.catalog.matches_strategy(&strategy);
        let client = self.runtime_client.clone();
        self.busy = true;
        self.live_revision = self.live_revision.wrapping_add(1);
        self.status = if refresh {
            "正在刷新订阅并应用策略…"
        } else {
            "正在应用策略…"
        }
        .into();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let apply_strategy = strategy.clone();
            let (result, snap) = cx
                .background_executor()
                .spawn(async move {
                    let result = client
                        .apply(&apply_strategy, refresh)
                        .map_err(|err| err.to_string());
                    let snap = client.snapshot(false).ok();
                    (result, snap)
                })
                .await;
            this.update(cx, |this, cx| {
                this.busy = false;
                if let Some(snap) = snap {
                    this.apply_ui_snapshot(snap);
                }
                match result {
                    Ok(cat) => {
                        this.catalog = cat;
                        if this.strategy == strategy {
                            this.mark_applied();
                        }
                        this.status = format!(
                            "配置已应用 · {} 个节点 · 手动代理 {}。",
                            this.catalog.nodes.len(),
                            this.mixed_endpoint()
                        );
                        let failed = this.catalog.fetch_failure_count();
                        if failed > 0 {
                            this.status.push_str(&format!(" {failed} 个订阅拉取失败。"));
                        }
                        let warnings = this.catalog.refresh_warnings();
                        if !warnings.is_empty() {
                            this.status.push_str(&format!(" {}", warnings.join("；")));
                        }
                        if this.connected {
                            this.refresh_live(cx);
                        }
                    }
                    Err(err) => {
                        log::error("ui", format!("apply failed: {err}"));
                        this.status = format!("应用失败: {err}");
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
        true
    }

    fn is_dirty(&self) -> bool {
        self.strategy.differs_from_applied(&self.applied)
    }

    fn mark_applied(&mut self) {
        self.applied = self.strategy.clone();
    }

    fn clear_traffic(&mut self) -> bool {
        let dirty = !self.traffic.connections.is_empty()
            || self.traffic_has_rate
            || self.traffic_error.is_some()
            || self.traffic.upload_total != 0
            || self.traffic.download_total != 0;
        self.traffic = TrafficSnapshot::default();
        self.cached_domestic_candidates.clear();
        self.cached_domestic_candidates.shrink_to_fit();
        self.cached_unresolved_ip_candidates.clear();
        self.cached_unresolved_ip_candidates.shrink_to_fit();
        self.traffic_up = 0;
        self.traffic_down = 0;
        self.traffic_has_rate = false;
        self.traffic_error = None;
        self.traffic_prev = None;
        dirty
    }

    fn apply_health_without_sync(&mut self, health: CoreHealth) -> bool {
        let mut dirty = false;
        if self.wanted != health.wanted {
            self.wanted = health.wanted;
            dirty = true;
        }
        let became_ready = health.ready && !self.connected;
        if self.connected != health.ready {
            self.connected = health.ready;
            if !health.ready {
                self.clear_live();
            }
            dirty = true;
        }
        let note_changed = health.note != self.health_note;
        self.health_note = health.note.clone();
        match health.note {
            Some(note) if note_changed => {
                self.status = note;
                dirty = true;
            }
            None if became_ready => {
                self.status = format!("代理已就绪 · {}（HTTP + SOCKS5）", self.mixed_endpoint());
                dirty = true;
            }
            _ => {}
        }
        dirty
    }

    fn connected_label(&self) -> &'static str {
        if self.connected {
            "已连接"
        } else if self.wanted {
            "连接异常"
        } else {
            "未连接"
        }
    }

    fn clear_live(&mut self) -> bool {
        let dirty = self.clear_traffic()
            || !self.proxy_groups.is_empty()
            || self.proxy_error.is_some()
            || !self.delaying.is_empty();
        self.proxy_groups.clear();
        self.proxy_error = None;
        self.delaying.clear();
        dirty
    }

    fn live_poll_ms(&self) -> u64 {
        if !self.window_active {
            return 15_000;
        }
        let active_traffic = self.traffic_up > 0 || self.traffic_down > 0;
        match self.page {
            Page::Connections => {
                if self.traffic.connection_count > 1_000 {
                    1_000
                } else if active_traffic || self.traffic.connection_count > 0 {
                    500
                } else {
                    1_500
                }
            }
            Page::Overview | Page::Groups => {
                if active_traffic {
                    1_500
                } else {
                    2_500
                }
            }
            Page::Settings if self.strategy.uses_global() => 2_000,
            _ => 3_000,
        }
    }

    fn live_page_job(&mut self) -> Option<LivePageJob> {
        if !self.window_active || !self.connected || self.is_busy() {
            return None;
        }
        let runtime = self.runtime?;
        self.live_revision = self.live_revision.wrapping_add(1);
        match self.page {
            Page::Connections => Some(LivePageJob::Rows(
                runtime,
                self.live_revision,
                self.strategy.system_extension,
            )),
            Page::Overview => Some(LivePageJob::Snapshot(
                runtime,
                self.live_revision,
                LiveNeed::Rows,
                self.strategy.system_extension,
            )),
            Page::Groups => Some(LivePageJob::Snapshot(
                runtime,
                self.live_revision,
                LiveNeed::Totals,
                false,
            )),
            Page::Settings if self.strategy.uses_global() => Some(LivePageJob::Snapshot(
                runtime,
                self.live_revision,
                LiveNeed::Totals,
                false,
            )),
            _ => None,
        }
    }

    fn apply_live_snapshot(&mut self, result: Result<controller::LiveSnapshot, String>) -> bool {
        match result {
            Ok(snap) => {
                let traffic_changed = if snap.fetched_rows {
                    self.apply_traffic(Ok(snap.traffic))
                } else if let Some(error) = snap.traffic_error {
                    self.apply_totals(Err(error))
                } else {
                    self.apply_totals(Ok(TrafficTotals {
                        upload_total: snap.traffic.upload_total,
                        download_total: snap.traffic.download_total,
                        connection_count: snap.traffic.connection_count,
                    }))
                };
                let proxies_changed = self.apply_proxies(Ok(snap.groups));
                traffic_changed || proxies_changed
            }
            Err(err) => {
                let traffic_changed = self.apply_totals(Err(err.clone()));
                let proxies_changed = self.apply_proxies(Err(err));
                traffic_changed || proxies_changed
            }
        }
    }

    fn apply_proxies(&mut self, result: Result<Vec<LiveGroup>, String>) -> bool {
        match result {
            Ok(groups) => {
                let changed = self.proxy_groups != groups || self.proxy_error.is_some();
                if !self.member_limits.is_empty() {
                    let group_ids: HashSet<&str> =
                        self.strategy.groups.iter().map(|g| g.id.as_str()).collect();
                    self.member_limits
                        .retain(|id, _| group_ids.contains(id.as_str()));
                }
                self.proxy_groups = groups;
                self.proxy_error = None;
                changed
            }
            Err(err) => {
                log::debug("ui", format!("proxies poll failed: {err}"));
                let msg = "暂时读不到节点组状态，当前显示为上次读取结果。";
                let changed = self.proxy_error.as_deref() != Some(msg);
                self.proxy_error = Some(msg.into());
                changed
            }
        }
    }

    fn live_now(&self, name: &str) -> Option<&str> {
        self.proxy_groups
            .iter()
            .find(|group| group.name == name)
            .map(|group| group.now.as_str())
            .filter(|now| !now.is_empty())
    }

    fn global_now(&self) -> String {
        if self.connected {
            return self.live_now(GLOBAL_GROUP).unwrap_or_default().to_string();
        }
        self.strategy.global_selected.trim().to_string()
    }

    fn global_member_count(&self, cx: &Context<Self>) -> usize {
        let query = self.global_query.read(cx).value().trim().to_lowercase();
        if let Some(live) = self
            .proxy_groups
            .iter()
            .find(|group| group.name == GLOBAL_GROUP)
        {
            if query.is_empty() {
                return live.members.len();
            }
            return live
                .members
                .iter()
                .filter(|member| member.name.to_lowercase().contains(&query))
                .count();
        }
        let mut seen = HashSet::new();
        ["DIRECT", "REJECT"]
            .into_iter()
            .chain(self.strategy.groups.iter().map(|group| group.name.as_str()))
            .chain(self.catalog.nodes.iter().map(|node| node.name.as_str()))
            .filter(|name| seen.insert(*name))
            .filter(|name| query.is_empty() || name.to_lowercase().contains(&query))
            .count()
    }

    fn global_members(
        &self,
        cx: &Context<Self>,
        delays: &HashMap<&str, Option<u32>>,
    ) -> Vec<(String, Option<u32>)> {
        let query = self.global_query.read(cx).value().trim().to_lowercase();
        let now = self.global_now();
        let mut names: Vec<String> = if let Some(live) = self
            .proxy_groups
            .iter()
            .find(|group| group.name == GLOBAL_GROUP)
        {
            live.members
                .iter()
                .map(|member| member.name.clone())
                .collect()
        } else {
            let mut seen = HashSet::new();
            ["DIRECT", "REJECT"]
                .into_iter()
                .chain(self.strategy.groups.iter().map(|group| group.name.as_str()))
                .chain(self.catalog.nodes.iter().map(|node| node.name.as_str()))
                .filter(|name| seen.insert(*name))
                .map(str::to_string)
                .collect()
        };
        if !query.is_empty() {
            names.retain(|name| name.to_lowercase().contains(&query));
        }
        let group_names: HashSet<&str> =
            self.strategy.groups.iter().map(|group| group.name.as_str()).collect();
        names.sort_by(|a, b| {
            let rank = |name: &str| {
                if name == now {
                    0
                } else if name.eq_ignore_ascii_case("DIRECT") {
                    1
                } else if name.eq_ignore_ascii_case("REJECT") {
                    2
                } else if group_names.contains(name) {
                    3
                } else {
                    4
                }
            };
            rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
        });
        names
            .into_iter()
            .map(|name| {
                let delay = delays.get(name.as_str()).copied().flatten();
                (name, delay)
            })
            .collect()
    }

    fn overview_proxy_label(&self) -> String {
        if !self.wanted {
            return "未连接".into();
        }
        if !self.connected {
            return if self.proxy_error.is_some() {
                "读不到".into()
            } else {
                "异常".into()
            };
        }
        self.live_now("PROXY")
            .or_else(|| {
                self.proxy_groups
                    .iter()
                    .find(|group| group.name.eq_ignore_ascii_case("default"))
                    .map(|group| group.now.as_str())
                    .filter(|now| !now.is_empty())
            })
            .map(str::to_string)
            .unwrap_or_else(|| {
                if self.proxy_error.is_some() {
                    "读不到".into()
                } else {
                    "—".into()
                }
            })
    }

    fn refresh_live(&mut self, cx: &mut Context<Self>) {
        if !self.connected {
            self.clear_live();
            return;
        }
        let Some(job) = self.live_page_job() else {
            return;
        };
        let client = self.runtime_client.clone();
        cx.spawn(async move |this, cx| match job {
            LivePageJob::Rows(identity, revision, join_activity) => {
                let traffic = cx
                    .background_executor()
                    .spawn(async move {
                        client
                            .fetch_connections(identity.mixed_port, join_activity)
                            .map_err(|err| err.to_string())
                    })
                    .await;
                this.update(cx, |this, cx| {
                    if this.accepts_live(identity, revision) && this.apply_traffic(traffic) {
                        cx.notify();
                    }
                })
                .ok();
            }
            LivePageJob::Snapshot(identity, revision, need, system_extension) => {
                let snap = cx
                    .background_executor()
                    .spawn(async move {
                        client
                            .fetch_live(identity.mixed_port, need, system_extension)
                            .map_err(|err| err.to_string())
                    })
                    .await;
                this.update(cx, |this, cx| {
                    if this.accepts_live(identity, revision) && this.apply_live_snapshot(snap) {
                        cx.notify();
                    }
                })
                .ok();
            }
        })
        .detach();
    }

    fn note_totals(&mut self, upload_total: u64, download_total: u64) -> bool {
        let now = Instant::now();
        let mut rate_changed = false;
        if let Some((prev_at, prev_up, prev_down)) = self.traffic_prev {
            let dt = now.duration_since(prev_at).as_secs_f64();
            if dt >= 0.2 {
                let up = ((upload_total.saturating_sub(prev_up)) as f64 / dt) as u64;
                let down = ((download_total.saturating_sub(prev_down)) as f64 / dt) as u64;
                // Only mark rate changed when the visible formatted rate label
                // actually changes, avoiding full-tree repaints on sub-display noise.
                rate_changed = !self.traffic_has_rate
                    || controller::format_rate(self.traffic_up) != controller::format_rate(up)
                    || controller::format_rate(self.traffic_down) != controller::format_rate(down);
                self.traffic_up = up;
                self.traffic_down = down;
                self.traffic_has_rate = true;
                self.traffic_prev = Some((now, upload_total, download_total));
            }
        } else {
            self.traffic_prev = Some((now, upload_total, download_total));
        }
        rate_changed
    }

    fn apply_traffic(&mut self, result: Result<TrafficSnapshot, String>) -> bool {
        match result {
            Ok(snap) => {
                let rate_changed = self.note_totals(snap.upload_total, snap.download_total);
                let new_domestic = controller::domestic_candidates(&snap.connections);
                let new_unresolved = if self.page == Page::Connections {
                    controller::unresolved_ip_candidates(&snap.connections)
                } else {
                    Vec::new()
                };
                let changed = if self.page == Page::Overview {
                    // Overview displays formatted totals, rate, and domestic-bypass
                    // notice, not per-connection durations.
                    rate_changed
                        || self.traffic_error.is_some()
                        || controller::format_bytes(self.traffic.upload_total)
                            != controller::format_bytes(snap.upload_total)
                        || controller::format_bytes(self.traffic.download_total)
                            != controller::format_bytes(snap.download_total)
                        || self.traffic.connection_count != snap.connection_count
                        || self.cached_domestic_candidates != new_domestic
                } else {
                    self.traffic != snap || self.traffic_error.is_some() || rate_changed
                };
                self.cached_domestic_candidates = new_domestic;
                self.cached_unresolved_ip_candidates = new_unresolved;
                self.traffic = snap;
                self.traffic_error = None;
                changed
            }
            Err(err) => {
                log::debug("ui", format!("connections poll failed: {err}"));
                let msg = "暂时读不到代理连接，列表为上次读取结果。";
                let changed = self.traffic_error.as_deref() != Some(msg);
                self.traffic_error = Some(msg.into());
                self.traffic_has_rate = false;
                self.traffic_prev = None;
                changed
            }
        }
    }

    fn apply_totals(&mut self, result: Result<TrafficTotals, String>) -> bool {
        match result {
            Ok(totals) => {
                let rate_changed = self.note_totals(totals.upload_total, totals.download_total);
                let changed = if matches!(self.page, Page::Groups | Page::Settings) {
                    // Groups and Settings only display the title-bar rate, not raw totals.
                    self.traffic_error.is_some() || rate_changed
                } else {
                    controller::format_bytes(self.traffic.upload_total)
                        != controller::format_bytes(totals.upload_total)
                        || controller::format_bytes(self.traffic.download_total)
                            != controller::format_bytes(totals.download_total)
                        || self.traffic.connection_count != totals.connection_count
                        || self.traffic_error.is_some()
                        || rate_changed
                };
                self.traffic.upload_total = totals.upload_total;
                self.traffic.download_total = totals.download_total;
                self.traffic.connection_count = totals.connection_count;
                self.traffic_error = None;
                changed
            }
            Err(err) => {
                log::debug("ui", format!("connections poll failed: {err}"));
                let msg = "暂时读不到代理连接，列表为上次读取结果。";
                let changed = self.traffic_error.as_deref() != Some(msg);
                self.traffic_error = Some(msg.into());
                self.traffic_has_rate = false;
                self.traffic_prev = None;
                changed
            }
        }
    }

    fn select_page(
        &self,
        cx: &mut Context<Self>,
        page: Page,
    ) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
        let entity = cx.entity();
        move |_, _, app| {
            entity.update(app, |this, cx| {
                this.page = page;
                this.live_revision = this.live_revision.wrapping_add(1);
                this.traffic_has_rate = false;
                this.traffic_prev = None;
                // Release page-scoped buffers when navigating away.
                if !matches!(page, Page::Connections | Page::Overview) {
                    this.traffic.connections.clear();
                    this.traffic.connections.shrink_to_fit();
                    this.cached_domestic_candidates.clear();
                    this.cached_domestic_candidates.shrink_to_fit();
                    this.cached_unresolved_ip_candidates.clear();
                    this.cached_unresolved_ip_candidates.shrink_to_fit();
                }
                if page != Page::Settings {
                    this.log_lines.clear();
                    this.log_lines.shrink_to_fit();
                    this.log_generation = 0;
                }
                if page == Page::Connections && !this.traffic.connections.is_empty() {
                    this.cached_unresolved_ip_candidates =
                        controller::unresolved_ip_candidates(&this.traffic.connections);
                }
                if this.connected
                    && matches!(page, Page::Connections | Page::Overview | Page::Groups)
                {
                    this.refresh_live(cx);
                }
                if page == Page::Stats {
                    this.refresh_stats_auto(cx);
                }
                cx.notify();
            });
        }
    }

    fn nav_item(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        page: Page,
        label: &'static str,
        icon: IconName,
    ) -> Button {
        let compact = self.sidebar_compact;
        let selected = self.page == page;
        let button = Button::new(SharedString::from(format!("nav-{label}")))
            .w_full()
            .small()
            .compact();
        let button = if selected {
            button.secondary()
        } else {
            button.ghost()
        };
        button
            .selected(selected)
            .accessibility_label(label)
            .tooltip(label)
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .items_center()
                    .gap_2()
                    .when(compact, |this| this.justify_center())
                    .when(!compact, |this| this.justify_start())
                    .when(!compact, |this| {
                        this.child(div().w(px(3.)).h(px(20.)).rounded_full().bg(if selected {
                                    brand_accent(theme)
                                } else {
                                    theme.sidebar.opacity(0.)
                        }))
                    })
                    .child(Icon::new(icon).size_4().flex_shrink_0())
                    .when(!compact, |this| {
                        this.child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .child(label),
                        )
                    }),
            )
            .on_click(self.select_page(cx, page))
    }

    fn on_apply(
        &self,
        cx: &mut Context<Self>,
    ) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
        let entity = cx.entity();
        move |_, _, app| {
            entity.update(app, |this, cx| {
                if this.is_busy() {
                    this.status = "正在处理上一项操作。".into();
                    cx.notify();
                    return;
                }
                let Ok(port) = this.port_input.read(cx).value().trim().parse::<u16>() else {
                    this.status = format!("端口须为 1 到 {}。", MAX_MIXED_PORT);
                    cx.notify();
                    return;
                };
                if !(1..=MAX_MIXED_PORT).contains(&port) {
                    this.status = format!("端口须为 1 到 {}。", MAX_MIXED_PORT);
                    cx.notify();
                    return;
                }
                let previous = this.strategy.clone();
                this.strategy.mixed_port = port;
                this.strategy.exclude_filter = this.filter_input.read(cx).value().to_string();
                if this.persist_with_override(this.external_change_pending) {
                    this.start_apply(cx);
                } else {
                    this.strategy = previous;
                }
                cx.notify();
            });
        }
    }

    fn on_connect(
        &self,
        cx: &mut Context<Self>,
    ) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
        let entity = cx.entity();
        move |_, _, app| {
            entity.update(app, |this, cx| {
                this.start_connect(cx);
            });
        }
    }

    fn start_connect(&mut self, cx: &mut Context<Self>) {
        if self.is_busy() {
            self.status = "正在处理上一项操作。".into();
            cx.notify();
            return;
        }
        let connect = !self.wanted;
        if connect && !self.persist() {
            cx.notify();
            return;
        }
        let strategy = self.strategy.clone();
        let client = self.runtime_client.clone();
        self.busy = true;
        self.live_revision = self.live_revision.wrapping_add(1);
        self.status = if connect {
            "正在连接…"
        } else {
            "正在断开…"
        }
        .into();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let connect_strategy = strategy.clone();
            let (result, snap) = cx
                .background_executor()
                .spawn(async move {
                    let result = if connect {
                        client
                            .connect(&connect_strategy)
                            .map(|_| Some(Catalog::load().unwrap_or_default()))
                            .map_err(|err| err.to_string())
                    } else {
                        client
                            .disconnect()
                            .map(|_| None)
                            .map_err(|err| err.to_string())
                    };
                    let snap = client.snapshot(false).ok();
                    (result, snap)
                })
                .await;
            this.update(cx, |this, cx| {
                this.busy = false;
                let health = snap.as_ref().map(|s| s.health.clone());
                if let Some(snap) = snap {
                    this.apply_ui_snapshot(snap);
                }
                match result {
                    Ok(Some(catalog)) => {
                        this.wanted = true;
                        this.catalog = catalog;
                        if this.strategy == strategy {
                            this.mark_applied();
                        }
                        if let Some(health) = health {
                            this.apply_health_without_sync(health);
                        }
                        if this.connected {
                            this.status =
                                format!("代理已就绪 · {}（HTTP + SOCKS5）", this.mixed_endpoint());
                            this.refresh_live(cx);
                        } else if this.status.starts_with("正在连接") {
                            this.status = "代理正在启动，请稍候确认是否可用…".into();
                        }
                    }
                    Ok(None) => {
                        this.wanted = false;
                        this.connected = false;
                        this.clear_live();
                        this.status = "已断开。".into();
                    }
                    Err(err) => {
                        log::error("ui", format!("connection operation failed: {err}"));
                        this.status = format!("操作失败: {err}");
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn open_rule_dialog(&mut self, id: Option<&str>, window: &mut Window, cx: &mut Context<Self>) {
        let existing =
            id.and_then(|id| self.strategy.rule_sets.iter().find(|s| s.id == id).cloned());
        if id.is_some() && existing.is_none() {
            self.status = "找不到这条规则。".into();
            return;
        }
        self.present_rule_dialog(existing, window, cx);
    }

    fn open_rule_dialog_for_process(
        &mut self,
        process: &str,
        matcher: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let matcher = matcher.trim();
        if matcher.is_empty() || matcher == "—" {
            self.status = "这条连接没有可用的进程名。".into();
            return;
        }
        if let Some(existing) = self.strategy.rule_sets.iter().find(|set| {
            set.matchers
                .iter()
                .any(|item| item.kind == "app" && item.value.eq_ignore_ascii_case(matcher))
        }) {
            self.open_rule_dialog(Some(&existing.id.clone()), window, cx);
            return;
        }
        self.present_rule_dialog(
            Some(RuleSet {
                id: String::new(),
                name: process.trim().to_string(),
                via: default_via(&self.strategy),
                dns_ipv4_only: false,
                matchers: vec![Matcher::app(matcher.to_string())],
            }),
            window,
            cx,
        );
    }

    fn open_rule_dialog_for_destination(
        &mut self,
        host: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            self.status = "这条连接没有可用的域名。".into();
            return;
        }
        if let Some(existing) = self.strategy.rule_sets.iter().find(|set| {
            set.matchers.iter().any(|item| match item.kind.as_str() {
                "domain" => item.value.eq_ignore_ascii_case(&host),
                "suffix" => {
                    let suffix = item.value.trim().trim_start_matches('.').to_ascii_lowercase();
                    host == suffix || host.ends_with(&format!(".{suffix}"))
                }
                _ => false,
            })
        }) {
            self.open_rule_dialog(Some(&existing.id.clone()), window, cx);
            return;
        }
        self.present_rule_dialog(
            Some(RuleSet {
                id: String::new(),
                name: format!("国内直连 · {host}"),
                via: "DIRECT".into(),
                dns_ipv4_only: false,
                matchers: vec![Matcher::suffix(host)],
            }),
            window,
            cx,
        );
    }

    fn set_connection_process_via(
        &mut self,
        process: &str,
        matcher: &str,
        via: &str,
        cx: &mut Context<Self>,
    ) {
        if self.is_busy() {
            return;
        }
        let matcher = matcher.trim();
        if matcher.is_empty() || matcher == "—" {
            self.status = "这条连接没有可用的进程名。".into();
            return;
        }
        if let Some(set) = self.strategy.rule_sets.iter_mut().find(|set| {
            set.matchers
                .iter()
                .any(|item| item.kind == "app" && item.value.eq_ignore_ascii_case(matcher))
        }) {
            set.via = via.to_string();
        } else {
            self.strategy.add_rule_set(RuleSet {
                id: uuid::Uuid::new_v4().to_string(),
                name: process.trim().to_string(),
                via: via.to_string(),
                dns_ipv4_only: false,
                matchers: vec![Matcher::app(matcher.to_string())],
            });
        }
        self.persist_and_apply(cx);
    }

    fn present_rule_dialog(
        &mut self,
        existing: Option<RuleSet>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        window.close_all_dialogs(cx);
        self.rule_modal_open = true;
        self.rule_edit_id = existing
            .as_ref()
            .and_then(|set| (!set.id.is_empty()).then(|| set.id.clone()));
        log::debug(
            "ui",
            format!(
                "open rule dialog {}",
                existing
                    .as_ref()
                    .map(|s| s.name.as_str())
                    .unwrap_or("(new)")
            ),
        );
        let parent = cx.entity();
        let fallback_via = default_via(&self.strategy);
        let editor =
            cx.new(|cx| RuleSetEditor::new(parent.clone(), existing, fallback_via, window, cx));
        let editing = self.rule_edit_id.is_some();
        let initial_focus = editor.read(cx).name.read(cx).focus_handle(cx);
        window.open_dialog(cx, move |dialog, window, _| {
            let ok_label = if editing { "保存并应用" } else { "添加并应用" };
            dialog
                .title(if editing {
                    "编辑规则"
                } else {
                    "添加规则"
                })
                .width(px(640.))
                .max_h(window.viewport_size().height - px(96.))
                .overlay_closable(true)
                .button_props(
                    DialogButtonProps::default()
                        .on_ok({
                            let editor = editor.clone();
                            move |_, window, cx| editor.update(cx, |ed, cx| ed.commit(window, cx))
                        })
                        .on_cancel({
                            let parent = parent.clone();
                            move |_, _, cx| {
                                parent.update(cx, |this, cx| {
                                    this.rule_modal_open = false;
                                    this.rule_edit_id = None;
                                    cx.notify();
                                });
                                true
                            }
                        }),
                )
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("rule-dialog-cancel").label("取消").on_click(
                                |_, window, cx| window.dispatch_action(Box::new(Cancel), cx),
                            ),
                        )
                        .child(
                            Button::new("rule-dialog-ok")
                                .primary()
                                .label(ok_label)
                                .on_click(|_, window, cx| {
                                    window
                                        .dispatch_action(Box::new(Confirm { secondary: false }), cx)
                                }),
                        ),
                )
                .on_close({
                    let parent = parent.clone();
                    move |_, _, cx| {
                        parent.update(cx, |this, cx| {
                            this.rule_modal_open = false;
                            this.rule_edit_id = None;
                            cx.notify();
                        });
                    }
                })
                .child(editor.clone())
        });
        initial_focus.focus(window, cx);
    }

    fn open_group_dialog(&mut self, id: Option<&str>, window: &mut Window, cx: &mut Context<Self>) {
        window.close_all_dialogs(cx);
        let existing = id.and_then(|id| self.strategy.groups.iter().find(|g| g.id == id).cloned());
        if id.is_some() && existing.is_none() {
            self.status = "找不到这个节点组。".into();
            return;
        }
        self.group_modal_open = true;
        self.group_edit_id = existing.as_ref().map(|g| g.id.clone());
        log::debug(
            "ui",
            format!(
                "open group dialog {}",
                existing
                    .as_ref()
                    .map(|g| g.name.as_str())
                    .unwrap_or("(new)")
            ),
        );
        let parent = cx.entity();
        let editor = cx.new(|cx| GroupEditor::new(parent.clone(), existing, window, cx));
        let editing = id.is_some();
        let initial_focus = editor.read(cx).name.read(cx).focus_handle(cx);
        window.open_dialog(cx, move |dialog, window, _| {
            let ok_label = if editing { "保存并应用" } else { "添加并应用" };
            dialog
                .title(if editing {
                    "编辑节点组"
                } else {
                    "添加节点组"
                })
                .width(px(720.))
                .max_h(window.viewport_size().height - px(96.))
                .overlay_closable(true)
                .button_props(
                    DialogButtonProps::default()
                        .on_ok({
                            let editor = editor.clone();
                            move |_, window, cx| editor.update(cx, |ed, cx| ed.commit(window, cx))
                        })
                        .on_cancel({
                            let parent = parent.clone();
                            move |_, _, cx| {
                                parent.update(cx, |this, cx| {
                                    this.group_modal_open = false;
                                    this.group_edit_id = None;
                                    cx.notify();
                                });
                                true
                            }
                        }),
                )
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("group-dialog-cancel").label("取消").on_click(
                                |_, window, cx| window.dispatch_action(Box::new(Cancel), cx),
                            ),
                        )
                        .child(
                            Button::new("group-dialog-ok")
                                .primary()
                                .label(ok_label)
                                .on_click(|_, window, cx| {
                                    window
                                        .dispatch_action(Box::new(Confirm { secondary: false }), cx)
                                }),
                        ),
                )
                .on_close({
                    let parent = parent.clone();
                    move |_, _, cx| {
                        parent.update(cx, |this, cx| {
                            this.group_modal_open = false;
                            this.group_edit_id = None;
                            cx.notify();
                        });
                    }
                })
                .child(editor.clone())
        });
        initial_focus.focus(window, cx);
    }

    fn open_subscription_dialog(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        window.close_all_dialogs(cx);
        let existing = self
            .strategy
            .subscriptions
            .iter()
            .find(|sub| sub.id == id)
            .cloned();
        let Some(existing) = existing else {
            self.status = "找不到这个订阅。".into();
            return;
        };
        self.subscription_modal_open = true;
        let parent = cx.entity();
        let editor = cx.new(|cx| SubscriptionEditor::new(parent.clone(), existing, window, cx));
        let initial_focus = editor.read(cx).name.read(cx).focus_handle(cx);
        window.open_dialog(cx, move |dialog, _window, _| {
            dialog
                .title("编辑订阅")
                .width(px(560.))
                .overlay_closable(true)
                .button_props(
                    DialogButtonProps::default()
                        .on_ok({
                            let editor = editor.clone();
                            move |_, window, cx| editor.update(cx, |ed, cx| ed.commit(window, cx))
                        })
                        .on_cancel({
                            let parent = parent.clone();
                            move |_, _, cx| {
                                parent.update(cx, |this, cx| {
                                    this.subscription_modal_open = false;
                                    cx.notify();
                                });
                                true
                            }
                        }),
                )
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("sub-dialog-cancel").label("取消").on_click(
                                |_, window, cx| window.dispatch_action(Box::new(Cancel), cx),
                            ),
                        )
                        .child(
                            Button::new("sub-dialog-ok")
                                .primary()
                                .label("保存")
                                .on_click(|_, window, cx| {
                                    window
                                        .dispatch_action(Box::new(Confirm { secondary: false }), cx)
                                }),
                        ),
                )
                .on_close({
                    let parent = parent.clone();
                    move |_, _, cx| {
                        parent.update(cx, |this, cx| {
                            this.subscription_modal_open = false;
                            cx.notify();
                        });
                    }
                })
                .child(editor.clone())
        });
        initial_focus.focus(window, cx);
    }

    fn close_subscription_modal(&mut self, status: &str, cx: &mut Context<Self>) {
        self.subscription_modal_open = false;
        self.status = status.into();
        cx.notify();
    }

    fn set_selected_rule_via(&mut self, id: &str, via: &str, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        if !self.strategy.set_rule_via(id, via.to_string()) {
            self.status = "改走向失败。".into();
            return;
        }
        self.persist_and_apply(cx);
    }

    fn move_selected_rule(&mut self, id: &str, delta: i32, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        if !self.strategy.move_rule(id, delta) {
            return;
        }
        self.persist_and_apply(cx);
    }

    fn remove_selected_rule(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let previous = self.strategy.clone();
        let editing = self.rule_edit_id.as_deref() == Some(id);
        if !self.strategy.remove_rule(id) {
            return;
        }
        if self.persist_and_apply(cx) {
            if editing {
                self.rule_modal_open = false;
                self.rule_edit_id = None;
                window.close_dialog(cx);
            }
            self.status = "规则已删除，正在应用…".into();
        } else {
            self.strategy = previous;
        }
    }

    fn confirm_remove_selected_rule(
        &mut self,
        id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_busy() {
            return;
        }
        let name = self
            .strategy
            .rule_sets
            .iter()
            .find(|set| set.id == id)
            .map(|set| set.name.clone())
            .unwrap_or_else(|| id.to_string());
        let id = id.to_string();
        self.open_danger_confirm(
            window,
            cx,
            "删除规则",
            format!("删除规则「{name}」？"),
            "删除",
            move |this, window, cx| {
                this.remove_selected_rule(&id, window, cx);
            },
        );
    }

    fn confirm_remove_group(
        &mut self,
        id: &str,
        name: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_busy() {
            return;
        }
        let id = id.to_string();
        let name = name.to_string();
        self.open_danger_confirm(
            window,
            cx,
            "删除节点组",
            format!("删除节点组「{name}」？"),
            "删除",
            move |this, window, cx| {
                this.remove_group(&id, window, cx);
            },
        );
    }

    fn remove_group(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let previous = self.strategy.clone();
        let close_modal = self.group_edit_id.as_deref() == Some(id);
        if let Err(err) = self.strategy.remove_group_checked(id) {
            self.status = format!("无法删除节点组：{err:#}");
            cx.notify();
            return;
        }
        if self.persist_and_apply(cx) {
            if close_modal {
                self.group_modal_open = false;
                self.group_edit_id = None;
                window.close_dialog(cx);
            }
        } else {
            self.strategy = previous;
        }
        cx.notify();
    }

    fn confirm_remove_subscription(
        &mut self,
        id: &str,
        name: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_busy() {
            return;
        }
        let id = id.to_string();
        let name = name.to_string();
        self.open_danger_confirm(
            window,
            cx,
            "删除订阅",
            format!("删除订阅「{name}」？"),
            "删除",
            move |this, _window, cx| {
                this.remove_subscription(&id, cx);
            },
        );
    }

    fn remove_subscription(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let previous = self.strategy.clone();
        self.strategy.remove_subscription(id);
        if self.persist() {
            self.status = "订阅已删除，尚未应用。请应用配置。".into();
        } else {
            self.strategy = previous;
        }
        cx.notify();
    }

    fn confirm_close_all_connections(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        self.open_danger_confirm(
            window,
            cx,
            "关闭全部连接",
            "关闭全部连接？",
            "关闭",
            move |this, _window, cx| {
                this.close_connections(None, cx);
            },
        );
    }

    fn open_danger_confirm(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
        title: impl Into<SharedString>,
        body: impl Into<SharedString>,
        confirm_label: &'static str,
        on_confirm: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) {
        let title = title.into();
        let body = body.into();
        let parent = cx.entity();
        let on_confirm = std::rc::Rc::new(on_confirm);
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title(title.clone())
                .width(px(420.))
                .overlay_closable(true)
                .button_props(
                    DialogButtonProps::default()
                        .ok_variant(ButtonVariant::Danger)
                        .on_ok({
                            let parent = parent.clone();
                            let on_confirm = on_confirm.clone();
                            move |_, window, cx| {
                                parent.update(cx, |this, cx| on_confirm(this, window, cx));
                                true
                            }
                        }),
                )
                .child(div().text_sm().child(body.clone()))
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("danger-confirm-cancel").label("取消").on_click(
                                |_, window, cx| window.dispatch_action(Box::new(Cancel), cx),
                            ),
                        )
                        .child(
                            Button::new("danger-confirm-ok")
                                .danger()
                                .label(confirm_label)
                                .on_click(|_, window, cx| {
                                    window
                                        .dispatch_action(Box::new(Confirm { secondary: false }), cx)
                                }),
                        ),
                )
        });
    }

    fn live_group(&self, group: &Group) -> Option<&LiveGroup> {
        self.proxy_groups
            .iter()
            .find(|live| live.name == group.name)
    }

    fn group_now<'a>(&'a self, group: &'a Group, members_empty: bool) -> &'a str {
        if self.connected {
            return match self.live_group(group) {
                Some(live) if live.members.is_empty() => "不可用",
                Some(live) if !live.now.is_empty() => &live.now,
                _ => "等待代理就绪",
            };
        }
        if members_empty {
            "不可用"
        } else if group.selected.is_empty() {
            "—"
        } else {
            &group.selected
        }
    }

    fn group_member_names(&self, group: &Group) -> Vec<String> {
        if self.connected {
            return self
                .live_group(group)
                .map(|live| {
                    live.members
                        .iter()
                        .map(|member| member.name.clone())
                        .collect()
                })
                .unwrap_or_default();
        }
        catalog::resolve_group_members(group, &self.catalog)
    }

    /// First live record per member name, so lookups stay O(1) per row.
    fn member_delays(&self) -> HashMap<&str, Option<u32>> {
        let mut delays = HashMap::new();
        for member in self.proxy_groups.iter().flat_map(|group| group.members.iter()) {
            delays.entry(member.name.as_str()).or_insert(member.delay);
        }
        delays
    }

    fn select_global_member(&mut self, node: &str, cx: &mut Context<Self>) {
        self.select_member(GLOBAL_GROUP, node, cx);
    }

    fn select_group_member(&mut self, group_id: &str, node: &str, cx: &mut Context<Self>) {
        self.select_member(group_id, node, cx);
    }

    fn select_member(&mut self, group_id: &str, node: &str, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let previous = self.strategy.clone();
        let group_name = if group_id == GLOBAL_GROUP {
            self.strategy.set_global_selected(node.to_string());
            GLOBAL_GROUP.to_string()
        } else {
            if !self.strategy.set_group_selected(group_id, node.to_string()) {
                self.status = "只能在手动选择组里点选节点。".into();
                cx.notify();
                return;
            }
            self.strategy
                .groups
                .iter()
                .find(|group| group.id == group_id || group.name == group_id)
                .map(|group| group.name.clone())
                .unwrap_or_default()
        };
        if !self.persist() {
            self.strategy = previous;
            cx.notify();
            return;
        }
        let Some(identity) = self.runtime.filter(|_| self.connected) else {
            self.status = "选择已保存，下次连接后生效。".into();
            cx.notify();
            return;
        };
        self.busy = true;
        self.live_revision = self.live_revision.wrapping_add(1);
        self.status = format!("正在将 {group_name} 切换到 {node}…");
        let node = node.to_string();
        let client = self.runtime_client.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let request_group = group_name.clone();
            let request_node = node.clone();
            let (result, snap) = cx
                .background_executor()
                .spawn(async move {
                    let result = client
                        .select_proxy(identity, &request_group, &request_node)
                        .map_err(|err| err.to_string());
                    let snap = client.snapshot(false).ok();
                    (result, snap)
                })
                .await;
            this.update(cx, |this, cx| {
                this.busy = false;
                if let Some(snap) = snap {
                    this.apply_ui_snapshot(snap);
                }
                match result {
                    Ok(()) => this.status = format!("{group_name} 已切换到 {node}。"),
                    Err(err) => this.status = format!("切换失败：{err}。选择已保存，尚未生效。"),
                }
                this.refresh_live(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn close_connections(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let Some(identity) = self.runtime.filter(|_| self.connected) else {
            return;
        };
        self.busy = true;
        self.live_revision = self.live_revision.wrapping_add(1);
        self.status = if id.is_some() {
            "正在关闭连接…"
        } else {
            "正在关闭所有连接（包含筛选外的连接）…"
        }
        .into();
        let client = self.runtime_client.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let request_id = id.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    client
                        .close_connection(identity, request_id.as_deref())
                        .map_err(|err| err.to_string())
                })
                .await;
            this.update(cx, |this, cx| {
                this.busy = false;
                if this.runtime == Some(identity) {
                    match result {
                        Ok(()) => {
                            if let Some(id) = &id {
                                this.traffic.connections.retain(|conn| &conn.id != id);
                            } else {
                                this.traffic.connections.clear();
                            }
                            this.status = if id.is_some() {
                                "连接已关闭。"
                            } else {
                                "所有连接已关闭。"
                            }
                            .into();
                        }
                        Err(err) => this.status = format!("关闭失败：{err}"),
                    }
                } else {
                    this.status = "运行配置已变化，请重新确认连接列表。".into();
                }
                this.refresh_live(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn start_group_delay(&mut self, group_name: &str, cx: &mut Context<Self>) {
        if !self.connected || self.is_busy() {
            self.status = "连接代理后才能测试延迟。".into();
            cx.notify();
            return;
        }
        if !self.delaying.insert(group_name.to_string()) {
            return;
        }
        self.status = format!("正在测 {group_name} 延迟…");
        let Some(identity) = self.runtime else {
            return;
        };
        let name = group_name.to_string();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let probe = name.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    controller::test_group_delay(identity.mixed_port, &probe)
                        .map_err(|err| err.to_string())
                })
                .await;
            this.update(cx, |this, cx| {
                this.delaying.remove(&name);
                if this.runtime != Some(identity) {
                    return;
                }
                match result {
                    Ok(_) => {
                        this.status = format!("{name} 测试完成，正在读取最新结果。");
                        this.refresh_live(cx);
                    }
                    Err(err) => {
                        this.status = format!("测延迟失败: {err}");
                    }
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.page == Page::Overview && !self.overview_seen {
            self.overview_seen = true;
            self.expanded_page_help.insert(Page::Overview);
            crate::onboard::mark_overview_seen();
        }
        let active = window.is_window_active();
        if self.window_active != active {
            self.window_active = active;
            if active {
                if self.connected {
                    self.refresh_live(cx);
                }
                if self.page == Page::Stats && self.stats.should_auto_refresh(Instant::now()) {
                    self.refresh_stats_auto(cx);
                }
            } else {
                self.live_revision = self.live_revision.wrapping_add(1);
                self.traffic_has_rate = false;
                self.traffic_prev = None;
            }
        }
        if let Some(value) = self.pending_port_input.take() {
            self.port_input
                .update(cx, |input, cx| input.set_value(value, window, cx));
        }
        if let Some(value) = self.pending_filter_input.take() {
            self.filter_input
                .update(cx, |input, cx| input.set_value(value, window, cx));
        }
        let theme = cx.theme().clone();
        div()
            .size_full()
            .child(
                v_flex()
                    .size_full()
                    .bg(theme.background)
                    .child(self.title_bar(cx, &theme))
                    .child(
                        h_flex()
                            .id("shell")
                            .key_context("shell")
                            .flex_1()
                            .overflow_hidden()
                            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                                if event.keystroke.key.eq_ignore_ascii_case("b")
                                    && event.keystroke.modifiers.platform
                                    && !event.keystroke.modifiers.control
                                    && !event.keystroke.modifiers.alt
                                    && !event.keystroke.modifiers.shift
                                {
                                    this.sidebar_compact = !this.sidebar_compact;
                                    cx.stop_propagation();
                                    cx.notify();
                                }
                            }))
                            .child(self.sidebar(cx, &theme))
                            .child(self.page_view(window, cx, &theme)),
                    ),
            )
            .children(Root::render_dialog_layer(window, cx))
            .children(Root::render_sheet_layer(window, cx))
            .children(Root::render_notification_layer(window, cx))
    }
}

impl AppView {
    fn title_bar(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let busy = self.is_busy();
        let connection_label = if busy {
            self.operation_label()
        } else {
            self.connected_label()
        };
        let connection_color = if self.connected {
            theme.success
        } else if self.wanted {
            theme_ext::warning_text(theme)
        } else {
            theme.muted_foreground
        };
        let automatic_label =
            automatic_proxy_status(&self.extension_status, self.applied.system_extension);
        let automatic_color = match automatic_label {
            "已开启" => theme.success,
            "未开启" => theme.muted_foreground,
            _ => theme_ext::warning_text(theme),
        };
        TitleBar::new()
            .border_b_1()
            .border_color(theme.border.opacity(0.62))
            .bg(theme.background.opacity(0.96))
            .child(
                h_flex()
                    .id("title-contents")
                    .w_full()
                    .items_center()
                    .justify_between()
                    .pr_3()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_2()
                            .items_center()
                            .child(div().text_sm().font_semibold().child("MyProxy"))
                            .children(
                                updates::build_badge().map(|label| {
                                    pill(theme, label, theme_ext::warning_text(theme))
                                }),
                            ),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(status_pill(
                                theme,
                                "状态",
                                connection_label,
                                connection_color,
                            ))
                            .when(
                                self.strategy.system_extension || self.applied.system_extension,
                                |this| {
                                    this.child(status_pill(
                                        theme,
                                        "自动代理",
                                        automatic_label,
                                        automatic_color,
                                    ))
                                },
                            )
                            .when(self.connected && self.traffic_has_rate, |this| {
                                this.child(
                                    div().text_xs().text_color(theme.muted_foreground).child(
                                        format!(
                                        "↑{} · ↓{}",
                                        controller::format_rate(self.traffic_up),
                                        controller::format_rate(self.traffic_down)
                                        ),
                                    ),
                                )
                            })
                            .when(self.is_dirty() || self.external_change_pending, |this| {
                                this.child(
                                    Button::new("apply")
                                        .small()
                                        .disabled(busy)
                                        .label(if busy {
                                            "处理中…"
                                        } else if self.external_change_pending {
                                            "覆盖并应用"
                                        } else {
                                            "应用"
                                        })
                                        .on_click(self.on_apply(cx)),
                                )
                            }),
                    ),
            )
    }

    fn sidebar(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        v_flex()
            .id("nav")
            .flex_shrink_0()
            .h_full()
            .gap_2()
            .p_3()
            .w(px(if self.sidebar_compact { 64. } else { 216. }))
            .bg(theme.sidebar.opacity(0.94))
            .border_r_1()
            .border_color(theme.sidebar_border.opacity(0.72))
            .child(self.sidebar_header(cx, theme))
            .child(
                v_flex()
                    .id("nav-items")
                    .w_full()
                    .gap_1()
                    .child(self.nav_item(
                        cx,
                        theme,
                        Page::Overview,
                        "总览",
                        IconName::LayoutDashboard,
                    ))
                    .child(self.nav_item(cx, theme, Page::Connections, "连接", IconName::Network))
                    .child(self.nav_item(cx, theme, Page::Stats, "统计", IconName::ChartPie))
                    .child(self.nav_item(cx, theme, Page::Subscriptions, "订阅", IconName::Inbox))
                    .child(self.nav_item(cx, theme, Page::Groups, "节点组", IconName::Folder))
                    .child(self.nav_item(cx, theme, Page::Rules, "规则", IconName::Map))
                    .child(self.nav_item(cx, theme, Page::Settings, "设置", IconName::Settings)),
            )
    }

    fn sidebar_header(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let compact = self.sidebar_compact;
        let toggle = Button::new("toggle-sidebar")
            .ghost()
            .small()
            .icon(if compact {
                IconName::PanelLeftOpen
            } else {
                IconName::PanelLeft
            })
            .tooltip(if compact {
                "展开侧栏"
            } else {
                "收起侧栏"
            })
            .accessibility_label(if compact {
                "展开侧栏"
            } else {
                "收起侧栏"
            })
            .on_click({
                let entity = cx.entity();
                move |_, _, app| {
                    entity.update(app, |this, cx| {
                        this.sidebar_compact = !this.sidebar_compact;
                        cx.notify();
                    });
                }
            });
        h_flex()
            .id("nav-header")
            .w_full()
            .h_8()
            .items_center()
            .when(compact, |this| this.justify_center())
            .when(!compact, |this| {
                this.justify_between().pl_2().child(
                    div()
                        .text_xs()
                        .font_medium()
                        .text_color(theme.muted_foreground)
                        .child("导航"),
                )
            })
            .child(toggle)
    }

    fn page_view(&self, window: &Window, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        v_flex()
            .id("page")
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_hidden()
            .px_7()
            .py_6()
            .gap_3()
            .bg(theme.background)
            .when(self.show_status(), |this| {
                let status_is_alert = self.status.contains("失败")
                    || self.status.contains("错误")
                    || self.status.contains("异常")
                    || self.status.contains("无响应")
                    || self.status.contains("无法")
                    || self.status.contains("未保存")
                    || self.status.contains("未生效")
                    || self.status.contains("不支持")
                    || self.status.contains("需要处理")
                    || self.status.contains("需要允许")
                    || self.status.contains("需要重启")
                    || self.status.contains("等待授权");
                let status_color = if status_is_alert {
                    theme_ext::warning_text(theme)
                } else if self.is_busy() {
                    theme.accent
                } else {
                    theme.muted_foreground
                };
                this.child(
                    div()
                        .id("status")
                        .w_full()
                        .px_3()
                        .py_2()
                        .rounded(theme.radius)
                        .border_1()
                        .border_color(status_color.opacity(0.28))
                        .bg(status_color.opacity(0.08))
                        .role(
                            if status_is_alert {
                                Role::Alert
                            } else {
                                Role::Status
                            },
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .child(div().size_2().rounded_full().bg(status_color))
                                .child(
                                    div()
                                        .flex_1()
                                        .text_xs()
                                        .text_color(if status_is_alert {
                                            status_color
                                        } else {
                                            theme.muted_foreground
                                        })
                                        .child(self.status.clone()),
                                ),
                        ),
                )
            })
            .child(match self.page {
                Page::Rules => self.rules(cx, theme).into_any_element(),
                Page::Connections => self.connections(cx, theme).into_any_element(),
                Page::Stats => self.stats_page(window, cx, theme).into_any_element(),
                page => div()
                    .id("page-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(match page {
                        Page::Overview => self.overview(cx, theme).into_any_element(),
                        Page::Subscriptions => self.subscriptions(cx, theme).into_any_element(),
                        Page::Groups => self.groups(cx, theme).into_any_element(),
                        Page::Settings => self.settings(cx, theme).into_any_element(),
                        Page::Rules | Page::Connections | Page::Stats => unreachable!(),
                    })
                    .into_any_element(),
            })
    }

    fn page_help_expanded(&self) -> bool {
        self.expanded_page_help.contains(&self.page)
    }

    fn page_title(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        title: &str,
        help_title: &str,
        subtitle: &str,
    ) -> impl IntoElement {
        let page = self.page;
        let expanded = self.page_help_expanded();
        let entity = cx.entity();
        v_flex()
            .gap_2()
            .pb_1()
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(div().text_2xl().font_bold().child(title.to_string()))
                    .child(
                        explanation_button(
                            "toggle-page-help",
                            help_title,
                            expanded,
                        )
                        .on_click(move |_, _, app| {
                            entity.update(app, |this, cx| {
                                if !this.expanded_page_help.remove(&page) {
                                    this.expanded_page_help.insert(page);
                                }
                                cx.notify();
                            });
                        }),
                    ),
            )
            .when(expanded, |this| this.child(
                div()
                    .max_w(px(780.))
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(subtitle.to_string()),
            ))
    }

    fn setup_next(&self) -> SetupNext {
        setup::next_setup_action(
            self.strategy.subscriptions.len(),
            self.catalog.nodes.len(),
            self.connected,
        )
    }

    fn overview_connect_button(&self, cx: &mut Context<Self>, primary: bool) -> Button {
        let busy = self.is_busy();
        let mut connect = Button::new("hero-connect").large();
        connect = if busy {
            connect.label(self.operation_label().to_string())
        } else if self.wanted {
            connect.label("断开")
        } else if primary {
            connect.primary().label("连接")
        } else {
            connect.label("连接")
        };
        connect
            .h(px(48.))
            .px_8()
            .min_w(px(132.))
            .disabled(busy)
            .on_click(self.on_connect(cx))
    }

    fn overview_hero(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let busy = self.is_busy();
        let next = self.setup_next();
        let entity = cx.entity();
        match next {
            SetupNext::AddSubscription => h_flex()
                .gap_2()
                .flex_wrap()
                .items_center()
                .child(
                    Button::new("hero-add-subscription")
                        .large()
                        .primary()
                        .label("添加订阅")
                        .h(px(48.))
                        .px_8()
                        .on_click(self.select_page(cx, Page::Subscriptions)),
                )
                .child(self.overview_connect_button(cx, false))
                .into_any_element(),
            SetupNext::RefreshCatalog => h_flex()
                .gap_2()
                .flex_wrap()
                .items_center()
                .child(
                    Button::new("hero-refresh-subscriptions")
                        .large()
                        .primary()
                        .label("刷新订阅并应用")
                        .h(px(48.))
                        .px_8()
                        .disabled(busy)
                        .on_click({
                            let entity = entity.clone();
                            move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    if this.persist() {
                                        this.start_apply_with_refresh(true, cx);
                                    }
                                    cx.notify();
                                });
                            }
                        }),
                )
                .child(self.overview_connect_button(cx, false))
                .into_any_element(),
            SetupNext::Connect | SetupNext::Ready => {
                self.overview_connect_button(cx, true).into_any_element()
            }
        }
    }

    fn overview_setup_card(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let next = self.setup_next();
        let has_sub = !self.strategy.subscriptions.is_empty();
        let has_nodes = !self.catalog.nodes.is_empty();
        let muted = theme.muted_foreground;
        let inbound = "需要让其他应用自动使用代理时，可在设置开启「自动代理」。";
        surface(theme)
            .flex_1()
            .min_w(px(300.))
            .p_5()
            .gap_3()
            .child(
                h_flex()
                    .min_w_0()
                    .items_center()
                    .justify_between()
                    .child(div().text_sm().font_semibold().child("配置步骤"))
                    .child(pill(theme, "3 步", brand_accent(theme))),
            )
            .child(
                div()
                    .min_w_0()
                    .text_xs()
                    .text_color(muted)
                    .child(if has_sub {
                        "1. 添加订阅 · 已完成"
                    } else {
                        "1. 添加订阅 · 下一步"
                    }),
            )
            .child(
                div()
                    .min_w_0()
                    .text_xs()
                    .text_color(muted)
                    .child(if has_nodes {
                        "2. 刷新节点 · 已完成"
                    } else {
                        "2. 刷新节点 · 有订阅后点击「刷新订阅并应用」"
                    }),
            )
            .child(
                div()
                    .min_w_0()
                    .text_xs()
                    .text_color(muted)
                    .child(if self.connected {
                        "3. 连接代理 · 已连接"
                    } else {
                        "3. 连接代理 · 有节点后再连。空组不会自动直连。"
                    }),
            )
            .child(div().min_w_0().text_xs().text_color(muted).child(inbound))
            .when(next == SetupNext::AddSubscription, |this| {
                this.child(
                    Button::new("setup-add-subscription")
                        .small()
                        .secondary()
                        .label("添加订阅")
                        .on_click(self.select_page(cx, Page::Subscriptions)),
                )
            })
    }

    fn overview(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let connected = self.connected;
        let wanted = self.wanted;
        let up = if connected && self.traffic_error.is_some() {
            "读不到".into()
        } else if connected && self.traffic_has_rate {
            controller::format_rate(self.traffic_up)
        } else {
            "—".into()
        };
        let down = if connected && self.traffic_error.is_some() {
            "读不到".into()
        } else if connected && self.traffic_has_rate {
            controller::format_rate(self.traffic_down)
        } else {
            "—".into()
        };
        let conns = if connected && self.traffic_error.is_some() {
            "读不到".into()
        } else if connected {
            self.traffic.connection_count.to_string()
        } else {
            "—".into()
        };
        let status_badge = if connected {
            "可用"
        } else if wanted {
            "正在恢复"
        } else {
            "未连接"
        };
        let automatic_label = automatic_proxy_status(
            &self.extension_status,
            self.applied.system_extension,
        );
        let automatic_pending = self.strategy.system_extension != self.applied.system_extension;
        let tun_pending = self.strategy.tun != self.applied.tun;
        let automatic_problem = self.connected
            && (automatic_pending
                || tun_pending
                || (self.applied.system_extension && automatic_label != "已开启"));
        let overview_automatic_label = if automatic_pending {
            "待应用"
        } else {
            automatic_label
        };
        let dns_label = self.dns_display_label();
        let tun_label = self.tun_display_label();
        let tun_detail = if self.strategy.tun || self.applied.tun {
            format!(" · 全局接管 {}", tun_label)
        } else {
            String::new()
        };
        let status_detail = if connected {
            format!(
                "手动代理 {} · 自动代理 {} · DNS {}{}",
                self.mixed_endpoint(),
                overview_automatic_label,
                dns_label,
                tun_detail
            )
        } else if wanted {
            format!(
                "代理正在启动或恢复。自动代理 {} · DNS {}{}。请查看上方状态和操作提示。",
                overview_automatic_label, dns_label, tun_detail
            )
        } else if self.page_help_expanded() {
            format!(
                "连接后即可使用已配置的出口。自动代理 {} · DNS {}{}。需要让其他应用自动使用代理时，请在设置开启「自动代理」。",
                overview_automatic_label, dns_label, tun_detail
            )
        } else {
            format!("自动代理 {} · DNS {}{}", overview_automatic_label, dns_label, tun_detail)
        };
        let status_label = if automatic_problem {
            "部分可用"
        } else {
            self.connected_label()
        };
        v_flex()
            .gap_4()
            .child(self.page_title(
                cx,
                theme,
                "总览",
                "入门指南",
                "第一次使用，从添加订阅开始。已有节点时，可在这里连接代理，再查看自动代理和 DNS 各自的状态。",
            ))
            .child(
                h_flex()
                    .w_full()
                    .gap_3()
                    .flex_wrap()
                    .items_stretch()
                    .child(
                        surface(theme)
                            .flex_1()
                            .min_w(px(360.))
                            .p_5()
                            .gap_3()
                            .child(
                                h_flex()
                                    .items_center()
                                    .justify_between()
                                    .child(div().text_sm().font_semibold().child("当前状态"))
                                    .child(pill(
                                        theme,
                                        if automatic_problem {
                                            "部分就绪"
                                        } else {
                                            status_badge
                                        },
                                        if automatic_problem {
                                            theme.warning
                                        } else {
                                            brand_accent(theme)
                                        },
                                    )),
                            )
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .child(status_dot(theme, connected && !automatic_problem))
                                    .child(
                                        div().text_2xl().font_bold().child(status_label),
                                    ),
                            )
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(theme.muted_foreground)
                                    .child(status_detail),
                            )
                            .child(self.overview_hero(cx)),
                    )
                    .when(self.page_help_expanded(), |this| {
                        this.child(self.overview_setup_card(cx, theme))
                    }),
            )
            .child(section_heading(theme, "实时概览"))
                    .child(
                        h_flex()
                            .gap_3()
                            .flex_wrap()
                            .child(metric(theme, "上传", &up))
                            .child(metric(theme, "下载", &down))
                            .child(metric(theme, "连接数", &conns)),
            )
            .when(connected && self.traffic_error.is_none(), |this| {
                this.child(self.domestic_traffic_notice(cx, theme))
            })
            .child(section_heading(theme, "当前路由"))
                    .child(
                        h_flex()
                            .gap_3()
                            .flex_wrap()
                    .child(metric(theme, "默认出口", &self.overview_proxy_label()))
                            .child(metric(
                                theme,
                        "全局出口",
                                &global_selection_label(&self.global_now(), self.connected),
                            ))
                            .child(metric(
                                theme,
                        "可用节点",
                        &format!("{} 个", self.catalog.nodes.len()),
                            )),
            )
            .when(
                self.traffic_error.is_some() || self.proxy_error.is_some(),
                |this| {
                    this.child(
                        div()
                            .text_xs()
                            .text_color(theme_ext::warning_text(theme))
                            .child(
                                self.traffic_error
                                    .clone()
                                    .or_else(|| self.proxy_error.clone())
                                    .unwrap_or_default(),
                            ),
                    )
                },
            )
    }

    fn domestic_traffic_notice(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
    ) -> impl IntoElement {
        let candidates = self
            .cached_domestic_candidates
            .iter()
            .filter(|candidate| !self.ignored_domestic.contains(&candidate.key))
            .cloned()
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return div().into_any_element();
        }
        let total = candidates
            .iter()
            .fold(0_u64, |sum, candidate| sum.saturating_add(candidate.bytes));
        let top = candidates[0].clone();
        let entity = cx.entity();
        surface(theme)
            .p_4()
            .gap_2()
            .border_color(theme.warning.opacity(0.45))
            .child(
                h_flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        v_flex()
                            .gap_1()
                            .child(div().text_sm().font_semibold().child("发现疑似大陆流量走代理"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child(format!(
                                        "{} 个域名 · 约 {} · 最大来源 {}（{}）",
                                        candidates.len(),
                                        controller::format_bytes(total),
                                        top.destination,
                                        top.process
                                    )),
                            ),
                    )
                    .child(
                        Button::new("overview-domestic-details")
                            .small()
                            .primary()
                            .label("查看并处理")
                            .on_click(self.select_page(cx, Page::Connections)),
                    ),
            )
            .child(
                h_flex()
                    .gap_2()
                    .flex_wrap()
                    .children(candidates.into_iter().take(3).map(|candidate| {
                        let key = candidate.key.clone();
                        let entity = entity.clone();
                        h_flex()
                            .items_center()
                            .gap_1()
                            .child(outline_pill(
                                theme,
                                &format!(
                                    "{} {}",
                                    candidate.destination,
                                    controller::format_bytes(candidate.bytes)
                                ),
                            ))
                            .child(
                                Button::new(SharedString::from(format!("ignore-domestic-{key}")))
                                    .small()
                                    .ghost()
                                    .label("忽略")
                                    .on_click(move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            if this.ignored_domestic.len() >= 512 {
                                                this.ignored_domestic.clear();
                                            }
                                            this.ignored_domestic.insert(key.clone());
                                            cx.notify();
                                        });
                                    }),
                            )
                    })),
            )
            .into_any_element()
    }

    fn connections(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let connected = self.connected;
        let muted_fg = theme.muted_foreground;
        let up = if connected && self.traffic_error.is_some() {
            "读不到".into()
        } else if connected && self.traffic_has_rate {
            controller::format_rate(self.traffic_up)
        } else {
            "—".into()
        };
        let down = if connected && self.traffic_error.is_some() {
            "读不到".into()
        } else if connected && self.traffic_has_rate {
            controller::format_rate(self.traffic_down)
        } else {
            "—".into()
        };
        let total_count = self.traffic.connection_count;
        let reported_count = if !connected {
            "—".to_string()
        } else if self.traffic_error.is_some() {
            "读不到".to_string()
        } else {
            total_count.to_string()
        };
        let loaded_count = self.traffic.connections.len();
        let filtered_indices: Arc<Vec<usize>> = Arc::new(
            self.traffic
                .connections
                .iter()
                .enumerate()
                .filter(|(_, conn)| {
                    (self.connection_filters.show_direct
                        || !controller::chain_has_direct(&conn.chain))
                        && self
                            .connection_filters
                            .process
                            .as_deref()
                            .is_none_or(|v| conn.process == v)
                        && self
                            .connection_filters
                            .destination
                            .as_deref()
                            .is_none_or(|v| conn.destination == v)
                        && self
                            .connection_filters
                            .network
                            .as_deref()
                            .is_none_or(|v| conn.network == v)
                        && self
                            .connection_filters
                            .chain
                            .as_deref()
                            .is_none_or(|v| conn.chain == v)
                })
                .map(|(ix, _)| ix)
                .collect(),
        );
        let filtered_count = filtered_indices.len();
        let connection_scope = "仅列出进入 myproxy 代理核心的连接";
        let summary = if !connected {
            "连接代理后，这里会显示进入 myproxy 的流量。".into()
        } else if let Some(error) = &self.traffic_error {
            if loaded_count > 0 {
                format!("{error}；{connection_scope}。")
            } else {
                error.clone()
            }
        } else if total_count == 0 && loaded_count == 0 {
            "当前没有活动连接。只有进入手动代理或自动代理的流量会出现在这里。".into()
        } else if loaded_count > 0 {
            format!(
                "{connection_scope}；核心报告 {} 条 · 已载入 {} 条 · 当前显示 {} 条",
                total_count, loaded_count, filtered_count
            )
        } else {
            format!(
                "核心报告 {} 条 · 已载入 {} 条 · 当前显示 {} 条",
                total_count, loaded_count, filtered_count
            )
        };
        v_flex()
            .id("connections-page")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_y_scroll()
            .overflow_x_hidden()
            .gap_4()
            .child(self.page_title(
                cx,
                theme,
                "连接",
                "连接列表说明",
                "这里只显示进入代理的连接。右键点一条有进程名的连接，就能为这个应用建规则。自动放行或拒绝的活动不会出现在这里。",
            ))
            .child(
                h_flex()
                    .gap_3()
                    .flex_wrap()
                    .child(metric(
                        theme,
                        "状态",
                        self.connected_label(),
                    ))
                    .child(metric(theme, "上传", &up))
                    .child(metric(theme, "下载", &down))
                    .child(metric(theme, "代理连接", &reported_count)),
            )
            .when(connected, |this| {
                    this.child(
                        h_flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                        .flex_wrap()
                            .child(
                                div()
                                .flex_1()
                                .min_w(px(240.))
                                    .text_xs()
                                    .text_color(if self.traffic_error.is_some() {
                                    theme_ext::warning_text(theme)
                                    } else {
                                        muted_fg
                                    })
                                .child(summary.clone()),
                            )
                        .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                .child({
                                    let entity = entity.clone();
                                    Button::new("refresh-connections")
                                        .small()
                                        .label("重新读取")
                                        .disabled(self.is_busy())
                                        .on_click(move |_, _, app| {
                                            entity.update(app, |this, cx| {
                                                this.refresh_live(cx);
                                                cx.notify();
                                            });
                                        })
                                })
                                        .child({
                                            let entity = entity.clone();
                                            Toggle::new("show-direct-connections")
                                                .small()
                                                .outline()
                                                .label("显示直连")
                                                .tooltip("显示直连")
                                                .checked(self.connection_filters.show_direct)
                                                .on_click(move |checked, _, app| {
                                                    let show = *checked;
                                                    entity.update(app, |this, cx| {
                                                        this.connection_filters.show_direct = show;
                                                        cx.notify();
                                                    });
                                                })
                                        })
                                .when(self.connection_filters.has_column_filter(), |this| {
                                                    let entity = entity.clone();
                                    this.child(
                                                    Button::new("clear-connection-filters")
                                                        .small()
                                                        .ghost()
                                                        .label("清除筛选")
                                                        .on_click(move |_, _, app| {
                                                            entity.update(app, |this, cx| {
                                                    this.connection_filters.clear_columns();
                                                                cx.notify();
                                                            });
                                            }),
                                        )
                                })
                                .when(loaded_count > 0, |this| {
                                            let entity = entity.clone();
                                    this.child(
                                            Button::new("close-all-connections")
                                                .small()
                                                .danger()
                                            .label("关闭所有连接")
                                                .disabled(self.is_busy())
                                            .tooltip("关闭所有连接，包含当前筛选外的连接")
                                                .on_click(move |_, window, app| {
                                                    entity.update(app, |this, cx| {
                                                    this.confirm_close_all_connections(window, cx);
                                                    });
                                        }),
                                )
                            }),
                        ),
                    )
            })
            .when(connected && loaded_count > 0, |this| {
                this.child(self.domestic_diagnostics(entity.clone(), theme))
            })
            .when(!connected && !self.wanted, |this| {
                this.child(empty_hint_action(
                    theme,
                    "代理尚未连接。先回到总览连接代理。",
                    Button::new("connections-go-overview")
                        .primary()
                        .label("去总览连接")
                        .on_click(self.select_page(cx, Page::Overview)),
                ))
            })
            .when(!connected && self.wanted, |this| {
                this.child(empty_hint(theme, "代理正在恢复，连接列表会在就绪后出现。"))
            })
            .when(connected && total_count == 0 && loaded_count == 0 && self.traffic_error.is_none(), |this| {
                this.child(empty_hint(theme, "暂无经过代理的连接。打开浏览器或其他客户端后，活动会出现在这里。"))
            })
            .when(connected && total_count > 0 && loaded_count == 0, |this| {
                this.child(empty_hint_action(
                        theme,
                    "代理服务报告有连接，但暂时没有可显示的连接行。请重新读取。",
                    Button::new("refresh-connections-empty")
                        .primary()
                        .label("重新读取")
                        .disabled(self.is_busy())
                        .on_click({
                            let entity = entity.clone();
                            move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    this.refresh_live(cx);
                                    cx.notify();
                                });
                            }
                        }),
                    ))
            })
            .when(connected && loaded_count > 0, |this| {
                this.child(
                    h_flex()
                        .id("connection-list")
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .w_full()
                        .overflow_x_scrollbar()
                        .child(
                            v_flex()
                                .min_w(px(560.))
                                .w_full()
                                .flex_1()
                                .min_h_0()
                                .gap_1()
                                .child(connection_header_row(
                                    entity.clone(),
                                    theme,
                                    &self.traffic.connections,
                                    &self.connection_filters,
                                ))
                                .when(filtered_count == 0, |this| {
                                    this.child(
                                        div()
                                            .px_3()
                                            .py_2()
                                            .text_xs()
                                            .text_color(muted_fg)
                                            .child("没有符合当前筛选的连接。"),
                                    )
                                })
                                .when(filtered_count > 0, |this| {
                                    let indices = Arc::clone(&filtered_indices);
                                    this.child(
                                        uniform_list(
                                            "connection-rows",
                                            filtered_count,
                                            cx.processor(move |this, range: Range<usize>, _window, cx| {
                                                let theme = cx.theme().clone();
                                                let busy = this.is_busy();
                                                let entity = cx.entity();
                                                range
                                                    .filter_map(|ix| {
                                                        indices
                                                            .get(ix)
                                                            .and_then(|&row_ix| {
                                                                this.traffic.connections.get(row_ix)
                                                            })
                                                            .map(|conn| {
                                                                render_connection_row(
                                                                    entity.clone(),
                                                                    &theme,
                                                                    conn,
                                                                    busy,
                                                                )
                                                            })
                                                    })
                                                    .collect::<Vec<_>>()
                                            }),
                                        )
                                        .flex_1()
                                        .min_h(px(160.))
                                        .w_full(),
                                    )
                                })
                                .when(total_count > loaded_count, |this| {
                                        this.child(
                                            div().px_3().py_2().text_xs().text_color(muted_fg).child(
                                                format!(
                                                "已加载流量最高的 {} 条，共 {} 条；筛选只作用于已加载列表。",
                                                loaded_count, total_count
                                                ),
                                            ),
                                        )
                                }),
                        ),
                )
            })
    }

    fn domestic_diagnostics(
        &self,
        entity: Entity<AppView>,
        theme: &Theme,
    ) -> impl IntoElement {
        let candidates = &self.cached_domestic_candidates;
        let ip_candidates = &self.cached_unresolved_ip_candidates;
        let current = self.strategy.routing_profile;
        surface(theme)
            .id("domestic-traffic-diagnostics")
            .p_4()
            .gap_2()
            .when(candidates.is_empty(), |this| {
                this.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("当前未发现有明确域名证据的代理流量。裸 IP 连接需要 Mihomo GeoIP 运行证据，应用不会猜测。"),
                )
            })
            .when(!candidates.is_empty(), |this| {
                this.child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .child(
                            v_flex()
                                .gap_1()
                                .child(div().text_sm().font_semibold().child("疑似大陆流量"))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child("这些连接经过代理，并匹配大陆域名证据。请确认后再添加直连规则。"),
                                ),
                        )
                        .when(current != RoutingProfile::Chinadirect, |this| {
                            let entity = entity.clone();
                            this.child(
                                Button::new("enable-chinadirect")
                                    .small()
                                    .primary()
                                    .label("启用国内直连")
                                    .on_click(move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            this.set_routing_profile(RoutingProfile::Chinadirect, cx);
                                        });
                                    }),
                            )
                        }),
                )
                .children(candidates.into_iter().take(8).map(|candidate| {
                    let host = candidate.host.clone();
                    let entity = entity.clone();
                    h_flex()
                        .items_center()
                        .gap_3()
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(
                                    div()
                                        .text_sm()
                                        .font_semibold()
                                        .text_ellipsis()
                                        .child(candidate.destination.clone()),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(format!(
                                            "{} · {} · {} 条连接",
                                            candidate.reason,
                                            controller::format_bytes(candidate.bytes),
                                            candidate.connections
                                        )),
                                ),
                        )
                        .child(
                            Button::new(SharedString::from(format!(
                                "domestic-rule-{}",
                                candidate.key
                            )))
                            .small()
                            .label("添加直连规则")
                            .on_click(move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    this.open_rule_dialog_for_destination(&host, window, cx);
                                });
                            }),
                        )
                }))
            })
            .when(!ip_candidates.is_empty(), |this| {
                this.child(
                    v_flex()
                        .gap_1()
                        .pt_2()
                        .child(div().text_sm().font_semibold().child("待确认的裸 IP 流量"))
                        .child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("当前连接没有 hostname，不能安全判断是否属于中国大陆。先检查系统接管的 hostname/fake-IP 恢复，再决定是否启用国内直连。"),
                        )
                        .children(ip_candidates.into_iter().take(5).map(|candidate| {
                            h_flex()
                                .items_center()
                                .justify_between()
                                .child(div().text_xs().child(candidate.destination.clone()))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child(controller::format_bytes(candidate.bytes)),
                                )
                        })),
                )
            })
    }

    fn subscriptions(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        v_flex()
            .gap_4()
            .child(self.page_title(
                cx,
                theme,
                "订阅",
                "节点刷新说明",
                "添加订阅后，点「刷新订阅并应用」获取节点，再到「节点组」选择出口。",
            ))
            .child(h_flex().child(
                Button::new("refresh-subscriptions")
                    .label("刷新订阅并应用")
                    .disabled(self.is_busy() || self.strategy.subscriptions.is_empty())
                    .on_click({
                        let entity = entity.clone();
                        move |_, _, app| {
                            entity.update(app, |this, cx| {
                                if this.persist() {
                                    this.start_apply_with_refresh(true, cx);
                                }
                                cx.notify();
                            });
                        }
                    }),
            ))
            .child(
                h_flex()
                    .gap_2()
                    .items_end()
                    .flex_wrap()
                    .child(
                        v_flex()
                            .gap_1()
                            .w(px(160.))
                            .child(div().text_xs().child("订阅名"))
                            .child(Input::new(&self.name_input)),
                    )
                    .child(
                        v_flex()
                            .gap_1()
                            .flex_1()
                            .min_w(px(180.))
                            .child(div().text_xs().child("订阅地址"))
                            .child(Input::new(&self.url_input)),
                    )
                    .child(
                        Button::new("add-sub")
                            .primary()
                            .label("添加")
                            .disabled(self.is_busy())
                            .on_click({
                                let entity = entity.clone();
                                move |_, window, app| {
                                    entity.update(app, |this, cx| {
                                        if this.is_busy() {
                                            return;
                                        }
                                        let name =
                                            this.name_input.read(cx).value().trim().to_string();
                                        let url =
                                            this.url_input.read(cx).value().trim().to_string();
                                        if name.is_empty() || url.is_empty() {
                                            this.status = "填写订阅名和订阅地址。".into();
                                        } else {
                                            let previous = this.strategy.clone();
                                            this.strategy.add_subscription(name, url);
                                            if this.persist() {
                                                this.status =
                                                    "订阅已添加，尚未应用。请刷新订阅并应用。"
                                                        .into();
                                                this.name_input.update(cx, |input, cx| {
                                                    input.set_value("", window, cx)
                                                });
                                                this.url_input.update(cx, |input, cx| {
                                                    input.set_value("", window, cx)
                                                });
                                            } else {
                                                this.strategy = previous;
                                            }
                                        }
                                        cx.notify();
                                    });
                                }
                            }),
                    ),
            )
            .when(self.strategy.subscriptions.is_empty(), |this| {
                this.child(empty_hint(
                    theme,
                    "还没有订阅。在上方填写名称和 URL，然后点添加。",
                ))
            })
            .children(self.strategy.subscriptions.iter().map(|sub| {
                let entity = entity.clone();
                let id = sub.id.clone();
                let warning = self.catalog.subscription_warning(&sub.name);
                panel(
                    theme,
                    &sub.name,
                    v_flex()
                        .gap_2()
                        .child(
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .gap_2()
                                .justify_between()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .text_ellipsis()
                                        .text_xs()
                                        .font_family(theme.mono_font_family.clone())
                                        .text_color(theme.muted_foreground)
                                        .child(format!(
                                            "已配置 · {}",
                                            subscription_display_url(&sub.url)
                                        )),
                                )
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .child({
                                            let entity = entity.clone();
                                            let id = id.clone();
                                            Button::new(SharedString::from(format!(
                                                "edit-sub-{id}"
                                            )))
                                                .small()
                                                .label("编辑")
                                                .disabled(self.is_busy())
                                                .on_click(move |_, window, app| {
                                                    entity.update(app, |this, cx| {
                                                    this.open_subscription_dialog(&id, window, cx);
                                                    });
                                                })
                                        })
                                        .child(
                                            Button::new(SharedString::from(format!(
                                                "del-sub-{id}"
                                            )))
                                                .small()
                                                .danger()
                                                .label("删除")
                                                .disabled(self.is_busy())
                                                .on_click({
                                                    let name = sub.name.clone();
                                                    move |_, window, app| {
                                                        entity.update(app, |this, cx| {
                                                            this.confirm_remove_subscription(
                                                                &id, &name, window, cx,
                                                            );
                                                        });
                                                    }
                                                }),
                                        ),
                                ),
                        )
                        .when_some(warning, |this, warning| {
                            this.child(
                                div()
                                    .text_xs()
                                    .text_color(theme_ext::warning_text(theme))
                                    .child(warning),
                            )
                        }),
                )
            }))
            .child({
                let filter_excluded = self.catalog.filter_excluded_count();
                let fetch_failures = self.catalog.fetch_failure_count();
                v_flex()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(format!("当前有 {} 个可用节点。", self.catalog.nodes.len())),
                    )
                    .when(filter_excluded > 0, |this| {
                        this.child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(format!("已按过滤词隐藏 {filter_excluded} 个节点。")),
                        )
                    })
                    .when(fetch_failures > 0, |this| {
                        this.child(
                            div()
                                .text_xs()
                                .text_color(theme_ext::warning_text(theme))
                                .child(format!(
                                    "{fetch_failures} 个订阅暂时未刷新成功，请稍后重试。"
                                )),
                        )
                    })
            })
    }

    fn groups(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let query = self.member_query.read(cx).value().trim().to_lowercase();
        let delays = self.member_delays();
        v_flex()
            .gap_4()
            .child(self.page_title(
                cx,
                theme,
                "节点组",
                "出口选择指南",
                "想找某个节点？在「筛选各组成员」输入名称，就能看到哪些组包含它。",
            ))
            .child(h_flex().child({
                    let entity = entity.clone();
                    Button::new("add-group")
                        .primary()
                        .label("添加节点组")
                        .on_click(move |_, window, app| {
                            entity.update(app, |this, cx| {
                                this.open_group_dialog(None, window, cx);
                                cx.notify();
                            });
                        })
            }))
            .child({
                let now = self.global_now();
                let (members, member_count) = if self.global_expanded {
                    let members = self.global_members(cx, &delays);
                    let count = members.len();
                    (members, count)
                } else {
                    (Vec::new(), self.global_member_count(cx))
                };
                render_global_card(
                    entity.clone(),
                    theme,
                    &now,
                    &members,
                    member_count,
                    self.delaying.contains(GLOBAL_GROUP),
                    self.connected,
                    self.strategy.uses_global(),
                    &self.global_query,
                    self.global_limit,
                    self.global_expanded,
                    self.page_help_expanded(),
                    self.is_busy(),
                )
            })
            .child(section_heading(theme, "已配置节点组"))
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_xs().child("筛选各组成员"))
                    .child(Input::new(&self.member_query).aria_label("筛选各组成员")),
            )
            .when(self.strategy.groups.is_empty(), |this| {
                this.child(empty_hint_action(
                    theme,
                    "还没有节点组。添加一个组开始选择出口。",
                    Button::new("groups-add-empty")
                        .primary()
                        .label("添加节点组")
                        .on_click({
                            let entity = entity.clone();
                            move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    this.open_group_dialog(None, window, cx);
                                    cx.notify();
                                });
                            }
                        }),
                ))
            })
            .when(self.connected && self.proxy_error.is_some(), |this| {
                this.child(
                    div()
                        .text_xs()
                        .text_color(theme_ext::warning_text(theme))
                        .child(self.proxy_error.clone().unwrap_or_default()),
                )
            })
            .children(self.strategy.groups.iter().map(|group| {
                let member_names = self.group_member_names(group);
                let count = if self.connected {
                    self.live_group(group).map(|live| live.members.len())
                } else {
                    Some(member_names.len())
                };
                let selected = self.group_edit_id.as_deref() == Some(group.id.as_str());
                let now = self.group_now(group, member_names.is_empty()).to_string();
                let members: Vec<(String, Option<u32>)> = member_names
                    .into_iter()
                    .filter(|name| query.is_empty() || name.to_lowercase().contains(&query))
                    .map(|name| {
                        let delay = delays.get(name.as_str()).copied().flatten();
                        (name, delay)
                    })
                    .collect();
                render_group_card(
                    entity.clone(),
                    theme,
                    group,
                    count,
                    selected,
                    &now,
                    &members,
                    group.kind == "select",
                    self.delaying.contains(&group.name),
                    self.connected,
                    *self.member_limits.get(&group.id).unwrap_or(&8),
                    self.is_busy(),
                )
            }))
    }

    fn rules(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let query = self.rule_query.read(cx).value().to_string();
        let total = self.strategy.rule_sets.len();
        let visible: Vec<(usize, &RuleSet)> = self
            .strategy
            .rule_sets
            .iter()
            .enumerate()
            .filter(|(_, set)| set.matches_query(&query))
            .collect();
        let visible_len = visible.len();
        let muted_fg = theme.muted_foreground;
        let accent = brand_accent(theme);
        v_flex()
            .id("rules-page")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .overflow_x_hidden()
            .gap_4()
            .child(self.page_title(
                cx,
                theme,
                "规则",
                "规则匹配顺序",
                "规则从上往下匹配。右键点一条规则可上移或下移；未命中的流量按本页的分流预设处理。",
            ))
            .child(self.routing_panel(cx, theme, self.routing_expanded))
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child({
                        let entity = entity.clone();
                        Button::new("add-rule")
                            .primary()
                            .label("添加规则")
                            .on_click(move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    this.open_rule_dialog(None, window, cx);
                                    cx.notify();
                                });
                            })
                    })
                    .child(
                        div()
                            .flex_1()
                            .child(Input::new(&self.rule_query).aria_label("筛选规则")),
                    )
                    .when(!query.trim().is_empty(), |this| {
                        let entity = entity.clone();
                        this.child(
                            Button::new("clear-rule-filter")
                                .small()
                                .ghost()
                                .label("清除")
                                .on_click(move |_, window, app| {
                                    entity.update(app, |this, cx| {
                                        this.rule_query.update(cx, |input, cx| {
                                            input.set_value("", window, cx);
                                        });
                                        cx.notify();
                                    });
                                }),
                        )
                    })
                    .child(div().text_xs().text_color(muted_fg).child(
                        if query.trim().is_empty() {
                                format!("{total} 项")
                            } else {
                                format!("{visible_len} / {total} 项")
                        },
                    )),
            )
            .when(self.strategy.rule_sets.is_empty(), |this| {
                this.child(empty_hint_action(
                    theme,
                    "还没有规则。添加进程或域名，再选走向。未命中的流量按本页分流预设走。",
                    Button::new("rules-add-empty")
                        .primary()
                        .label("添加规则")
                        .on_click({
                            let entity = entity.clone();
                            move |_, window, app| {
                                entity.update(app, |this, cx| {
                                    this.open_rule_dialog(None, window, cx);
                                    cx.notify();
                                });
                            }
                        }),
                ))
            })
            .when(
                !self.strategy.rule_sets.is_empty() && visible.is_empty(),
                |this| this.child(empty_hint(theme, "没有匹配筛选的规则。")),
            )
            .child(
                v_flex()
                    .id("rule-list")
                    .flex_1()
                    .min_h(px(160.))
                    .overflow_y_scroll()
                    .gap_3()
                    .children(visible.into_iter().map(|(index, set)| {
                        render_rule_set_card(
                            entity.clone(),
                            theme,
                            index,
                            total,
                            self.rule_edit_id.as_deref() == Some(set.id.as_str()),
                            set,
                            accent,
                        )
                    })),
            )
    }

    fn settings(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let endpoint_note = if self.runtime.is_some() {
            let pending = self.strategy.mixed_port != self.applied.mixed_port
                || self.strategy.mixed_lan != self.applied.mixed_lan;
            if pending {
                format!(
                    "当前运行地址：{}。保存的端口或局域网设置尚未应用。",
                    self.mixed_endpoint()
                )
            } else {
                format!("当前手动代理地址：{}。", self.mixed_endpoint())
            }
        } else {
            let endpoint = if self.strategy.mixed_lan {
                format!("本机或局域网地址:{}", self.strategy.mixed_port)
            } else {
                format!("127.0.0.1:{}", self.strategy.mixed_port)
            };
            format!("连接后手动代理地址：{}。", endpoint)
        };
        v_flex()
            .gap_4()
            .child(self.page_title(
                cx,
                theme,
                "设置",
                "代理设置说明",
                &format!(
                    "支持手动填写代理的应用，可以使用本页的手动代理地址。首次开启自动代理时，请到 {} 允许 myproxy。",
                    setup::login_items_path_label()
                ),
            ))
            .child(self.system_extension_panel(cx, theme))
            .child(self.tailscale_panel(cx, theme))
            .child(panel(
                theme,
                "手动代理",
                v_flex()
                    .gap_3()
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(endpoint_note),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_4()
                            .child(
                                v_flex()
                                    .gap(px(2.))
                                    .child(div().text_sm().child("允许局域网设备使用"))
                                    .when(self.page_help_expanded(), |this| this.child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child("同一局域网的设备可使用本机 IP 和这个端口连接；IP 可在系统设置 → 网络查看。"),
                                    ))
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(theme_ext::warning_text(theme))
                                            .child("开放后没有额外入站密码；VPN、热点或防火墙规则可能让其他网络也能访问。"),
                                    )
                                    .when(self.page_help_expanded(), |this| this.child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child("控制器、网站解析和自动代理入口仍只在本机。"),
                                    )),
                            )
                            .child({
                                let entity = entity.clone();
                                let lan_on = self.strategy.mixed_lan;
                                Switch::new("mixed-lan-toggle")
                                    .small()
                                    .label(if lan_on { "开启" } else { "关闭" })
                                    .checked(lan_on)
                                    .accessibility_label("允许局域网设备使用手动代理")
                                    .disabled(self.is_busy())
                                    .on_click(move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            this.strategy.mixed_lan = !this.strategy.mixed_lan;
                                            this.persist_inbound_mode(
                                                cx,
                                                if this.strategy.mixed_lan {
                                                    "手动代理将对局域网开放。".into()
                                                } else {
                                                    "手动代理将只允许本机使用。".into()
                                                },
                                            );
                                            cx.notify();
                                        });
                                    })
                            }),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .flex_wrap()
                            .child(div().text_sm().child(if self.applied.mixed_lan {
                                "局域网可用"
                            } else {
                                "127.0.0.1"
                            }))
                            .child(
                                div()
                                    .w(px(88.))
                                    .child(Input::new(&self.port_input).aria_label("手动代理端口")),
                            )
                            .child({
                                let entity = entity.clone();
                                Button::new("save-port")
                                    .disabled(self.is_busy())
                                    .label("保存端口")
                                    .on_click(move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            let previous = this.strategy.mixed_port;
                                            if let Ok(port) = this
                                                .port_input
                                                .read(cx)
                                                .value()
                                                .parse::<u16>()
                                            {
                                                if !(1..=MAX_MIXED_PORT).contains(&port) {
                                                    this.status = format!(
                                                        "端口须为 1 到 {}。",
                                                        MAX_MIXED_PORT
                                                    );
                                                } else {
                                                this.strategy.mixed_port = port;
                                                    if this.persist() {
                                                        this.status = format!(
                                                            "手动代理端口已保存为 {}，下次应用后生效。",
                                                            port
                                                        );
                                            } else {
                                                        this.strategy.mixed_port = previous;
                                                    }
                                                }
                                            } else {
                                                this.status = format!(
                                                    "端口须为 1 到 {}。",
                                                    MAX_MIXED_PORT
                                                );
                                            }
                                            cx.notify();
                                        });
                                    })
                            }),
                    )
                    .child(div().text_xs().font_semibold().child("代理方式"))
                    .child(self.inbound_mode_buttons(
                        cx,
                        "mixed-mode",
                        self.strategy.mixed_mode,
                        Self::set_mixed_mode,
                    ))
                    .child(self.global_mode_row(
                        cx,
                        theme,
                        self.strategy.mixed_mode == InboundMode::Global,
                        "mixed",
                    )),
            ))
            .child(panel(
                theme,
                "外观",
                v_flex().gap_3().child(self.appearance_row(cx, theme)),
            ))
            .child(
                v_flex()
                    .gap_2()
                    .child(
                        h_flex()
                            .w_full()
                            .items_center()
                            .justify_between()
                            .gap_3()
                            .child(
                                v_flex()
                                    .gap(px(2.))
                                    .child(div().text_sm().font_semibold().child("高级设置"))
                                    .when(self.page_help_expanded(), |this| this.child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child("启动、更新、订阅过滤、配置备份和诊断工具。"),
                                    )),
                            )
                            .child({
                                let entity = entity.clone();
                                Button::new("toggle-advanced-settings")
                                    .small()
                                    .secondary()
                                    .label(if self.advanced_settings_expanded {
                                        "收起高级设置"
                                    } else {
                                        "显示高级设置"
                                    })
                                    .on_click(move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            this.advanced_settings_expanded =
                                                !this.advanced_settings_expanded;
                                            if this.advanced_settings_expanded {
                                                cx.spawn(async move |this, cx| {
                                                    let (stamp, lines) = cx
                                                        .background_executor()
                                                        .spawn(async move {
                                                            (log::stamp(), log::recent(80))
                                                        })
                                                        .await;
                                                    let _ = this.update(cx, |this, cx| {
                                                        this.log_generation = stamp;
                                                        this.log_lines = lines;
                                                        cx.notify();
                                                    });
                                                })
                                                .detach();
                                            }
                                            cx.notify();
                                        });
                                    })
                            }),
                    )
                    .when(self.advanced_settings_expanded, |this| {
                        this.child(self.updates_panel(cx, theme))
                            .child(panel(
                                theme,
                                "订阅过滤",
                v_flex()
                    .gap_2()
                    .when(self.page_help_expanded(), |this| this.child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                                            .child("从订阅节点名中排除流量、剩余、到期等提示词，不影响已保存的节点组。"),
                    ))
                                    .child(Input::new(&self.filter_input).aria_label("订阅过滤词"))
                    .child({
                        let entity = entity.clone();
                        Button::new("save-filter")
                            .disabled(self.is_busy())
                            .primary()
                            .label("保存过滤器")
                                            .on_click(move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    this.strategy.exclude_filter =
                                        this.filter_input.read(cx).value().to_string();
                                                    if this.persist() {
                                                        this.status = "订阅过滤器已保存，下次刷新订阅时生效。".into();
                                                    }
                                    cx.notify();
                                });
                                            })
                    }),
            ))
            .child(self.startup_panel(cx, theme))
            .child(self.cli_install_panel(cx, theme))
            .child(self.strategy_backup_panel(cx, theme))
            .child(self.developer_panel(cx, theme))
            .child(self.logs_panel(theme))
                    }),
            )
    }

    fn strategy_backup_panel(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        panel(
            theme,
            "配置",
            v_flex()
                .gap_3()
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("导出或导入整份策略，含订阅链接、节点组、规则和本机开关。导入会先留下一份备份。"),
                )
                .child(
                    h_flex()
                        .gap_2()
                        .child({
                            let entity = entity.clone();
                            Button::new("export-strategy")
                                .label("导出")
                                .disabled(self.is_busy())
                                .on_click(move |_, window, app| {
                                    entity.update(app, |this, cx| {
                                        this.export_strategy(window, cx);
                                    });
                                })
                        })
                        .child({
                            let entity = entity.clone();
                            Button::new("import-strategy")
                                .label("导入")
                                .disabled(self.is_busy())
                                .on_click(move |_, window, app| {
                                    entity.update(app, |this, cx| {
                                        this.begin_import_strategy(window, cx);
                                    });
                                })
                        }),
                ),
        )
    }

    fn export_strategy(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_busy() {
            self.status = "正在处理上一项操作。".into();
            cx.notify();
            return;
        }
        if self.file_dialog_pending {
            self.status = "文件面板已打开。".into();
            cx.notify();
            return;
        }
        if let Ok(port) = self.port_input.read(cx).value().trim().parse::<u16>() {
            self.strategy.mixed_port = port;
        }
        self.strategy.exclude_filter = self.filter_input.read(cx).value().to_string();
        let default_name = myproxy::strategy::default_export_name();
        let strategy = self.strategy.clone();
        self.file_dialog_pending = true;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let choice = cx
                .background_executor()
                .spawn(async move { crate::file_dialog::save_strategy(&default_name) })
                .await;
            this.update_in(cx, |this, _window, cx| {
                this.file_dialog_pending = false;
                match choice {
                    Ok(crate::file_dialog::FileDialogChoice::Cancelled) => {}
                    Ok(crate::file_dialog::FileDialogChoice::Path(path)) => {
                        match myproxy::strategy::export_to(&strategy, &path) {
                            Ok(()) => this.status = format!("已导出到 {}", path.display()),
                            Err(error) => {
                                log::error("ui", format!("export strategy failed: {error:#}"));
                                this.status = format!("导出失败：{error:#}");
                            }
                        }
                    }
                    Err(error) => this.status = format!("无法打开保存面板：{error:#}"),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn import_blocked(&self) -> Option<&'static str> {
        if self.is_busy() {
            Some("正在处理上一项操作。")
        } else if self.group_modal_open || self.rule_modal_open || self.subscription_modal_open {
            Some("请先关闭编辑窗口再导入。")
        } else {
            None
        }
    }

    fn begin_import_strategy(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.file_dialog_pending {
            self.status = "文件面板已打开。".into();
            cx.notify();
            return;
        }
        if let Some(reason) = self.import_blocked() {
            self.status = reason.into();
            cx.notify();
            return;
        }
        self.file_dialog_pending = true;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let choice = cx
                .background_executor()
                .spawn(async move { crate::file_dialog::open_strategy() })
                .await;
            this.update_in(cx, |this, window, cx| {
                this.file_dialog_pending = false;
                let path = match choice {
                    Ok(crate::file_dialog::FileDialogChoice::Cancelled) => {
                        cx.notify();
                        return;
                    }
                    Ok(crate::file_dialog::FileDialogChoice::Path(path)) => path,
                    Err(error) => {
                        this.status = format!("无法打开文件面板：{error:#}");
                        cx.notify();
                        return;
                    }
                };
                if let Some(reason) = this.import_blocked() {
                    this.status = reason.into();
                    cx.notify();
                    return;
                }
                match myproxy::strategy::parse_import(&path) {
                    Ok(preview) => this.open_import_confirm(path, preview, window, cx),
                    Err(error) => {
                        this.status = format!("无法读取配置：{error:#}");
                        cx.notify();
                    }
                }
            })
            .ok();
        })
        .detach();
    }

    fn open_import_confirm(
        &mut self,
        path: PathBuf,
        preview: Strategy,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("配置")
            .to_string();
        let apply_note = if self.wanted {
            "导入后立即应用。"
        } else {
            "下次连接或应用时生效。"
        };
        let import_label = if self.wanted { "导入并应用" } else { "导入" };
        let message = format!(
            "将用「{file_name}」整份替换当前策略（{} 个订阅、{} 个节点组、{} 条规则）。导入前会留下备份。{apply_note}",
            preview.subscriptions.len(),
            preview.groups.len(),
            preview.rule_sets.len()
        );
        let parent = cx.entity();
        window.close_all_dialogs(cx);
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("导入配置")
                .width(px(440.))
                .overlay_closable(true)
                .button_props(DialogButtonProps::default().on_ok({
                    let parent = parent.clone();
                    let path = path.clone();
                    move |_, _, cx| {
                        parent.update(cx, |this, cx| {
                            this.finish_import_strategy(&path, cx);
                        });
                        true
                    }
                }))
                .child(div().text_sm().child(message.clone()))
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("import-strategy-cancel")
                                .label("取消")
                                .on_click(|_, window, cx| {
                                    window.dispatch_action(Box::new(Cancel), cx)
                                }),
                        )
                        .child(
                            Button::new("import-strategy-ok")
                                .primary()
                                .label(import_label)
                                .on_click(|_, window, cx| {
                                    window
                                        .dispatch_action(Box::new(Confirm { secondary: false }), cx)
                                }),
                        ),
                )
        });
    }

    fn finish_import_strategy(&mut self, path: &Path, cx: &mut Context<Self>) {
        if self.is_busy() {
            self.status = "正在处理上一项操作。".into();
            cx.notify();
            return;
        }
        match myproxy::strategy::import_from(path) {
            Ok(outcome) => self.adopt_imported(outcome, cx),
            Err(error) => {
                log::error("ui", format!("import strategy failed: {error:#}"));
                self.status = format!("导入失败：{error:#}");
                cx.notify();
            }
        }
    }

    fn adopt_imported(
        &mut self,
        outcome: myproxy::strategy::ImportOutcome,
        cx: &mut Context<Self>,
    ) {
        self.strategy = outcome.strategy.clone();
        self.saved = outcome.strategy.clone();
        if let Ok(path) = myproxy::paths::strategy_path() {
            self.strategy_stamp = file_stamp(&path);
        }
        self.external_change_pending = false;
        self.pending_port_input = Some(self.strategy.mixed_port.to_string());
        self.pending_filter_input = Some(self.strategy.exclude_filter.clone());
        log::set_developer(self.strategy.developer_mode);
        self.applied.update_channel = self.strategy.update_channel;
        self.runtime_client
            .set_update_channel(self.strategy.update_channel.unwrap_or_default());
        if let Err(error) = self.runtime_client.sync_login_item(self.strategy.launch_at_login) {
            log::warn("login", format!("{error:#}"));
        }
        let backup_note = outcome
            .backup
            .as_ref()
            .map(|path| format!("备份：{}。", path.display()))
            .unwrap_or_default();
        if self.wanted {
            if self.start_apply(cx) {
                self.status = format!("已导入策略。{backup_note}正在应用…");
            }
        } else {
            self.status = format!("已导入策略。{backup_note}下次连接或应用后生效。");
            cx.notify();
        }
    }

    fn cli_install_panel(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let installed = self.cli_installed;
        panel(
            theme,
            "命令行工具",
            v_flex()
                .gap_3()
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(
                            v_flex()
                                .gap(px(2.))
                                .child(div().text_sm().child("安装 myproxyctl"))
                                .when(self.page_help_expanded(), |this| this.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child("让 Agent 或终端直接使用 myproxyctl 配置代理。"),
                                )),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .child({
                                    let entity = entity.clone();
                                    let mut button = Button::new("install-cli").small();
                                    button = if installed {
                                        button.label("已安装，更新链接")
                                    } else {
                                        button.primary().label("安装")
                                    };
                                    button.disabled(self.is_busy()).on_click(move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            match myproxy::cli_install::install() {
                                                Ok(path) => {
                                                    this.cli_installed = true;
                                                    this.status = format!(
                                                        "命令行工具已安装：{}",
                                                        path.display()
                                                    );
                                                }
                                                Err(error) => {
                                                    this.status =
                                                        format!("命令行工具安装失败：{error:#}");
                                                }
                                            }
                                            cx.notify();
                                        });
                                    })
                                })
                                .child({
                                    let entity = entity.clone();
                                    Button::new("cli-install-help")
                                        .small()
                                        .label("安装说明")
                                        .on_click(move |_, window, app| {
                                            let entity = entity.clone();
                                            crate::onboard::open(window, app, move |result, cx| {
                                                entity.update(cx, |this, cx| {
                                                    match result {
                                                        Ok(path) => {
                                                            this.cli_installed = true;
                                                            this.status = format!(
                                                                "命令行工具已安装：{}",
                                                                path.display()
                                                            );
                                                        }
                                                        Err(error) => {
                                                            this.status = format!(
                                                                "命令行工具安装失败：{error}"
                                                            );
                                                        }
                                                    }
                                                    cx.notify();
                                                });
                                            });
                                        })
                                }),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(format!(
                            "安装路径：{}",
                            myproxy::cli_install::destination()
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "无法确定用户主目录".into())
                        )),
                )
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .when(self.page_help_expanded(), |this| this.child(
                            div()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child("官方 Agent skill，复制后交给 Cursor / Codex。"),
                        ))
                        .child({
                            let entity = entity.clone();
                            Button::new("copy-cli-skill")
                                .small()
                                .label("复制 Agent skill")
                                .on_click(move |_, _, cx| {
                                    crate::onboard::copy_agent_skill(cx);
                                    entity.update(cx, |this, cx| {
                                        this.status = "已复制 Agent skill。".into();
                                        cx.notify();
                                    });
                                })
                        }),
                ),
        )
    }

    fn global_mode_row(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        active: bool,
        id_prefix: &str,
    ) -> impl IntoElement {
        let now = self.global_now();
        let now_label = global_selection_label(&now, self.connected);
        let entity = cx.entity();
        let muted_fg = theme.muted_foreground;
        let mut shortcuts: Vec<(String, String)> = vec![
            ("DIRECT".into(), "直连".into()),
            ("REJECT".into(), "拒绝".into()),
        ];
        for group in &self.strategy.groups {
            if !shortcuts.iter().any(|(name, _)| name == &group.name) {
                shortcuts.push((group.name.clone(), group.name.clone()));
            }
        }
        v_flex()
            .gap_1()
            .child(div().text_xs().text_color(muted_fg).child(if !self.page_help_expanded() {
                format!("全局出口当前为 {now_label}")
            } else if active {
                format!("全局出口当前为 {now_label} · 可在节点组中选择具体出口")
            } else {
                format!("全局出口当前为 {now_label} · 只有选择全局模式时整段使用它")
            }))
            .when(active, |this| {
                this.child(h_flex().w_full().flex_wrap().gap_1().children(
                    shortcuts.into_iter().map(|(name, label)| {
                        let entity = entity.clone();
                        let pick = name.clone();
                        let mut button =
                            Button::new(SharedString::from(format!("{id_prefix}-global-{name}")))
                                .small()
                                .label(label);
                        if name == now {
                            button = button.primary();
                        }
                        button.disabled(self.is_busy()).on_click(move |_, _, app| {
                            entity.update(app, |this, cx| {
                                this.select_global_member(&pick, cx);
                            });
                        })
                    }),
                ))
            })
    }

    fn inbound_mode_buttons(
        &self,
        cx: &mut Context<Self>,
        id_prefix: &str,
        current: InboundMode,
        set: fn(&mut Self, InboundMode, &mut Context<Self>),
    ) -> impl IntoElement {
        let entity = cx.entity();
        h_flex()
            .gap_1()
            .flex_wrap()
            .children(InboundMode::ALL.into_iter().map(move |mode| {
                let entity = entity.clone();
                let mut btn =
                    Button::new(SharedString::from(format!("{id_prefix}-{}", mode.as_str())))
                        .small();
                btn = if current == mode {
                    btn.primary().label(inbound_mode_label(mode))
                } else {
                    btn.label(inbound_mode_label(mode))
                };
                btn.disabled(self.is_busy()).on_click(move |_, _, app| {
                    entity.update(app, |this, cx| {
                        set(this, mode, cx);
                        cx.notify();
                    });
                })
            }))
    }

    fn set_mixed_mode(&mut self, mode: InboundMode, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        self.strategy.mixed_mode = mode;
        if mode == InboundMode::Global {
            self.strategy.ensure_global_selected();
        }
        self.persist_inbound_mode(
            cx,
            format!("手动代理已保存为{}。", inbound_mode_label(mode)),
        );
    }

    fn set_extension_mode(&mut self, mode: InboundMode, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        self.strategy.extension_mode = mode;
        if mode == InboundMode::Global {
            self.strategy.ensure_global_selected();
        }
        self.persist_inbound_mode(
            cx,
            format!("自动代理已保存为{}。", inbound_mode_label(mode)),
        );
    }

    fn persist_inbound_mode(&mut self, cx: &mut Context<Self>, note: String) {
        if self.wanted {
            if self.persist_and_apply(cx) {
                self.status = format!("{note}正在应用…");
            }
        } else if self.persist() {
            self.status = format!("{note}下次连接或应用后生效。");
        }
    }

    fn set_system_extension(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        self.strategy.system_extension = on;
        if on {
            self.strategy.tun = false;
        }
        if self.wanted {
            self.persist_and_apply(cx);
        } else if self.persist() {
            self.status = if on {
                format!(
                    "已记录。下次连接会请求自动代理，请到 {} 允许 myproxy。",
                    setup::login_items_path_label()
                )
            } else {
                "已保存关闭自动代理的意图。".into()
            };
        }
    }

    fn set_tun(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        self.strategy.tun = on;
        if on {
            self.strategy.system_extension = false;
        }
        if self.wanted {
            self.persist_and_apply(cx);
        } else if self.persist() {
            self.status = if on {
                "已记录。下次连接开启全局网络接管；首次会要管理员密码。".into()
            } else {
                "已保存关闭全局网络接管的意图。".into()
            };
        }
    }

    fn routing_panel(
        &self,
        cx: &mut Context<Self>,
        theme: &Theme,
        expanded: bool,
    ) -> impl IntoElement {
        let entity = cx.entity();
        let current = self.strategy.routing_profile;
        let unmatched = myproxy::strategy::unmatched_target(&self.strategy);
        let summary = match current {
            RoutingProfile::Allowlist => "未命中直连",
            RoutingProfile::Gfwlist => "受限网站命中走默认出口",
            RoutingProfile::Group => "未命中走指定出口",
            RoutingProfile::Chinadirect => "国内直连，其他走指定出口",
        };
        panel(
            theme,
            "未命中流量",
            v_flex()
                .gap_2()
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(div().text_sm().child(summary))
                        .child({
                            let entity = entity.clone();
                            Button::new("toggle-routing-profile")
                                .small()
                                .secondary()
                                .label(if expanded {
                                    "收起选项"
                                } else {
                                    "调整分流"
                                })
                                .on_click(move |_, _, app| {
                                    entity.update(app, |this, cx| {
                                        this.routing_expanded = !this.routing_expanded;
                                        cx.notify();
                                    });
                                })
                        }),
                )
                .when(self.page_help_expanded(), |this| this.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("只有未被上方规则匹配的流量会使用这里的设置。"),
                ))
                .when(expanded, |this| {
                    this.child(h_flex().gap_1().flex_wrap().children(
                        RoutingProfile::ALL.into_iter().map(|profile| {
                            let entity = entity.clone();
                            let mut button = Button::new(SharedString::from(format!(
                                "routing-{}",
                                profile.as_str()
                            )))
                            .small();
                            button = if current == profile {
                                button.primary().label(routing_profile_label(profile))
                            } else {
                                button.label(routing_profile_label(profile))
                            };
                            button.disabled(self.is_busy()).on_click(move |_, _, app| {
                                entity.update(app, |this, cx| {
                                    this.set_routing_profile(profile, cx);
                                    cx.notify();
                                });
                            })
                        }),
                    ))
                .when(
                    matches!(current, RoutingProfile::Group | RoutingProfile::Chinadirect),
                    |this| {
                            this.child(h_flex().gap_1().flex_wrap().children(
                            self.strategy.groups.iter().map(|group| {
                                let name = group.name.clone();
                                let selected = unmatched == name;
                                let entity = entity.clone();
                                    let mut button = Button::new(SharedString::from(format!(
                                    "routing-via-{name}"
                                )))
                                .small();
                                    button = if selected {
                                        button.primary().label(name.clone())
                                } else {
                                        button.label(name.clone())
                                };
                                    button.disabled(self.is_busy()).on_click(move |_, _, app| {
                                    entity.update(app, |this, cx| {
                                        this.strategy.unmatched_via = name.clone();
                                        this.persist_inbound_mode(
                                            cx,
                                                format!("未匹配走 {}。", name),
                                        );
                                        cx.notify();
                                    });
                                })
                            }),
                            ))
                        },
                    )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(match current {
                            RoutingProfile::Allowlist => {
                                    "未命中直连；你添加的规则仍然优先。".to_string()
                            }
                            RoutingProfile::Gfwlist => {
                                    "受限网站命中走默认出口，其他直连。".to_string()
                            }
                            RoutingProfile::Group => {
                                    format!(
                                        "未命中走 {}，连接或应用后生效。",
                                        via_label(&unmatched)
                                    )
                            }
                            RoutingProfile::Chinadirect => {
                                    format!("国内地址直连，其他走 {}。", via_label(&unmatched))
                            }
                        }),
        )
                }),
        )
    }

    fn set_routing_profile(&mut self, profile: RoutingProfile, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        self.strategy.set_routing_profile(profile);
        self.persist_inbound_mode(
            cx,
            format!("未命中流量已保存为{}。", routing_profile_label(profile)),
        );
    }

    fn system_extension_panel(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let on = self.strategy.system_extension;
        let tun_on = self.strategy.tun;
        let automatic_label =
            automatic_proxy_status(&self.extension_status, self.applied.system_extension);
        let dns_label = self.dns_display_label();
        let waiting = matches!(
            self.extension_status.phase,
            Phase::WaitingApproval | Phase::Requesting
        );
        panel(
            theme,
            "自动代理",
            v_flex()
                .gap_3()
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(
                            v_flex()
                                .gap(px(2.))
                                .child(div().text_sm().child("让应用自动按规则联网"))
                                .when(self.page_help_expanded(), |this| this.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child("不必逐个填写代理；手动代理客户端仍可单独使用。"),
                                )),
                        )
                        .child({
                            Switch::new("se-toggle")
                                .small()
                                .label(if on { "开启" } else { "关闭" })
                                .checked(on)
                                .accessibility_label("自动代理")
                                .disabled(self.is_busy())
                                .on_click({
                                    let entity = entity.clone();
                                    move |_, _, app| {
                                        entity.update(app, |this, cx| {
                                            this.set_system_extension(
                                                !this.strategy.system_extension,
                                                cx,
                                            );
                                            cx.notify();
                                        });
                                    }
                                })
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(if on && waiting {
                            format!(
                                "状态：{}。请到 {} 允许 myproxy。",
                                automatic_label,
                                setup::login_items_path_label()
                            )
                        } else {
                            format!("状态：{} · 网站解析：{}", automatic_label, dns_label)
                        }),
                )
                .when(waiting, |this| {
                    this.child({
                    let entity = entity.clone();
                    let mut button = Button::new("open-login-items")
                        .small()
                        .label("打开系统设置");
                        button = button.primary();
                    button.on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            match this.runtime_client.open_login_items_settings() {
                                Ok(()) => {
                                    this.status = format!(
                                        "已打开系统设置。到 {} 允许 myproxy。",
                                        setup::login_items_path_label()
                                    );
                                }
                                Err(error) => {
                                    this.status = format!(
                                        "无法打开系统设置：{error:#}。请手动到 {}。",
                                        setup::login_items_path_label()
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                })
                })
                .child(
                    h_flex()
                        .w_full()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(
                            v_flex()
                                .gap(px(2.))
                                .child(div().text_sm().font_semibold().child("更多接管设置"))
                                .when(self.page_help_expanded(), |this| this.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child("入口模式、浏览器代理、局域网和全局网络接管"),
                                )),
                        )
                        .child({
                            let entity = entity.clone();
                            Button::new("toggle-system-options")
                                .small()
                                .secondary()
                                .label(if self.system_options_expanded {
                                    "收起接管设置"
                                            } else {
                                    "展开接管设置"
                                })
                                .on_click(move |_, _, app| {
                                    entity.update(app, |this, cx| {
                                        this.system_options_expanded =
                                            !this.system_options_expanded;
                                        cx.notify();
                                    });
                                })
                        }),
                )
                .when(self.system_options_expanded, |this| {
                    this.child(div().text_xs().font_semibold().child("接管方式"))
                .child(self.inbound_mode_buttons(
                    cx,
                    "extension-mode",
                    self.strategy.extension_mode,
                    Self::set_extension_mode,
                ))
                .child(self.global_mode_row(
                    cx,
                    theme,
                    self.strategy.extension_mode == InboundMode::Global,
                    "extension",
                ))
                        .child(toggle_setting_row(
                            entity.clone(),
                            theme,
                            "system-proxy-toggle",
                            "系统代理（浏览器）",
                            "把系统 HTTP/HTTPS/SOCKS 指向手动代理，断开时恢复原设置。",
                            self.page_help_expanded(),
                            self.strategy.system_proxy,
                            self.is_busy(),
                            move |this, cx| {
                                this.strategy.system_proxy = !this.strategy.system_proxy;
                                this.persist_inbound_mode(
                                    cx,
                                    if this.strategy.system_proxy {
                                        "系统代理将指向手动代理。".into()
                                    } else {
                                        "将恢复原先的系统代理。".into()
                                    },
                                );
                            },
                        ))
                        .child(toggle_setting_row(
                            entity.clone(),
                            theme,
                            "lan-capture-toggle",
                            "局域网地址也按规则",
                            "关闭局域网旁路；回环和本机组件仍保持直连。",
                            self.page_help_expanded(),
                            self.strategy.lan_capture,
                            self.is_busy(),
                            move |this, cx| {
                                this.strategy.lan_capture = !this.strategy.lan_capture;
                                this.persist_inbound_mode(
                                    cx,
                                    if this.strategy.lan_capture {
                                        "局域网地址将按规则处理。".into()
                                    } else {
                                        "局域网地址恢复直连旁路。".into()
                                    },
                                );
                            },
                        ))
                        .child(toggle_setting_row(
                            entity,
                            theme,
                            "tun-toggle",
                            "全局网络接管",
                            "接管整台 Mac 的网络并按规则运行，与自动代理互斥。",
                            true,
                            tun_on,
                            self.is_busy(),
                            move |this, cx| this.set_tun(!this.strategy.tun, cx),
                        ))
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                .child(format!(
                                    "诊断：捕获 {} · 失败开放 {} · 网站解析 {}",
                                    if self.extension_status.capture_enabled {
                                        "开启"
                                    } else {
                                        "关闭"
                                    },
                                    if self.extension_status.fail_open {
                                        "开启"
                                    } else {
                                        "关闭"
                                    },
                                    dns_label
                                )),
                        )
                        .when_some(self.extension_status.message.clone(), |this, message| {
                            this.child(
                                div()
                                    .text_xs()
                                    .text_color(theme_ext::warning_text(theme))
                                    .child(message),
                        )
                                })
                        .when_some(
                            self.extension_status.dns_message.clone(),
                            |this, message| {
                                this.child(
                                    div()
                                        .text_xs()
                                        .text_color(theme_ext::warning_text(theme))
                                        .child(format!("网站解析：{message}")),
                                )
                            },
                        )
                        }),
        )
    }

    fn tailscale_label(&self) -> String {
        match &self.tailscale {
            TailscaleState::Off if self.strategy.tailscale => "等待连接".into(),
            TailscaleState::Off => "未启用".into(),
            TailscaleState::Starting => "正在启动".into(),
            TailscaleState::NeedsLogin { .. } => "需要登录".into(),
            TailscaleState::Running { ips } => match ips.first() {
                Some(ip) => format!("已连接 · {ip}"),
                None => "已连接".into(),
            },
            TailscaleState::Failed { reason } => format!("启动失败：{reason}"),
        }
    }

    fn tailscale_panel(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let login_url = match &self.tailscale {
            TailscaleState::NeedsLogin { url } => url.clone(),
            _ => None,
        };
        panel(
            theme,
            "Tailscale",
            v_flex()
                .gap_3()
                .child(toggle_setting_row(
                    entity.clone(),
                    theme,
                    "tailscale-toggle",
                    "内置 Tailscale",
                    "用 MyProxy 托管的 tailscaled 接入你的 tailnet，取代官方客户端。",
                    true,
                    self.strategy.tailscale,
                    self.is_busy(),
                    move |this, cx| {
                        this.strategy.tailscale = !this.strategy.tailscale;
                        this.persist_inbound_mode(
                            cx,
                            if this.strategy.tailscale {
                                "内置 Tailscale 将启动。".into()
                            } else {
                                "内置 Tailscale 将停止。".into()
                            },
                        );
                    },
                ))
                .child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(format!("状态：{}", self.tailscale_label())),
                )
                .when_some(login_url, |this, url| {
                    this.child(
                        Button::new("tailscale-login")
                            .small()
                            .primary()
                            .label("打开登录链接")
                            .on_click(move |_, _, app| {
                                let url = url.clone();
                                entity.update(app, |_, cx| {
                                    cx.spawn(async move |this, cx| {
                                        let outcome = cx
                                            .background_executor()
                                            .spawn(async move {
                                                match std::process::Command::new("open")
                                                    .arg(&url)
                                                    .status()
                                                {
                                                    Ok(status) if status.success() => {
                                                        "已打开 Tailscale 登录链接。".to_string()
                                                    }
                                                    Ok(_) => {
                                                        "无法打开 Tailscale 登录链接。".to_string()
                                                    }
                                                    Err(error) => {
                                                        format!(
                                                            "无法打开 Tailscale 登录链接：{error}。"
                                                        )
                                                    }
                                                }
                                            })
                                            .await;
                                        let _ = this.update(cx, |this, cx| {
                                            this.status = outcome;
                                            cx.notify();
                                        });
                                    })
                                    .detach();
                                });
                            }),
                    )
                }),
        )
    }

    fn startup_panel(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let bundled = myproxy::login_item::is_bundled();
        panel(
            theme,
            "启动",
            v_flex()
                .gap_3()
                .child(self.flag_row(
                    entity.clone(),
                    theme,
                    "launch-at-login",
                    "开机默认启动",
                    "登录后自动打开 myproxy。需要安装为 .app。",
                    self.strategy.launch_at_login,
                    |this, cx| {
                        let previous = this.strategy.launch_at_login;
                        this.strategy.launch_at_login = !previous;
                        if this.persist() {
                            if let Err(err) = this
                                .runtime_client
                                .sync_login_item(this.strategy.launch_at_login)
                            {
                                log::warn("login", format!("{err:#}"));
                                this.status = format!("已保存。开机启动未生效：{err}");
                            }
                        } else {
                            this.strategy.launch_at_login = previous;
                        }
                        cx.notify();
                    },
                ))
                .when(!bundled, |this| {
                    this.child(div().text_xs().text_color(theme.muted_foreground).child(
                        "当前不是 .app，登录项不会注册。安装到 /Applications/myproxy.app 后生效。",
                    ))
                })
                .child(self.flag_row(
                    entity.clone(),
                    theme,
                    "silent-launch",
                    "静默启动",
                    "启动时不显示主窗口，可从菜单栏打开。",
                    self.strategy.silent_launch,
                    |this, cx| {
                        let previous = this.strategy.silent_launch;
                        this.strategy.silent_launch = !previous;
                        if !this.persist() {
                            this.strategy.silent_launch = previous;
                        }
                        cx.notify();
                    },
                ))
                .child(self.flag_row(
                    entity.clone(),
                    theme,
                    "lite-mode",
                    "轻量模式",
                    "不加载主界面，仅运行代理服务与菜单栏。点菜单栏图标可打开窗口。",
                    self.strategy.lite_mode,
                    |this, cx| {
                        let previous = this.strategy.lite_mode;
                        this.strategy.lite_mode = !previous;
                        if !this.persist() {
                            this.strategy.lite_mode = previous;
                        }
                        cx.notify();
                    },
                ))
                .child(self.flag_row(
                    entity,
                    theme,
                    "connect-on-launch",
                    "启动时默认连接",
                    "启动后自动连接。",
                    self.strategy.connect_on_launch,
                    |this, cx| {
                        let previous = this.strategy.connect_on_launch;
                        this.strategy.connect_on_launch = !previous;
                        if !this.persist() {
                            this.strategy.connect_on_launch = previous;
                        }
                        cx.notify();
                    },
                )),
        )
    }

    fn flag_row<F>(
        &self,
        entity: Entity<Self>,
        theme: &Theme,
        id: &'static str,
        title: &'static str,
        hint: &'static str,
        on: bool,
        apply: F,
    ) -> impl IntoElement
    where
        F: Fn(&mut Self, &mut Context<Self>) + 'static,
    {
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_4()
            .child(
                v_flex()
                    .gap(px(2.))
                    .child(div().text_sm().child(title))
                    .when(self.page_help_expanded(), |this| this.child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child(hint),
                    )),
            )
            .child({
                Switch::new(id)
                    .small()
                    .label(if on { "开启" } else { "关闭" })
                    .checked(on)
                    .accessibility_label(title)
                    .disabled(self.is_busy())
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            if !this.is_busy() {
                                apply(this, cx);
                            }
                        });
                    })
            })
    }

    fn appearance_row(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        h_flex()
            .w_full()
            .items_center()
            .justify_between()
            .gap_4()
            .child(
                v_flex()
                    .gap(px(2.))
                    .child(div().text_sm().child("主题"))
                    .child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child("浅色、深色，或跟随系统"),
                    ),
            )
            .child(
                ToggleGroup::new("appearance-mode")
                    .outline()
                    .segmented()
                    .small()
                    .child(
                        Toggle::new("appearance-light")
                            .label("浅色")
                            .tooltip("浅色")
                            .checked(self.appearance == Appearance::Light),
                    )
                    .child(
                        Toggle::new("appearance-dark")
                            .label("深色")
                            .tooltip("深色")
                            .checked(self.appearance == Appearance::Dark),
                    )
                    .child(
                        Toggle::new("appearance-system")
                            .label("系统")
                            .tooltip("系统")
                            .checked(self.appearance == Appearance::System),
                    )
                    .on_click(self.set_appearance(cx)),
            )
    }

    fn updates_panel(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let version = updates::VERSION;
        let channel = self.strategy.update_channel.unwrap_or_default();
        let hint = match channel {
            UpdateChannel::Prod => {
                "仅接收正式版本。切回后，会在发布比当前版本更新的正式版时更新。相邻正式版走增量包。"
            }
            UpdateChannel::Nightly => {
                "接收 main 分支的每日构建，可能包含尚未稳定的改动。相邻 Nightly 走增量包。"
            }
        };
        panel(
            theme,
            "更新",
            v_flex()
                .gap_2()
                .child(div().text_sm().child(format!("当前版本 {version}")))
                .child(
                    h_flex()
                        .items_center()
                        .justify_between()
                        .gap_4()
                        .child(div().text_sm().child("更新通道"))
                        .child({
                            let entity = entity.clone();
                            ButtonGroup::new("update-channel")
                                .compact()
                                .outline()
                                .small()
                                .child(
                                    Button::new("update-prod")
                                        .label(UpdateChannel::Prod.label())
                                        .selected(channel == UpdateChannel::Prod)
                                        .disabled(self.is_busy()),
                                )
                                .child(
                                    Button::new("update-nightly")
                                        .label(UpdateChannel::Nightly.label())
                                        .selected(channel == UpdateChannel::Nightly)
                                        .disabled(self.is_busy()),
                                )
                                .on_click(move |indices, _, app| {
                                    let next = match indices.first() {
                                        Some(0) => UpdateChannel::Prod,
                                        Some(1) => UpdateChannel::Nightly,
                                        _ => return,
                                    };
                                    entity.update(app, |this, cx| {
                                        let previous = this.strategy.update_channel;
                                        this.strategy.update_channel = Some(next);
                                        if this.persist() {
                                            this.status =
                                                format!("更新通道已切换为{}。", next.label());
                                        } else {
                                            this.strategy.update_channel = previous;
                                        }
                                        cx.notify();
                                    });
                                })
                        }),
                )
                .when(self.page_help_expanded() || channel == UpdateChannel::Nightly, |this| this.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(hint),
                ))
                .when(self.page_help_expanded(), |this| this.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("已连接时，检查更新与下载走手动代理；未连接则直连。"),
                ))
                .when(!crate::sparkle::available(), |this| {
                    this.child(
                        div()
                            .text_xs()
                            .text_color(theme.muted_foreground)
                            .child("此开发构建不支持应用内更新。安装发布版后可按所选通道更新。"),
                    )
                })
                .child({
                    let entity = entity.clone();
                    Button::new("check-updates")
                        .label("检查更新")
                        .disabled(!crate::sparkle::available())
                        .on_click(move |_, _, app| {
                            entity.update(app, |this, cx| {
                                this.runtime_client.check_for_updates();
                                this.status = if crate::sparkle::available() {
                                    "已请求检查更新。".into()
                                } else {
                                    "此构建没有更新器。".into()
                                };
                                cx.notify();
                            });
                        })
                }),
        )
    }

    fn logs_panel(&self, theme: &Theme) -> impl IntoElement {
        let log_path = log::path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(无法创建日志文件)".into());
        panel(
            theme,
            "日志",
            v_flex()
                .gap_2()
                .when(self.page_help_expanded(), |this| this.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("查看运行记录，订阅链接不会写入日志。开启开发者模式可记录更多诊断细节。"),
                ))
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .flex_wrap()
                        .child(
                            div()
                                .text_xs()
                                .font_family(theme.mono_font_family.clone())
                                .text_color(theme.muted_foreground)
                                .child(log_path),
                        )
                        .child({
                            Button::new("reveal-log")
                                .small()
                                .label("在 Finder 中显示")
                                .on_click(move |_, _, _| {
                                    if let Some(path) = log::path() {
                                        let _ = std::process::Command::new("open")
                                            .arg("-R")
                                            .arg(path)
                                            .spawn();
                                    }
                                })
                        }),
                )
                .child(
                    v_flex()
                        .id("app-log")
                        .max_h(px(240.))
                        .overflow_y_scroll()
                        .p_3()
                        .gap_1()
                        .rounded(theme.radius)
                        .border_1()
                        .border_color(theme.border)
                        .bg(theme.group_box)
                        .children(self.log_lines.iter().map(|line| {
                            let color = match log::Level::from_line(line) {
                                Some(log::Level::Error) | Some(log::Level::Warn) => {
                                    Some(theme_ext::warning_text(theme))
                                }
                                Some(log::Level::Debug) | Some(log::Level::Trace) => {
                                    Some(theme.muted_foreground)
                                }
                                _ => None,
                            };
                            div()
                                .text_xs()
                                .font_family(theme.mono_font_family.clone())
                                .when_some(color, |this, color| this.text_color(color))
                                .child(line.clone())
                        })),
                ),
        )
    }

    fn developer_panel(&self, cx: &mut Context<Self>, theme: &Theme) -> impl IntoElement {
        let entity = cx.entity();
        let on = self.strategy.developer_mode || log::env_forced();
        panel(
            theme,
            "开发者",
            v_flex()
                .gap_2()
                .when(self.page_help_expanded(), |this| this.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("打开后会记录更详细的诊断日志。MYPROXY_DEV=1 同样生效。"),
                ))
                .child({
                    let entity = entity.clone();
                    let mut toggle = Button::new("dev-mode").small();
                    toggle = if on {
                        toggle.danger().label("关闭开发者模式")
                    } else {
                        toggle.primary().label("开启开发者模式")
                    };
                    toggle.on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.strategy.developer_mode = !this.strategy.developer_mode;
                            log::set_developer(this.strategy.developer_mode);
                            this.persist();
                            cx.notify();
                        });
                    })
                }),
        )
    }
}

fn toggle_setting_row<F>(
    entity: Entity<AppView>,
    theme: &Theme,
    id: &'static str,
    title: &'static str,
    hint: &'static str,
    show_hint: bool,
    on: bool,
    disabled: bool,
    apply: F,
) -> impl IntoElement
where
    F: Fn(&mut AppView, &mut Context<AppView>) + 'static,
{
    h_flex()
        .w_full()
        .items_center()
        .justify_between()
        .gap_4()
        .child(
            v_flex()
                .gap(px(2.))
                .child(div().text_sm().child(title))
                .when(show_hint, |this| this.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(hint),
                )),
        )
        .child({
            Switch::new(id)
                .small()
                .label(if on { "开启" } else { "关闭" })
                .checked(on)
                .accessibility_label(title)
                .disabled(disabled)
                .on_click(move |_, _, app| {
                    entity.update(app, |this, cx| {
                        if !this.is_busy() {
                            apply(this, cx);
                            cx.notify();
                        }
                    });
                })
        })
}

#[derive(Clone, Copy)]
enum ChipField {
    Contains,
    Excludes,
}

fn chip_row(
    entity: Entity<GroupEditor>,
    prefix: &str,
    field: ChipField,
    tokens: &[String],
) -> impl IntoElement {
    h_flex()
        .gap_1()
        .flex_wrap()
        .children(tokens.iter().map(|token| {
            let entity = entity.clone();
            let token = token.clone();
            let id = SharedString::from(format!("{prefix}-{token}"));
            Button::new(id)
                .small()
                .label(format!("{token} ×"))
                .on_click(move |_, window, app| {
                    entity.update(app, |this, cx| {
                        match field {
                            ChipField::Contains => {
                                GroupEditor::remove_token(&this.contains, &token, window, cx);
                            }
                            ChipField::Excludes => {
                                GroupEditor::remove_token(&this.excludes, &token, window, cx);
                            }
                        }
                        cx.notify();
                    });
                })
        }))
}

fn render_member_row(
    entity: Entity<GroupEditor>,
    theme: &Theme,
    name: &str,
    pinned: bool,
    blocked: bool,
    rank: Option<usize>,
) -> impl IntoElement {
    let name_owned = name.to_string();
    let muted_fg = theme.muted_foreground;
    let accent = brand_accent(theme);
    h_flex()
        .id(SharedString::from(format!("member-{name}")))
        .w_full()
        .px_3()
        .py_1()
        .items_center()
        .gap_2()
        .when_some(rank, |this, rank| {
            this.child(
                div()
                    .w(px(22.))
                    .text_xs()
                    .text_color(muted_fg)
                    .child(format!("{rank}")),
            )
        })
        .child(
            div()
                .flex_1()
                .min_w(px(0.))
                .text_xs()
                .when(blocked, |this| this.text_color(muted_fg))
                .child(name.to_string()),
        )
        .when(pinned, |this| this.child(pill(theme, "钉住", accent)))
        .when(blocked, |this| {
            this.child(pill(theme, "排除", theme.warning))
        })
        .when(pinned, |this| {
            let up_entity = entity.clone();
            let up_name = name_owned.clone();
            let down_entity = entity.clone();
            let down_name = name_owned.clone();
            let unpin_entity = entity.clone();
            let unpin_name = name_owned.clone();
            this.child(
                Button::new(SharedString::from(format!("pin-up-{up_name}")))
                    .small()
                    .label("上移")
                    .on_click(move |_, _, app| {
                        up_entity.update(app, |this, cx| {
                            this.move_pin(&up_name, -1);
                            cx.notify();
                        });
                    }),
            )
            .child(
                Button::new(SharedString::from(format!("pin-down-{down_name}")))
                    .small()
                    .label("下移")
                    .on_click(move |_, _, app| {
                        down_entity.update(app, |this, cx| {
                            this.move_pin(&down_name, 1);
                            cx.notify();
                        });
                    }),
            )
            .child(
                Button::new(SharedString::from(format!("unpin-{unpin_name}")))
                    .small()
                    .label("取消钉住")
                    .on_click(move |_, _, app| {
                        unpin_entity.update(app, |this, cx| {
                            this.unpin_member(&unpin_name);
                            cx.notify();
                        });
                    }),
            )
        })
        .when(blocked && !pinned, |this| {
            let entity = entity.clone();
            let name = name_owned.clone();
            this.child(
                Button::new(SharedString::from(format!("unblock-{name}")))
                    .small()
                    .label("取消排除")
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.unblock_member(&name);
                            cx.notify();
                        });
                    }),
            )
        })
        .when(!pinned && !blocked, |this| {
            let pin_entity = entity.clone();
            let pin_name = name_owned.clone();
            let block_entity = entity.clone();
            let block_name = name_owned.clone();
            this.child(
                Button::new(SharedString::from(format!("pin-{pin_name}")))
                    .small()
                    .label("钉住")
                    .on_click(move |_, _, app| {
                        pin_entity.update(app, |this, cx| {
                            this.pin_member(&pin_name);
                            cx.notify();
                        });
                    }),
            )
            .child(
                Button::new(SharedString::from(format!("block-{block_name}")))
                    .small()
                    .label("排除")
                    .on_click(move |_, _, app| {
                        block_entity.update(app, |this, cx| {
                            this.block_member(&block_name);
                            cx.notify();
                        });
                    }),
            )
        })
}

fn global_selection_label(now: &str, connected: bool) -> String {
    if now.is_empty() {
        if connected {
            "等待代理就绪"
        } else {
            "未指定"
        }
        .into()
    } else if connected {
        now.to_string()
    } else {
        format!("{now}（已保存）")
    }
}

fn format_delay(delay: Option<u32>) -> String {
    match delay {
        None => String::new(),
        Some(0) => "超时".into(),
        Some(n) if n >= 10_000 => "失败".into(),
        Some(n) => format!("{n}ms"),
    }
}

fn render_group_card(
    entity: Entity<AppView>,
    theme: &Theme,
    group: &Group,
    count: Option<usize>,
    selected: bool,
    now: &str,
    members: &[(String, Option<u32>)],
    can_select: bool,
    delaying: bool,
    connected: bool,
    limit: usize,
    busy: bool,
) -> impl IntoElement {
    let id = group.id.clone();
    let del_id = group.id.clone();
    let group_name = group.name.clone();
    let hover = theme_ext::row_hover(theme);
    let selected_border = theme_ext::selection_border(theme);
    let muted_fg = theme.muted_foreground;
    let shown: Vec<_> = members.iter().take(limit).cloned().collect();
    surface(theme)
        .id(SharedString::from(format!("group-card-{id}")))
        .p_5()
        .gap_3()
        .border_color(if selected {
            selected_border
        } else {
            theme.border
        })
        .when(selected, |this| this.bg(selected_border.opacity(0.10)))
        .hover(move |style| style.bg(hover))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_sm()
                        .font_semibold()
                        .child(format!(
                            "{}  ·  {}  ·  {}",
                            group.name,
                            group.kind_label(),
                            count
                                .map(|count| format!("{count} 个节点"))
                                .unwrap_or_else(|| "尚未连接".into())
                        )),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .child({
                            let entity = entity.clone();
                            let id = id.clone();
                            Button::new(SharedString::from(format!("edit-group-{id}")))
                                .small()
                                .label("编辑")
                                .accessibility_label(format!("编辑节点组 {}", group_name))
                                .on_click(move |_, window, app| {
                                    app.stop_propagation();
                                    entity.update(app, |this, cx| {
                                        this.open_group_dialog(Some(&id), window, cx);
                                        cx.notify();
                                    });
                                })
                        })
                        .child({
                            let entity = entity.clone();
                            let name = group_name.clone();
                            Button::new(SharedString::from(format!("delay-group-{id}")))
                                .small()
                                .label(if delaying {
                                    "测延迟…"
                                } else {
                                    "测延迟"
                                })
                                .disabled(delaying || !connected || busy)
                                .on_click(move |_, _, app| {
                                    app.stop_propagation();
                                    entity.update(app, |this, cx| {
                                        this.start_group_delay(&name, cx);
                                    });
                                })
                        })
                        .child({
                            let entity = entity.clone();
                            let name = group_name.clone();
                            Button::new(SharedString::from(format!("del-group-{del_id}")))
                                .small()
                                .danger()
                                .label("删除")
                                .disabled(busy)
                                .on_click(move |_, window, app| {
                                    app.stop_propagation();
                                    entity.update(app, |this, cx| {
                                        this.confirm_remove_group(&del_id, &name, window, cx);
                                    });
                                })
                        }),
                ),
        )
        .child(div().text_xs().text_color(muted_fg).child(format!(
            "{} {}  ·  {}",
            if connected {
                "当前选择"
            } else {
                "已保存选择"
            },
            now,
            group.policy_label()
        )))
        .when(!shown.is_empty(), |this| {
            this.child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .gap_1()
                    .children(shown.into_iter().map(|(name, delay)| {
                        let delay_text = format_delay(delay);
                        let label = if delay_text.is_empty() {
                            name.clone()
                        } else {
                            format!("{name}  {delay_text}")
                        };
                        let is_now = name == now;
                        let entity = entity.clone();
                        let group_id = id.clone();
                        if can_select {
                            Button::new(SharedString::from(format!("pick-{id}-{name}")))
                                .small()
                                .label(label)
                                .max_w_full()
                                .overflow_hidden()
                                .tooltip(name.clone())
                                .selected(is_now)
                                .disabled(busy)
                                .accessibility_label(format!("选择 {name}"))
                                .on_click(move |_, _, app| {
                                    app.stop_propagation();
                                    entity.update(app, |this, cx| {
                                        this.select_group_member(&group_id, &name, cx)
                                    });
                                })
                                .into_any_element()
                        } else {
                            div()
                                .max_w_full()
                                .overflow_hidden()
                                .text_ellipsis()
                                .px_2()
                                .py_1()
                                .rounded(theme.radius)
                                .text_xs()
                                .bg(if is_now {
                                    theme.accent.opacity(0.14)
                                } else {
                                    theme.muted
                                })
                                .child(if is_now {
                                    format!("{label} · 当前")
                                } else {
                                    label
                                })
                                .into_any_element()
                        }
                    })),
            )
        })
        .when(members.len() > limit, |this| {
            let entity = entity.clone();
            let id = id.clone();
            this.child(
                Button::new(SharedString::from(format!("more-{id}")))
                    .small()
                    .label(format!("显示更多（{} / {}）", limit, members.len()))
                    .on_click(move |_, _, app| {
                        app.stop_propagation();
                        entity.update(app, |this, cx| {
                            *this.member_limits.entry(id.clone()).or_insert(8) += 8;
                            cx.notify();
                        });
                    }),
            )
        })
}

fn render_global_card(
    entity: Entity<AppView>,
    theme: &Theme,
    now: &str,
    members: &[(String, Option<u32>)],
    member_count: usize,
    delaying: bool,
    connected: bool,
    inbound_global: bool,
    query: &Entity<InputState>,
    limit: usize,
    expanded: bool,
    show_help: bool,
    busy: bool,
) -> impl IntoElement {
    let now_label = global_selection_label(now, connected);
    let muted_fg = theme.muted_foreground;
    let hover = theme_ext::row_hover(theme);
    let selected_border = theme_ext::selection_border(theme);
    let routing_status = if show_help {
        if inbound_global {
            format!("当前 {now_label} · 手动代理或自动代理设为全局时，所有流量使用这里")
        } else {
            format!("当前 {now_label} · 未启用全局时只作备用，流量按当前入口模式处理。")
        }
    } else if inbound_global {
        format!("当前 {now_label} · 全局模式会使用这里")
    } else {
        format!("当前 {now_label} · 入站模式不是全局，当前成员仅作备用")
    };
    let shown: Vec<_> = if expanded {
        members.iter().take(limit).cloned().collect()
    } else {
        Vec::new()
    };
    let shown_empty = shown.is_empty();
    surface(theme)
        .id("group-card-GLOBAL")
        .p_4()
        .gap_2()
        .border_color(if inbound_global {
            selected_border
        } else {
            theme.border
        })
        .hover(move |style| style.bg(hover))
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    h_flex()
                        .min_w_0()
                        .gap_2()
                        .items_center()
                        .child(div().text_sm().font_semibold().child("内置全局出口")),
                )
                .child(
                    h_flex()
                        .gap_1()
                        .child({
                            let entity = entity.clone();
                            Button::new("toggle-global-members")
                                .small()
                                .label(if expanded {
                                    "收起选择"
                                } else {
                                    "选择出口"
                                })
                                .on_click(move |_, _, app| {
                                    entity.update(app, |this, cx| {
                                        this.global_expanded = !this.global_expanded;
                                        cx.notify();
                                    });
                                })
                        })
                .child({
                    let entity = entity.clone();
                    Button::new("delay-group-GLOBAL")
                        .small()
                        .label(if delaying {
                            "测延迟…"
                        } else {
                            "测延迟"
                        })
                        .disabled(delaying || !connected || busy)
                        .on_click(move |_, _, app| {
                            entity.update(app, |this, cx| {
                                this.start_group_delay(GLOBAL_GROUP, cx);
                            });
                        })
                }),
                ),
        )
        .child(
            div()
                .text_xs()
                .text_color(muted_fg)
                .child(routing_status),
        )
        .when(!expanded, |this| {
            this.child(
                div()
                    .text_xs()
                    .text_color(muted_fg)
                    .child(format!("{member_count} 个成员可选 · 当前出口保持在上方")),
            )
        })
        .when(expanded, |this| {
            this.child(
                div()
                    .w_full()
                    .child(Input::new(query).aria_label("搜索全局出口")),
            )
                .when(!shown_empty, |this| {
                    this.child(h_flex().w_full().flex_wrap().gap_1().children(
                        shown.into_iter().map(|(name, delay)| {
                        let delay_text = format_delay(delay);
                        let label = if delay_text.is_empty() {
                            name.clone()
                        } else {
                            format!("{name}  {delay_text}")
                        };
                        let is_now = name == now;
                        let entity = entity.clone();
                        let mut button =
                            Button::new(SharedString::from(format!("pick-GLOBAL-{name}")))
                                .small()
                                .label(label)
                                .max_w_full()
                                .overflow_hidden()
                                .tooltip(name.clone())
                                .disabled(busy)
                                .selected(is_now);
                        if is_now {
                            button = button.primary();
                        }
                        button.on_click(move |_, _, app| {
                            entity.update(app, |this, cx| {
                                this.select_global_member(&name, cx);
                            });
                        })
                        }),
                    ))
        })
        .when(shown_empty, |this| {
            this.child(
                div()
                    .text_xs()
                    .text_color(muted_fg)
                            .child("没有匹配的出口。"),
            )
        })
        .when(members.len() > limit, |this| {
            let entity = entity.clone();
            this.child(
                Button::new("more-GLOBAL")
                    .small()
                    .label(format!("继续显示（{} / {}）", limit, members.len()))
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.global_limit += 36;
                            cx.notify();
                        });
                    }),
            )
        })
        })
}

fn file_stamp(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
}

fn empty_hint_box(theme: &Theme) -> Div {
    div()
        .p_4()
        .rounded(theme.radius)
        .border_1()
        .border_color(theme.border)
}

fn empty_hint(theme: &Theme, text: &str) -> impl IntoElement {
    empty_hint_box(theme)
        .text_sm()
        .text_color(theme.muted_foreground)
        .child(text.to_string())
}

fn empty_hint_action(theme: &Theme, text: &str, action: impl IntoElement) -> impl IntoElement {
    empty_hint_box(theme).child(
        v_flex()
            .gap_3()
            .child(
                div()
                    .text_sm()
                    .text_color(theme.muted_foreground)
                    .child(text.to_string()),
            )
            .child(h_flex().child(action)),
    )
}

fn connection_header_row(
    entity: Entity<AppView>,
    theme: &Theme,
    _connections: &[controller::LiveConnection],
    filters: &ConnectionFilters,
) -> impl IntoElement {
    h_flex()
        .w_full()
        .items_center()
        .px_3()
        .py_1()
        .gap_2()
        .child(connection_filter_header(
            entity.clone(),
            theme,
            "conn-filter-process",
            Some(px(116.)),
            ConnectionColumn::Process,
            "进程",
            filters.process.clone(),
        ))
        .child(connection_filter_header(
            entity.clone(),
            theme,
            "conn-filter-destination",
            None,
            ConnectionColumn::Destination,
            "目标",
            filters.destination.clone(),
        ))
        .child(connection_filter_header(
            entity.clone(),
            theme,
            "conn-filter-network",
            Some(px(64.)),
            ConnectionColumn::Network,
            "网络",
            filters.network.clone(),
        ))
        .child(connection_filter_header(
            entity,
            theme,
            "conn-filter-chain",
            Some(px(144.)),
            ConnectionColumn::Chain,
            "走向",
            filters.chain.clone(),
        ))
}

fn connection_filter_header(
    entity: Entity<AppView>,
    theme: &Theme,
    id: &'static str,
    width: Option<Pixels>,
    column: ConnectionColumn,
    title: &'static str,
    current: Option<String>,
) -> impl IntoElement {
    let active = current.is_some();
    let color = if active {
        theme.primary
    } else {
        theme.muted_foreground
    };
    let button = Button::new(id)
        .text()
        .small()
        .label(title)
        .icon(IconName::ChevronDown)
        .text_color(color)
        .dropdown_menu({
            let entity = entity.clone();
            let current = current.clone();
            move |menu, _, cx| {
                let mut values = {
                    let view = entity.read(cx);
                    controller::connection_column_values(
                        &view.traffic.connections,
                        &view.connection_filters,
                        column,
                    )
                };
                if let Some(current) = &current {
                    if !values.iter().any(|value| value == current) {
                        values.insert(0, current.clone());
                    }
                }
                let mut menu = menu.scrollable(true).min_w(px(168.));
                let clear_entity = entity.clone();
                menu = menu.item(
                    PopupMenuItem::new("全部")
                        .checked(current.is_none())
                        .on_click(move |_, _, app| {
                            clear_entity.update(app, |this, cx| {
                                this.connection_filters.set_column(column, None);
                                cx.notify();
                            });
                        }),
                );
                if !values.is_empty() {
                    menu = menu.separator();
                }
                for value in &values {
                    let checked = current.as_deref() == Some(value.as_str());
                    let pick_entity = entity.clone();
                    let picked = value.clone();
                    menu = menu.item(PopupMenuItem::new(value.clone()).checked(checked).on_click(
                        move |_, _, app| {
                            pick_entity.update(app, |this, cx| {
                                this.connection_filters
                                    .set_column(column, Some(picked.clone()));
                                cx.notify();
                            });
                        },
                    ));
                }
                menu
            }
        });
    div()
        .when_some(width, |this, width| this.w(width).min_w(width))
        .when(width.is_none(), |this| this.flex_1().min_w(px(96.)))
        .child(button)
}

fn connection_col(
    width: Pixels,
    text: impl Into<String>,
    color: Hsla,
    mono: Option<SharedString>,
) -> impl IntoElement {
    let text = text.into();
    let full_text = text.clone();
    div()
        .id(SharedString::from(format!("cell-{text}")))
        .overflow_hidden()
        .text_ellipsis()
        .tooltip(move |window, cx| Tooltip::new(full_text.clone()).build(window, cx))
        .w(width)
        .min_w(width)
        .flex_shrink_0()
        .text_xs()
        .text_color(color)
        .when_some(mono, |this, family| this.font_family(family))
        .child(text)
}

fn connection_col_flex(
    text: impl Into<String>,
    color: Hsla,
    mono: Option<SharedString>,
) -> impl IntoElement {
    let text = text.into();
    let full_text = text.clone();
    div()
        .id(SharedString::from(format!("cell-{text}")))
        .overflow_hidden()
        .text_ellipsis()
        .tooltip(move |window, cx| Tooltip::new(full_text.clone()).build(window, cx))
        .flex_1()
        .min_w(px(96.))
        .text_xs()
        .text_color(color)
        .when_some(mono, |this, family| this.font_family(family))
        .child(text)
}

fn render_connection_row(
    entity: Entity<AppView>,
    theme: &Theme,
    conn: &controller::LiveConnection,
    busy: bool,
) -> impl IntoElement {
    let id = conn.id.clone();
    let process = conn.process.clone();
    let app_matcher = conn.app_matcher.clone();
    let hover = theme_ext::row_hover(theme);
    let muted_fg = theme.muted_foreground;
    let fg = theme.foreground;
    let mono = theme.mono_font_family.clone();
    let up = controller::format_bytes(conn.upload);
    let down = controller::format_bytes(conn.download);
    let action_row = {
        let entity = entity.clone();
        let process = process.clone();
        let app_matcher = app_matcher.clone();
        h_flex()
            .w(px(192.))
            .min_w(px(192.))
            .flex_shrink_0()
            .justify_end()
            .gap_1()
            .child({
                let entity = entity.clone();
                let process = process.clone();
                let app_matcher = app_matcher.clone();
                Button::new(SharedString::from(format!("rule-conn-{id}")))
                    .small()
                    .label("建规则")
                    .accessibility_label(format!("为 {} 创建规则", conn.process))
                    .on_click(move |_, window, app| {
                        app.stop_propagation();
                        entity.update(app, |this, cx| {
                            this.open_rule_dialog_for_process(&process, &app_matcher, window, cx);
                            cx.notify();
                        });
                    })
            })
            .child({
                let entity = entity.clone();
                let process = process.clone();
                let app_matcher = app_matcher.clone();
                Button::new(SharedString::from(format!("route-conn-{id}")))
                    .small()
                    .label("改走向")
                    .dropdown_menu(move |menu, _, cx| {
                        let choices = {
                            let this = entity.read(cx);
                            via_choices(&this.strategy, &this.catalog, None)
                        };
                        let entity = entity.clone();
                        let process = process.clone();
                        let app_matcher = app_matcher.clone();
                        via_menu(menu, &choices, "", move |app, value| {
                            entity.update(app, |this, cx| {
                                this.set_connection_process_via(&process, &app_matcher, &value, cx);
                                cx.notify();
                            });
                        })
                    })
            })
            .child({
                let entity = entity.clone();
                let close_id = id.clone();
                Button::new(SharedString::from(format!("close-conn-{id}")))
                    .small()
                    .danger()
                    .label("关闭")
                    .disabled(busy)
                    .accessibility_label(format!("关闭 {} 的连接", conn.destination))
                    .on_click(move |_, _, app| {
                        entity.update(app, |this, cx| {
                            this.close_connections(Some(close_id.clone()), cx)
                        });
                    })
            })
    };
    v_flex()
        .id(SharedString::from(format!("conn-{id}")))
        .w_full()
        .min_w(px(560.))
        .px_3()
        .py_2()
        .gap_1()
        .rounded(theme.radius)
        .border_1()
        .border_color(theme.border)
        .bg(theme.group_box)
        .hover(move |style| style.bg(hover))
        .context_menu({
            let entity = entity.clone();
            let process = process.clone();
            let app_matcher = app_matcher.clone();
            move |menu, window, cx| {
                let create_entity = entity.clone();
                let create_process = process.clone();
                let create_matcher = app_matcher.clone();
                menu.min_w(px(168.))
                    .item(PopupMenuItem::new("对此进程建规则").on_click(
                        move |_, window, app| {
                            create_entity.update(app, |this, cx| {
                                this.open_rule_dialog_for_process(
                                    &create_process,
                                    &create_matcher,
                                    window,
                                    cx,
                                );
                                cx.notify();
                            });
                        },
                    ))
                    .submenu("改为走向", window, cx, {
                        let entity = entity.clone();
                        let process = process.clone();
                        let app_matcher = app_matcher.clone();
                        move |menu, _, cx| {
                            let choices = {
                                let this = entity.read(cx);
                                via_choices(&this.strategy, &this.catalog, None)
                            };
                            let entity = entity.clone();
                            let process = process.clone();
                            let app_matcher = app_matcher.clone();
                            via_menu(menu, &choices, "", move |app, value| {
                                entity.update(app, |this, cx| {
                                    this.set_connection_process_via(
                                        &process,
                                        &app_matcher,
                                        &value,
                                        cx,
                                    );
                                    cx.notify();
                                });
                            })
                        }
                    })
            }
        })
        .child(
            h_flex()
                .w_full()
                .items_center()
                .gap_2()
                .child(connection_col(px(116.), conn.process.clone(), fg, None))
                .child(connection_col_flex(
                    conn.destination.clone(),
                    muted_fg,
                    Some(mono.clone()),
                ))
                .child(connection_col(px(64.), conn.network.clone(), muted_fg, None))
                .child(connection_col(px(144.), conn.chain.clone(), fg, None)),
        )
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(connection_col(
                    px(192.),
                    format!("↑{up} ↓{down} · {}", conn.duration),
                    muted_fg,
                    Some(mono),
                ))
                .child(action_row),
        )
}

fn outline_pill(theme: &Theme, text: &str) -> impl IntoElement {
    div()
        .px_2()
        .py(px(2.))
        .rounded(px(6.))
        .border_1()
        .border_color(theme.border)
        .text_xs()
        .text_color(theme.muted_foreground)
        .child(text.to_string())
}

fn render_rule_set_card(
    entity: Entity<AppView>,
    theme: &Theme,
    index: usize,
    total: usize,
    selected: bool,
    set: &RuleSet,
    accent: Hsla,
) -> impl IntoElement {
    let id = set.id.clone();
    let via = set.via.clone();
    let can_up = index > 0;
    let can_down = index + 1 < total;
    let hover = theme_ext::row_hover(theme);
    let selected_border = theme_ext::selection_border(theme);
    let muted_fg = theme.muted_foreground;
    const CHIP_LIMIT: usize = 10;
    let extra = set.matchers.len().saturating_sub(CHIP_LIMIT);
    surface(theme)
        .id(SharedString::from(format!("rule-card-{id}")))
        .p_5()
        .gap_3()
        .border_color(if selected {
            selected_border
        } else {
            theme.border
        })
        .when(selected, |this| this.bg(selected_border.opacity(0.10)))
        .hover(move |style| style.bg(hover))
        .context_menu({
            let entity = entity.clone();
            let id = id.clone();
            let via = via.clone();
            move |menu, window, cx| {
                let edit_id = id.clone();
                let edit_entity = entity.clone();
                let up_id = id.clone();
                let up_entity = entity.clone();
                let down_id = id.clone();
                let down_entity = entity.clone();
                let del_id = id.clone();
                let del_entity = entity.clone();
                menu.min_w(px(168.))
                    .item(PopupMenuItem::new("编辑").on_click(move |_, window, app| {
                        edit_entity.update(app, |this, cx| {
                            this.open_rule_dialog(Some(&edit_id), window, cx);
                            cx.notify();
                        });
                    }))
                    .separator()
                    .item(PopupMenuItem::new("上移").disabled(!can_up).on_click(
                        move |_, _, app| {
                            up_entity.update(app, |this, cx| {
                                this.move_selected_rule(&up_id, -1, cx);
                                cx.notify();
                            });
                        },
                    ))
                    .item(PopupMenuItem::new("下移").disabled(!can_down).on_click(
                        move |_, _, app| {
                            down_entity.update(app, |this, cx| {
                                this.move_selected_rule(&down_id, 1, cx);
                                cx.notify();
                            });
                        },
                    ))
                    .separator()
                    .submenu("改为走向", window, cx, {
                        let entity = entity.clone();
                        let id = id.clone();
                        let via_current = via.clone();
                        move |menu, _, cx| {
                            let choices = {
                                let this = entity.read(cx);
                                via_choices(&this.strategy, &this.catalog, Some(&via_current))
                            };
                            let entity = entity.clone();
                            let id = id.clone();
                            via_menu(menu, &choices, &via_current, move |app, value| {
                                entity.update(app, |this, cx| {
                                    this.set_selected_rule_via(&id, &value, cx);
                                    cx.notify();
                                });
                            })
                        }
                    })
                    .separator()
                    .item(PopupMenuItem::new("删除").on_click(move |_, window, app| {
                        del_entity.update(app, |this, cx| {
                            this.confirm_remove_selected_rule(&del_id, window, cx);
                            cx.notify();
                        });
                    }))
            }
        })
        .child(
            h_flex()
                .w_full()
                .min_w_0()
                .items_center()
                .justify_between()
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_2()
                        .items_center()
                        .child(
                            div()
                                .text_xs()
                                .text_color(muted_fg)
                                .child(format!("{}", index + 1)),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .text_ellipsis()
                                .text_sm()
                                .font_semibold()
                                .child(set.name.clone()),
                        )
                        .child(div().w(px(150.)).min_w(px(120.)).child(pill(
                            theme,
                            &via_label(&via),
                            accent,
                        )))
                        .when(set.dns_ipv4_only, |this| {
                            this.child(pill(theme, "解析仅用 IPv4", theme.info))
                        }),
                ),
        )
        .child(
            h_flex()
                .gap_1()
                .flex_wrap()
                .children(set.matchers.iter().take(CHIP_LIMIT).map(|matcher| {
                    outline_pill(
                        theme,
                        &format!("{} {}", matcher.kind_label(), matcher.display_value()),
                    )
                }))
                .when(extra > 0, |this| {
                    let entity = entity.clone();
                    let edit_id = id.clone();
                    let name = set.name.clone();
                    this.child(
                        Button::new(SharedString::from(format!("more-matchers-{edit_id}")))
                            .small()
                            .ghost()
                            .label(format!("+{extra} 条"))
                            .accessibility_label(format!("查看规则 {name} 的全部匹配条件"))
                            .on_click(move |_, window, app| {
                                app.stop_propagation();
                                entity.update(app, |this, cx| {
                                    this.open_rule_dialog(Some(&edit_id), window, cx);
                                    cx.notify();
                                });
                            }),
                    )
                })
                .when(set.matchers.is_empty(), |this| {
                    this.child(div().text_xs().text_color(muted_fg).child("没有匹配项"))
                }),
        )
        .child(
            h_flex()
                .gap_1()
                .flex_wrap()
                .child({
                    let entity = entity.clone();
                    let edit_id = id.clone();
                    let name = set.name.clone();
                    Button::new(SharedString::from(format!("edit-rule-{edit_id}")))
                        .small()
                        .label("编辑")
                        .accessibility_label(format!("编辑规则 {name}"))
                        .on_click(move |_, window, app| {
                            app.stop_propagation();
                            entity.update(app, |this, cx| {
                                this.open_rule_dialog(Some(&edit_id), window, cx);
                                cx.notify();
                            });
                        })
                })
                .child({
                    let entity = entity.clone();
                    let move_id = id.clone();
                    let name = set.name.clone();
                    Button::new(SharedString::from(format!("up-rule-{move_id}")))
                        .small()
                        .label("上移")
                        .accessibility_label(format!("上移规则 {name}"))
                        .disabled(!can_up)
                        .on_click(move |_, _, app| {
                            app.stop_propagation();
                            entity.update(app, |this, cx| {
                                this.move_selected_rule(&move_id, -1, cx);
                                cx.notify();
                            });
                        })
                })
                .child({
                    let entity = entity.clone();
                    let move_id = id.clone();
                    let name = set.name.clone();
                    Button::new(SharedString::from(format!("down-rule-{move_id}")))
                        .small()
                        .label("下移")
                        .accessibility_label(format!("下移规则 {name}"))
                        .disabled(!can_down)
                        .on_click(move |_, _, app| {
                            app.stop_propagation();
                            entity.update(app, |this, cx| {
                                this.move_selected_rule(&move_id, 1, cx);
                                cx.notify();
                            });
                        })
                })
                .child({
                    let entity = entity.clone();
                    let via_id = id.clone();
                    let name = set.name.clone();
                    let via_current = via.clone();
                    Button::new(SharedString::from(format!("via-rule-{via_id}")))
                        .small()
                        .label("改走向")
                        .accessibility_label(format!("修改规则 {name} 的走向"))
                        .dropdown_menu(move |menu, _, cx| {
                            let choices = {
                                let this = entity.read(cx);
                                via_choices(&this.strategy, &this.catalog, Some(&via_current))
                            };
                            let entity = entity.clone();
                            let via_id = via_id.clone();
                            via_menu(menu, &choices, &via_current, move |app, value| {
                                entity.update(app, |this, cx| {
                                    this.set_selected_rule_via(&via_id, &value, cx);
                                    cx.notify();
                                });
                            })
                        })
                })
                .child({
                    let entity = entity.clone();
                    let del_id = id.clone();
                    let name = set.name.clone();
                    Button::new(SharedString::from(format!("del-rule-{del_id}")))
                        .small()
                        .danger()
                        .label("删除")
                        .accessibility_label(format!("删除规则 {name}"))
                        .on_click(move |_, window, app| {
                            app.stop_propagation();
                            entity.update(app, |this, cx| {
                                this.confirm_remove_selected_rule(&del_id, window, cx);
                                cx.notify();
                            });
                        })
                }),
        )
}

fn surface(theme: &Theme) -> Div {
    v_flex()
        .rounded(theme.radius_lg)
        .border_1()
        .border_color(theme.border.opacity(0.68))
        .bg(theme.group_box.opacity(0.78))
}

fn subscription_display_url(url: &str) -> String {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let host = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme)
        .rsplit('@')
        .next()
        .unwrap_or_default();
    if host.is_empty() {
        "地址未设置".into()
    } else {
        host.to_string()
    }
}

fn brand_accent(theme: &Theme) -> Hsla {
    if theme.is_dark() {
        theme.info
    } else {
        theme.info.darken(0.40)
    }
}

fn section_heading(theme: &Theme, title: &str) -> impl IntoElement {
    h_flex()
        .w_full()
        .items_center()
        .gap_2()
        .child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(theme.muted_foreground)
                .child(title.to_string()),
        )
        .child(div().h(px(1.)).flex_1().bg(theme.border.opacity(0.58)))
}

fn explanation_button(id: &'static str, title: &str, expanded: bool) -> Button {
    let label = if expanded {
        format!("收起{title}")
    } else {
        title.to_string()
    };
    Button::new(id)
        .small()
        .ghost()
        .icon(if expanded { IconName::ChevronDown } else { IconName::ChevronRight })
        .label(label.clone())
        .accessibility_label(label)
}

fn metric(theme: &Theme, label: &str, value: &str) -> Div {
    surface(theme)
        .min_h(px(88.))
        .flex_1()
        .min_w(px(132.))
        .p_4()
        .gap_2()
        .child(
            div()
                .text_xs()
                .font_medium()
                .text_color(theme.muted_foreground)
                .child(label.to_string()),
        )
        .child(div().text_lg().font_semibold().child(value.to_string()))
}

fn panel(theme: &Theme, title: &str, body: impl IntoElement) -> Div {
    surface(theme)
        .p_5()
        .gap_3()
        .child(div().text_sm().font_semibold().child(title.to_string()))
        .child(body)
}

fn pill(theme: &Theme, text: &str, color: Hsla) -> impl IntoElement {
    div()
        .px_2()
        .py(px(3.))
        .rounded(px(999.))
        .bg(theme_ext::chip_bg(theme))
        .border_1()
        .border_color(color.opacity(0.24))
        .text_color(theme_ext::chip_fg(theme))
        .text_xs()
        .font_medium()
        .child(text.to_string())
}

fn status_pill(theme: &Theme, label: &str, value: &str, color: Hsla) -> impl IntoElement {
    h_flex()
        .gap_2()
        .items_center()
        .px_2()
        .py(px(3.))
        .rounded(px(999.))
        .bg(color.opacity(0.08))
        .border_1()
        .border_color(color.opacity(0.2))
        .child(div().size_2().rounded_full().bg(color))
        .child(
            div()
                .text_xs()
                .text_color(theme.muted_foreground)
                .child(label.to_string()),
        )
        .child(
            div()
                .text_xs()
                .font_semibold()
                .text_color(theme.foreground)
                .child(value.to_string()),
        )
}

fn status_dot(theme: &Theme, on: bool) -> impl IntoElement {
    div().size_2().rounded_full().bg(if on {
        theme.success
    } else {
        theme.muted_foreground
    })
}

#[cfg(test)]
mod tests {
    use super::subscription_display_url;

    #[test]
    fn group_preview_preserves_rank_and_counts_hidden_exclusions() {
        let members = ["JP".into(), "HK one".into(), "HK two".into()];
        let blocked = ["HK old".into(), "US".into()];
        let (rows, total) = super::group_preview(&members, &blocked, true, "hk", 2);
        assert_eq!(total, 3);
        assert_eq!(rows, [(&members[1], false, Some(2)), (&members[2], false, Some(3))]);
        let (rows, total) = super::group_preview(&members, &blocked, false, "", 4);
        assert_eq!(total, 5);
        assert_eq!(rows[0], (&members[0], false, None));
        assert_eq!(rows[3], (&blocked[0], true, None));
    }

    #[test]
    fn page_env_maps_stats_and_keeps_traffic_alias_on_connections() {
        assert_eq!(super::page_from_env_str("stats"), super::Page::Stats);
        assert_eq!(super::page_from_env_str("traffic"), super::Page::Connections);
        assert_eq!(super::page_from_env_str("connections"), super::Page::Connections);
        assert_eq!(super::page_from_env_str(""), super::Page::Overview);
    }

    #[test]
    fn subscription_summary_omits_credentials_and_query() {
        assert_eq!(
            subscription_display_url("https://user:secret@example.invalid?token=secret"),
            "example.invalid"
        );
        assert_eq!(
            subscription_display_url("https://example.invalid/path#secret"),
            "example.invalid"
        );
    }
}
