//! Table-driven application and AI-agent identity normalization.

use std::path::Path;

use crate::traffic::model::{AgentKind, AppIdentity};

struct PathCollapseRule {
    /// Segment immediately preceding a version directory (or package+version for Cellar).
    anchor: &'static str,
    /// Optional grandparent segment required before `anchor`.
    grandparent: Option<&'static str>,
    /// How many segments after `anchor` to inspect:
    /// - `0`: anchor is followed directly by `<ver>` (e.g. `claude/versions/2.1.19`).
    /// - `1`: anchor is followed by `<pkg>/<ver>` (e.g. `Cellar/codex/0.1.2`).
    skip_after_anchor: usize,
    /// Drop `anchor` itself when collapsing (e.g. drop `versions/<ver>` -> parent).
    drop_anchor: bool,
}

/// Static rules collapsing ephemeral version segments in executable paths so
/// upgrades keep a stable `app_key`.
const PATH_COLLAPSE_RULES: &[PathCollapseRule] = &[
    // e.g. /Users/x/.local/share/claude/versions/2.1.19 -> /Users/x/.local/share/claude
    PathCollapseRule {
        anchor: "versions",
        grandparent: Some("claude"),
        skip_after_anchor: 0,
        drop_anchor: true,
    },
    // e.g. /opt/homebrew/Cellar/codex/0.1.5/bin/codex -> /opt/homebrew/Cellar/codex/bin/codex
    PathCollapseRule {
        anchor: "Cellar",
        grandparent: None,
        skip_after_anchor: 1,
        drop_anchor: false,
    },
    // e.g. ~/.nvm/versions/node/v22.12.0/bin/node -> ~/.nvm/versions/node/bin/node
    PathCollapseRule {
        anchor: "versions",
        grandparent: None,
        skip_after_anchor: 1,
        drop_anchor: false,
    },
    // Generic `<tool>/versions/<ver>` where `<ver>` starts with digit/v+digit
    PathCollapseRule {
        anchor: "versions",
        grandparent: None,
        skip_after_anchor: 0,
        drop_anchor: true,
    },
];

struct InterpreterRule {
    name: &'static str,
    prefix_match: bool,
    module_flag: Option<&'static str>,
    subcommands: &'static [&'static str],
    flags_with_arg: &'static [&'static str],
}

/// Static table of runtime interpreters whose first script/module argument
/// identifies the real program.
const INTERPRETER_RULES: &[InterpreterRule] = &[
    InterpreterRule {
        name: "node",
        prefix_match: false,
        module_flag: None,
        subcommands: &[],
        flags_with_arg: &[
            "-e",
            "--eval",
            "-p",
            "--print",
            "-r",
            "--require",
            "--import",
            "--loader",
            "--experimental-loader",
            "-C",
            "--conditions",
            "--env-file",
            "--max-old-space-size",
            "--title",
            "--input-type",
        ],
    },
    InterpreterRule {
        name: "bun",
        prefix_match: false,
        module_flag: None,
        subcommands: &["run", "x"],
        flags_with_arg: &[
            "-e",
            "--eval",
            "-p",
            "--print",
            "-r",
            "--preload",
            "--cwd",
            "--env-file",
            "--config",
            "-c",
        ],
    },
    InterpreterRule {
        name: "deno",
        prefix_match: false,
        module_flag: None,
        subcommands: &["run"],
        flags_with_arg: &[
            "-c",
            "--config",
            "--import-map",
            "--env-file",
            "--eval",
            "--lock",
        ],
    },
    InterpreterRule {
        name: "python",
        prefix_match: true,
        module_flag: Some("-m"),
        subcommands: &[],
        flags_with_arg: &["-c", "-W", "-X", "--check-hash-based-pycs"],
    },
    InterpreterRule {
        name: "ruby",
        prefix_match: true,
        module_flag: None,
        subcommands: &[],
        flags_with_arg: &["-e", "-I", "-r", "-C", "-E"],
    },
    InterpreterRule {
        name: "tsx",
        prefix_match: false,
        module_flag: None,
        subcommands: &[],
        flags_with_arg: &["--tsconfig", "-P"],
    },
    InterpreterRule {
        name: "ts-node",
        prefix_match: false,
        module_flag: None,
        subcommands: &[],
        flags_with_arg: &["--project", "-P", "-e", "--eval", "-r", "--require"],
    },
];

struct AgentRule {
    agent: AgentKind,
    /// Case-insensitive exact label matches.
    exact_labels: &'static [&'static str],
    /// Case-insensitive label prefixes (e.g. `language_server`).
    label_prefixes: &'static [&'static str],
    /// Case-insensitive substring matches on label or normalized path/key.
    contains: &'static [&'static str],
}

/// Static table mapping normalized labels and paths to known coding agents.
const AGENT_RULES: &[AgentRule] = &[
    AgentRule {
        agent: AgentKind::Claude,
        exact_labels: &["claude", "claude-code", "@anthropic-ai/claude-code"],
        label_prefixes: &["claude-code"],
        contains: &[
            "claude-code",
            "/@anthropic-ai/claude",
            "/claude/versions",
            "/.local/share/claude",
            "/.claude/",
            "/bin/claude",
            "claude.app",
        ],
    },
    AgentRule {
        agent: AgentKind::Codex,
        exact_labels: &["codex", "codex-cli", "@openai/codex"],
        label_prefixes: &["codex-"],
        contains: &["@openai/codex", "/bin/codex", "codex.app", "codex-cli"],
    },
    AgentRule {
        agent: AgentKind::Antigravity,
        exact_labels: &[
            "agy",
            "antigravity",
            "antigravity-cli",
            "language_server",
        ],
        label_prefixes: &["language_server_", "antigravity"],
        contains: &[
            "antigravity",
            "/agy",
            "agy-cli",
            "language_server_macos",
            "language_server_linux",
        ],
    },
    AgentRule {
        agent: AgentKind::Cursor,
        exact_labels: &["cursor", "cursor-agent"],
        label_prefixes: &["cursor-"],
        contains: &["cursor.app", "/.cursor/", "cursor-agent", "cursor-server"],
    },
    AgentRule {
        agent: AgentKind::Gemini,
        exact_labels: &["gemini", "gemini-cli", "@google/gemini-cli"],
        label_prefixes: &["gemini-cli"],
        contains: &["@google/gemini-cli", "gemini-cli", "/bin/gemini"],
    },
    AgentRule {
        agent: AgentKind::Aider,
        exact_labels: &["aider"],
        label_prefixes: &["aider-"],
        contains: &["aider-chat", "/bin/aider"],
    },
    AgentRule {
        agent: AgentKind::OpenCode,
        exact_labels: &["opencode"],
        label_prefixes: &["opencode-"],
        contains: &["/bin/opencode", "opencode-ai"],
    },
    AgentRule {
        agent: AgentKind::Windsurf,
        exact_labels: &["windsurf"],
        label_prefixes: &["windsurf-"],
        contains: &["windsurf.app", "/.windsurf/"],
    },
    AgentRule {
        agent: AgentKind::Copilot,
        exact_labels: &["copilot", "github-copilot"],
        label_prefixes: &["copilot-"],
        contains: &["copilot-agent", "@github/copilot"],
    },
];

/// Returns true when the executable path or process name is a runtime
/// interpreter (node, bun, deno, python*, ruby, ...) whose `argv` is needed to
/// identify the actual script/package.
pub fn is_interpreter_exe(exe_path: &str, process_name: &str) -> bool {
    let base = if !exe_path.trim().is_empty() {
        path_basename(&normalize_exe_path(exe_path))
    } else {
        process_name.trim().to_string()
    };
    !base.is_empty() && match_interpreter(&base).is_some()
}

/// Resolves an `AppIdentity` from an executable path and optional process `argv`.
pub fn resolve_from_process(exe_path: &str, argv: &[String]) -> AppIdentity {
    let raw_exe = exe_path.trim();
    if raw_exe.is_empty() {
        return AppIdentity::unknown();
    }

    // 1. Outermost macOS `.app` bundle (collapses helpers/frameworks into the host app).
    if let Some((bundle_path, bundle_name)) = outermost_app_bundle(raw_exe) {
        let agent = classify_agent(&bundle_name, raw_exe)
            .or_else(|| classify_agent(&bundle_name, &bundle_path));
        return AppIdentity {
            key: bundle_path.clone(),
            label: bundle_name,
            path: bundle_path,
            agent,
        };
    }

    let normalized_exe = normalize_exe_path(raw_exe);
    let exe_base = path_basename(&normalized_exe);
    if exe_base.is_empty() {
        return AppIdentity::unknown();
    }

    // 2. Interpreter table: promote first script/module argument into identity.
    if let Some(interp) = match_interpreter(&exe_base) {
        if let Some(script) = extract_script_arg(interp, argv) {
            let (script_key, script_label) = normalize_script_identity(&script);
            let key = format!("{}:{script_key}", interp.name);
            let agent = classify_agent(&script_label, &script)
                .or_else(|| classify_agent(&script_label, &key));
            return AppIdentity {
                key,
                label: script_label,
                path: script,
                agent,
            };
        }
    }

    // 3. Direct executable (with versioned path segments collapsed).
    let agent = classify_agent(&exe_base, &normalized_exe)
        .or_else(|| classify_agent(&exe_base, raw_exe));
    AppIdentity {
        key: normalized_exe.clone(),
        label: exe_base,
        path: normalized_exe,
        agent,
    }
}

/// Resolves an `AppIdentity` from an NE overlay or mihomo `process` name when
/// full `argv` is not available.
pub fn resolve_from_name(display: &str, matcher_or_path: &str) -> AppIdentity {
    let matcher = matcher_or_path.trim();
    let display = display.trim();

    if matcher.starts_with('/') {
        return resolve_from_process(matcher, &[]);
    }
    if display.starts_with('/') {
        return resolve_from_process(display, &[]);
    }

    let label = if !display.is_empty() && display != "—" {
        display.to_string()
    } else if !matcher.is_empty() && matcher != "—" {
        matcher.to_string()
    } else {
        return AppIdentity::unknown();
    };

    let key = if !matcher.is_empty() && matcher != "—" {
        matcher.to_ascii_lowercase()
    } else {
        label.to_ascii_lowercase()
    };
    let agent = classify_agent(&label, matcher);
    AppIdentity {
        key,
        label,
        path: matcher.to_string(),
        agent,
    }
}

/// Classifies an application label and path against `AGENT_RULES`.
pub fn classify_agent(label: &str, path: &str) -> Option<AgentKind> {
    let label_lc = label.trim().to_ascii_lowercase();
    let path_lc = path.trim().to_ascii_lowercase();
    for rule in AGENT_RULES {
        if rule.exact_labels.iter().any(|&exact| label_lc == exact) {
            return Some(rule.agent);
        }
        if rule
            .label_prefixes
            .iter()
            .any(|&prefix| label_lc.starts_with(prefix))
        {
            return Some(rule.agent);
        }
        if rule
            .contains
            .iter()
            .any(|&needle| label_lc.contains(needle) || path_lc.contains(needle))
        {
            return Some(rule.agent);
        }
    }
    None
}

/// Collapses versioned path segments using `PATH_COLLAPSE_RULES`.
pub fn normalize_exe_path(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let leading_slash = trimmed.starts_with('/');
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return trimmed.to_string();
    }

    let mut out: Vec<&str> = Vec::with_capacity(segments.len());
    let mut i = 0usize;
    while i < segments.len() {
        let seg = segments[i];
        let mut matched = false;
        for rule in PATH_COLLAPSE_RULES {
            if seg != rule.anchor {
                continue;
            }
            if let Some(gp) = rule.grandparent {
                if out.last().copied() != Some(gp) {
                    continue;
                }
            }
            let ver_idx = i + 1 + rule.skip_after_anchor;
            let Some(&ver_seg) = segments.get(ver_idx) else {
                continue;
            };
            if !looks_like_version(ver_seg) {
                continue;
            }
            if !rule.drop_anchor {
                out.push(seg);
            }
            for k in 1..=rule.skip_after_anchor {
                out.push(segments[i + k]);
            }
            i = ver_idx + 1;
            matched = true;
            break;
        }
        if !matched {
            out.push(seg);
            i += 1;
        }
    }

    if leading_slash {
        format!("/{}", out.join("/"))
    } else {
        out.join("/")
    }
}

fn looks_like_version(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0].is_ascii_digit() {
        return true;
    }
    (bytes[0] == b'v' || bytes[0] == b'V') && bytes.get(1).is_some_and(u8::is_ascii_digit)
}

fn outermost_app_bundle(path: &str) -> Option<(String, String)> {
    let leading_slash = path.starts_with('/');
    let mut prefix: Vec<&str> = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        prefix.push(seg);
        if let Some(name) = seg.strip_suffix(".app") {
            if !name.is_empty() {
                let bundle_path = if leading_slash {
                    format!("/{}", prefix.join("/"))
                } else {
                    prefix.join("/")
                };
                return Some((bundle_path, name.to_string()));
            }
        }
    }
    None
}

fn path_basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string()
}

fn match_interpreter(exe_base: &str) -> Option<&'static InterpreterRule> {
    let base_lc = exe_base.to_ascii_lowercase();
    INTERPRETER_RULES.iter().find(|rule| {
        if rule.prefix_match {
            base_lc == rule.name
                || base_lc
                    .strip_prefix(rule.name)
                    .is_some_and(|rest| {
                        rest.bytes()
                            .all(|b| b.is_ascii_digit() || b == b'.')
                    })
        } else {
            base_lc == rule.name
        }
    })
}

fn extract_script_arg(rule: &InterpreterRule, argv: &[String]) -> Option<String> {
    if argv.len() < 2 {
        return None;
    }
    let mut i = 1usize;
    let mut skipped_subcommand = false;
    while i < argv.len() {
        let arg = argv[i].trim();
        if arg.is_empty() {
            i += 1;
            continue;
        }
        if arg == "--" {
            return argv
                .get(i + 1)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        if let Some(mod_flag) = rule.module_flag {
            if arg == mod_flag {
                return argv
                    .get(i + 1)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            }
        }
        if arg.starts_with('-') {
            if arg.contains('=') {
                i += 1;
                continue;
            }
            if rule.flags_with_arg.contains(&arg) {
                // Inline eval (`-e`, `-c`, `-p`) has no script file.
                if matches!(arg, "-e" | "--eval" | "-p" | "--print" | "-c") {
                    return None;
                }
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if !skipped_subcommand && rule.subcommands.contains(&arg) {
            skipped_subcommand = true;
            i += 1;
            continue;
        }
        return Some(arg.to_string());
    }
    None
}

fn normalize_script_identity(script: &str) -> (String, String) {
    let trimmed = script.trim();
    // npm / pnpm / yarn package under node_modules
    if let Some(idx) = trimmed.rfind("node_modules/") {
        let after = &trimmed[idx + "node_modules/".len()..];
        let mut parts = after.split('/').filter(|s| !s.is_empty());
        if let Some(first) = parts.next() {
            let pkg = if first.starts_with('@') {
                match parts.next() {
                    Some(second) => format!("{first}/{second}"),
                    None => first.to_string(),
                }
            } else {
                first.to_string()
            };
            return (pkg.to_ascii_lowercase(), pkg);
        }
    }

    let normalized = normalize_exe_path(trimmed);
    let base = path_basename(&normalized);
    if base.is_empty() {
        return (trimmed.to_ascii_lowercase(), trimmed.to_string());
    }

    // Generic entry filenames (cli.js, index.js, main.py, ...) gain clarity from their parent dir.
    const GENERIC_ENTRY_FILES: &[&str] = &[
        "index.js",
        "index.mjs",
        "index.cjs",
        "index.ts",
        "cli.js",
        "cli.mjs",
        "main.js",
        "main.ts",
        "main.py",
        "__main__.py",
    ];
    let label = if GENERIC_ENTRY_FILES.contains(&base.to_ascii_lowercase().as_str()) {
        Path::new(&normalized)
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .filter(|parent| !matches!(*parent, "bin" | "dist" | "src" | "build" | "lib"))
            .map(|parent| parent.to_string())
            .unwrap_or(base)
    } else {
        base
    };

    (normalized, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collapses_claude_versioned_path() {
        let id = resolve_from_process(
            "/Users/alice/.local/share/claude/versions/2.1.19",
            &["claude".into()],
        );
        assert_eq!(id.key, "/Users/alice/.local/share/claude");
        assert_eq!(id.label, "claude");
        assert_eq!(id.agent, Some(AgentKind::Claude));

        // Newer version produces the exact same key.
        let id2 = resolve_from_process(
            "/Users/alice/.local/share/claude/versions/2.2.0",
            &["claude".into()],
        );
        assert_eq!(id2.key, id.key);
        assert_eq!(id2.agent, Some(AgentKind::Claude));
    }

    #[test]
    fn identifies_codex_binary_and_cellar_path() {
        let id = resolve_from_process(
            "/opt/homebrew/Cellar/codex/0.1.5/bin/codex",
            &["codex".into()],
        );
        assert_eq!(id.key, "/opt/homebrew/Cellar/codex/bin/codex");
        assert_eq!(id.label, "codex");
        assert_eq!(id.agent, Some(AgentKind::Codex));
    }

    #[test]
    fn identifies_node_scripts_and_npm_packages() {
        let codex = resolve_from_process(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "--max-old-space-size=4096".into(),
                "/opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js".into(),
            ],
        );
        assert_eq!(codex.key, "node:@openai/codex");
        assert_eq!(codex.label, "@openai/codex");
        assert_eq!(codex.agent, Some(AgentKind::Codex));

        let custom = resolve_from_process(
            "/Users/alice/.nvm/versions/node/v22.12.0/bin/node",
            &["node".into(), "/Users/alice/work/server.js".into()],
        );
        assert_eq!(custom.key, "node:/Users/alice/work/server.js");
        assert_eq!(custom.label, "server.js");
        assert_eq!(custom.agent, None);

        let gemini = resolve_from_process(
            "/opt/homebrew/bin/node",
            &[
                "node".into(),
                "/usr/local/lib/node_modules/@google/gemini-cli/dist/index.js".into(),
            ],
        );
        assert_eq!(gemini.key, "node:@google/gemini-cli");
        assert_eq!(gemini.agent, Some(AgentKind::Gemini));
    }

    #[test]
    fn identifies_python_and_bun_interpreters() {
        let aider = resolve_from_process(
            "/opt/homebrew/bin/python3.12",
            &["python3.12".into(), "-m".into(), "aider".into()],
        );
        assert_eq!(aider.key, "python:aider");
        assert_eq!(aider.label, "aider");
        assert_eq!(aider.agent, Some(AgentKind::Aider));

        let bun = resolve_from_process(
            "/Users/alice/.bun/bin/bun",
            &["bun".into(), "run".into(), "/Users/alice/app/sync.ts".into()],
        );
        assert_eq!(bun.key, "bun:/Users/alice/app/sync.ts");
        assert_eq!(bun.label, "sync.ts");
        assert_eq!(bun.agent, None);
    }

    #[test]
    fn identifies_app_bundles_and_collapses_helpers() {
        let safari = resolve_from_process("/Applications/Safari.app/Contents/MacOS/Safari", &[]);
        assert_eq!(safari.key, "/Applications/Safari.app");
        assert_eq!(safari.label, "Safari");
        assert_eq!(safari.agent, None);

        let cursor_helper = resolve_from_process(
            "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper (Renderer).app/Contents/MacOS/Cursor Helper (Renderer)",
            &[],
        );
        assert_eq!(cursor_helper.key, "/Applications/Cursor.app");
        assert_eq!(cursor_helper.label, "Cursor");
        assert_eq!(cursor_helper.agent, Some(AgentKind::Cursor));
    }

    #[test]
    fn identifies_antigravity_variants() {
        let agy_cli = resolve_from_process("/usr/local/bin/agy", &["agy".into()]);
        assert_eq!(agy_cli.label, "agy");
        assert_eq!(agy_cli.agent, Some(AgentKind::Antigravity));

        let agy_app = resolve_from_process(
            "/Applications/Antigravity.app/Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm",
            &[],
        );
        assert_eq!(agy_app.key, "/Applications/Antigravity.app");
        assert_eq!(agy_app.label, "Antigravity");
        assert_eq!(agy_app.agent, Some(AgentKind::Antigravity));

        let standalone_ls = resolve_from_process(
            "/Users/alice/.gemini/antigravity/bin/language_server_macos_arm",
            &[],
        );
        assert_eq!(standalone_ls.agent, Some(AgentKind::Antigravity));
    }
}
