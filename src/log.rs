use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::paths;

const RING: usize = 200;
const MAX_FILE_BYTES: u64 = 1_500_000;
const TAIL_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    pub fn from_line(line: &str) -> Option<Self> {
        match line.split_whitespace().nth(1)? {
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    fn to_file(self, developer: bool) -> bool {
        match self {
            Self::Error | Self::Warn | Self::Info => true,
            Self::Debug | Self::Trace => developer,
        }
    }

    fn to_stderr(self, developer: bool) -> bool {
        match self {
            Self::Error | Self::Warn => true,
            Self::Info => developer,
            Self::Debug | Self::Trace => false,
        }
    }
}

struct State {
    developer: bool,
    lines: VecDeque<String>,
    file: Option<File>,
    path: Option<PathBuf>,
    generation: u64,
}

static LOG: OnceLock<Mutex<State>> = OnceLock::new();
static DEVELOPER_FLAG: AtomicBool = AtomicBool::new(false);

fn state() -> &'static Mutex<State> {
    LOG.get_or_init(|| {
        let st = State::open();
        DEVELOPER_FLAG.store(st.developer, Ordering::Release);
        Mutex::new(st)
    })
}

fn lock() -> std::sync::MutexGuard<'static, State> {
    state().lock().unwrap_or_else(|err| err.into_inner())
}

impl State {
    fn append(&mut self, line: &str) {
        self.rotate_if_needed();
        if let Some(file) = &mut self.file {
            flock_exclusive(file);
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
            flock_unlock(file);
        }
        if self.lines.len() == RING {
            self.lines.pop_front();
        }
        self.lines.push_back(line.to_string());
        self.generation = self.generation.saturating_add(1);
    }

    fn open() -> Self {
        let path = paths::app_log_path().ok();
        let file = path
            .as_ref()
            .and_then(|path| OpenOptions::new().create(true).append(true).open(path).ok());
        Self {
            developer: env_forced(),
            lines: VecDeque::with_capacity(RING),
            file,
            path,
            generation: 0,
        }
    }

    fn rotate_if_needed(&mut self) {
        let Some(path) = &self.path else {
            return;
        };
        let Ok(meta) = std::fs::metadata(path) else {
            // Another process rotated the file away; start the new one.
            self.file = OpenOptions::new().create(true).append(true).open(path).ok();
            return;
        };
        if meta.len() < MAX_FILE_BYTES {
            use std::os::unix::fs::MetadataExt;
            let stale = self.file.as_ref().and_then(|file| file.metadata().ok()).is_none_or(
                |open| open.ino() != meta.ino() || open.dev() != meta.dev(),
            );
            if stale {
                self.file = OpenOptions::new().create(true).append(true).open(path).ok();
            }
            return;
        }
        self.file = None;
        let backup = path.with_extension("log.1");
        let _ = std::fs::rename(path, &backup);
        self.file = OpenOptions::new().create(true).append(true).open(path).ok();
    }
}

pub fn init() {
    let _ = state();
    // A GUI launch has no terminal, so a panic would otherwise leave no trace.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // The default hook prints to stderr. Write the file only, and never
        // wait for the lock: the panicking thread may already hold it.
        if let Some(Ok(mut st)) = LOG.get().map(Mutex::try_lock) {
            let line = format_line(Level::Error, "panic", &info.to_string());
            st.append(&line);
        }
        previous(info);
    }));
}

pub fn env_forced() -> bool {
    static FORCED: OnceLock<bool> = OnceLock::new();
    *FORCED.get_or_init(|| {
        matches!(
            std::env::var("MYPROXY_DEV").ok().as_deref(),
            Some("1") | Some("true") | Some("yes")
        )
    })
}

pub fn set_developer(on: bool) {
    let on = on || env_forced();
    let mut st = lock();
    DEVELOPER_FLAG.store(on, Ordering::Release);
    if st.developer == on {
        return;
    }
    st.developer = on;
    drop(st);
    info(
        "log",
        if on {
            "developer mode on"
        } else {
            "developer mode off"
        },
    );
}

pub fn developer() -> bool {
    lock().developer || env_forced()
}

pub fn path() -> Option<PathBuf> {
    lock().path.clone()
}

pub fn recent(limit: usize) -> Vec<String> {
    if let Some(path) = path() {
        if let Ok(lines) = tail_lines(&path, limit) {
            if !lines.is_empty() {
                return lines;
            }
        }
    }
    let st = lock();
    st.lines.iter().rev().take(limit).rev().cloned().collect()
}

pub fn generation() -> u64 {
    lock().generation
}

pub fn stamp() -> u64 {
    let gen = generation();
    let len = path()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);
    gen.wrapping_add(len)
}

pub fn error(target: &str, msg: impl AsRef<str>) {
    emit(Level::Error, target, msg.as_ref());
}

pub fn warn(target: &str, msg: impl AsRef<str>) {
    emit(Level::Warn, target, msg.as_ref());
}

pub fn info(target: &str, msg: impl AsRef<str>) {
    emit(Level::Info, target, msg.as_ref());
}

pub fn debug(target: &str, msg: impl AsRef<str>) {
    emit(Level::Debug, target, msg.as_ref());
}

pub fn trace(target: &str, msg: impl AsRef<str>) {
    emit(Level::Trace, target, msg.as_ref());
}

fn sanitize(msg: &str) -> String {
    msg.replace(['\n', '\r'], " ")
}

fn format_line(level: Level, target: &str, msg: &str) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!(
        "{} {} {target} {}",
        utc_stamp(secs),
        level.as_str(),
        sanitize(msg)
    )
}

/// `YYYY-MM-DDTHH:MM:SSZ`. The date keeps lines from different days apart.
pub(crate) fn utc_stamp(secs: u64) -> String {
    let (year, month, day) = civil_from_days(secs / 86_400);
    let ts = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        ts / 3600,
        (ts % 3600) / 60,
        ts % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// Last `limit` lines of any log, read from the end so a large file costs
/// no more than a small one.
pub fn tail_file(path: &Path, limit: usize) -> std::io::Result<Vec<String>> {
    let budget = (limit as u64).saturating_mul(512).max(TAIL_BYTES);
    tail_within(path, limit, budget)
}

fn tail_lines(path: &Path, limit: usize) -> std::io::Result<Vec<String>> {
    tail_within(path, limit, TAIL_BYTES)
}

fn tail_within(path: &Path, limit: usize, budget: u64) -> std::io::Result<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let take = len.min(budget);
    if take == 0 {
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(len - take))?;
    // The seek can land inside a character, and the core's log is not ours
    // to trust as UTF-8.
    let mut bytes = Vec::with_capacity(take as usize);
    file.read_to_end(&mut bytes)?;
    // When we didn't read from the start of the file, drop the potentially
    // truncated first line before scanning backwards for the last `limit` lines.
    let content_start = if len > take {
        match bytes.iter().position(|&b| b == b'\n') {
            Some(pos) => pos + 1,
            None => return Ok(Vec::new()),
        }
    } else {
        0
    };
    let slice = &bytes[content_start..];
    // Trim a single trailing newline (or CRLF) for newline counting so we locate
    // the exact byte offset of the last `limit` lines without allocating Strings
    // for the hundreds of earlier lines in the 64 KiB tail window.
    let mut end = slice.len();
    if end > 0 && slice[end - 1] == b'\n' {
        end -= 1;
    }
    let mut found = 0usize;
    let mut start = 0usize;
    let mut i = end;
    while i > 0 {
        i -= 1;
        if slice[i] == b'\n' {
            found += 1;
            if found == limit {
                start = i + 1;
                break;
            }
        }
    }
    let buf = String::from_utf8_lossy(&slice[start..]);
    let mut lines: Vec<String> = buf.lines().map(str::to_string).collect();
    if lines.len() > limit {
        lines.drain(0..lines.len() - limit);
    }
    Ok(lines)
}

#[cfg(unix)]
fn flock_exclusive(file: &File) {
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_EX);
    }
}

#[cfg(unix)]
fn flock_unlock(file: &File) {
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(not(unix))]
fn flock_exclusive(_: &File) {}

#[cfg(not(unix))]
fn flock_unlock(_: &File) {}

fn emit(level: Level, target: &str, msg: &str) {
    // Lock-free fast path for suppressed debug/trace calls.
    if matches!(level, Level::Debug | Level::Trace)
        && !DEVELOPER_FLAG.load(Ordering::Acquire)
        && !env_forced()
    {
        return;
    }
    let mut st = lock();
    let developer = st.developer || env_forced();
    if !level.to_file(developer) && !level.to_stderr(developer) {
        return;
    }
    let line = format_line(level, target, msg);
    if level.to_stderr(developer) {
        eprintln!("myproxy {line}");
    }
    if !level.to_file(developer) {
        return;
    }
    st.append(&line);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_level_target_message() {
        let line = format_line(Level::Warn, "ne-host", "waiting for approval");
        assert!(line.ends_with("Z warn ne-host waiting for approval"), "{line}");
        assert_eq!(Level::from_line(&line), Some(Level::Warn));
    }

    #[test]
    fn stamps_carry_the_utc_date() {
        assert_eq!(utc_stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_stamp(951_782_399), "2000-02-28T23:59:59Z");
        assert_eq!(utc_stamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_stamp(1_796_091_840), "2026-12-01T02:24:00Z");
    }

    #[test]
    fn sanitizes_newlines() {
        let line = format_line(Level::Error, "ui", "one\ntwo\rthree");
        assert!(!line.contains('\n'));
        assert!(line.ends_with("Z error ui one two three"), "{line}");
    }

    #[test]
    fn tail_file_survives_invalid_utf8() {
        let dir = std::env::temp_dir().join(format!("myproxy-tail-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("core.log");
        std::fs::write(&path, b"first\nbad \xff byte\nlast\n").unwrap();
        let lines = tail_file(&path, 2).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1], "last");
    }

    #[test]
    fn tails_last_lines() {
        let dir = std::env::temp_dir().join(format!("myproxy-log-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("myproxy.log");
        let mut file = File::create(&path).unwrap();
        writeln!(file, "00:00:00Z info a one").unwrap();
        writeln!(file, "00:00:01Z warn b two").unwrap();
        writeln!(file, "00:00:02Z error c three").unwrap();
        drop(file);
        let lines = tail_lines(&path, 2).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            lines,
            vec![
                "00:00:01Z warn b two".to_string(),
                "00:00:02Z error c three".to_string(),
            ]
        );
    }

    #[test]
    fn tail_within_drops_partial_first_line_when_truncated() {
        let dir = std::env::temp_dir().join(format!("myproxy-tail-trunc-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("big.log");
        let mut content = String::new();
        for i in 0..100 {
            content.push_str(&format!("line-{i:03}-padding-text\n"));
        }
        std::fs::write(&path, &content).unwrap();
        let lines = tail_within(&path, 3, 120).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            lines,
            vec![
                "line-097-padding-text".to_string(),
                "line-098-padding-text".to_string(),
                "line-099-padding-text".to_string(),
            ]
        );
    }
}
