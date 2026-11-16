//! Per-command containment shim.
//!
//! The guest helper re-executes its own binary as `--exec-shim` for every
//! command. The shim applies resource limits to itself (inherited by the
//! command), becomes a child subreaper on Linux so `setsid` and double-fork
//! orphans stay in its subtree, and treats end-of-file on its stdin as the
//! instruction to stop. Whether the command exits or is stopped, the shim
//! kills every remaining descendant before it exits, so nothing the command
//! started can outlive it.

use std::{
    ffi::OsString,
    io::Read,
    os::unix::process::CommandExt,
    process::{Command, ExitCode, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use rustix::process::{Pid, Resource, Rlimit, Signal, WaitOptions};

use crate::ExecLimits;

/// First argument that selects shim mode in the `tahiti-guest` binary.
pub const SHIM_FLAG: &str = "--exec-shim";

/// Exit status when the command cannot be started, matching shell convention.
const SPAWN_FAILURE: u8 = 127;
const CONTAINMENT_PASSES: usize = 400;
const CONTAINMENT_PAUSE: Duration = Duration::from_millis(5);

enum Event {
    Exited(std::io::Result<ExitStatus>),
    Stop,
}

/// Builds the shim argument list for `argv`.
pub(crate) fn shim_args(limits: ExecLimits, command: &[String]) -> Vec<OsString> {
    let mut arguments = vec![
        OsString::from(SHIM_FLAG),
        OsString::from(limits.max_processes.to_string()),
        OsString::from(limits.max_file_bytes.to_string()),
        OsString::from("--"),
    ];
    arguments.extend(command.iter().map(OsString::from));
    arguments
}

/// Runs shim mode. `args` excludes the program name and includes [`SHIM_FLAG`].
///
/// The exit status mirrors the command: its exit code, or termination by the
/// same signal. A command that cannot be started, or a shim that cannot apply
/// containment, exits with status 127 without running anything.
pub fn exec_shim_main(args: &[OsString]) -> ExitCode {
    let Some((limits, command)) = parse(args) else {
        return ExitCode::from(SPAWN_FAILURE);
    };
    if become_subreaper().is_err() || apply_limits(limits).is_err() {
        return ExitCode::from(SPAWN_FAILURE);
    }
    let Ok(mut child) = Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::null())
        .process_group(0)
        .spawn()
    else {
        return ExitCode::from(SPAWN_FAILURE);
    };
    let child_pid = child.id();

    let (sender, events) = mpsc::channel();
    let waiter = sender.clone();
    thread::spawn(move || {
        let _closed = waiter.send(Event::Exited(child.wait()));
    });
    thread::spawn(move || {
        let mut control = std::io::stdin();
        let mut buffer = [0_u8; 64];
        while matches!(control.read(&mut buffer), Ok(length) if length > 0) {}
        let _closed = sender.send(Event::Stop);
    });

    let event = events.recv();
    if !contain(child_pid) {
        // Never report an ordinary result while a descendant may survive.
        std::process::abort();
    }
    match event {
        Ok(Event::Exited(Ok(status))) => mirror(status),
        Ok(Event::Stop | Event::Exited(Err(_))) | Err(_) => ExitCode::from(SPAWN_FAILURE),
    }
}

fn parse(args: &[OsString]) -> Option<(ExecLimits, Vec<OsString>)> {
    let [flag, max_processes, max_file_bytes, separator, command @ ..] = args else {
        return None;
    };
    if flag != SHIM_FLAG || separator != "--" || command.is_empty() {
        return None;
    }
    let limits = ExecLimits {
        max_processes: max_processes.to_str()?.parse().ok()?,
        max_file_bytes: max_file_bytes.to_str()?.parse().ok()?,
    };
    Some((limits, command.to_vec()))
}

#[cfg(target_os = "linux")]
fn become_subreaper() -> rustix::io::Result<()> {
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
const fn become_subreaper() -> rustix::io::Result<()> {
    Ok(())
}

fn apply_limits(limits: ExecLimits) -> rustix::io::Result<()> {
    let exact = |value| Rlimit {
        current: Some(value),
        maximum: Some(value),
    };
    rustix::process::setrlimit(Resource::Core, exact(0))?;
    rustix::process::setrlimit(Resource::Fsize, exact(limits.max_file_bytes))?;
    // RLIMIT_NPROC counts every process of the user. It is applied on Linux
    // only, where the sandbox user owns nothing but the helper and commands.
    #[cfg(target_os = "linux")]
    rustix::process::setrlimit(Resource::Nproc, exact(limits.max_processes))?;
    Ok(())
}

/// Kills the command's process group and, on Linux, every descendant of the
/// shim, repeating until none remain or the pass budget is exhausted.
fn contain(child_pid: u32) -> bool {
    let group = i32::try_from(child_pid).ok().and_then(Pid::from_raw);
    for _pass in 0..CONTAINMENT_PASSES {
        let group_alive = group
            .is_some_and(|group| rustix::process::kill_process_group(group, Signal::KILL).is_ok());
        let descendants_alive = kill_descendants();
        reap();
        if !group_alive && !descendants_alive {
            return true;
        }
        thread::sleep(CONTAINMENT_PAUSE);
    }
    false
}

#[cfg(target_os = "linux")]
fn kill_descendants() -> bool {
    let live = proc_tree::live_descendants(rustix::process::getpid().as_raw_pid());
    for pid in &live {
        if let Some(pid) = Pid::from_raw(*pid) {
            let _gone = rustix::process::kill_process(pid, Signal::KILL);
        }
    }
    !live.is_empty()
}

#[cfg(not(target_os = "linux"))]
const fn kill_descendants() -> bool {
    false
}

fn reap() {
    while matches!(rustix::process::wait(WaitOptions::NOHANG), Ok(Some(_))) {}
}

fn mirror(status: ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        return ExitCode::from(u8::try_from(code).unwrap_or(SPAWN_FAILURE));
    }
    let raw = signal_of(status);
    if let Some(signal) = Signal::from_named_raw(raw) {
        let _delivered = rustix::process::kill_process(rustix::process::getpid(), signal);
    }
    // Reached only for signals whose default action does not terminate.
    ExitCode::from(u8::try_from(128 + raw).unwrap_or(SPAWN_FAILURE))
}

#[cfg(unix)]
fn signal_of(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status.signal().unwrap_or(0)
}

#[cfg(target_os = "linux")]
mod proc_tree {
    use std::collections::{HashMap, VecDeque};

    /// Returns live (non-zombie) descendants of `root` from `/proc`.
    pub(super) fn live_descendants(root: i32) -> Vec<i32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut children: HashMap<i32, Vec<(i32, bool)>> = HashMap::new();
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
            else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            if let Some((state, parent)) = parse_stat(&stat) {
                children
                    .entry(parent)
                    .or_default()
                    .push((pid, state != 'Z'));
            }
        }
        let mut live = Vec::new();
        let mut queue = VecDeque::from([root]);
        while let Some(parent) = queue.pop_front() {
            for &(pid, alive) in children.get(&parent).into_iter().flatten() {
                if alive {
                    live.push(pid);
                }
                queue.push_back(pid);
            }
        }
        live
    }

    /// Parses state and parent PID after the parenthesized command name,
    /// which may itself contain spaces or parentheses.
    fn parse_stat(stat: &str) -> Option<(char, i32)> {
        let rest = &stat[stat.rfind(')')? + 1..];
        let mut fields = rest.split_whitespace();
        let state = fields.next()?.chars().next()?;
        let parent = fields.next()?.parse().ok()?;
        Some((state, parent))
    }
}
