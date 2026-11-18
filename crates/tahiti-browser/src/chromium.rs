use std::{
    fmt, fs,
    io::{BufRead, BufReader, PipeReader, PipeWriter, Read, Write},
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    thread,
    time::{Duration, Instant},
};

use command_fds::{CommandFdExt, FdMapping};
use rustix::process::{Pid, Signal, kill_process_group};
use serde_json::{Value, json};
use tahiti_driver::CancellationToken;

use crate::{
    BrowserError, BrowserLauncher, BrowserProcess, BrowserProcessError, LaunchSpec, PageMetadata,
    model::MAX_TITLE_BYTES,
};

/// Chromium reads CDP commands from fd 3 and writes replies to fd 4.
const CDP_COMMAND_FD: i32 = 3;
const CDP_REPLY_FD: i32 = 4;
const MAX_CDP_MESSAGE_BYTES: u64 = 1024 * 1024;
const MAX_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_TARGETS: usize = 64;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const GRACEFUL_EXIT: Duration = Duration::from_secs(5);

/// Launches a real headless Chromium with CDP reachable only over pipes.
pub struct ChromiumLauncher {
    executable: PathBuf,
    timeout: Duration,
}

impl ChromiumLauncher {
    /// Configures a trusted, operator-supplied Chromium executable.
    ///
    /// # Errors
    ///
    /// Rejects relative, missing, or non-executable paths and unbounded timeouts.
    pub fn new(executable: PathBuf, timeout: Duration) -> Result<Self, BrowserError> {
        let executable_file = executable.is_absolute()
            && fs::metadata(&executable).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            });
        if !executable_file || timeout.is_zero() || timeout > MAX_TIMEOUT {
            return Err(BrowserError::invalid_request());
        }
        Ok(Self {
            executable,
            timeout,
        })
    }
}

impl fmt::Debug for ChromiumLauncher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChromiumLauncher { redacted: true }")
    }
}

impl BrowserLauncher for ChromiumLauncher {
    fn launch(
        &self,
        spec: &LaunchSpec,
        cancellation: &CancellationToken,
    ) -> Result<Box<dyn BrowserProcess>, BrowserProcessError> {
        if cancellation.is_cancelled() {
            return Err(BrowserProcessError);
        }
        let (child_commands, commands) = std::io::pipe().map_err(|_error| BrowserProcessError)?;
        let (replies, child_replies) = std::io::pipe().map_err(|_error| BrowserProcessError)?;
        let mut command = Command::new(&self.executable);
        command
            .args(spec.arguments())
            .env_clear()
            .envs(spec.environment().iter().map(|(name, value)| (name, value)))
            .current_dir(spec.profile_dir())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .fd_mappings(vec![
                FdMapping {
                    parent_fd: child_commands.into(),
                    child_fd: CDP_COMMAND_FD,
                },
                FdMapping {
                    parent_fd: child_replies.into(),
                    child_fd: CDP_REPLY_FD,
                },
            ])
            .map_err(|_error| BrowserProcessError)?;
        let child = command.spawn().map_err(|_error| BrowserProcessError)?;
        // The command owns the child's pipe ends; close them so browser exit is observable.
        drop(command);
        let (sender, messages) = mpsc::sync_channel(64);
        let reader = thread::Builder::new()
            .name("tahiti-cdp-reader".to_owned())
            .spawn(move || read_messages(replies, &sender));
        let mut process = ChromiumProcess {
            child: Some(child),
            commands: Some(commands),
            messages,
            next_id: 1,
            timeout: self.timeout,
        };
        if reader.is_err() {
            let _ignored = process.terminate();
            return Err(BrowserProcessError);
        }
        Ok(Box::new(process))
    }
}

struct ChromiumProcess {
    child: Option<Child>,
    commands: Option<PipeWriter>,
    messages: Receiver<Result<Vec<u8>, BrowserProcessError>>,
    next_id: u64,
    timeout: Duration,
}

impl ChromiumProcess {
    fn call(
        &mut self,
        method: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Value, BrowserProcessError> {
        let id = self.next_id;
        self.next_id += 1;
        let mut message = serde_json::to_vec(&json!({"id": id, "method": method, "params": {}}))
            .map_err(|_error| BrowserProcessError)?;
        message.push(0);
        let commands = self.commands.as_mut().ok_or(BrowserProcessError)?;
        commands
            .write_all(&message)
            .and_then(|()| commands.flush())
            .map_err(|_error| BrowserProcessError)?;
        loop {
            if cancellation.is_cancelled() {
                return Err(BrowserProcessError);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|remaining| !remaining.is_zero())
                .ok_or(BrowserProcessError)?;
            match self.messages.recv_timeout(remaining.min(POLL_INTERVAL)) {
                Ok(Ok(bytes)) => {
                    let reply: Value =
                        serde_json::from_slice(&bytes).map_err(|_error| BrowserProcessError)?;
                    if reply["id"].as_u64() != Some(id) {
                        continue;
                    }
                    if reply.get("error").is_some() {
                        return Err(BrowserProcessError);
                    }
                    return Ok(reply["result"].clone());
                }
                Ok(Err(error)) => return Err(error),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(BrowserProcessError),
            }
        }
    }

    fn kill_group(&mut self) {
        let Some(child) = self.child.as_mut() else {
            return;
        };
        if let Some(group) = i32::try_from(child.id())
            .ok()
            .filter(|pid| *pid > 1)
            .and_then(Pid::from_raw)
        {
            let _ignored = kill_process_group(group, Signal::KILL);
        }
        let _ignored = child.kill();
        let _ignored = child.wait();
    }
}

impl BrowserProcess for ChromiumProcess {
    fn page_metadata(
        &mut self,
        cancellation: &CancellationToken,
    ) -> Result<PageMetadata, BrowserProcessError> {
        let deadline = Instant::now() + self.timeout;
        loop {
            let result = self.call("Target.getTargets", deadline, cancellation)?;
            let targets = result["targetInfos"]
                .as_array()
                .filter(|targets| targets.len() <= MAX_TARGETS)
                .ok_or(BrowserProcessError)?;
            if let Some(page) = targets.iter().find(|target| target["type"] == "page") {
                let url = page["url"].as_str().ok_or(BrowserProcessError)?;
                let title = bounded_title(page["title"].as_str().unwrap_or_default());
                return PageMetadata::new(url, title).map_err(|_error| BrowserProcessError);
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    fn terminate(&mut self) -> Result<(), BrowserProcessError> {
        if self.child.is_none() {
            return Ok(());
        }
        let deadline = Instant::now() + GRACEFUL_EXIT;
        if let Some(mut commands) = self.commands.take() {
            let _ignored = commands
                .write_all(br#"{"id":0,"method":"Browser.close","params":{}}"#)
                .and_then(|()| commands.write_all(&[0]))
                .and_then(|()| commands.flush());
        }
        while Instant::now() < deadline {
            match self.child.as_mut().map(Child::try_wait) {
                Some(Ok(Some(_status))) => break,
                Some(Ok(None)) => thread::sleep(POLL_INTERVAL),
                _ => break,
            }
        }
        // Reap helpers even after a graceful exit; they share the browser's group.
        self.kill_group();
        self.child = None;
        Ok(())
    }

    fn process_id(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }
}

impl Drop for ChromiumProcess {
    fn drop(&mut self) {
        self.commands = None;
        self.kill_group();
    }
}

fn read_messages(replies: PipeReader, sender: &SyncSender<Result<Vec<u8>, BrowserProcessError>>) {
    let mut reader = BufReader::new(replies);
    loop {
        let mut message = Vec::new();
        let read = (&mut reader)
            .take(MAX_CDP_MESSAGE_BYTES + 1)
            .read_until(0, &mut message);
        match read {
            Ok(0) | Err(_) => return,
            Ok(_) if message.last() != Some(&0) => {
                let _ignored = sender.send(Err(BrowserProcessError));
                return;
            }
            Ok(_) => {
                message.pop();
                if sender.send(Ok(message)).is_err() {
                    return;
                }
            }
        }
    }
}

fn bounded_title(title: &str) -> &str {
    if title.len() <= MAX_TITLE_BYTES {
        return title;
    }
    let mut end = MAX_TITLE_BYTES;
    while !title.is_char_boundary(end) {
        end -= 1;
    }
    &title[..end]
}
