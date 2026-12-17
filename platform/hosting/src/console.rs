use lyquor_primitives::{ConsoleSink, Range};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use lyquor_api::subsys::TaskGroup;

const CONSOLE_UPDATE_CHANNEL_CAPACITY: usize = 64;
const CONSOLE_OUTPUT_CHANNEL_CAPACITY: usize = 64;
const CONSOLE_COMMAND_CHANNEL_CAPACITY: usize = 64;
const CONSOLE_COMMAND_DRAIN_LIMIT: usize = CONSOLE_OUTPUT_CHANNEL_CAPACITY;

/// Notification emitted when a hosted Lyquid writes console output.
#[derive(Clone, Debug)]
pub struct ConsoleUpdate {
    pub sink: ConsoleSink,
    pub new_lines: u64,
}

/// Result returned when reading buffered console text.
pub struct GetConsoleBufferResult {
    pub line_id: usize,
    pub line_num: usize,
    pub text: String,
}

/// Cloneable command handle for a hosted Lyquid console worker.
#[derive(Clone)]
pub(crate) struct ConsoleHandle {
    output_tx: mpsc::Sender<crate::lvm::ConsoleOutput>,
    command_tx: mpsc::Sender<ConsoleCommand>,
    updates: broadcast::Sender<ConsoleUpdate>,
}

pub(crate) struct ConsoleConfig {
    pub(crate) max_lines: usize,
}

impl ConsoleConfig {
    /// Spawn a console worker with a bounded line buffer.
    pub(crate) fn spawn(self, task_group: &TaskGroup) -> ConsoleHandle {
        let (updates, _) = broadcast::channel(CONSOLE_UPDATE_CHANNEL_CAPACITY);
        let (output_tx, output_rx) = mpsc::channel(CONSOLE_OUTPUT_CHANNEL_CAPACITY);
        let (command_tx, command_rx) = mpsc::channel(CONSOLE_COMMAND_CHANNEL_CAPACITY);

        let worker = ConsoleWorker {
            console: Console {
                stdout: ConsoleBuffer::new(self.max_lines),
                stderr: ConsoleBuffer::new(self.max_lines),
            },
            output_rx,
            command_rx,
            updates: updates.clone(),
        };
        task_group.spawn_cancellable(|shutdown| worker.run(shutdown));

        ConsoleHandle {
            output_tx,
            command_tx,
            updates,
        }
    }
}

impl ConsoleHandle {
    /// Return the sender used by VM host APIs to append console output.
    pub(crate) fn output_sender(&self) -> mpsc::Sender<crate::lvm::ConsoleOutput> {
        self.output_tx.clone()
    }

    /// Subscribe to console update notifications.
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<ConsoleUpdate> {
        self.updates.subscribe()
    }

    /// Read console text by row or line-id limits.
    pub(crate) async fn get_buffer(
        &self, sink: ConsoleSink, row_limits: Option<Range<isize>>, id_limits: Option<Range<usize>>,
    ) -> Result<GetConsoleBufferResult, ()> {
        let (reply, rx) = oneshot::channel();
        self.command_tx
            .send(ConsoleCommand::GetBuffer {
                sink,
                row_limits,
                id_limits,
                reply,
            })
            .await
            .map_err(|_| ())?;
        rx.await.map_err(|_| ())
    }
}

struct Console {
    stdout: ConsoleBuffer,
    stderr: ConsoleBuffer,
}

enum ConsoleCommand {
    GetBuffer {
        sink: ConsoleSink,
        row_limits: Option<Range<isize>>,
        id_limits: Option<Range<usize>>,
        reply: oneshot::Sender<GetConsoleBufferResult>,
    },
}

struct ConsoleWorker {
    console: Console,
    output_rx: mpsc::Receiver<crate::lvm::ConsoleOutput>,
    command_rx: mpsc::Receiver<ConsoleCommand>,
    updates: broadcast::Sender<ConsoleUpdate>,
}

impl ConsoleWorker {
    async fn run(mut self, shutdown: CancellationToken) {
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                Some(cmd) = self.command_rx.recv() => self.handle_command(cmd),
                Some(output) = self.output_rx.recv() => self.handle_output(output),
                else => break,
            }
        }
    }

    fn handle_command(&mut self, cmd: ConsoleCommand) {
        self.drain_pending_outputs();

        match cmd {
            ConsoleCommand::GetBuffer {
                sink,
                row_limits,
                id_limits,
                reply,
            } => {
                let buffer = match sink {
                    ConsoleSink::StdOut => &self.console.stdout,
                    ConsoleSink::StdErr => &self.console.stderr,
                };
                let (line_id, line_num, text) = buffer.get_buffer(row_limits, id_limits);
                let _ = reply.send(GetConsoleBufferResult {
                    line_id,
                    line_num,
                    text,
                });
            }
        }
    }

    fn drain_pending_outputs(&mut self) {
        for _ in 0..CONSOLE_COMMAND_DRAIN_LIMIT {
            let Ok(output) = self.output_rx.try_recv() else {
                break;
            };
            self.handle_output(output);
        }
    }

    #[tracing::instrument(level = "trace", skip(self))]
    fn handle_output(&mut self, msg: crate::lvm::ConsoleOutput) {
        let sink = msg.sink;
        let buffer = match sink {
            ConsoleSink::StdOut => &mut self.console.stdout,
            ConsoleSink::StdErr => &mut self.console.stderr,
        };
        let new_lines = buffer.feed(&msg.data) as u64;
        self.updates.send(ConsoleUpdate { sink, new_lines }).ok();
    }
}

/// Emulate a bounded line-based buffer for console display.
///
/// A new line will scroll up the existing lines, making old lines disappear at the top of the
/// console when the maximum number of lines is reached. Lines could be retrieved either by their
/// current row number (position relative to the top of the console), or permanent line id (an id
/// assigned to each added line, which stays unchanged when the text scrolls up).
pub struct ConsoleBuffer {
    lines: std::collections::VecDeque<(usize, String)>,
    max_lines: usize,
    next_line_id: usize,
}

impl ConsoleBuffer {
    /// Create an empty bounded console buffer.
    pub fn new(max_lines: usize) -> Self {
        Self {
            lines: std::collections::VecDeque::new(),
            max_lines,
            next_line_id: 0,
        }
    }

    #[inline]
    fn append(&mut self, line: String) {
        self.lines.push_back((self.next_line_id, line));
        self.next_line_id = self.next_line_id.wrapping_add(1);
    }

    /// Add text to the buffer.
    ///
    /// The input does not have to be a complete line, and the buffer will automatically detect the
    /// new line characters ('\n') for new lines.
    pub fn feed(&mut self, input: &str) -> usize {
        let mut new_lines = 0;
        for line in input.split_inclusive('\n') {
            match self.lines.back_mut() {
                Some((_, b)) => {
                    if b.ends_with('\n') {
                        // new line
                        new_lines += 1;
                        self.append(line.to_string());
                    } else {
                        // same line
                        b.push_str(line);
                    }
                }
                None => {
                    new_lines += 1;
                    self.append(line.to_string());
                }
            }
            if self.lines.len() > self.max_lines {
                self.lines.pop_front();
            }
        }
        new_lines
    }

    /// Return the selected lines as a combined string.
    ///
    /// The first two returned integers are the line id of the first selected line and the number
    /// of lines selected.
    pub fn get_buffer(
        &self, row_limits: Option<Range<isize>>, id_limits: Option<Range<usize>>,
    ) -> (usize, usize, String) {
        let n = self.lines.len();

        let rectify_neg = |x| {
            (if x < 0 {
                std::cmp::max(n as isize + x, 0isize)
            } else {
                x
            }) as usize
        };

        let mut start = 0;
        let mut end = n;

        // First convert negative row limits into non-negative.
        if let Some(l) = row_limits {
            start = rectify_neg(l.start.unwrap_or(0));
            end = rectify_neg(l.end.unwrap_or(n as isize));
        }

        // Bound start to be in [0, n], end to be in [start, n].
        start = std::cmp::min(start, n);
        end = std::cmp::min(std::cmp::max(start, end), n);

        // clip the range further by line id limits
        if let Some(l) = id_limits {
            if let Some(s) = l.start &&
                start < end
            {
                let start_id = self.lines[start].0;
                if start_id < s {
                    let delta = s - start_id;
                    start = std::cmp::min(start + delta, end);
                }
            }
            if let Some(e) = l.end &&
                start < end
            {
                // e is >= 0 because of usize type, so no need to use max(e, 0) here
                let end_id = self.lines[end - 1].0 + 1;
                if end_id > e {
                    let delta = end_id - e;
                    if delta >= end - start {
                        end = start;
                    } else {
                        end -= delta;
                    }
                }
            }
        }

        let nlines = end - start;
        let iter = self.lines.range(start..end);
        let len: usize = iter.clone().map(|(_, s)| s.len()).sum();
        let mut result = String::with_capacity(len);
        for s in iter {
            result.push_str(&s.1);
        }
        (
            if start < n {
                self.lines[start].0
            } else {
                self.next_line_id
            },
            nlines,
            result,
        )
    }
}
