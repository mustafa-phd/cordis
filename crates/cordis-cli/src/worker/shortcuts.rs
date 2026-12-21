//! Interactive TTY keyboard shortcuts for `cordis dev` and `cordis run --in-process --watch`.
//!
//! Uses a detached `std::thread` reading line-buffered commands from `stdin` (only when
//! `stdin` is attached to a terminal) so non-TTY CI/pipe environments never block or exit
//! on EOF and Tokio runtime shutdown is never stalled by a blocking stdin read.

use std::io::{BufRead, IsTerminal, Write};

use tokio::sync::mpsc;

/// Startup hint logged when interactive TTY shortcuts are active.
pub const SHORTCUT_HELP_HINT: &str = "press h + enter to show help";

/// Interactive keyboard shortcut commands supported in TTY watch loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShortcutCommand {
    /// `h` — display available keyboard shortcuts.
    Help,
    /// `r` — rebuild plugins (in `dev`) and reload configuration.
    Rebuild,
    /// `u` — print current runtime config URL and watch counts.
    Status,
    /// `c` — clear the terminal screen.
    Clear,
    /// `q` — gracefully shut down the dev/watch loop.
    Quit,
}

/// Parses a single line of TTY input into a [`ShortcutCommand`] in O(1) time with zero regex
/// and zero heap allocations.
pub fn parse_shortcut(input: &str) -> Option<ShortcutCommand> {
    let trimmed = input.trim();
    if trimmed.len() != 1 {
        return None;
    }
    match trimmed.as_bytes()[0].to_ascii_lowercase() {
        b'h' => Some(ShortcutCommand::Help),
        b'r' => Some(ShortcutCommand::Rebuild),
        b'u' => Some(ShortcutCommand::Status),
        b'c' => Some(ShortcutCommand::Clear),
        b'q' => Some(ShortcutCommand::Quit),
        _ => None,
    }
}

/// Returns the formatted help text listing all interactive TTY shortcuts.
pub const fn format_shortcut_help() -> &'static str {
    "Shortcuts:\n  \
     press r + enter to rebuild plugins and reload config\n  \
     press u + enter to show runtime status\n  \
     press c + enter to clear console\n  \
     press h + enter to show help\n  \
     press q + enter to quit"
}

/// Clears the terminal screen and moves the cursor to the top-left corner.
pub fn clear_terminal() {
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(b"\x1b[2J\x1b[H");
    let _ = stdout.flush();
}

/// Spawns a detached `std::thread` listening for line-buffered TTY shortcuts when `stdin`
/// is attached to an interactive terminal.
///
/// Returns `None` in non-TTY environments (such as CI pipelines or redirected stdin) so
/// immediate EOF never disrupts the watch loop.
pub fn spawn_tty_shortcut_listener() -> Option<mpsc::UnboundedReceiver<ShortcutCommand>> {
    if !std::io::stdin().is_terminal() {
        return None;
    }

    let (tx, rx) = mpsc::unbounded_channel();
    let spawned = std::thread::Builder::new()
        .name("cordis-tty-shortcuts".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Some(cmd) = parse_shortcut(&line) {
                            if tx.send(cmd).is_err() {
                                break;
                            }
                            if cmd == ShortcutCommand::Quit {
                                break;
                            }
                        }
                    }
                }
            }
        });

    match spawned {
        Ok(_detached_handle) => Some(rx),
        Err(_) => None,
    }
}
