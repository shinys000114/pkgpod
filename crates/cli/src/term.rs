// SPDX-License-Identifier: AGPL-3.0-only

//! Terminal helpers: passwords without echo, confirmations.
//!
//! A question is asked only where someone can answer it: standard input
//! is a terminal and `--no-input` (PKGPOD_NO_INPUT) was not given.
//! Elsewhere (a script, a CI job) nothing is asked and nothing that
//! needed an answer is done: the command exits 2 naming what to give
//! instead (-y, --password-stdin, PKGPOD_OTP).

use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};

use crate::client::CliError;

static NO_INPUT: AtomicBool = AtomicBool::new(false);

/// `--no-input`: ask nothing for the rest of the run.
pub fn set_no_input(on: bool) {
    NO_INPUT.store(on, Ordering::Relaxed);
}

/// Whether a question may be asked: standard input is a terminal and
/// `--no-input` was not given. (Checked before /dev/tty is opened: a
/// script run from a terminal has one, but no one is there to answer.)
pub fn interactive() -> bool {
    !NO_INPUT.load(Ordering::Relaxed) && io::stdin().is_terminal()
}

/// Asks for a secret (`what`: a password, a code) on the terminal,
/// without echo. Where none may be asked, a usage error (exit 2) naming
/// `flag`, the way to give it instead.
pub fn secret(prompt: &str, flag: &str, what: &str) -> Result<String, CliError> {
    if !interactive() {
        return Err(CliError::usage(format!(
            "no terminal to ask for the {what} on: give it with {flag}"
        )));
    }
    read_password(prompt, flag).map_err(|e| CliError::other(format!("reading the {what}: {e}")))
}

/// Before what cannot be undone or deletes something: goes on with
/// `yes` (-y), or when asked `question` and answered yes. Where none may
/// be asked, nothing is done: a usage error (exit 2) saying `not` and to
/// add -y.
pub fn ask(yes: bool, question: &str, not: &str) -> Result<(), CliError> {
    if yes {
        return Ok(());
    }
    if !interactive() {
        return Err(CliError::usage(format!(
            "{not}: no terminal to ask on (add -y to go ahead)"
        )));
    }
    if confirm(question) {
        Ok(())
    } else {
        Err(CliError::usage(format!(
            "{not} (add -y to skip the question)"
        )))
    }
}

/// Prompts on the controlling terminal and reads a line without echo;
/// without one, says to use the option `stdin` (which reads stdin).
fn read_password(prompt: &str, stdin: &str) -> io::Result<String> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| io::Error::new(e.kind(), format!("no terminal ({e}): use {stdin}")))?;
    let old = tcgetattr(&tty)?;
    let mut quiet = old.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    quiet.local_modes.insert(LocalModes::ECHONL);
    tcsetattr(&tty, OptionalActions::Flush, &quiet)?;
    let mut line = String::new();
    let read = (&tty)
        .write_all(prompt.as_bytes())
        .and_then(|()| io::BufReader::new(&tty).read_line(&mut line));
    let _ = tcsetattr(&tty, OptionalActions::Flush, &old);
    read?;
    Ok(trim_newline(line))
}

/// Reads one line from stdin (for `--password-stdin`).
pub fn read_stdin_line() -> io::Result<String> {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(trim_newline(line))
}

/// Asks a yes/no question on the terminal; false without one, or where
/// none may be asked ([`interactive`]).
pub fn confirm(question: &str) -> bool {
    if !interactive() {
        return false;
    }
    let Ok(tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return false;
    };
    let mut line = String::new();
    if (&tty)
        .write_all(format!("{question} [y/N] ").as_bytes())
        .and_then(|()| io::BufReader::new(&tty).read_line(&mut line))
        .is_err()
    {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes")
}

fn trim_newline(mut s: String) -> String {
    while s.ends_with(['\n', '\r']) {
        s.pop();
    }
    s
}
