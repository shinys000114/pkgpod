// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): `pkgpod completion bash|zsh|fish`, the shell's
//! completion script of every command and option (clap_complete),
//! printed; no server is asked.

use crate::client::CliError;

/// The shells a script is made for.
pub(crate) const SHELLS: [&str; 3] = ["bash", "zsh", "fish"];

/// Prints the completion script of `shell` (one of [`SHELLS`]).
pub(crate) fn print(shell: &str) -> Result<(), CliError> {
    use clap::CommandFactory;
    use clap_complete::Shell;
    let sh = match shell {
        "bash" => Shell::Bash,
        "zsh" => Shell::Zsh,
        "fish" => Shell::Fish,
        _ => {
            return Err(CliError::usage(format!(
                "{shell}: one of {}",
                SHELLS.join(", ")
            )));
        }
    };
    let mut cmd = crate::Cli::command();
    clap_complete::generate(sh, &mut cmd, "pkgpod", &mut std::io::stdout());
    Ok(())
}
