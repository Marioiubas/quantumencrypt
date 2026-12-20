//! `aegisq generate` (hidden): shell completions and man pages, generated
//! from the same clap command the binary parses, so they can never drift
//! from it. For packagers; outside the stability contract
//! (docs/STABILITY.md).

use super::write_out;
use anyhow::{Context, Result};
use clap::{Command, CommandFactory};
use clap_complete::Shell;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(clap::Subcommand)]
pub enum GenerateCommand {
    /// Write a completion script for SHELL to stdout (or --output).
    Completions {
        /// bash, zsh, fish, powershell or elvish.
        #[arg(value_enum)]
        shell: Shell,
        /// Write the script to this file instead of stdout.
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Write one man page per command (aegisq.1, aegisq-scan.1, aegisq-policy-check.1, ...) into DIR.
    Man {
        /// Directory for the pages; created if missing.
        #[arg(long, value_name = "DIR")]
        out_dir: PathBuf,
    },
}

const BIN: &str = "aegisq";

/// The exit status every command shares, for the top-level `--help` and
/// each man page. Exit codes are part of the stability contract.
pub const EXIT_STATUS: &[(&str, &str)] = &[
    ("0", "success: nothing tripped a gate"),
    ("1", "a gate tripped: --fail-on (a finding at or above it, or an incomplete scan unless --allow-incomplete), --fail-on-incomplete, --fail-on-new, a policy violation, a failed known-answer or size check"),
    ("2", "a usage, configuration or allow-list error, including a refused probe target"),
];

/// [`EXIT_STATUS`] as the top-level help prints it.
pub fn exit_status_help() -> String {
    let mut s = String::from("Exit status:");
    for (code, meaning) in EXIT_STATUS {
        s.push_str(&format!("\n  {code}  {meaning}"));
    }
    s
}

/// The command as `aegisq` parses it, without its hidden subcommands (clap
/// has no way to remove one, and completion generators would still offer
/// them), built, so subcommands carry their full names
/// (`aegisq-policy-check`). Man pages leave out the `help` subcommands.
fn command(help_subcommands: bool) -> Command {
    let full = crate::Cli::command();
    debug_assert_eq!(full.get_name(), BIN);
    let mut cmd = Command::new(BIN)
        .version(env!("CARGO_PKG_VERSION"))
        .subcommand_required(full.is_subcommand_required_set())
        .arg_required_else_help(full.is_arg_required_else_help_set())
        .args(full.get_arguments().cloned())
        .subcommands(full.get_subcommands().filter(|s| !s.is_hide_set()).cloned());
    if let Some(s) = full.get_about() {
        cmd = cmd.about(s.clone());
    }
    if let Some(s) = full.get_long_about() {
        cmd = cmd.long_about(s.clone());
    }
    if let Some(s) = full.get_after_help() {
        cmd = cmd.after_help(s.clone());
    }
    if let Some(s) = full.get_after_long_help() {
        cmd = cmd.after_long_help(s.clone());
    }
    if !help_subcommands {
        cmd = without_help_subcommands(cmd);
    }
    cmd.build();
    cmd
}

fn without_help_subcommands(cmd: Command) -> Command {
    cmd.disable_help_subcommand(true).mut_subcommands(without_help_subcommands)
}

pub fn run(c: GenerateCommand) -> Result<ExitCode> {
    match c {
        GenerateCommand::Completions { shell, output } => {
            let mut buf = Vec::new();
            clap_complete::generate(shell, &mut command(true), BIN, &mut buf);
            let script = String::from_utf8(buf).context("completion script is not UTF-8")?;
            match output {
                Some(p) => write_out(&p, &script)?,
                None => print!("{script}"),
            }
        }
        GenerateCommand::Man { out_dir } => {
            std::fs::create_dir_all(&out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
            // The date in each page's title: SOURCE_DATE_EPOCH's, for
            // reproducible packages, else today's.
            let (now, _) = super::scan::scan_clock(false)?;
            man_pages(&command(false), &now.date().to_string(), &out_dir)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A page for `cmd` and for each of its visible subcommands, recursively.
fn man_pages(cmd: &Command, date: &str, dir: &Path) -> Result<()> {
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        man_pages(sub, date, dir)?;
    }
    let man = clap_mangen::Man::new(cmd.clone())
        .date(date.to_string())
        .source(format!("{BIN} {}", env!("CARGO_PKG_VERSION")))
        .manual("AegisQ Manual");
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    man.render_synopsis_section(&mut page)?;
    man.render_description_section(&mut page)?;
    if cmd.get_arguments().any(|a| !a.is_hide_set()) {
        man.render_options_section(&mut page)?;
    }
    if cmd.get_subcommands().any(|s| !s.is_hide_set()) {
        man.render_subcommands_section(&mut page)?;
    }
    // Plain text only: the codes and meanings hold no roff control
    // characters, and `-` is escaped as roff expects.
    page.extend_from_slice(b".SH \"EXIT STATUS\"\n");
    for (code, meaning) in EXIT_STATUS {
        page.extend_from_slice(format!(".TP\n.B {code}\n{}\n", meaning.replace('-', "\\-")).as_bytes());
    }
    if cmd.get_version().is_some() {
        man.render_version_section(&mut page)?;
    }
    let text = String::from_utf8(page).context("man page is not UTF-8")?;
    write_out(&dir.join(man.get_filename()), &text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_status_help_lists_every_code() {
        let h = exit_status_help();
        assert!(h.starts_with("Exit status:\n  0  success"), "{h}");
        assert_eq!(h.lines().count(), 1 + EXIT_STATUS.len());
    }

    #[test]
    fn exit_status_text_needs_no_roff_escaping_beyond_hyphens() {
        for (code, meaning) in EXIT_STATUS {
            for s in [code, meaning] {
                assert!(!s.contains('\\') && !s.starts_with('.') && !s.starts_with('\''), "{s}");
            }
        }
    }
}
