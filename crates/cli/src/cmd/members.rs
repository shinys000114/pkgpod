// SPDX-License-Identifier: AGPL-3.0-only

//! Lane c (P11b): a group's members one at a time (`pkgpod repo member
//! list|add|remove|move`), each change sent as the whole list with the
//! one it was made from (`expect_members`): a change made meanwhile is
//! refused (409) and nothing is changed. And `repo set G release=...`,
//! asked first where it takes names out of the list.

use clap::Subcommand;
use reqwest::Method;
use serde_json::{Value, json};

use super::{Ctx, s};
use crate::client::{CliError, Client, enc};
use crate::term;

/// `pkgpod repo member`.
#[derive(Subcommand)]
pub(crate) enum MemberCmd {
    /// A group's members, in the order it reads them (those you may
    /// see; how many others it lists).
    List { group: String },
    /// Put a repository in a group (its admins): last, or at place
    /// --at (1 the first). A hosted one or a versioned mirror may be
    /// given as NAME@LABEL.
    ///
    /// pkgpod repo member add npm-all team-npm --at 1
    Add {
        group: String,
        member: String,
        /// Its place, 1 the first (default: last).
        #[arg(long, value_name = "N")]
        at: Option<usize>,
    },
    /// Take a repository out of a group: the group's admins, or the
    /// member's own admins (it leaves). The group keeps the names it
    /// held unless --release.
    Remove {
        group: String,
        member: String,
        /// The group keeps none of the names the member held (its
        /// admins).
        #[arg(long)]
        release: bool,
    },
    /// Move a member of a group to place N (1 the first; its admins).
    Move {
        group: String,
        member: String,
        /// Its new place, 1 the first.
        to: usize,
    },
}

/// The items of list setting `v`: a list, or text split as the server
/// splits it (commas, spaces, lines).
fn items(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(Value::as_str).map(Into::into).collect(),
        Value::String(t) => t
            .split([',', '\n', ' '])
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(Into::into)
            .collect(),
        _ => Vec::new(),
    }
}

/// Group `g` as the caller is shown it: its members, and how many it
/// lists that the caller may not see.
fn read(c: &Client, g: &str) -> Result<(Vec<String>, u64), CliError> {
    let v = c.get(&format!("/api/v1/repos/{}", enc(g)))?;
    if v["kind"] != "group" {
        return Err(CliError::usage(format!(
            "{g} is a {} repository, not a group",
            s(&v["kind"])
        )));
    }
    let hidden = v["hidden"]["members"].as_u64().unwrap_or(0);
    Ok((items(&v["settings"]["members"]), hidden))
}

/// The place of `m` in `list`: the entry as written, else the one of
/// that repository (`NAME@LABEL` by its NAME).
fn place(list: &[String], m: &str) -> Option<usize> {
    list.iter().position(|x| x == m).or_else(|| {
        let by_name: Vec<usize> = (0..list.len())
            .filter(|&i| list[i].split('@').next() == Some(m))
            .collect();
        match by_name[..] {
            [i] => Some(i),
            _ => None,
        }
    })
}

/// Sends `members`, changed from `was`, to group `g` (with `release`):
/// a list changed meanwhile is said so (exit 3).
fn send(
    c: &Client,
    g: &str,
    was: &[String],
    members: &[String],
    release: bool,
) -> Result<Value, CliError> {
    let mut body = json!({"settings": {"members": members}, "expect_members": was});
    if release {
        body["release"] = json!(true);
    }
    let (st, v) = c.send_status(Method::PATCH, &format!("/api/v1/repos/{}", enc(g)), &body)?;
    match st {
        200..=299 => Ok(v),
        409 if v["field"] == "expect_members" => Err(CliError {
            code: 3,
            message: format!("the members of {g} changed meanwhile: run it again"),
        }),
        _ => Err(c.refusal(st, &v)),
    }
}

/// `pkgpod repo member`.
pub(super) fn run(x: &Ctx, cmd: MemberCmd) -> Result<(), CliError> {
    let c = &x.c;
    match cmd {
        MemberCmd::List { group } => {
            let (list, hidden) = read(c, &group)?;
            let v = json!({"group": group, "members": list, "hidden": hidden});
            x.rows("members", s).print(&v, |_| {
                if list.is_empty() {
                    println!("{group} has no members");
                }
                for (i, m) in list.iter().enumerate() {
                    println!("{:>3}  {m}", i + 1);
                }
                if hidden > 0 {
                    println!("and {hidden} you may not see");
                }
            });
        }
        MemberCmd::Add { group, member, at } => {
            let (was, _) = read(c, &group)?;
            if let Some(i) = place(&was, &member) {
                return Err(CliError::usage(format!(
                    "{member} is a member of {group} already (place {})",
                    i + 1
                )));
            }
            let at = at.unwrap_or(was.len() + 1);
            if at == 0 || at > was.len() + 1 {
                return Err(CliError::usage(format!(
                    "--at {at}: from 1 to {}",
                    was.len() + 1
                )));
            }
            let mut list = was.clone();
            list.insert(at - 1, member.clone());
            let v = send(c, &group, &was, &list, false)?;
            x.print(&v, |_| {
                println!("added {member} to {group} (place {at} of {})", list.len())
            });
        }
        MemberCmd::Remove {
            group,
            member,
            release,
        } => {
            let (was, _) = read(c, &group)?;
            let i = place(&was, &member)
                .ok_or_else(|| CliError::usage(format!("{member} is not a member of {group}")))?;
            let mut list = was.clone();
            let gone = list.remove(i);
            let v = send(c, &group, &was, &list, release)?;
            x.print(&v, |_| println!("removed {gone} from {group}"));
        }
        MemberCmd::Move { group, member, to } => {
            let (was, _) = read(c, &group)?;
            let i = place(&was, &member)
                .ok_or_else(|| CliError::usage(format!("{member} is not a member of {group}")))?;
            if to == 0 || to > was.len() {
                return Err(CliError::usage(format!("{to}: from 1 to {}", was.len())));
            }
            let mut list = was.clone();
            let m = list.remove(i);
            list.insert(to - 1, m.clone());
            if list == was {
                let v = json!({"group": group, "members": list});
                x.done(
                    &v,
                    v.clone(),
                    &format!("{m} is at place {to} of {group} already"),
                );
                return Ok(());
            }
            let v = send(c, &group, &was, &list, false)?;
            x.print(&v, |_| println!("moved {m} to place {to} of {group}"));
        }
    }
    Ok(())
}

/// Before `repo set G release=...` (`settings`, as sent): where it
/// takes names out of the group's release list, they are named and
/// asked about (-y goes ahead; no one to ask: not changed, exit 2).
/// The list it was changed from, to send as `expect_release`; none
/// where release is not set or the repository is no group.
pub(super) fn release_check(
    c: &Client,
    name: &str,
    settings: &Value,
    yes: bool,
) -> Result<Option<Vec<String>>, CliError> {
    let Some(next) = settings.get("release") else {
        return Ok(None);
    };
    let v = c.get(&format!("/api/v1/repos/{}", enc(name)))?;
    if v["kind"] != "group" {
        return Ok(None);
    }
    // Shown to the group's admins alone; another is refused the change.
    let Some(was) = v["settings"].get("release").map(items) else {
        return Ok(None);
    };
    let next = items(next);
    let out: Vec<&String> = was.iter().filter(|n| !next.contains(n)).collect();
    if !out.is_empty() {
        let names: Vec<&str> = out.iter().map(|n| n.as_str()).collect();
        eprintln!(
            "{name} releases these no more: a proxy member answers them no more where the \
             group holds or reserves them:"
        );
        for n in &names {
            eprintln!("  {n}");
        }
        term::ask(
            yes,
            &format!("Take {} name(s) out of {name}'s release list?", names.len()),
            "not changed",
        )?;
    }
    Ok(Some(was))
}
