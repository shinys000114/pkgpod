// SPDX-License-Identifier: AGPL-3.0-only

use crate::display::Row;
use pkgpod_model::{Access, Grant, OkResult, Review, Session, Team, TokenInfo, User};
use std::io::{self, Write};

impl Row for Session {
    const HEADER: &'static str = "NAME\tADMIN\tDEV";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}\t{}\t{}", self.name, self.admin, self.dev)
    }
}

impl Row for OkResult {
    const HEADER: &'static str = "OK";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}", self.ok)
    }
}

impl Row for User {
    const HEADER: &'static str = "NAME\tADMIN\tENABLED";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}\t{}\t{}", self.name, self.admin, self.enabled)
    }
}

impl Row for Team {
    const HEADER: &'static str = "NAME\tMEMBERS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}\t{}", self.name, self.members.join(", "))
    }
}

impl Row for TokenInfo {
    const HEADER: &'static str = "ID\tREPO\tROLE\tEXPIRES_UNIX";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            self.id, self.repo, self.role, self.expires_at
        )
    }
}

impl Row for Access {
    const HEADER: &'static str =
        "READ\tPUBLISH\tMAINTAIN\tRELEASE\tAPPROVE\tMANAGE\tAPPROVAL_REQUIRED";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.read,
            self.publish,
            self.maintain,
            self.release,
            self.approve,
            self.manage,
            self.approval_required
        )
    }
}

impl Row for Grant {
    const HEADER: &'static str = "SUBJECT\tNAME\tROLE";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "{}\t{}\t{}", self.subject, self.name, self.role)
    }
}

impl Row for Review {
    const HEADER: &'static str = "REQUESTER\tREQUIRED\tAPPROVED\tAPPROVERS";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}",
            self.requester,
            self.required,
            self.approved,
            self.approvers.join(", ")
        )
    }
}
