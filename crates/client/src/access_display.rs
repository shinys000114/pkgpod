// SPDX-License-Identifier: AGPL-3.0-only

use crate::display::Row;
use pkgpod_model::{Access, Grant, GrantDetails, OkResult, Review, Session, Team, TokenInfo, User};
use std::io::{self, Write};

impl crate::display::DisplayRows for pkgpod_model::RequestContext {
    fn header(&self) -> String {
        "NAME\tACCOUNT_ROLE\tREQUEST_ROLE\tTOKEN_ROLE\tREPO".into()
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            self.name,
            self.account_role,
            self.request_role,
            self.token_role.as_deref().unwrap_or("-"),
            self.repo.as_deref().unwrap_or("-")
        )?;
        if let Some(access) = &self.rights {
            writeln!(out, "{}", Access::HEADER)?;
            access.row(out)?;
        }
        Ok(())
    }
}

impl crate::display::DisplayRows for pkgpod_model::People {
    fn header(&self) -> String {
        User::HEADER.into()
    }
    fn rows(&self, out: &mut impl Write) -> io::Result<()> {
        for u in &self.users {
            u.row(out)?;
        }
        writeln!(out, "{}", Team::HEADER)?;
        for t in &self.teams {
            t.row(out)?;
        }
        writeln!(
            out,
            "REPO\tKIND\tARCHIVED\tDIRECT_UPLOAD\tWRITE_TARGET\tGROUP_UPLOAD"
        )?;
        for r in &self.repositories {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                r.repo, r.kind, r.archived, r.direct_upload, r.write_target, r.group_upload
            )?;
        }
        writeln!(out, "REPO\t{}", GrantDetails::HEADER)?;
        for r in &self.repositories {
            for d in &r.grants {
                write!(out, "{}\t", r.repo)?;
                d.row(out)?;
            }
        }
        Ok(())
    }
}

impl Row for GrantDetails {
    const HEADER: &'static str = "SUBJECT\tNAME\tROLE\tSETTINGS\tPERMANENT_DELETE\tCHANGE_APPROVAL";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.grant.subject,
            self.grant.name,
            self.grant.role,
            self.rights.manage,
            self.permanent_delete,
            self.change_approval
        )
    }
}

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
    const HEADER: &'static str = "READ\tPUBLISH\tMAINTAIN\tRELEASE\tAPPROVE\tMANAGE\tAPPROVAL_REQUIRED\tPERMANENT_DELETE\tUNPROTECT";
    fn row(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.read,
            self.publish,
            self.maintain,
            self.release,
            self.approve,
            self.manage,
            self.approval_required,
            self.permanent_delete,
            self.unprotect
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
