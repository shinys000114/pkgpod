// SPDX-License-Identifier: AGPL-3.0-only

//! Labels: protected ones, and the audit rows of labels' changes.

use crate::common::*;

/// A forced move onto the version a label names already changes
/// nothing, so it is not audited; a move to another version is.
#[test]
fn labels_protect_same_version_move_writes_no_audit_row() {
    let s = Server::start();
    s.add_repo("acme files");
    s.cli_upload_text("hello.txt", "hello", "acme");
    s.pkgpod("label acme rel");
    s.pkgpod("label acme rel --force");
    assert_eq!(audited_rows(&s, "acme", "label"), ["rel -> 2"]);
    s.cli_upload_text("hello-2.txt", "hello again", "acme");
    s.pkgpod("label acme rel --force");
    assert_eq!(audited_rows(&s, "acme", "label"), ["rel -> 3", "rel -> 2"]);
}
