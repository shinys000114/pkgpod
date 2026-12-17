// SPDX-License-Identifier: AGPL-3.0-only
use super::Entry;
use serde::{Deserialize, Serialize};

record!(DownloadSelection {
    version: u64,
    paths: Vec<String>
});
record!(DownloadItem {
    file: Entry,
    url: String
});
record!(DownloadList {
    repo: String,
    version: u64,
    items: Vec<DownloadItem>,
    size: u64,
    archive_limit_bytes: u64,
    archive_limit_files: u64,
    archive_available: bool
});
record!(PreviewInput {
    version: u64,
    path: String,
    member: String
});
record!(ArchiveMember {
    path: String,
    size: u64,
    sha256: String
});
record!(FilePreview {
    version: u64,
    file: Entry,
    kind: String,
    content: String,
    truncated: bool,
    members: Vec<ArchiveMember>
});
