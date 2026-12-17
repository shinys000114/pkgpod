# Regression catalog

Run from the source root with a disposable server and a separate CLI. See [candidate verification](rc.md) for a complete run. Use a new output directory each time. Narrow a run with repeated `--case` arguments.

```sh
python3 -B tools/regressions.py --case 02-6 --case 03-6 --strict --bin target/debug/pkgpod --output /tmp/pkgpod-registry
```

Each ID is stable. Checks name Python suites under tests, optionally followed by a test method. Rust checks match workspace tests. Browser checks run Chromium with signing enabled. Dialog coverage counts call sites with forward and reverse tabbing, Escape and focus restoration. Some uncommon states use local fixtures.

A pending item keeps a row partial even when its checks pass. The strict mode also fails for partial rows. Preserve report.json, logs and measurement files together. Results apply only to the recorded revision and binaries.

- 09-3 simulates a changed file system and recovery. Only an interactive run with `--physical-volume` on a dedicated removable test mount verifies physical reconnection. Keep data and logs outside the mount. The operator handles clean unmounting and remounting. The tool leaves a test directory for inspection.
- 09-8 and 09-9 require `--maintenance-load` with a description of hardware, software and storage. The backup test alternates normal and continuous backup intervals with concurrent readers and writers. Offline cleanup starts with 10,000 candidates and retains eight newly published objects. A pass verifies consistency on that machine. It gives no throughput guarantee.
- 10-1 requires `--linux-notices` with the final JSON from the trusted linux-notices job on the same commit. The report binds lockfile, binaries and installation counts. Verify its provenance separately.

| ID | Severity | Expected behavior | Checks | Additional evidence |
|---|---|---|---|---|
| 01-1 | blocker | Keep each APK architecture index aligned with installed files across mirror refreshes | registry_apk_source.test_mirror_architecture_winner_and_offline_native_install |  |
| 01-2 | blocker | Include architecture-independent packages once in APT forks of separate and mixed indexes | apt_all.test_binary_all |  |
| 01-3 | recommended | Expose fork policy priorities in apt-cache | apt_policy.test_policy_fork |  |
| 01-4 | recommended | Replace Arch databases and signatures together and retain the previous pair on transient errors | registry_arch_source.test_rotation |  |
| 02-1 | blocker | Install Terraform modules through direct TLS and reverse proxies | registry_terraform.test_module registry_terraform.test_proxy_module |  |
| 02-2 | recommended | Distinguish metadata changes from a replay of the same file publication | files.test_empty_file_and_no_op release_cli.test_identical_upload_updates_metadata_and_public_release |  |
| 02-3 | recommended | Produce equivalent plans for JSON and mixed HCL modules | registry_terraform.test_module |  |
| 02-4 | recommended | Resolve Galaxy navigation and pagination links | registry_galaxy.test_navigation |  |
| 02-5 | recommended | Order Helm versions and retain the previous index on a 1.2 versus 1.2.0 collision | registry_helm.test_classic |  |
| 02-6 | recommended | Distinguish unavailable OCI, Swift, Galaxy and Conan listings from empty results | registry_read_errors.test_oci_catalog_and_tags registry_read_errors.test_oci_referrers registry_read_errors.test_swift_releases registry_read_errors.test_galaxy_collections_and_versions registry_read_errors.test_conan_recipes_and_packages |  |
| 03-1 | recommended | Reject nested module ZIPs and preserve the Go latest version | registry_go.test_module_proxy |  |
| 03-2 | recommended | Respect PyPI file and version yanks after additional builds | registry_pypi.test_yank_new_build |  |
| 03-3 | recommended | Serve Maven files without upstream metadata through a selected proxy and group | registry_maven.test_metadata_free_proxy_group |  |
| 03-4 | minor | Select a non-retracted prerelease in Dart and reject fully retracted packages | registry_dart.test_retractions |  |
| 03-5 | recommended | Check totals, duplicates and page boundaries at 250 npm and 100 Cargo entries | registry_group.test_npm_pages registry_group.test_cargo_pages |  |
| 03-6 | recommended | Distinguish npm, Cargo, NuGet and Go read failures from empty results | registry_read_errors.test_npm_search registry_read_errors.test_cargo_search registry_read_errors.test_go_versions registry_read_errors.test_nuget_search |  |
| 04-1 | recommended | Show consistent group upload targets and rights in account and repository views | registry_group.test_people_group_upload_states registry_group.test_pypi_write_target browser |  |
| 04-2 | recommended | Retain separate protection and deletion grants for users and teams | identity.test_separate_protection_roles |  |
| 04-3 | recommended | Separate account roles from effective request roles | identity.test_console_session identity.test_directories identity.test_team_publication_and_approved_release |  |
| 04-4 | minor | Preserve manual team membership independently of external links | directory.test_directory_reactivation_and_unlink_timing rust.directory_membership_lifetimes_are_independent |  |
| 05-1 | recommended | Index Arch and CRAN metadata only after reading the final field | rust.pkginfo_requires_the_last_field_within_the_member_limit rust.description_requires_the_last_field_within_the_member_limit |  |
| 05-2 | recommended | Distinguish transfer interruption, idle timeout and size limits | rust.distinguishes_idle_interrupted_and_oversize rust.interrupted_layer_preserves_checkpoint_and_reports_stream_failure |  |
| 05-3 | recommended | Display aggregate and format-specific limits in the upload dialog | browser uploads |  |
| 06-1 | recommended | Support Tab in both directions and restore focus after closing dialogs | browser |  |
| 06-2 | recommended | Allow keyboard access to copy URLs | browser |  |
| 06-3 | recommended | Keep cleared repository names empty across focus changes | browser |  |
| 06-4 | recommended | Associate errors with the input and preserve focus and value | browser |  |
| 06-5 | minor | Prioritize file and destination paths at 360 px | browser |  |
| 06-6 | minor | Show consistent sizes of 12, 1023 and 1024 bytes through upload and listing | browser |  |
| 07-1 | recommended | Page versions independently of check bodies | histories.test_version_pages histories.test_check_documents |  |
| 07-2 | recommended | Distinguish missing results from malformed results | histories.test_check_documents release_cli.test_check_tools |  |
| 07-3 | recommended | Preserve API responses across routing and handler boundaries | layers.test_client_and_format_dependencies layers.test_management_routing openapi |  |
| 07-4 | recommended | Retain repository IDs, roles and history after reopening | layers.test_sqlite_boundary trash.test_trash_restore_and_repeat identity.test_directories backup.test_online_snapshot_and_verified_restore |  |
| 07-5 | minor | Match job type help to allowed values | histories.test_job_kinds |  |
| 08-1 | blocker | Keep listings and bytes consistent across pinned versions, labels and rollback | files.test_restart_and_pinned_files release_cli.test_pinned_reads_after_promotion_and_rollback refs.test_refs_labels_and_default |  |
| 08-2 | blocker | Preserve original bytes after folding dated paths and uploading again | fold_dates.test_fold_dates_pinned_original_survives_reupload |  |
| 08-3 | recommended | Record and retry consecutive label changes separately | webhook.test_label_history webhook.test_manual_retry |  |
| 08-4 | recommended | Page jobs with identical completion times without gaps | webhook.test_jobs_and_channels |  |
| 08-5 | recommended | Do not start publication if a required artifact is missing | github_action.test_all_required_patterns_before_invoking_cli github_action.test_spaces_optional_dedup_and_replay |  |
| 09-1 | blocker | Reject missing databases without creating them and back up initialized empty catalogs | backup.test_missing_or_incomplete_source rust.initialized_empty_catalog_is_backed_up_and_restored |  |
| 09-2 | blocker | Reject incomplete copies or missing files and restore valid backups | backup.test_online_snapshot_and_verified_restore rehearsal.test_catalog rust.sealed_backups_require_a_supported_matching_catalog |  |
| 09-3 | blocker | Reject writes and publication on storage identity changes and read history after recovery | volumes.test_volumes volumes.test_cross_filesystem_detach_and_reattach volumes.test_media_cycle_fixture rust.missing_or_replaced_mount_is_never_recreated_or_used | Physical device reconnection |
| 09-4 | recommended | Report paths and versions for historical objects | backup.test_online_snapshot_and_verified_restore |  |
| 09-5 | recommended | Validate schema before restore and leave no destination on failure | rust.migration_is_private_and_failure_never_publishes rust.sealed_backups_require_a_supported_matching_catalog |  |
| 09-6 | recommended | Separate post-commit cleanup failure from publication and prevent duplicate retries | cleanup.test_failed_cleanup_preserves_commit |  |
| 09-7 | recommended | Keep capacity rejection in force until a valid sample arrives | rust.missing_measurement_preserves_denial_until_fresh_headroom |  |
| 09-8 | recommended | Preserve the backup snapshot while commits continue | rust.commit_between_copy_steps_does_not_restart_or_change_snapshot | Measure concurrent writes |
| 09-9 | recommended | Process cleanup candidates in batches and reject interrupted inventories | rust.interrupted_spool_cannot_authorize_partial_removal rust.preflight_stops_before_removing_any_stale_plan | Measure concurrent references and offline reclamation |
| 10-1 | blocker | Include the shipped dependencies' copyright and license texts | candidate.test_release supply.test_headers supply.test_qrcodegen | Compare both native builds |
| 10-2 | recommended | Record Action and image pins and actual build tools | build_inputs |  |
| 10-3 | recommended | Track dependency changes, exception reasons, review dates and exit conditions | supply.test_expiry supply.test_baseline |  |
| 10-4 | minor | Distinguish detach setup errors from CLI usage errors | file_tools.test_tools_detached_login file_tools.test_tools_detached_errors |  |
| 12-1 | blocker | Preserve data during a full cleanup preview | cleanup.test_preview |  |
| 12-2 | recommended | Match unique OpenAPI operation IDs to routes | openapi |  |
| 12-3 | recommended | Document pending and final upload review responses | openapi requests |  |
| 12-4 | recommended | Match authentication and headers for each OpenAPI operation | openapi identity |  |
| 12-5 | recommended | Distinguish partial cleanup failure from listing errors by exit code | cleanup.test_failed_cleanup_preserves_commit cleanup.test_preview |  |
| 12-6 | recommended | Review expired plans again and reuse completed requests after restart | plans.test_plan_expired_after_restart plans.test_plan_template_expiry_and_replay rust.expiry_disallows_new_work_but_preserves_committed_receipt_after_restart |  |
| 12-7 | minor | Report a missing repository in package queries as a usage error | file_tools.test_tools_package_requires_repo |  |
