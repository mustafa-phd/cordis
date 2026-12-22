//! Parameterized conformance test harness for any [`crate::FsProvider`] implementation.
//!
//! Ports all 14 `describe` suites (94 `it` cases) from `packages/fs/conformance/src/index.ts`
//! with capability-based parameterization.

mod copy_ops;
mod dir_ops;
mod file_ops;
mod harness;
mod symlink_ops;
mod walk_slice_ops;

pub use copy_ops::*;
pub use dir_ops::*;
pub use file_ops::*;
pub use harness::{
    ConformanceCapabilities, ConformanceConditional, ConformanceFixture, ConformanceHarness,
};
pub use symlink_ops::*;
pub use walk_slice_ops::*;

/// Generate all 94 conformance `#[tokio::test]` functions inside a module for any [`ConformanceHarness`].
#[macro_export]
macro_rules! define_conformance_tests {
    ($mod_name:ident, $harness_expr:expr) => {
        mod $mod_name {
            use super::*;

            fn harness() -> impl $crate::conformance::ConformanceHarness {
                $harness_expr
            }

            macro_rules! conformance_case {
                ($fn_name:ident) => {
                    #[tokio::test]
                    async fn $fn_name() {
                        let h = harness();
                        $crate::conformance::$fn_name(&h).await;
                    }
                };
            }

            // 1. file (9)
            conformance_case!(file_reads_current_content);
            conformance_case!(file_reads_and_writes_multi_chunk_content);
            conformance_case!(file_allows_one_exclusive_creator_across_write_and_copy);
            conformance_case!(file_does_not_create_parent_directory);
            conformance_case!(file_rejects_write_with_stream_error);
            conformance_case!(file_fails_to_read_missing_file_with_location);
            conformance_case!(file_fails_to_read_or_write_directory);
            conformance_case!(file_fails_to_read_or_write_trailing_separator);
            conformance_case!(file_fails_to_read_below_file);

            // 2. atomic write (8)
            conformance_case!(atomic_replaces_existing_and_creates_missing);
            conformance_case!(atomic_keeps_previous_content_readable_until_stream_ends);
            conformance_case!(atomic_keeps_previous_content_and_no_temp_file_on_stream_error);
            conformance_case!(atomic_copies_file_and_rejects_directory_before_changing_dest);
            conformance_case!(atomic_copies_link_target_only_when_dereferencing);
            conformance_case!(atomic_does_not_create_parent_directory);
            conformance_case!(atomic_fails_to_write_directory_or_trailing_separator);
            conformance_case!(atomic_writes_through_symlinks_including_dangling);

            // 3. conditional (9)
            conformance_case!(conditional_reports_version_changing_with_content);
            conformance_case!(conditional_reads_file_and_slices_of_version);
            conformance_case!(conditional_fails_to_read_other_version_before_any_byte);
            conformance_case!(conditional_fails_to_read_directory_or_missing_with_version);
            conformance_case!(conditional_replaces_file_of_version);
            conformance_case!(conditional_keeps_file_of_other_version);
            conformance_case!(conditional_does_not_create_missing_file_or_removed_parent);
            conformance_case!(conditional_does_not_replace_directory);
            conformance_case!(conditional_does_not_match_version_after_rename);

            // 4. access and metadata (5)
            conformance_case!(access_resolves_for_existing_entry);
            conformance_case!(access_rejects_missing_entry);
            conformance_case!(access_checks_modes_and_set_permissions);
            conformance_case!(set_times_updates_timestamps_without_altering_content);
            conformance_case!(set_len_truncates_extends_and_rejects_directories);

            // 5. stat (4)
            conformance_case!(stat_reports_file_with_length);
            conformance_case!(stat_reports_directory);
            conformance_case!(stat_fails_on_missing_location);
            conformance_case!(stat_requires_directory_before_trailing_separator_or_child);

            // 6. exists (2)
            conformance_case!(exists_resolves_to_whether_entry_exists);
            conformance_case!(exists_resolves_false_below_file);

            // 7. list (5)
            conformance_case!(list_names_types_and_locations);
            conformance_case!(list_entries_of_listed_directory);
            conformance_case!(list_empty_directory);
            conformance_case!(list_entry_with_url_special_characters);
            conformance_case!(list_fails_on_file_or_missing_location);

            // 8. mkdir (6)
            conformance_case!(mkdir_creates_directory);
            conformance_case!(mkdir_fails_on_existing_entry);
            conformance_case!(mkdir_fails_on_missing_parent);
            conformance_case!(mkdir_creates_missing_parents_recursively);
            conformance_case!(mkdir_accepts_existing_directory_recursively);
            conformance_case!(mkdir_fails_on_existing_non_directory_recursively);

            // 9. rename (8)
            conformance_case!(rename_replaces_existing_file);
            conformance_case!(rename_moves_directory_with_entries);
            conformance_case!(rename_replaces_empty_directory);
            conformance_case!(rename_fails_on_non_empty_directory);
            conformance_case!(rename_fails_between_file_and_directory);
            conformance_case!(rename_requires_directory_for_trailing_separator_of_dest);
            conformance_case!(rename_does_not_move_directory_into_itself);
            conformance_case!(rename_fails_on_missing_source_or_missing_dest_parent);

            // 10. remove (6)
            conformance_case!(remove_file_or_empty_directory);
            conformance_case!(remove_fails_on_non_empty_directory);
            conformance_case!(remove_directory_recursively);
            conformance_case!(remove_file_recursively);
            conformance_case!(remove_requires_directory_for_trailing_separator);
            conformance_case!(remove_fails_on_missing_unless_forced);

            // 11. copy (9)
            conformance_case!(copy_file_and_replace_existing);
            conformance_case!(copy_keeps_existing_file_with_exclusive);
            conformance_case!(copy_directory_recursively);
            conformance_case!(copy_merges_directory_into_existing);
            conformance_case!(copy_keeps_existing_files_of_merge_with_exclusive);
            conformance_case!(copy_fails_between_file_and_directory);
            conformance_case!(copy_fails_on_dest_at_or_below_source);
            conformance_case!(copy_does_not_create_dest_parent);
            conformance_case!(copy_fails_on_missing_source);

            // 12. symlink (20)
            conformance_case!(symlink_stores_target_relative_to_link_dir);
            conformance_case!(symlink_creates_link_to_directory);
            conformance_case!(symlink_fails_on_existing_entry);
            conformance_case!(symlink_readlink_fails_on_non_link);
            conformance_case!(symlink_stat_reports_link_with_follow_false);
            conformance_case!(symlink_reports_dangling_link_only_with_follow_false);
            conformance_case!(symlink_lists_link_with_own_type);
            conformance_case!(symlink_mkdir_recursive_accepts_existing_dir_through_link);
            conformance_case!(symlink_removes_link_without_target);
            conformance_case!(symlink_removes_link_recursively_and_trailing_sep);
            conformance_case!(symlink_removes_links_below_dir_recursively_without_targets);
            conformance_case!(symlink_removes_link_with_trailing_sep_without_target);
            conformance_case!(symlink_keeps_link_to_file_with_trailing_sep);
            conformance_case!(symlink_renames_link_with_trailing_sep_without_target);
            conformance_case!(symlink_does_not_replace_target_of_link_with_trailing_sep);
            conformance_case!(symlink_copies_link_as_link);
            conformance_case!(symlink_exclusively_creates_file_at_dangling_dest_link);
            conformance_case!(symlink_copies_file_through_dangling_link_with_exclusive);
            conformance_case!(symlink_copies_target_with_dereference);
            conformance_case!(symlink_not_supported_when_disabled);

            // 13. slice (5)
            conformance_case!(slice_reads_range_with_blob_semantics);
            conformance_case!(slice_reads_slice_of_slice);
            conformance_case!(slice_reads_range_of_multi_chunk_content);
            conformance_case!(slice_fails_on_missing_file_or_directory);
            conformance_case!(slice_rejects_write_to_slice);

            // 14. location (1)
            conformance_case!(location_does_not_apply_directory_ops_to_file);

            // 15. append (3)
            conformance_case!(append_creates_missing_and_appends_multiple_writes);
            conformance_case!(append_rejects_atomic_sliced_and_directory);
            conformance_case!(append_supports_conditional_if_match);

            // 16. walk and glob (3)
            conformance_case!(walk_streams_nested_entries_with_depth_and_entry_caps);
            conformance_case!(glob_matches_include_exclude_dotfiles_and_percent_encoded_names);
            conformance_case!(walk_and_glob_symlink_default_and_cycle_detection);
        }
    };
}
