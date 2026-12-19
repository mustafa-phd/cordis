# Conformance Test Traceability Checklist

1-to-1 mapping of every `describe` and `it` block in `packages/fs/conformance/src/index.ts` to its Rust counterpart in `crates/cordis-fs-conformance/src/lib.rs` (94 / 94 test cases covered — 100%).

| # | TypeScript `describe` | TypeScript `it` | Rust Test Function | Capability Gate |
|---|---|---|---|---|
| 1 | `file` | `reads the current content` | `file_reads_current_content` | always |
| 2 | `file` | `reads and writes a content of several chunks` | `file_reads_and_writes_multi_chunk_content` | always |
| 3 | `file` | `allows one exclusive creator across write and copy` | `file_allows_one_exclusive_creator_across_write_and_copy` | `exclusive` |
| 4 | `file` | `does not create the parent directory` | `file_does_not_create_parent_directory` | always |
| 5 | `file` | `rejects a write with the error of the stream` | `file_rejects_write_with_stream_error` | always |
| 6 | `file` | `fails to read a missing file with the location` | `file_fails_to_read_missing_file_with_location` | always |
| 7 | `file` | `fails to read or write a directory` | `file_fails_to_read_or_write_directory` | always |
| 8 | `file` | `fails to read or write a location named with a trailing separator` | `file_fails_to_read_or_write_trailing_separator` | always |
| 9 | `file` | `fails to read below a file` | `file_fails_to_read_below_file` | always |
| 10 | `atomic write` | `replaces the content of a file, and creates a missing one` | `atomic_replaces_existing_and_creates_missing` | `atomic` |
| 11 | `atomic write` | `keeps the previous content readable until the stream ends` | `atomic_keeps_previous_content_readable_until_stream_ends` | `atomic` |
| 12 | `atomic write` | `keeps the previous content and no temporary file when the stream errors` | `atomic_keeps_previous_content_and_no_temp_file_on_stream_error` | `atomic` |
| 13 | `atomic write` | `atomically copies a file and rejects a directory before changing the destination` | `atomic_copies_file_and_rejects_directory_before_changing_dest` | `atomic` |
| 14 | `atomic write` | `atomically copies the file a link points to only when dereferencing` | `atomic_copies_link_target_only_when_dereferencing` | `atomic && symlink && !windows` |
| 15 | `atomic write` | `does not create the parent directory` | `atomic_does_not_create_parent_directory` | `atomic` |
| 16 | `atomic write` | `fails to write a directory or a location named with a trailing separator` | `atomic_fails_to_write_directory_or_trailing_separator` | `atomic` |
| 17 | `atomic write` | `writes through symbolic links in the last component, also a dangling one` | `atomic_writes_through_symlinks_including_dangling` | `atomic && symlink` |
| 18 | `conditional` | `reports the version of a file, which changes with its content` | `conditional_reports_version_changing_with_content` | `conditional.stat` |
| 19 | `conditional` | `reads a file, also a slice, of the version` | `conditional_reads_file_and_slices_of_version` | `conditional.read` |
| 20 | `conditional` | `fails to read another version before any byte, also of a slice` | `conditional_fails_to_read_other_version_before_any_byte` | `conditional.read` |
| 21 | `conditional` | `fails to read a directory or a missing file with a version` | `conditional_fails_to_read_directory_or_missing_with_version` | `conditional.read` |
| 22 | `conditional` | `replaces a file of the version` | `conditional_replaces_file_of_version` | `conditional.write \|\| conditional.atomic_write` |
| 23 | `conditional` | `keeps a file of another version` | `conditional_keeps_file_of_other_version` | `conditional.write \|\| conditional.atomic_write` |
| 24 | `conditional` | `does not create a missing file, also one removed with its parent since the version` | `conditional_does_not_create_missing_file_or_removed_parent` | `conditional.write \|\| conditional.atomic_write` |
| 25 | `conditional` | `does not replace a directory` | `conditional_does_not_replace_directory` | `conditional.write \|\| conditional.atomic_write` |
| 26 | `conditional` | `does not match the version of a file replaced by a rename` | `conditional_does_not_match_version_after_rename` | `conditional.any()` |
| 27 | `access` | `resolves for an existing entry` | `access_resolves_for_existing_entry` | always |
| 28 | `access` | `rejects a missing entry` | `access_rejects_missing_entry` | always |
| 29 | `stat` | `reports a file with the length of its content` | `stat_reports_file_with_length` | always |
| 30 | `stat` | `reports a directory` | `stat_reports_directory` | always |
| 31 | `stat` | `fails on a missing location` | `stat_fails_on_missing_location` | always |
| 32 | `stat` | `requires a directory before a trailing separator or a child name` | `stat_requires_directory_before_trailing_separator_or_child` | always |
| 33 | `exists` | `resolves to whether an entry exists` | `exists_resolves_to_whether_entry_exists` | always |
| 34 | `exists` | `resolves to false for a location below a file` | `exists_resolves_false_below_file` | always |
| 35 | `list` | `lists the names, the types and the locations of the entries` | `list_names_types_and_locations` | always |
| 36 | `list` | `lists the entries of a listed directory` | `list_entries_of_listed_directory` | always |
| 37 | `list` | `lists an empty directory` | `list_empty_directory` | always |
| 38 | `list` | `gives the location of an entry whose name contains characters of a URL` | `list_entry_with_url_special_characters` | always |
| 39 | `list` | `fails from the iteration on a file or a missing location` | `list_fails_on_file_or_missing_location` | always |
| 40 | `mkdir` | `creates a directory` | `mkdir_creates_directory` | always |
| 41 | `mkdir` | `fails on an existing entry` | `mkdir_fails_on_existing_entry` | always |
| 42 | `mkdir` | `fails on a missing parent` | `mkdir_fails_on_missing_parent` | always |
| 43 | `mkdir` | `creates the missing parents with recursive` | `mkdir_creates_missing_parents_recursively` | always |
| 44 | `mkdir` | `accepts an existing directory with recursive` | `mkdir_accepts_existing_directory_recursively` | always |
| 45 | `mkdir` | `fails on an existing non-directory with recursive` | `mkdir_fails_on_existing_non_directory_recursively` | always |
| 46 | `rename` | `replaces an existing file` | `rename_replaces_existing_file` | always |
| 47 | `rename` | `moves a directory with its entries` | `rename_moves_directory_with_entries` | always |
| 48 | `rename` | `replaces an empty directory` | `rename_replaces_empty_directory` | `!windows` |
| 49 | `rename` | `fails on a non-empty directory` | `rename_fails_on_non_empty_directory` | `!windows` |
| 50 | `rename` | `fails between a file and a directory` | `rename_fails_between_file_and_directory` | `!windows` |
| 51 | `rename` | `requires a directory for a trailing separator of the destination` | `rename_requires_directory_for_trailing_separator_of_dest` | always |
| 52 | `rename` | `does not move a directory into itself` | `rename_does_not_move_directory_into_itself` | always |
| 53 | `rename` | `fails on a missing source or a missing parent of the destination` | `rename_fails_on_missing_source_or_missing_dest_parent` | always |
| 54 | `remove` | `removes a file or an empty directory` | `remove_file_or_empty_directory` | always |
| 55 | `remove` | `fails on a non-empty directory` | `remove_fails_on_non_empty_directory` | always |
| 56 | `remove` | `removes a directory with its entries with recursive` | `remove_directory_recursively` | always |
| 57 | `remove` | `removes a file with recursive` | `remove_file_recursively` | always |
| 58 | `remove` | `requires a directory for a trailing separator` | `remove_requires_directory_for_trailing_separator` | always |
| 59 | `remove` | `fails on a missing location unless forced` | `remove_fails_on_missing_unless_forced` | always |
| 60 | `copy` | `copies a file, and replaces an existing one` | `copy_file_and_replace_existing` | always |
| 61 | `copy` | `keeps an existing file with exclusive: true` | `copy_keeps_existing_file_with_exclusive` | `exclusive` |
| 62 | `copy` | `copies a directory with its entries with recursive` | `copy_directory_recursively` | always |
| 63 | `copy` | `merges a directory into an existing one` | `copy_merges_directory_into_existing` | always |
| 64 | `copy` | `keeps the existing files of a merge with exclusive: true` | `copy_keeps_existing_files_of_merge_with_exclusive` | `exclusive` |
| 65 | `copy` | `fails between a file and a directory` | `copy_fails_between_file_and_directory` | always |
| 66 | `copy` | `fails on a destination at or below the source without changes` | `copy_fails_on_dest_at_or_below_source` | always |
| 67 | `copy` | `does not create the parent of the destination` | `copy_does_not_create_dest_parent` | always |
| 68 | `copy` | `fails on a missing source` | `copy_fails_on_missing_source` | always |
| 69 | `symlink` | `stores the target as given, relative to the directory of the link` | `symlink_stores_target_relative_to_link_dir` | `symlink && !windows` |
| 70 | `symlink` | `creates a link to a directory` | `symlink_creates_link_to_directory` | `symlink` |
| 71 | `symlink` | `fails on an existing entry` | `symlink_fails_on_existing_entry` | `symlink` |
| 72 | `symlink` | `fails to read a location that is not a link` | `symlink_readlink_fails_on_non_link` | `symlink` |
| 73 | `symlink` | `reports a link itself with follow: false` | `symlink_stat_reports_link_with_follow_false` | `symlink` |
| 74 | `symlink` | `reports a dangling link only with follow: false` | `symlink_reports_dangling_link_only_with_follow_false` | `symlink && !windows` |
| 75 | `symlink` | `lists a link with its own type` | `symlink_lists_link_with_own_type` | `symlink` |
| 76 | `symlink` | `accepts an existing directory through a link with recursive` | `symlink_mkdir_recursive_accepts_existing_dir_through_link` | `symlink` |
| 77 | `symlink` | `removes a link without its target` | `symlink_removes_link_without_target` | `symlink` |
| 78 | `symlink` | `removes a link without its target with recursive, also named with a trailing separator` | `symlink_removes_link_recursively_and_trailing_sep` | `symlink` |
| 79 | `symlink` | `removes the links below a directory without their targets with recursive` | `symlink_removes_links_below_dir_recursively_without_targets` | `symlink` |
| 80 | `symlink` | `removes a link named with a trailing separator without its target` | `symlink_removes_link_with_trailing_sep_without_target` | `symlink` |
| 81 | `symlink` | `keeps a link to a file named with a trailing separator` | `symlink_keeps_link_to_file_with_trailing_sep` | `symlink && !windows` |
| 82 | `symlink` | `renames a link named with a trailing separator without its target` | `symlink_renames_link_with_trailing_sep_without_target` | `symlink` |
| 83 | `symlink` | `does not replace the target of a link named with a trailing separator` | `symlink_does_not_replace_target_of_link_with_trailing_sep` | `symlink` |
| 84 | `symlink` | `copies a link as a link` | `symlink_copies_link_as_link` | `symlink && !windows` |
| 85 | `symlink` | `exclusively creates the file named by a dangling destination link` | `symlink_exclusively_creates_file_at_dangling_dest_link` | `symlink && exclusive && !windows` |
| 86 | `symlink` | `copies a file through a dangling link, also with exclusive: true` | `symlink_copies_file_through_dangling_link_with_exclusive` | `symlink && exclusive && !windows` |
| 87 | `symlink` | `copies what a link points to with dereference` | `symlink_copies_target_with_dereference` | `symlink && !windows` |
| 88 | `symlink` | `fails to create or read a link with NotSupported` | `symlink_not_supported_when_disabled` | `!symlink` |
| 89 | `slice` | `reads a range with the semantics of Blob.slice()` | `slice_reads_range_with_blob_semantics` | always |
| 90 | `slice` | `reads a slice of a slice relative to the slice` | `slice_reads_slice_of_slice` | always |
| 91 | `slice` | `reads a range of a content of several chunks` | `slice_reads_range_of_multi_chunk_content` | always |
| 92 | `slice` | `fails to read a slice of a missing file or of a directory, also if it is empty` | `slice_fails_on_missing_file_or_directory` | always |
| 93 | `slice` | `rejects a write to a slice with a TypeError` | `slice_rejects_write_to_slice` | always |
| 94 | `location` | `does not apply an operation on a directory location to a file` | `location_does_not_apply_directory_ops_to_file` | always |
