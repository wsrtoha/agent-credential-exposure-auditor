# Requirements to tests

Each requirement of the specification is listed with the oracle cases that cover it and the test methods that check what a fixture cannot. `tests/test_docs.py` fails if a method named here does not exist, or if a test method exists that is not named here. A mapping shows where a requirement is tested. It does not prove that the tests are complete.

| Requirement | Oracle cases | Test methods |
| --- | --- | --- |
| R01 command line, bounded regular files, no side effects | all 67, R1101 to R1107 | `test_help_alone_exits_zero`, `test_malformed_argument_lists_refuse_without_echo`, `test_argument_order_does_not_matter`, `test_missing_directory_device_and_trailing_slash`, `test_named_pipe_is_refused_without_blocking`, `test_symbolic_link_as_leaf_or_parent_is_refused`, `test_relative_path_through_parent_component`, `test_unreadable_file_is_refused`, `test_success_and_refusal_have_no_side_effects`, `test_killed_run_leaves_inputs_unchanged`, `test_path_cases`, `test_documented_command_writes_nothing` |
| R02 strict parsing, domains and bounds | A037, A039, A040, F001 to F027, R1111 to R1126 | `test_size_bound_is_exact`, `test_encoding_faults`, `test_json_faults`, `test_nesting_bound`, `test_control_characters_and_surrogates_are_schema_faults`, `test_policy_is_validated_before_events`, `test_list_bounds`, `test_integer_cases` |
| R03 policy and grants | A001, A011 to A019, A038 to A040, F001 to F007, F010 to F012 | `test_identity_and_reference_faults`, `test_tick_and_interval_bounds`, `test_revocation_at_start_after_expiry_and_after_as_of` |
| R04 evidence schema and freshness | A020 to A026, A037, A039, A040, F008, F009, F013 to F020, F026, F027 | `test_closed_values_and_keys`, `test_tick_order_equalities_are_accepted`, `test_age_boundary` |
| R05 boundaries | A001 to A010, A022, A032 to A036 | `test_table_for_registered_and_unregistered_pairs_and_stale_records` |
| R06 authorization | A011 to A022, A032 to A034, A036, A038 to A040 | `test_event_time_not_observation_time`, `test_overlapping_and_inactive_grants`, `test_unknown_identities_never_add_a_missing_grant` |
| R07 evidence reconciliation | A023 to A037 | `test_duplicates_of_a_conflicting_variant_are_counted`, `test_pairwise_causes_on_conflicting_variants`, `test_completeness_and_empty_evidence`, `test_typed_identity_is_per_event_id_only`, `test_each_conflict_is_reported_once` |
| R08 report and exit codes | all 67 | `test_case_totals`, `test_every_case_through_the_command`, `test_canonical_encoding_and_exact_keys`, `test_nothing_from_the_inputs_leaks_into_the_report`, `test_status_precedence`, `test_output_bound_under_the_largest_finding_load`, `test_worst_case_report_size` |
| R09 determinism and safety | A018, A030 to A032, A034 to A036 | `test_marked_cases_are_order_and_layout_invariant`, `test_reordered_policy_and_events_give_identical_bytes`, `test_key_order_and_whitespace`, `test_working_directory` |
| R10 package, documents and gates | none | `test_readme_diagram_matches_its_source`, `test_readme_excerpt_and_totals_match_the_committed_summary`, `test_counts_stated_in_coverage_document`, `test_every_refusal_and_finding_code_is_documented`, `test_requirements_matrix_names_only_real_tests_and_covers_every_requirement`, `test_version_and_license`, `test_no_web_address_outside_the_license`, `test_regenerated_results_match_the_committed_copies`, `test_case_file` |

The two scans of the repository's own files, `tests/privacy_scan.py` and `tests/credential_gate.py`, run as separate CI jobs and are part of R10. They are not unittest methods.
