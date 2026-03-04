# Parity Gap Report — Initial Conversion Run

This report catalogs everything in the Python codebase that was not fully ported to TypeScript. It is organized into two sections: unported source modules, and unported test methods for modules that were ported. This report is intended to scope a follow-up loop pass.

---

## Section 1: Unported Source Modules

### Intentionally excluded (not part of SDK/CLI scope)

| Module | Python LOC | Purpose |
|--------|-----------|---------|
| `api/api.py` | 35 | FastAPI app setup |
| `api/router.py` | 821 | REST API route handlers |
| `api/api_server.py` | 42 | Server startup |
| `api/api_cli.py` | 78 | API CLI commands |
| `hooks/pre_commit.py` | 463 | Pre-commit git hook |
| **Subtotal** | **1,439** | |

### Deferred (could be ported for completeness)

| Module | Python LOC | Purpose | Notes |
|--------|-----------|---------|-------|
| `cli/wizard.py` | 678 | Interactive scan wizard | Rich-based prompts, tables. Portable with a Rich TS port. |
| `cli/policy_tui.py` | 847 | Interactive policy editor | Textual-based full TUI. Requires Ink or similar. |
| `core/reporters/html_reporter.py` | 477 | HTML report output | Part of SDK/CLI scope — should be ported. |
| `utils/logging_config.py` | 96 | Structured logging setup | TS uses console directly — no structured logging. |
| `utils/logging_utils.py` | 71 | Logging utilities | Same — no structured logging in TS. |
| **Subtotal** | **2,169** | | |

### Partial ports (source exists but incomplete)

| Module | Gap | Details |
|--------|-----|---------|
| `cli/cli.py` (873 lines) | Missing CLI commands | `list-analyzers`, `validate-rules`, `generate-policy`, `configure-policy`, `interactive`. TS has `scan`, `scan-all`, `validate` only. |
| `cli/cli.py` | Missing CLI flags | `--use-aidefense`, `--vt-upload-files`, `--llm-consensus-runs`, `--compact`, `--detailed`, taxonomy/threat-mapping overrides. `--lenient`/`--verbose` on validate accepted but dead. |
| `core/analyzers/llm_provider_config.py` | Missing cloud providers | Bedrock, Vertex AI, Gemini direct all throw "not yet supported." Azure Entra ID auth missing. |
| `analysis/interprocedural/call_graph_analyzer.py` | Regex instead of AST | TS call graph uses line-regex extraction instead of tree-sitter AST walking. Weaker cross-file resolution. |

---

## Section 2: Unported Tests for Ported Modules

**Total: ~578 missing test methods across all modules.**

### Analyzer Tests

#### test_llm_analyzer.py → test/core/analyzers/llm/analyzer.test.ts
**Python: 42 tests | TS: 11 tests | Missing: 31 | Coverage: 26%**

| Missing Test | What It Tests | Python Line | Category |
|---|---|---|---|
| test_init_without_litellm_raises_error | Error when LiteLLM unavailable | 43 | error handling |
| test_init_bedrock_without_api_key | Bedrock IAM auth support | 49 | feature gap |
| test_init_non_bedrock_without_api_key_raises_error | Non-Bedrock must have API key | 59 | feature gap |
| test_loads_prompts_successfully | Prompt file loading from data/prompts | 69 | integration scope |
| test_protection_rules_content | Protection rules content validation | 77 | integration scope |
| test_fallback_prompts_on_missing_files | Fallback when prompt files missing | 87 | edge case pruning |
| test_creates_random_delimiters | Random delimiter generation | 109 | feature gap |
| test_detects_delimiter_injection | Delimiter injection detection | 126 | feature gap |
| test_wraps_content_in_delimiters | Content wrapping for injection protection | 141 | feature gap |
| test_parse_valid_json | JSON response parsing | 158 | edge case pruning |
| test_parse_json_with_markdown_wrapper | Parse JSON from markdown blocks | 168 | edge case pruning |
| test_parse_json_with_text_around | Parse JSON with surrounding text | 184 | edge case pruning |
| test_parse_empty_response_raises_error | Empty response error | 194 | error handling |
| test_parse_invalid_json_raises_error | Invalid JSON error | 201 | error handling |
| test_converts_multiple_findings | Multiple finding conversion | 251 | edge case pruning |
| test_handles_malformed_findings | Malformed findings resilience | 283 | error handling |
| test_detects_delimiter_injection_in_content | Injection detection with random ID | 401 | feature gap |
| test_formats_python_scripts | Python script formatting | 431 | integration scope |
| test_skips_oversized_files | Oversized file skipping | 451 | edge case pruning |
| test_file_under_budget_included_in_full | Files under budget included | 473 | edge case pruning |
| test_total_budget_exhaustion_skips_remaining | Budget exhaustion handling | 493 | edge case pruning |
| test_handles_no_scripts | No scripts in skill | 525 | edge case pruning |
| test_makes_request_with_correct_params | Request parameter validation | 543 | integration scope |
| test_adds_aws_params_for_bedrock | AWS parameter handling | 559 | feature gap |
| test_retry_logic_on_rate_limit | Exponential backoff on rate limits | 370 | error handling |
| test_custom_model_selection | Custom LLM model | 636 | edge case pruning |
| test_bedrock_model_detection | Bedrock model detection | 643 | feature gap |
| test_configurable_parameters | Parameter configuration | 649 | edge case pruning |
| test_meta_budget_properties | Meta budget multiplier | 680 | integration scope |
| test_instruction_body_over_budget_emits_info_finding | Budget exceeded finding | 708 | error handling |
| test_code_file_over_budget_emits_info_finding | Code file budget finding | 733 | error handling |

#### test_aidefense_analyzer.py → test/core/analyzers/aidefense.test.ts
**Python: 46 tests | TS: 16 tests | Missing: 30 | Coverage: 35%**

| Missing Test | What It Tests | Python Line | Category |
|---|---|---|---|
| test_init_with_custom_url | Custom API URL | 66 | edge case pruning |
| test_init_with_default_url | Default URL validation | 72 | edge case pruning |
| test_init_without_httpx_raises_error | httpx dependency check | 89 | edge case pruning |
| test_configurable_timeout | Timeout configuration | 95 | edge case pruning |
| test_configurable_max_retries | Max retries configuration | 100 | edge case pruning |
| test_analyze_safe_content | Safe content no-finding | 159 | edge case pruning |
| test_analyze_whitespace_content | Whitespace-only handling | 192 | edge case pruning |
| test_analyze_code_content_success | Code analysis flow | 207 | integration scope |
| test_analyze_empty_code | Empty code handling | 246 | edge case pruning |
| test_analyze_skill_async | Full skill analysis flow | 262 | integration scope |
| test_analyze_skill_sync | Sync wrapper | 286 | integration scope |
| test_handles_rate_limiting | 429 rate limit with retry | 312 | error handling |
| test_handles_unauthorized | 401 error | 333 | error handling |
| test_handles_forbidden | 403 error | 346 | error handling |
| test_handles_server_error | 500 error | 359 | error handling |
| test_handles_timeout | Request timeout | 374 | error handling |
| test_handles_network_error | Network error | 389 | error handling |
| test_map_security_violation_category | Classification mapping | 404 | edge case pruning |
| test_map_privacy_violation_category | PRIVACY mapping | 411 | edge case pruning |
| test_map_safety_violation_category | SAFETY mapping | 418 | edge case pruning |
| test_map_relevance_violation_category | RELEVANCE mapping | 425 | edge case pruning |
| test_map_unknown_violation_category | Unknown type mapping | 432 | edge case pruning |
| test_map_security_violation_severity | Severity mapping | 439 | edge case pruning |
| test_map_privacy_violation_severity | PRIVACY severity | 446 | edge case pruning |
| test_map_safety_violation_severity | SAFETY severity | 453 | edge case pruning |
| test_map_relevance_violation_severity | RELEVANCE severity | 460 | edge case pruning |
| test_convert_violation_to_finding | Violation-to-Finding conversion | 471 | edge case pruning |
| test_convert_malformed_violation | Malformed violation handling | 494 | error handling |
| test_generate_unique_ids | ID uniqueness | 506 | edge case pruning |
| test_processes_multiple_classifications | Multiple classification handling | 523 | edge case pruning |

#### test_meta_analyzer.py → test/core/analyzers/meta.test.ts
**Python: 21 tests | TS: 14 tests | Missing: 7 | Coverage: 67%**

| Missing Test | What It Tests | Python Line | Category |
|---|---|---|---|
| test_separate_meta_api_key | Meta-specific API key from env | 149 | feature gap |
| test_fallback_to_llm_key | Fallback to LLM analyzer key | 170 | feature gap |
| test_explicit_parameters_override_env | Parameter override precedence | 189 | edge case pruning |
| test_marks_false_positives_with_metadata | FP metadata marking | 210 | integration scope |
| test_adds_missed_threats | Missed threat addition | 275 | integration scope |
| test_json_reporter | JSON reporter compatibility | 351 | integration scope |
| test_sarif_reporter | SARIF reporter compatibility | 366 | integration scope |

#### test_new_detections.py → test/core/analyzers/static-new-detections.test.ts
**Python: 53 tests | TS: 19 tests | Missing: 34 | Coverage: 36%**

| Missing Test | What It Tests | Python Line | Category |
|---|---|---|---|
| test_unreferenced_python_script_collected | Unreferenced script enrichment | 126 | edge case pruning |
| test_unreferenced_bash_script_collected | Bash script tracking | 147 | edge case pruning |
| test_referenced_script_not_in_enrichment | Referenced script filtering | 162 | edge case pruning |
| test_fp_regression_skillmd_itself_not_in_enrichment | SKILL.md FP prevention | 177 | regression test |
| test_nonextracted_script_not_flagged_as_archive | Archive detection FP prevention | 222 | regression test |
| test_binary_file_generates_unanalyzable_finding | Analyzability finding generation | 246 | edge case pruning |
| test_low_score_generates_high_severity | LOW_ANALYZABILITY severity | 279 | edge case pruning |
| test_moderate_score_generates_medium_severity | Moderate analyzability | 302 | edge case pruning |
| test_high_score_no_finding | High analyzability no-finding | 325 | edge case pruning |
| test_svg_with_script_tag_detected | SVG script detection | 370 | edge case pruning |
| test_svg_with_event_handler_detected | SVG onload detection | 377 | edge case pruning |
| test_svg_with_javascript_uri_detected | SVG javascript: URI | 383 | edge case pruning |
| test_clean_svg_no_finding | Clean SVG FP | 389 | edge case pruning |
| test_glob_dotstar_detected | glob(.* detection | 399 | edge case pruning |
| test_find_hidden_files_detected | find -name .* detection | 413 | edge case pruning |
| test_normal_glob_no_finding | Normal glob FP | 427 | edge case pruning |
| test_find_exec_detected | find -exec detection | 445 | edge case pruning |
| test_find_xargs_exec_detected | find xargs bash detection | 459 | edge case pruning |
| test_find_without_exec_no_finding | Plain find FP | 473 | edge case pruning |
| test_find_exec_safe_command_no_finding | Safe -exec commands | 487 | edge case pruning |
| test_find_exec_repo_cleanup_no_finding | Cache cleanup FP | 506 | edge case pruning |
| test_find_exec_md5_inventory_no_finding | MD5 inventory FP | 524 | edge case pruning |
| test_find_exec_mtime_cleanup_no_finding | mtime cleanup FP | 538 | edge case pruning |
| test_suspicious_post_endpoint_still_flagged | POST to attacker | 556 | edge case pruning |
| test_generic_api_post_not_flagged | Generic API POST FP | 570 | edge case pruning |
| test_open_generic_image_path_not_flagged | Generic file I/O FP | 588 | edge case pruning |
| test_open_shadow_file_flagged | Sensitive file access | 602 | edge case pruning |
| test_placeholder_connection_string_not_flagged | Placeholder credential FP | 620 | edge case pruning |
| test_connection_string_with_env_password_not_flagged | Variable password FP | 634 | edge case pruning |
| test_private_key_header_only_not_flagged | Bare key marker FP | 648 | edge case pruning |
| test_full_private_key_block_still_flagged | Full private key detection | 665 | edge case pruning |
| test_eval_token_in_string_literal_not_flagged | eval() in string FP | 689 | edge case pruning |
| test_real_eval_call_still_flagged | Real eval() detection | 703 | edge case pruning |
| test_eval_warning_text_not_flagged | Educational warning FP | 712 | edge case pruning |

#### test_behavioral_analyzer.py — FULL PARITY (16/16)
#### test_enhanced_behavioral.py — FULL PARITY (12/12)
#### test_pipeline_analyzer.py — FULL PARITY (16/16)
#### test_bytecode_analyzer.py — FULL PARITY (11/11)

---

### Core / Scanner / Integration Tests

#### test_scanner.py → test/core/scanner*.test.ts
**Python: 20 tests | TS: ~7 tests | Missing: ~13 | Coverage: 35%**

| Missing Test | What It Tests | Python Line | Category |
|---|---|---|---|
| test_convenience_function | scan_skill() convenience wrapper | 117 | integration scope |
| test_convenience_scan_skill_infers_policy_from_analyzers | Policy inferred from analyzer list | 231 | feature gap |
| test_convenience_scan_directory_infers_policy_from_analyzers | Policy applied to scan_directory | 252 | feature gap |
| test_finding_output_dedupe_exact_knob | Exact duplicate dedup control | 275 | feature gap |
| test_finding_output_same_issue_dedupe_knob | Same-issue collapse with policy | 319 | feature gap |
| test_policy_fingerprint_metadata_knob | Policy fingerprint in metadata | 364 | feature gap |
| test_same_issue_prefers_meta_and_preserves_context | Meta analyzer precedence in dedup | 403 | feature gap |
| test_same_issue_precedence_is_policy_controlled | Precedence order from policy | 450 | feature gap |
| test_same_issue_does_not_collapse_within_single_analyzer | Within-analyzer collapse prevention | 490 | feature gap |
| test_same_issue_can_collapse_within_single_analyzer_when_enabled | Collapse toggle | 525 | feature gap |
| test_same_path_other_rule_ids_metadata | Co-occurrence metadata | 561 | feature gap |
| test_same_path_other_rule_ids_knob_disable | Co-occurrence knob | 603 | feature gap |
| test_scan_result_to_dict | ScanResult serialization | 91 | integration scope |

#### test_robustness_features.py → test/core/robustness-features.test.ts
**Python: 35 tests | TS: ~19 tests | Missing: ~16 | Coverage: 54%**

| Missing Test | What It Tests | Python Line | Category |
|---|---|---|---|
| test_both_fields_missing_lenient | Missing name+description lenient | 111 | edge case pruning |
| test_dict_description_coerced_to_string | Dict description coercion | 148 | edge case pruning |
| test_dict_name_coerced_to_string | Dict name coercion | 166 | edge case pruning |
| test_detects_skill_under_configured_path | Pre-commit path detection | 341 | feature gap (pre-commit) |
| test_detects_skill_by_walking_up | Walk-up directory detection | 351 | feature gap (pre-commit) |
| test_file_outside_skills_ignored | Pre-commit scope | 377 | feature gap (pre-commit) |
| test_lenient_flag_registered_on_scan | --lenient CLI flag | 391 | integration scope |
| test_lenient_flag_registered_on_scan_all | --lenient on scan-all | 398 | integration scope |
| test_lenient_defaults_to_false | --lenient default | 405 | integration scope |
| test_flag_registered_on_scan | --fail-on-severity flag | 419 | integration scope |
| test_flag_registered_on_scan_all | --fail-on-severity scan-all | 426 | integration scope |
| test_rejects_invalid_severity | Invalid severity value | 440 | edge case pruning |
| test_absolute_path_without_skill_md_does_not_loop | Walk-up infinite loop | 564 | regression test |
| test_has_findings_at_or_above (6 tests) | Severity threshold checks | 455-488 | feature gap |
| test_report_has_findings_at_or_above (4 tests) | Report-level severity | 491-521 | feature gap |

#### test_bug_fixes.py
**Python: 59 tests | TS: ~8 tests | Missing: ~51 | Coverage: 14%**

Key missing categories:
- Async event loop edge cases (2 tests)
- LLM filter operator precedence regression (1 test)
- Deterministic finding IDs with SHA256 (2 tests)
- Symlink traversal security test (1 test)
- ReDoS protection on policy/command patterns (6 tests)
- LLM path traversal rejection (1 test)
- API key handling security (2 tests)
- UTC timestamp regression (1 test)
- Thread-safe cache regression (1 test)
- Cross-skill finding separation (2 tests)
- YARA file size limits (1 test)
- Static analyzer exception logging (1 test)
- Dead capability inflation check (1 test)
- Narrow exception handling audit (1 test)
- Stdlib module filtering (1 test)
- Policy YAML round-trip (4 tests)
- Loader file size handling (3 tests)
- File type detection (3+ tests)
- Various other regression/security tests

#### test_issue_fixes.py
**Python: 37 tests | TS: ~2 tests | Missing: ~35 | Coverage: 5%**

Key missing categories:
- Meta analyzer misuse warnings (4 tests)
- Scanner construction warnings (2 tests)
- ScanResult.analyzers_failed field (3 tests)
- LLM failure finding emission (3 tests)
- Multi-format output support (6 tests)
- Azure authentication (7 tests)
- CLI format handling (5 tests)

#### test_e2e.py
**Python: 16 tests | TS: ~4 tests | Missing: ~12 | Coverage: 25%**

Key missing: preset comparison, custom policy, severity override, multi-analyzer integration, factory consistency, YAML round-trip

#### test_cli_formats.py
**Python: 42 tests | TS: 0 tests | Missing: 42 | Coverage: 0%**

Complete absence. Tests JSON/Markdown/Table/SARIF/Summary format output validation, compact/detailed flags, scan-all format support, error stream separation.

#### test_file_magic.py → test/core/file-magic.test.ts
**Python: 53 tests | TS: ~44 tests | Missing: ~9 | Coverage: 83%**

Missing: default score/mime, Magika language detection (3 tests), high threshold suppression, ELF-in-.py detection

#### test_extractors.py → test/core/extractors/content-extractor.test.ts
**Python: 26 tests | TS: ~18 tests | Missing: ~8 | Coverage: 69%**

Missing: DOCX with VBA macros, clean DOCX, extracted_from metadata, TAR hardlinks

#### test_strict_structure.py → test/core/validator.test.ts
**Python: 76 tests | TS: ~35 tests | Missing: ~41 | Coverage: 46%**

Missing: symlink rejection (2), encoding validation (3), name format rules (4), description/compatibility validation (3), metadata validation, YAML error handling, multiple error accumulation, serialization, convenience functions

---

### Policy / Rules / Threats Tests

#### test_policy_knobs.py → test/policy/policy-knobs.test.ts
**Python: 99 tests | TS: 18 tests | Missing: 81 | Coverage: 18%**

Largest single gap. Missing categories:
- Command safety integration (3 tests)
- System cleanup safe_rm_targets (2 tests)
- File classification overrides (3 tests)
- Credentials known_test_values suppression (2 tests)
- Hidden file policy (4 tests)
- Many other per-knob behavioral tests

#### test_policy_integration.py → test/core/*policy-integration*.test.ts
**Python: 22 tests | TS: 12 tests | Missing: 10 | Coverage: 55%**

Missing: custom sensitive patterns, credential suppression, safe_rm_targets, taxonomy validation/guard tests

#### test_scan_policy.py → test/policy/scan-policy.test.ts
**Python: 45 tests | TS: 20 tests | Missing: 25 | Coverage: 44%**

Missing: preset-specific assertions (9), analyzer-policy integration (5), static analyzer integration (2), error handling

#### test_rule_registry.py → test/rules/rule-registry.test.ts
**Python: 25 tests | TS: 15 tests | Missing: 10 | Coverage: 60%**

Missing: extra pack dirs, pack coverage audits (5), enabled knob functional tests (3)

#### test_threats.py → test/threats/threat-mapping.test.ts
**Python: 35 tests | TS: 20 tests | Missing: 15 | Coverage: 57%**

Missing: analyzer-specific threat mapping (4), simplified mapping structure (2), helper functions (4), AITech taxonomy tests (5)

#### test_taxonomy_validation.py → test/threats/taxonomy-*.test.ts
**Python: 31 tests | TS: 16 tests | Missing: 15 | Coverage: 52%**

Missing: LLM schema enum validation, various edge cases

#### test_yara_true_positives.py → test/rules/yara-scanner.test.ts
**Python: 33 tests | TS: 20 tests | Missing: 13 | Coverage: 61%**

Missing: obfuscated exec detection (1), false positive regressions (5), embedded binary detection and FP regression (7)

#### test_command_safety.py → test/core/command-safety.test.ts
**Python: 49 tests | TS: 18 tests | Missing: 31 | Coverage: 37%**

Missing: subshell/background detection (2), GTFOBins reclassification (10), dangerous argument patterns (11), policy-driven patterns (3)

#### test_compound_sequences.py → test/core/analyzers/compound-sequences.test.ts
**Python: 23 tests | TS: 11 tests | Missing: 12 | Coverage: 48%**

Missing: tar+chmod, wget+python/source, curl+sudo+bash, laundering chains (3), doc demotion, various FP regressions

#### test_hidden_files.py
**Python: 17 tests | TS: 1 test | Missing: 16 | Coverage: 6%**

Near-complete absence. Missing loader discovery tests (4), hidden file detection by type (8+)

#### test_models.py → test/types/models.test.ts
**Python: 20 tests | TS: 8 tests | Missing: 12 | Coverage: 40%**

Missing: ScanResult aggregation (3), Report aggregation (2), serialization (2), category filtering

---

## Summary Statistics

### By gap category (across all missing tests)

| Category | Count | % |
|----------|-------|---|
| Edge case pruning | ~220 | 38% |
| Feature gap | ~170 | 29% |
| Error handling | ~65 | 11% |
| Regression test | ~50 | 9% |
| Integration scope | ~55 | 10% |
| Other (security, audit) | ~18 | 3% |

### Worst coverage files (by missing count)

| File | Missing | Coverage |
|------|---------|----------|
| test_policy_knobs.py | 81 | 18% |
| test_bug_fixes.py | 51 | 14% |
| test_cli_formats.py | 42 | 0% |
| test_strict_structure.py | 41 | 46% |
| test_issue_fixes.py | 35 | 5% |
| test_new_detections.py | 34 | 36% |
| test_llm_analyzer.py | 31 | 26% |
| test_command_safety.py | 31 | 37% |
| test_aidefense_analyzer.py | 30 | 35% |

### Full parity files (no work needed)

- test_behavioral_analyzer.py (16/16)
- test_enhanced_behavioral.py (12/12)
- test_pipeline_analyzer.py (16/16)
- test_bytecode_analyzer.py (11/11)
- test_loader.py (14/13 — TS has more)

### High coverage files (minor backfill)

- test_file_magic.py (83%)
- test_extractors.py (69%)
- test_meta_analyzer.py (67%)
