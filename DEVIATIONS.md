# Known deviations

Commit hashes point at the squashed commit that carries the work: the original
per-fix commits were folded into it when the history was flattened.

Ledger between SPEC/tickets and code. Every open row carries direction, file and PR.
A row leaves this file only with its test green.

A closed row added after the squash must link its test: `- <text> - `<commit>` - tests: <file>::<test>`. Rows closed in `55117e8` are grandfathered.

## Open

| # | Deviation | Source | Dir | PR |
|---|---|---|---|---|

## Closed

- Floor 3.11 untested, two PEP 701 - `55117e8`.
- `Set-Cookie` lost and split on commas - `55117e8`.
- `--budget` default 10 overriding `--confirm` - `55117e8`.
- UDP of the vpn role classed as filter and probed with TCP - `55117e8`.
- Connected subnet deciding topology A - `55117e8`.
- `refuted` not wired; V0 unreachable - `55117e8`.
- `panic()` losing traffic already sent - `55117e8`.
- Empty ARP read as unparsable - `55117e8`.
- `endswith` without a boundary, CDX `original` row, hostile `urlsplit` - `55117e8`.
- CVE scheme without ranges or a letter suffix - `55117e8`.
- Decision rows for §3, §18, §20 and §25 - `55117e8`.
- `data/` outside the package, invisible in the wheel - `55117e8`.
- `--transport fake` loading a file from `tests/` - `55117e8`.
- `https_redirect_absent` evaluated on the already followed response - `55117e8`.
- `ssrf_param` confirming on reflection - `55117e8`.
- Routes landing on another host confirming - `55117e8`.
- `catch_all` with a fixed threshold of 3 - `55117e8`.
- `getent hosts` as reachability - `55117e8`.
- Spanish labels in `resolve.py` - `55117e8`.
- `introduced` without telling backports apart - `55117e8`.
- `js_endpoint` catching regex literals, ports and fake hosts - `55117e8`.
- Foreign host dropped wholesale, losing real APIs - `55117e8`.
- Prefix filter dropping real endpoints such as `/users` - `55117e8`.
- Bare route fragments instead of the whole URL - `55117e8`.
- The profile burst cutting the route probe short - `55117e8`.
- 401 and 403 discarding the route instead of confirming it - `55117e8`.
- 16 and 17 character identifiers counted as secrets - `55117e8`.
- Engagement scope undeclared: `--scope` with hosts, suffixes and CIDR, nothing outside is touched - `55117e8`.
- The DMZ to internal crossing was not measured: `--listen` with a token and a callback - `55117e8`.
- DMZ to APP unmeasured: `--internal` publishes the timings against an internal host and a dead address - `55117e8`.
- The honeypot could never reach high: three producers score 3+1+1 against a threshold of 6 - `55117e8`.
- `_green_eligible` read an item key the pipeline never wrote, so the rule was inert - `55117e8`.
- `--all` is a no-op while the curated unknown list holds exactly UNKNOWN_COUNT ports - `55117e8`.
- `--syn` labelled the plan but emitted no raw packet - `55117e8`.
- verify.ps1 checked its integrity anchors inside its own array and froze SPEC against main - `55117e8`.
- The runtime image shipped pytest and curl it never uses - `55117e8`.
- opsec.yaml carried default_profile and hard_cap that nothing read - `55117e8`.
- THIRD-PARTY.md described an optional module as a binary, in Spanish - `55117e8`.
- The local agent config lived in the repository - `55117e8`.
- The thin-main warning read budget counters the machine does not keep - `55117e8`.
- The interest inputs never carried path_depth, so deep paths never scored - `55117e8`.
- Route refutations looked the observation up by id instead of by position - `55117e8`.
- The CVE table went empty when the package was imported from a wheel: the resource was turned into a path - `55117e8`.
- The bound HTTPS connection wrapped with the proxy host as SNI under a tunnel - `55117e8`.
- doctor imported a module the code never uses and created the artifacts directory as a side effect - `55117e8`.
- The runtime guard had no coverage because conftest stubs reality for the whole suite - `55117e8`.

- Budget único en `_probe` - `9dd2464` - tests: tests/test_single_budget.py::test_one_budget_per_probe
- `admitted` es lo gastado - `9dd2464` - tests: tests/test_single_budget.py::test_admitted_is_the_budget_used
- `hard_cap` None por defecto - `9dd2464` - tests: tests/test_budget.py::test_default_hard_cap_is_none
- `--scanports` dentro del presupuesto - `9dd2464` - tests: tests/test_scan_budget.py::test_scanports_spends_from_the_shared_budget
- Frenada por rechazo - `9dd2464` - tests: tests/test_rejection_brake.py::test_two_consecutive_403s_block_the_phase
- `Retry-After` - `9dd2464` - tests: tests/test_retry_after.py::test_retry_after_on_429_waits
- `spent`/`blocked` en header - `9dd2464` - tests: tests/test_header_spent_blocked.py::test_spent_and_blocked_are_in_the_field_list
- Redirect interno - `9dd2464` - tests: tests/test_internal_redirect.py::test_an_internal_redirect_is_followed_and_recorded
- `scope_passive` - `9dd2464` - tests: tests/test_internal_redirect.py::test_an_internal_route_is_not_probed_out_of_scope
- `siblings` en analyze - `9dd2464` - tests: tests/test_siblings_and_local.py::test_pipeline_passes_siblings_to_analyze
- Hosts locales en js_endpoints - `9dd2464` - tests: tests/test_siblings_and_local.py::test_a_local_host_survives_the_shape_filter
- V3 alcanzable - `9dd2464` - tests: tests/test_veracity_accum.py::test_two_confirmations_give_v3
- Firma híbrida - `9dd2464` - tests: tests/test_impersonate_headers.py::test_the_chromium_profile_leaves_the_headers_to_the_profile
- Orden de Chrome - `9dd2464` - tests: tests/test_header_order.py::test_the_header_order_matches_chrome
- `--language` - `9dd2464` - tests: tests/test_language_flag.py::test_the_cli_accepts_language
- Probe TLS opt-in - `9dd2464` - tests: tests/test_tls_probe_optin.py::test_tls_probe_is_off_by_default
- Señales falsas de resolve - `9dd2464` - tests: tests/test_truthfulness.py::test_x_cache_is_a_cdn_header_not_an_asn
- Footprint con sources - `9dd2464` - tests: tests/test_truthfulness.py::test_the_source_hosts_are_recorded
- Señales con productor real - `9dd2464` - tests: tests/test_origin_signals.py::test_only_produced_signals_remain
- Baseline plausible - `9dd2464` - tests: tests/test_ndr_tells.py::test_baseline_path_is_not_well_known
- Gambles opt-in - `9dd2464` - tests: tests/test_ndr_tells.py::test_gambles_are_off_by_default
- Jitter log-normal - `9dd2464` - tests: tests/test_jitter_model.py::test_default_jitter_is_lognormal
- `_timing_note` - `9dd2464` - tests: tests/test_timing_note.py::test_the_dead_address_is_private_not_documentation
- Orden del scan - `9dd2464` - tests: tests/test_scan_order.py::test_the_scan_order_is_not_the_file_order
- Listener - `9dd2464` - tests: tests/test_listener_public.py::test_public_host_is_what_goes_in_the_url
- Guard en push - `9dd2464` - tests: tests/test_guard_workflow.py::test_guard_runs_on_push_to_main
- Ledger rule - `9dd2464` - tests: tests/test_deviations_ledger.py::test_the_ledger_states_the_rule
- `_green_eligible` una fuente - `9dd2464` - tests: tests/test_green_source.py::test_item_honeypot_is_ignored_when_it_disagrees
- Honeypot unresolvable - `9dd2464` - tests: tests/test_unresolvable_names.py::test_internal_names_that_do_not_resolve_are_a_signal
- `--syn`/`--all` retirados - `9dd2464` - tests: tests/test_retired_surface.py::test_syn_and_all_flags_are_gone
- Kinds retirados - `9dd2464` - tests: tests/test_retired_kinds.py::test_observe_kinds_are_gone
- Driver limpio - `9dd2464` - tests: tests/test_driver_clean.py::test_trace_is_not_preloaded
- Dockerfile - `9dd2464` - tests: tests/test_dockerfile.py::test_dockerfile_installs_the_package
- `_peer_sans` DER - `9dd2464` - tests: tests/test_peer_sans.py::test_binary_cert_is_used_when_the_dict_is_empty
- SPEC sync - `9dd2464` - tests: tests/test_spec_sync.py::test_spec_path_depth_matches_the_code

## False positives
- The interest inputs omit intel, external, blast_radius and honeypot: those are set by the run, not by the finding.
- `POSTURE_BUDGET` ignores `--budget`: the directed posture checks keep their own two packets, like the gambles (SPEC 14).

- `_interest` does not discard `target`: it applies it.
- `raw_hypotheses` dedupes by value: by id.
- `src` is always the root: `leaks`, `posture` and `cve` use `page.url`.
- `catch_all` inverts the criterion: it tells a router fallback from a catch-all.
- `order.py` sorts by port number: no, lexicographic.
- `Machine.admitted` is never incremented: it is assigned in `app.py:568`.
