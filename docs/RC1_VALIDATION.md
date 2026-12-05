# RC1 validation

113 standalone tests passed. Twelve new tests exercise strict collector JSON, input checks, no-store headers, signed manifest verification, private file rejection, installed Python inventory, isolated lab environment, release gate failure handling and the synthetic benchmark. See RC1_GATE_RESULTS.json for actual runner output: standalone passed, Django check failed due to ModuleNotFoundError, all subsequent Django gates not run. Package installation was attempted; no Django distribution was available from the configured source. No live PostgreSQL, proxy, Windows SCM, cloud, Kubernetes, independent VAPT or end-to-end load testing performed. The package is unsigned; manifest signing and verification were tested with a disposable test key. The supplied CI pipeline has not been executed. The microbenchmark is normalization only and is not a production ingestion rate. Existing migration checks remain outstanding.


```text
test_anomaly (test_core.CoreTests.test_anomaly) ... ok
test_classification (test_core.CoreTests.test_classification) ... ok
test_input_validation (test_core.CoreTests.test_input_validation) ... ok
test_login (test_core.CoreTests.test_login) ... ok
test_metadata_only (test_core.CoreTests.test_metadata_only) ... ok
test_mysql (test_core.CoreTests.test_mysql) ... ok
test_partial_line (test_core.CoreTests.test_partial_line) ... ok
test_posture (test_core.CoreTests.test_posture) ... ok
test_rules (test_core.CoreTests.test_rules) ... ok
test_spool_restart_and_ack (test_core.CoreTests.test_spool_restart_and_ack) ... ok
test_transport_restriction (test_core.CoreTests.test_transport_restriction) ... ok
test_archive_tamper_and_chain (test_enterprise.EnterpriseTests.test_archive_tamper_and_chain) ... ok
test_archive_wrong_key (test_enterprise.EnterpriseTests.test_archive_wrong_key) ... ok
test_empty_pdf (test_enterprise.EnterpriseTests.test_empty_pdf) ... ok
test_export_formats (test_enterprise.EnterpriseTests.test_export_formats) ... ok
test_gateway_isolation_and_parameter_contract (test_enterprise.EnterpriseTests.test_gateway_isolation_and_parameter_contract) ... ok
test_native_exports (test_enterprise.EnterpriseTests.test_native_exports) ... ok
test_plugin (test_enterprise.EnterpriseTests.test_plugin) ... ok
test_protection (test_enterprise.EnterpriseTests.test_protection) ... ok
test_sso_signature_audience_and_mfa (test_enterprise.EnterpriseTests.test_sso_signature_audience_and_mfa) ... ok
test_correlation (test_governance.GovernanceTests.test_correlation) ... ok
test_discovery_allowlist (test_governance.GovernanceTests.test_discovery_allowlist) ... ok
test_isolation_score (test_governance.GovernanceTests.test_isolation_score) ... ok
test_masking (test_governance.GovernanceTests.test_masking) ... ok
test_poller_stable_and_ack (test_governance.GovernanceTests.test_poller_stable_and_ack) ... ok
test_posture (test_governance.GovernanceTests.test_posture) ... ok
test_redis_acl_metadata_only (test_governance.GovernanceTests.test_redis_acl_metadata_only) ... ok
test_schema_delta (test_governance.GovernanceTests.test_schema_delta) ... ok
test_seasonal (test_governance.GovernanceTests.test_seasonal) ... ok
test_snapshot_validation (test_governance.GovernanceTests.test_snapshot_validation) ... ok
test_totp_rfc_and_replay (test_governance.GovernanceTests.test_totp_rfc_and_replay) ... ok
test_vault_rotation (test_governance.GovernanceTests.test_vault_rotation) ... ok
test_worm_verified_version (test_governance.GovernanceTests.test_worm_verified_version) ... ok
test_access_catalog (test_v04.V04Tests.test_access_catalog) ... ok
test_archive_chain_complete (test_v04.V04Tests.test_archive_chain_complete) ... ok
test_constrained_natural_search (test_v04.V04Tests.test_constrained_natural_search) ... ok
test_lineage (test_v04.V04Tests.test_lineage) ... ok
test_oidc_token (test_v04.V04Tests.test_oidc_token) ... ok
test_signed_update (test_v04.V04Tests.test_signed_update) ... ok
test_sqlite_metadata_not_content (test_v04.V04Tests.test_sqlite_metadata_not_content) ... ok
test_wire_denies_variations_and_wrong_tenant (test_v04.V04Tests.test_wire_denies_variations_and_wrong_tenant) ... ok
test_wire_mtls_socket (test_v04.V04Tests.test_wire_mtls_socket) ... ok
test_wire_protocol_encoding (test_v04.V04Tests.test_wire_protocol_encoding) ... ok
test_client_certificate_and_crl (test_v05.CertificatesTests.test_client_certificate_and_crl) ... ok
test_exclusive_write (test_v05.CertificatesTests.test_exclusive_write) ... ok
test_wrong_identity_and_key (test_v05.CertificatesTests.test_wrong_identity_and_key) ... ok
test_ack_and_parse_failure (test_v05.CloudTests.test_ack_and_parse_failure) ... ok
test_checkpoint (test_v05.CloudTests.test_checkpoint) ... ok
test_pages_privacy_and_stable_ids (test_v05.CloudTests.test_pages_privacy_and_stable_ids) ... ok
test_bad_row_width (test_v05.ReportsTests.test_bad_row_width) ... ok
test_budget_no_truncation (test_v05.ReportsTests.test_budget_no_truncation) ... ok
test_large_xlsx_formula_safe (test_v05.ReportsTests.test_large_xlsx_formula_safe) ... ok
test_pdf_multi_page (test_v05.ReportsTests.test_pdf_multi_page) ... ok
test_config_safe_defaults (test_v05.SetupTests.test_config_safe_defaults) ... ok
test_causal_and_robust (test_v06.AdaptiveTests.test_causal_and_robust) ... ok
test_azure_partial_and_resource_injection (test_v06.CloudTests.test_azure_partial_and_resource_injection) ... ok
test_azure_stable_ids_and_status (test_v06.CloudTests.test_azure_stable_ids_and_status) ... ok
test_gcp_structured_privacy (test_v06.CloudTests.test_gcp_structured_privacy) ... ok
test_limit_and_ack (test_v06.CloudTests.test_limit_and_ack) ... ok
test_denial_and_sync (test_v06.ExtendedTests.test_denial_and_sync) ... ok
test_extended_success (test_v06.ExtendedTests.test_extended_success) ... ok
test_parameters_and_partial_fetch_denied (test_v06.ExtendedTests.test_parameters_and_partial_fetch_denied) ... ok
test_repeat_and_malformed_frames (test_v06.ExtendedTests.test_repeat_and_malformed_frames) ... ok
test_reject_traversal_and_symlink (test_v06.ReleaseTests.test_reject_traversal_and_symlink) ... ok
test_signed_release_activation_and_rollback (test_v06.ReleaseTests.test_signed_release_activation_and_rollback) ... ok
test_strict_acknowledgement (test_v07.AckTests.test_strict_acknowledgement) ... ok
test_column_dependencies (test_v07.OnlineTests.test_column_dependencies) ... ok
test_invalid_state_and_bounds (test_v07.OnlineTests.test_invalid_state_and_bounds) ... ok
test_persist_and_alert_without_training (test_v07.OnlineTests.test_persist_and_alert_without_training) ... ok
test_catalog_change_denied (test_v07.TypedWireTests.test_catalog_change_denied) ... ok
test_parameterless_simple_denied (test_v07.TypedWireTests.test_parameterless_simple_denied) ... ok
test_range_and_null (test_v07.TypedWireTests.test_range_and_null) ... ok
test_raw_cursor_uses_separate_params (test_v07.TypedWireTests.test_raw_cursor_uses_separate_params) ... ok
test_typed_roundtrip (test_v07.TypedWireTests.test_typed_roundtrip) ... ok
test_value_types (test_v07.TypedWireTests.test_value_types) ... ok
test_wrong_oid_and_binary (test_v07.TypedWireTests.test_wrong_oid_and_binary) ... ok
test_private_ledger (test_v08.EnrollmentTests.test_private_ledger) ... ok
test_replay_same_certificate (test_v08.EnrollmentTests.test_replay_same_certificate) ... ok
test_tampered_ticket (test_v08.EnrollmentTests.test_tampered_ticket) ... ok
test_untrusted_signer (test_v08.EnrollmentTests.test_untrusted_signer) ... ok
test_wrong_csr_expired_and_identity (test_v08.EnrollmentTests.test_wrong_csr_expired_and_identity) ... ok
test_oversized_response (test_v08.LocalAITests.test_oversized_response) ... ok
test_reject_duplicate_json_and_partial (test_v08.LocalAITests.test_reject_duplicate_json_and_partial) ... ok
test_reject_external_endpoint (test_v08.LocalAITests.test_reject_external_endpoint) ... ok
test_reject_model_injection (test_v08.LocalAITests.test_reject_model_injection) ... ok
test_valid_translation (test_v08.LocalAITests.test_valid_translation) ... ok
test_no_proxy_and_response_limit (test_v08.TransportTests.test_no_proxy_and_response_limit) ... ok
test_bad_hosts_and_ports (test_v09.HATests.test_bad_hosts_and_ports) ... ok
test_primary_options (test_v09.HATests.test_primary_options) ... ok
test_singleton_skip (test_v09.HATests.test_singleton_skip) ... ok
test_singleton_unlock_on_error (test_v09.HATests.test_singleton_unlock_on_error) ... ok
test_tls_and_writability (test_v09.HATests.test_tls_and_writability) ... ok
test_preflight (test_v09.InstallTests.test_preflight) ... ok
test_service_credentials_not_arguments (test_v09.InstallTests.test_service_credentials_not_arguments) ... ok
test_service_invalid_configuration (test_v09.InstallTests.test_service_invalid_configuration) ... ok
test_cross_tenant (test_v09.RetentionTests.test_cross_tenant) ... ok
test_expired_and_wrong_mode (test_v09.RetentionTests.test_expired_and_wrong_mode) ... ok
test_missing_member (test_v09.RetentionTests.test_missing_member) ... ok
test_tampered_object (test_v09.RetentionTests.test_tampered_object) ... ok
test_verified_members (test_v09.RetentionTests.test_verified_members) ... ok
test_wrong_count (test_v09.RetentionTests.test_wrong_count) ... ok
test_duplicate_and_nonfinite (test_v10.InputTests.test_duplicate_and_nonfinite) ... ok
test_invalid_ip_and_unicode (test_v10.InputTests.test_invalid_ip_and_unicode) ... ok
test_limits (test_v10.InputTests.test_limits) ... ok
test_no_store_even_for_existing_cache_headers (test_v10.InputTests.test_no_store_even_for_existing_cache_headers) ... ok
test_valid_json (test_v10.InputTests.test_valid_json) ... ok
test_benchmark (test_v10.ReleaseTests.test_benchmark) ... ok
test_gate_failure_is_not_release_approval (test_v10.ReleaseTests.test_gate_failure_is_not_release_approval) ... ok
test_lab_environment (test_v10.ReleaseTests.test_lab_environment) ... ok
test_manifest_changes (test_v10.ReleaseTests.test_manifest_changes) ... ok
test_private_file_rejected (test_v10.ReleaseTests.test_private_file_rejected) ... ok
test_sbom_installed_scope (test_v10.ReleaseTests.test_sbom_installed_scope) ... ok
test_signature (test_v10.ReleaseTests.test_signature) ... ok

----------------------------------------------------------------------
Ran 113 tests in 3.025s

OK
```
