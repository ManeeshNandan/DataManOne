# v0.5 validation

- 54 standalone tests passed (43 inherited plus 11 added). Real PDF/XLSX generation (12,001 XLSX rows), certificate and CRL signatures, configuration validation, mocked CloudWatch SDK pagination and acknowledgement checks.
- Python compileall passed; deployment Bash scripts passed syntax checks.
- One ResourceWarning about an unclosed SQLite connection appeared during the suite; not a test failure.
- Django and psycopg unavailable; pip reported no matching distribution in this environment. Django checks, migrations, new portal tests, live PostgreSQL, AWS, CA proxy revocation, Celery and systemd are unverified. No live HA/load or independent VAPT.
- Existing v0.4 report and release limitations are retained in V04_VALIDATION.md and FEATURE_STATUS.md.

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
test_large_xlsx_formula_safe (test_v05.ReportsTests.test_large_xlsx_formula_safe) ... /usr/lib/python3.13/xml/etree/ElementTree.py:1584: ResourceWarning: unclosed database in <sqlite3.Connection object at 0x7f8252f8d6c0>
  append((event, end(tag)))
ResourceWarning: Enable tracemalloc to get the object allocation traceback
ok
test_pdf_multi_page (test_v05.ReportsTests.test_pdf_multi_page) ... ok
test_config_safe_defaults (test_v05.SetupTests.test_config_safe_defaults) ... ok

----------------------------------------------------------------------
Ran 54 tests in 2.794s

OK

```
