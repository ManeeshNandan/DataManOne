# v0.4 validation

- 43/43 standalone unittest cases passed (33 existing plus 10 new). The local TLS socket test uses real TLS certificates and frontend packets but mocks the backend query executor. SQLite metadata test uses a real local SQLite database. Other driver/identity/infra integrations are not live-tested.
- Python compileall passed. New Django tests for tenant-scoped lineage/assistant and one-time identity challenges included but not executed.
- Bash syntax checks for new offline scripts passed.
- Django and psycopg are not installed; pip cannot resolve Django in this environment. Full Django checks/migrations/tests, native service tests, SAML library integration, live OIDC, PostgreSQL role grants, Helm, load, HA, VAPT and production deployments are unverified. No claim of enterprise completion. See FEATURE_STATUS.md.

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

----------------------------------------------------------------------
Ran 43 tests in 2.528s

OK
```
