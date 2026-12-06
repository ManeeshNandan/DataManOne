# RC35 — Restricted identity integration hardening

RC34 passed all three qualification workflows and was promoted to main. OIDC token exchange now disables ambient proxy discovery, keeps TLS verification and redirect refusal, validates fixed HTTPS endpoints, and decodes bounded JSON without duplicate keys or non-finite numbers. The identity token must be a bounded nonempty ASCII string without whitespace; existing signature, issuer, audience, nonce and MFA assurance validation still applies.

LDAP/AD service and user binds now explicitly disable referral following. Search must return success, exactly one entry and no referral results. Deployments relying on cross-domain referrals must configure a trusted direct directory endpoint instead. Existing local-account and break-glass policies are unchanged.

Standalone OIDC and mocked Django LDAP regression tests exercise the transport contracts. These are not live identity-provider integration tests. No migration or new dependency. Direct OIDC provider and LDAP/AD qualification, independent VAPT, trusted publisher signing and production-owner acceptance remain required. Do not promote RC35 until its own qualification gates pass.

The initial RC35 source-security review reported Bandit B105 for a dummy LDAP test credential (artifact 15966807415); application integration and dependency checks passed. The regression fixture now generates an ephemeral value, without changing or suppressing scanner rules. The corrected commit requires a fresh full qualification.
