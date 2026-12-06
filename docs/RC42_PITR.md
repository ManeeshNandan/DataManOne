# RC42 — Named-target point-in-time recovery rehearsal

RC40 passed all workflows and was promoted to main. RC41 application and release checks passed at staging; native qualification was pending.

The disposable Ubuntu/PostgreSQL 16 native lab enables a private local WAL archive on its source cluster. A synthetic marker is committed, a physical base backup is created and verified with pg_verifybackup, a second marker is committed, and a named recovery point is recorded before a third committed marker. The lab switches WAL and waits for both target and later segments to be archived. A separate, socket-only recovery instance with no streaming connection restores archived WAL to the named point and pauses without promotion. It must contain the first two markers, exclude the later write, match the source application event digest, preserve system identity and remain in read-only recovery. The copy is stopped and the original primary remains active before the separate HA rehearsal.

Native evidence now requires these outcomes, with strict marker counts and boolean checks. No new dependency, database migration, production restore command or automatic promotion is introduced. The rehearsal is confined to a disposable hosted CI runner, never a production server.

This is a local named-target recovery qualification candidate, not production PITR certification. External immutable WAL storage, retention and archive monitoring, encryption, recovery time and recovery point objectives, timeline branching, application restart, cross-host recovery, independent VAPT and owner acceptance remain unqualified. See the existing signed logical backup and separate HA guides for their narrower scopes.
