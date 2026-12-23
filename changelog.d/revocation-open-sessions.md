Changed: a revocation now ends the revoked role's open session, not only its next claim

Each session records the serial of every certificate in the chain it claimed with. Every call checks the account holder's signed revocations (re-read when the revocations folder changes) and answers 401 certificate_revoked for a revoked one; an unreadable list refuses the call (503). Other roles' sessions are unaffected. Closes ROADMAP row 67.
