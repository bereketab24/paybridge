## What changed

<!-- One or two sentences. Link the issue and the security requirements (SR-xx) this touches. -->

## Security review

- [ ] Authorization: every new endpoint or service method has an explicit rule and a negative test
- [ ] Tenant isolation: tenant comes from the principal, never the request
- [ ] Input is validated server-side; no SQL built from strings
- [ ] No secrets, tokens or personal data in code, logs, errors or tests
- [ ] New dependencies are justified, pinned, and pass SCA

## Threat model

- [ ] This change adds a component, entry point, trust boundary, data type, auth mechanism or dependency.
      If ticked: the threat model is updated and a change-log entry is added.
