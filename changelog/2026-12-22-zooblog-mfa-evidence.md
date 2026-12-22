# Private ZooBlog MFA evidence

December 22, 2026 · Central Time

The v1 session writer records `blogMfaAt` in epoch seconds for the
`zoositioweb.com.mx` staff profile when Cognito accepts a software token
as the final sign-in challenge and the resulting identity passes validation.
The timestamp is the issuance time of that private session. A subsequent
challenge supersedes the previous one.

The timestamp remains outside public responses, cookies, user records and
challenge records. Session lifetime, route permissions and approval rules
remain unchanged. The consumer must separately enforce freshness, current
session validity and editorial authorization before enrolling any device.

[Offline handler tests](../tests/test_blog_mfa_evidence.py) exercise successful
sign-in, private storage, public projections, unsolicited input, other profiles,
rejected and incomplete challenges, invalid final claims, setup, voluntary
enrollment and disablement. The tests use synthetic data and local fakes.
