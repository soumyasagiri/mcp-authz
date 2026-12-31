# Security policy

## Report a problem privately

Please do not open a public issue for a security problem. Use GitHub's private form instead:

**[Report a vulnerability](https://github.com/soumyasagiri/mcp-authz/security/advisories/new)**

Please include:

- the version or commit you used
- the steps, or a small example, that show the problem
- what an attacker could do with it

Do not send real passwords, keys or customer data. Replace them with made-up values.

## What to expect

One person maintains this project, so there is no guaranteed response time. Confirmed problems will be fixed on `main` and described in a security advisory. You will be credited unless you ask not to be.

## Supported versions

Only the latest version on `main` gets security fixes.

## What counts as a security problem

- a tool call goes through without a valid token or the required permission
- a sub-agent gets more permission than it was given
- an expired or forged token is accepted, or a token with a `jti` is accepted twice while the proxy keeps running
- a caller avoids the rate limit or keeps a call out of the audit log

These are not security problems, so please open a normal issue:

- the demo key pair being public. It is for the bundled demo only and is trusted only when `DEMO_MODE` is on
- limits already listed under [What it does not do](README.md#what-it-does-not-do) and [Production considerations](README.md#production-considerations)
