# Security policy

## Supported versions

Only the latest release is supported. Fixes are made there, not backported.

## Reporting a vulnerability

Please report it privately, not in a public issue: on the repository's
**Security** tab, choose **Report a vulnerability**. That opens a private
advisory that only the maintainers can see.

It helps to include:

- the `pqsweep --version` output and your operating system;
- the command line you ran, and the input that triggers the problem (a target
  list, or how to stand up a server that behaves the same way);
- what happened, what you expected, and why you think it matters.

## In scope

- The `pqsweep` code in this repository: for example, a server, DNS answer or
  external tool's output that can crash it, make it probe something outside
  the targets it was given, or put misleading text into its output.
- The release artefacts and the workflow that builds them.

## Out of scope

- Weaknesses in **other people's hosts** that you found by using `pqsweep`.
  Those belong to the owner of the host; please report them there.
- Vulnerabilities in subfinder, dnsx, naabu or openssl, which `pqsweep` runs as
  separate programs. Report those to their own projects.
