# pqsweep

**Find out which of your TLS endpoints are ready for post-quantum key exchange, and what to do about the ones that aren't.**

`pqsweep` is a command-line scanner for cyber defenders. Point it at hosts, subnets or a domain. For each TLS endpoint it reports the TLS versions accepted, the post-quantum (PQ) key-exchange groups supported, and whether a browser-like client actually gets one, with a one-word verdict and a next action.

> [!WARNING]
> **Only scan systems you are authorised to assess.** `pqsweep` makes real TLS connections to every endpoint it probes. Given a domain, it also finds subdomains from public sources, and some of them may belong to other organisations: hosting providers, CDNs, SaaS. Use `--scope` to keep probing inside address ranges you own. See [Scope and authorisation](#scope-and-authorisation).

![pqsweep scanning demo servers on 127.0.0.1: results scroll up above a progress bar, then a sorted, colour-coded table of GOOD, RECONFIGURE, UPGRADE and NOT_ASSESSED verdicts](docs/img/demo.gif)

<sub>Recorded against the [loopback demo servers](demo/README.md) on 127.0.0.1.</sub>

A scan of real names looks like this:

```text
HOST                  RESULT
shop.example.com      GOOD         PQ preferred (X25519MLKEM768); classical also accepted · issuing CA key is ECDSA P-256: Chrome plans to distrust it from 15 Mar 2027 — get a replacement certificate from a CA without a P-256 key
www.example.com       GOOD         PQ preferred (X25519MLKEM768); classical also accepted
api.example.com:8443  RECONFIGURE  PQ supported (SecP256r1MLKEM768) but browser-like clients get X25519 — enable or prefer X25519MLKEM768
legacy.example.com    UPGRADE      Max TLS 1.2, so PQ is impossible — upgrade to a TLS 1.3 stack with PQ support · TLS 1.0/1.1 enabled
203.0.113.25          UPGRADE      TLS 1.3 without PQ groups — enable X25519MLKEM768, or upgrade if it isn't supported
old.example.com       NOT_ASSESSED timeout: no TCP connection

Summary: 2 GOOD · 1 RECONFIGURE · 2 UPGRADE · 1 NOT_ASSESSED (1 timeout)   (6 endpoints, 41 s)
1 endpoint has an ECDSA P-256 CA key in its certificate chain (Chrome distrust planned 15 Mar 2027)
pqsweep assesses TLS key exchange only. Certificates are checked only for ECDSA P-256 keys (Chrome's planned 2027 CA distrust); signatures, data at rest and other protocols are not assessed.
```

**Why now:** traffic recorded today can be decrypted once a large quantum computer exists ("harvest now, decrypt later"). A TLS 1.3 connection that negotiates PQ key exchange isn't exposed to that through its key exchange, and current browsers already offer it. `pqsweep` tells you which endpoints negotiate it. It also notes certificate chains with an ECDSA P-256 CA key, which Chrome intends to stop trusting from 15 March 2027. Beyond that it says nothing about certificates, and nothing about stored data or other protocols: see [What a result does and doesn't tell you](#what-a-result-does-and-doesnt-tell-you).

**Jump to:** [Verdicts](#verdicts) · [What a result tells you](#what-a-result-does-and-doesnt-tell-you) · [Quick start](#quick-start) · [Install](#install) · [Targets](#targets) · [Scope](#scope-and-authorisation) · [Output](#output) · [CSV](#csv) · [JSON Lines](#json-lines) · [Flags](#flags) · [Exit status](#exit-status) · [How it works](#how-it-works) · [Large sweeps](#performance-and-large-sweeps) · [Limitations](#known-limitations)

## Verdicts

| Verdict | What it means | What to do |
|---|---|---|
| `GOOD` (green) | A browser-like client negotiates a hybrid PQ key-exchange group (`X25519MLKEM768`) with this endpoint, or the endpoint accepts only PQ key exchange. | Nothing for key exchange. `GOOD` says no more than that. |
| `RECONFIGURE` (amber) | The endpoint supports PQ, but a browser-like client gets a classical group, can't connect, or its handshake was inconclusive (the reason says which). | Enable or prefer `X25519MLKEM768` in the TLS configuration. |
| `UPGRADE` (red) | No PQ key exchange: TLS 1.3 without PQ groups, TLS 1.2 or older, or something on the path drops the larger PQ handshake. | Upgrade the TLS software, or fix the middlebox. For TLS 1.3 without PQ groups, try enabling `X25519MLKEM768` first. |
| `NOT_ASSESSED` (dim) | Not established: unreachable, not TLS, handshake failed, out of scope, DNS failure, the PQ probes didn't complete, or the DNS answer looks like a filter's, not the name's own (`intercepted`; see [How it works](#how-it-works)). It is not a pass. | Read the reason. |

One name, three places: the **verdict** is the word in the table's RESULT column (the reason follows it), the `tier` column of the CSV and the `assessment.tier` field of the JSON Lines. `tier_rank` is the same thing as a number for sorting: 1, 2, 3, and 9 for `NOT_ASSESSED`. `--fail-on` also accepts the colour names: `amber` for RECONFIGURE or worse, `red` for UPGRADE.

The verdict word is always printed, so the meaning never depends on colour alone. Accepting TLS 1.0 or 1.1 doesn't change the verdict, but it adds `· TLS 1.0/1.1 enabled` to the reason. A certificate that doesn't cover the name it was asked for adds `· certificate doesn't cover this name`. ECDSA P-256 keys in the certificate chain add notes the same way (see [What a result tells you](#what-a-result-does-and-doesnt-tell-you)).

The CSV and JSON Lines also record the factual classification behind each verdict:

| Classification | Verdict | Meaning |
|---|---|---|
| `PQ_ONLY` | GOOD | Accepts only PQ key exchange |
| `PQ_PREFERRED` | GOOD | Prefers PQ, still accepts classical |
| `PQ_AVAILABLE` | RECONFIGURE | Supports PQ, but browser-like clients don't get it |
| `TLS13_NO_PQ` | UPGRADE | TLS 1.3 without PQ groups |
| `NO_TLS13` | UPGRADE | TLS 1.2 or older, so PQ is impossible |

`classification` is empty for `NOT_ASSESSED`, and for an `UPGRADE` where the facts support none: TLS 1.3 support couldn't be confirmed, or the path drops the PQ handshake and no PQ group could be confirmed through it. A path that drops the PQ handshake is always `UPGRADE`, whatever the classification, and the reason then gives both: for example `Max TLS 1.2, so PQ is impossible — … · fails when offered a PQ key share (large ClientHello dropped) — check middleboxes and load balancers on the path`. Filter on `tier`, not `classification`, to find everything that needs work.

## What a result does and doesn't tell you

- **Key exchange only.** A verdict is about the TLS key exchange an endpoint negotiates. Certificates are checked only for ECDSA P-256 keys (next point); signatures, data at rest and other protocols are not assessed. `GOOD` means a browser-like client negotiated a hybrid PQ key-exchange group in this handshake, or the endpoint accepts only PQ key exchange. A client that doesn't offer a PQ group still gets classical key exchange from a `PQ_PREFERRED` endpoint.
- **One certificate check: ECDSA P-256 keys.** In [Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (3 December 2026), the Chrome Security Team says that from 15 March 2027 Chrome intends to stop trusting CA keys that use ECDSA P-256, and to show a full-page warning for sites whose certificates chain to one. Such a site needs a new certificate from a CA that doesn't use an ECDSA P-256 key (ideally, Chrome says, one that is CNSA 1.0 compliant). `pqsweep` adds a note to the reason when the chain the endpoint served has such a key. The note never changes the verdict, and only assessed endpoints get one (not `NOT_ASSESSED`). Certificates are not validated, and nothing is fetched. The notes, strongest first (only the strongest is given):
  - `issuing CA key is ECDSA P-256` — the CA that issued the server certificate has a P-256 key. Every path Chrome could build goes through that key, so the certificate needs replacing with one from a CA that doesn't use a P-256 key.
  - `issuing CA key looks ECDSA P-256 (inferred)` — the server didn't send its issuing CA's certificate, and the server certificate's signature shows a P-256 key made it.
  - `chain has an ECDSA P-256 CA key` — a CA higher up the served chain has a P-256 key. Chrome builds its own path, which may avoid that CA (through a cross-signed certificate, for example), so it *may* distrust the site.
  - `root CA key looks ECDSA P-256 (inferred)` — the key above the topmost certificate sent, usually the root's, looks P-256 from its signature. The same "may" applies.
  - Separately, `server key is ECDSA P-256 (not distrusted; migration advised)`: Chrome encourages moving the server's own key off P-256, but doesn't distrust it.

  Under its summary, the table counts the endpoints with a CA note, and `--fail-on p256-ca` turns any of them into exit status 2. JSON Lines records the finding in `assessment.p256_ca` (the CSV in `p256_ca`): anything other than `none` is an endpoint with a CA note. The notes, the count, the field and `--fail-on` cover the same endpoints. The announcement doesn't say how locally installed or enterprise roots will be treated, and `pqsweep` doesn't know.
- **An optional cross-check of the served chain: `--openssl`.** It runs `openssl s_client -showcerts` against the same address and port, and reads openssl's copy of the certificates with the same code as `pqsweep`'s own (see [How it works](#how-it-works)). That confirms **what was served**, through an independent TLS client and an independent reader of the wire format, and gives each certificate's subject and issuer. Like `pqsweep`, openssl sees only the certificates the server sent: it doesn't fetch missing ones, consult a root store or build the path Chrome would build. So it can't confirm an `inferred` finding (about a key that wasn't sent), or show which path Chrome would choose. It never changes the verdict, an existing note or `--fail-on`. When openssl's copy disagrees with `pqsweep`'s, or openssl was sent a different server certificate, a note says so; the table counts the outcomes under its summary, and the CSV and JSON Lines record them.
- **The endpoint assessed is whatever terminates TLS at that address.** That may be a CDN edge, a load balancer or a TLS-inspecting proxy, and it may differ from the origin server. Behind a CDN, the verdict describes the connection from clients to the edge; the connection from the edge to the origin isn't seen. On a network that inspects TLS, every endpoint can report the inspecting device's key exchange. If a whole sweep comes back with one identical verdict, check from another network. A DNS filter can also answer for a name it blocks with the address of its own block page, or with `0.0.0.0`; `pqsweep` reports the names it can recognise as sent there as `intercepted`, `NOT_ASSESSED`, not with the block page's verdict (see [How it works](#how-it-works)).
- **Two claims, one established.** A result for a name rests on two claims: that the DNS answer was the name's genuine address, and that the server at that address is the name's server. pqsweep establishes only the second, and only weakly: it records whether the certificate covers that name, without validating it. A name whose answer was substituted by a filter that `pqsweep` doesn't recognise, served a certificate that covers it (as TLS inspection does), is assessed like any other. So a clean result doesn't prove the DNS answer was genuine, and no flag does. When it matters, compare with a scan from another network: `--verify-dns` asks only about names already marked `intercepted`, over plain DNS, which a filter on the network path can rewrite too.
- **`inconclusive` and `NOT_ASSESSED` mean not established.** They don't mean "no", and they don't mean the endpoint is fine. A probe is `inconclusive` when it couldn't connect, timed out, had its connection closed without a TLS alert, or ended in another handshake error; when its zcrypto handshake overran `--timeout` and was abandoned, or wasn't attempted because of abandoned ones (one with this endpoint, or too many still running; see [Known limitations](#known-limitations)); and, for `classical_accepted`, when a classical offer got a TLS alert other than a refusal (`handshake_failure`, `insufficient_security` or `protocol_version`). The record's `error` names each such probe and why. An endpoint is `NOT_ASSESSED` when it couldn't be reached, didn't speak TLS, was out of scope, its DNS answer looked like a filter's, or its PQ probes didn't complete. Apart from `--fail-on intercepted`, `--fail-on` is never met by either.
- **How far the results have been checked.** `pqsweep` has been compared with an independent tool (`testssl.sh`) on only 2 endpoints: one `GOOD` endpoint, where the TLS versions and groups agreed, and one where neither tool could complete a TLS handshake. Every `no`, and every RECONFIGURE and UPGRADE path, has been exercised only against test servers built on Go's own TLS stack and on zcrypto. How other TLS stacks answer an offer they don't support hasn't been checked, so results against them are less well validated. Confirm a surprising verdict with a second tool.
- **Old equipment may be misreported.** A server that accepts only finite-field DHE cipher suites shows as `NOT_ASSESSED`, `handshake failed`, where `UPGRADE` would be right. See [Known limitations](#known-limitations).

## Quick start

```sh
go install github.com/caelyx/pqsweep/cmd/pqsweep@latest   # needs Go 1.27.4 or later

pqsweep www.example.com                       # one host, readable table
pqsweep 203.0.113.0/24 -p 443,8443            # a subnet on two ports
pqsweep -f targets.txt --csv results.csv      # targets from a file, plus a spreadsheet
```

Before you scan a whole domain, two things to know:
- **A bare domain is enumerated** with [subfinder](https://github.com/projectdiscovery/subfinder). `pqsweep example.com` needs `--scope FILE` or `--include-out-of-scope` first; see [Scope and authorisation](#scope-and-authorisation). To probe just that one name, use `host:example.com` or `--no-enum`.
- **Names are probed on their first IPv4 address.** `--all-ips` probes every address, and `--ipv6` adds AAAA records.

More examples:

```sh
pqsweep example.com --scope ours.txt              # enumerate subdomains, probe only our ranges
pqsweep example.com --scope ours.txt | jq .       # JSON Lines when piped
pqsweep -f edge.txt --fail-on red                 # exit status 2 if anything is UPGRADE (for CI)
pqsweep -f big.txt --quick --prescan naabu        # same verdicts, far fewer handshakes
```

To try it without touching anyone's systems, [`demo/`](demo/README.md) starts TLS servers on `127.0.0.1` for it to scan. That's how the recording above was made.

## Install

Use `go install` as in [Quick start](#quick-start), or download a static binary for macOS or Linux (amd64 or arm64) from the [releases page](https://github.com/caelyx/pqsweep/releases).

**Supported platforms:** macOS and Linux, on amd64 and arm64. Windows isn't supported: there is no Windows release and the source doesn't build there (the build stops with a message saying so). On Windows, run the Linux build under WSL.

Some optional features use external tools, which must be on your `PATH` (openssl may instead be in Homebrew's directories; see below). If one is needed and missing, `pqsweep` says so before it starts and exits 1.

| Feature | Tool |
|---|---|
| Subdomain enumeration of domain targets | [subfinder](https://github.com/projectdiscovery/subfinder) |
| `--active` wordlist brute-forcing | [dnsx](https://github.com/projectdiscovery/dnsx) |
| `--prescan naabu` port prescan | [naabu](https://github.com/projectdiscovery/naabu) |
| `--openssl` cross-check of served certificate chains | `openssl`: [OpenSSL](https://openssl-library.org/) 3.x or LibreSSL |

Scanning IP addresses, ranges and host names needs no external tools.

`pqsweep` runs subfinder, dnsx and naabu with their update check off (`-duc`) and with `ENABLE_CLOUD_UPLOAD=false` in their environment, whatever yours says. The domain and resolvers given to dnsx, and the addresses given to naabu, are passed in temporary files readable only by you, which are removed afterwards.

For `--openssl`, `pqsweep` uses the first of these that exists: `/opt/homebrew/bin/openssl` (Homebrew on Apple silicon), `/usr/local/bin/openssl` (Homebrew on Intel Macs), `openssl` on your `PATH`, then `/usr/bin/openssl`. So a Homebrew openssl is used even when another comes first on your `PATH`. On macOS, `/usr/bin/openssl` is LibreSSL, and Homebrew's is OpenSSL. The binary and its version are logged at the start (not with `-q`) and recorded in every cross-checked record, and the version is named in the table's summary.

## Targets

| Form | Example | What happens |
|---|---|---|
| IP address | `203.0.113.10`, `2001:db8::1` | Probed directly, without SNI |
| CIDR | `203.0.113.0/24` | Every address is probed |
| Range | `10.0.0.1-10.0.0.50` | Every address is probed |
| Host name | `www.example.com` | Resolved and probed with SNI; not enumerated |
| Domain | `example.com` | Subdomains are enumerated, and the domain itself is probed too |
| Any of these with a port | `www.example.com:8443`, `[2001:db8::1]:443` | That port replaces `--ports` for this target |

A name is a **domain** when it equals its registrable domain under a public (ICANN) suffix, such as `example.com` or `example.com.au`. Every other name is a single host. That includes internal names such as `nas.lan`, `host.local` and `printer.home.arpa`, which are never sent to public sources. Override the choice with a `domain:` or `host:` prefix, or turn enumeration off with `--no-enum`.

Targets come from the command line, from `-f FILE`, or from standard input with `-f -`. In files, blank lines and `#` comments are ignored. `pqsweep` refuses more than 65,536 endpoints (addresses × ports) unless you raise `--max-hosts` or pass `--force`. Names count too: one address each before they are resolved, and again once enumeration and DNS have shown what would really be probed.

## Scope and authorisation

`--scope FILE` lists your address ranges: one IP address, CIDR or range per line, with `#` comments.
- **What you type is probed:** addresses and ranges, and host names on the ports you gave them, whatever their address. The one exception is a name whose DNS answer looks like a filter's (the unspecified address, a known block-page address, or outside `--scope` the answer the resolver gives for names that can't exist): it is reported as `intercepted` and not probed (see [How it works](#how-it-works)).
- **Names found by enumeration** are probed only if they resolve inside your scope: the `--scope` ranges, plus any addresses and ranges you gave as targets. Otherwise they're listed as `skipped_out_of_scope`, without being contacted. A name you typed counts as found on any port only enumeration gave it: typing `www.example.com:8443` and enumerating `example.com` on port 443 asserts `www.example.com` on 8443, not on 443.
- **`--include-out-of-scope`** probes them anyway. Use it only when you're authorised for everything the domain might point at. Even then, a found name that points at a loopback, private, link-local, CGNAT or other special-purpose address (reserved, documentation, benchmarking, discard-only and SRv6 ranges, and NAT64 or 6to4 forms of any of these) is skipped unless `--scope` covers that address: such an address would lead to your own machine or network, not to the name's owner.

`--scope` is also the first defence against a DNS filter: a found name that a filter points at its block page resolves outside your ranges, so it is never contacted: it is skipped as out of scope, or, at a known block-page address or the unspecified address, reported as `intercepted`. Names you typed, and enumerated names with `--include-out-of-scope`, have no such defence; the checks in [How it works](#how-it-works) cover them.

`pqsweep` refuses to enumerate a domain until you give either `--scope` or `--include-out-of-scope`. It prints a reminder whenever enumeration runs.

## Output

By default you get a colour table on a terminal and JSON Lines when the output is piped. Choose with `--format table|jsonl|csv`. `--jsonl FILE` (or `-o`) and `--csv FILE` write extra copies, and can be combined. Each needs its own file: two outputs on one file is a usage error. Progress and messages go to standard error, so standard output carries only results.

### Live view

While it runs on a terminal, `pqsweep` shows:
- **a progress bar** on the bottom line: percentage done, elapsed time and a rough estimate of the time left;
- **running totals** above it, including how many results are held back while their address's group is decided (see [How it works](#how-it-works));
- **the latest GOOD, RECONFIGURE and UPGRADE results** above those, scrolling up from the bottom.

Before probing, a spinner says what it's doing: enumerating, resolving or prescanning. When the scan ends, the view is cleared and the sorted table is printed.

It's written only to standard error on a terminal. It's off with `--no-progress`, `-q` or `TERM=dumb`, and when JSON Lines or CSV stream to the same terminal.

### Table

- Two columns, HOST and RESULT, sorted best first. RESULT is the verdict, then the reason. `--sort worst` puts UPGRADE first.
- Within each verdict, names come before addresses. Names are sorted label by label from the right, so they group by top-level domain and then by domain, and a domain comes before its subdomains: `d.c.b.a.com`, `a.b.c.d.com`, `a.a.a.a.edu`. Addresses are sorted numerically (`10.24.0.1` before `10.123.0.1`), IPv4 before IPv6. The CSV uses the same order.
- Colour follows `--colour auto|always|never` (`--color` works too) and respects `NO_COLOR` and `TERM=dumb`.
- On a terminal the table fits the window: a reason too long for it ends in `…`, and a note says so. The CSV and JSON Lines always have the full text, and so does the table when it is piped or redirected.
- Piped output gets JSON Lines, so to page the table use `pqsweep … --format table --colour always | less -R`.
- When a domain is enumerated, endpoints found by enumeration that couldn't be assessed (NXDOMAIN, out of scope, closed and so on) are left out of the table. They're still counted in the summary and listed in the CSV and JSON Lines. `--show-unassessed` shows them in the table too.
- After `--quick`, the summary says so.
- When names look intercepted, lines under the summary say so: for each address and port where at least 10 names got one certificate that covers none of them (how many, and whether they were marked `intercepted` or kept their verdicts inside `--scope`), and for each known block-page address, unspecified address (`0.0.0.0` or `::`), or answer the resolver also gives for names that can't exist.
- When a server's handshake made zcrypto overrun the timeout, a line under the summary names how many endpoints' handshakes were abandoned and how many other endpoints had zcrypto probes declined while they ran, and so may show `NOT_ASSESSED` instead of a verdict (see [Known limitations](#known-limitations)).
- With `--openssl`, a line under the summary counts how the cross-checks of assessed endpoints went: how many agree, disagree, were sent a different server certificate, or failed.

### CSV

The CSV is made for spreadsheets:
- It is UTF-8 with a byte-order mark, so Excel reads it correctly.
- Rows are pre-sorted. The first column, `tier_rank`, is numeric: 1 good, 2 reconfigure, 3 upgrade, 9 not assessed. Sort by column A to restore the order.
- To filter, turn on AutoFilter (Excel: Data → Filter; Numbers: Organise → Filter) and filter the `tier` column, which holds the verdict.
- `max_version` is written as `TLS 1.2`, so spreadsheets don't turn `1.0` into a number.
- Cells that start with `=`, `+`, `-`, `@`, a tab or a carriage return are prefixed with `'`, because host names from public sources are untrusted.

The columns, in order:

```text
tier_rank, tier, host, port, ip, reason, error, sni, classification, default_group,
max_version, legacy_tls, tls13, tls12, tls11, tls10,
X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512, MLKEM768, MLKEM1024,
classical_accepted, large_clienthello_intolerance, mtls_required,
status, scope, source, cname_chain, scanned_at,
resolver, covers_name, p256_ca, server_key_p256
```

Each column keeps the position it had in the release that added it, so a reader that uses positions keeps working: v0.1.0's columns end at `scanned_at`, and the ones added since follow it. With `--openssl`, and only with `--openssl`, two more columns follow the last of them: `openssl_result` and `openssl_detail`. Without it, the columns are exactly those above.

Yes/no columns hold `yes`, `no`, `not_tested` or `inconclusive`. Fields `--quick` skipped are `not_tested`.

What the columns mean (the JSON Lines fields of the same names mean the same):

| Column | Meaning |
|---|---|
| `tier_rank` | The verdict as a number, for sorting: 1 GOOD, 2 RECONFIGURE, 3 UPGRADE, 9 NOT_ASSESSED |
| `tier` | The verdict: `GOOD`, `RECONFIGURE`, `UPGRADE` or `NOT_ASSESSED` |
| `host`, `port`, `ip` | The endpoint: the name if there is one (otherwise the address), the port, and the address probed |
| `reason` | Why it has that verdict, ending with the next action for RECONFIGURE and UPGRADE, then any notes, such as an ECDSA P-256 key in the certificate chain |
| `error` | The failure, when the endpoint couldn't be assessed; or the probes that were inconclusive, and why |
| `sni` | The server name sent in the handshake; empty for address targets |
| `classification` | The fact behind the verdict (see [Verdicts](#verdicts)); empty when none applies |
| `default_group` | The key-exchange group a browser-like client negotiated |
| `max_version` | The highest TLS version accepted |
| `legacy_tls` | Whether TLS 1.0 or 1.1 is accepted |
| `tls13`, `tls12`, `tls11`, `tls10` | Whether each TLS version is accepted |
| `X25519MLKEM768` … `MLKEM1024` | Whether each PQ key-exchange group is supported |
| `classical_accepted` | Whether a handshake without any PQ group is accepted; `no` only when every classical offer was refused with a refusal alert |
| `large_clienthello_intolerance` | Whether the path drops the larger handshake that PQ key exchange needs |
| `mtls_required` | Whether the server requires a client certificate |
| `status` | How probing ended: `ok`, or why not (`closed`, `timeout`, `no_tls`, `handshake_failed`, `nxdomain`, `dns_error`, `intercepted`, `skipped_out_of_scope`, `error`) |
| `scope` | `in` (inside `--scope` or an address target), `asserted` (a name you typed), `out`, or `unknown` (a found name that didn't resolve) |
| `source` | Where the endpoint came from: `input` (you), `subfinder` or `dnsx` (enumeration) |
| `cname_chain` | The canonical name the host name resolved through, if any |
| `scanned_at` | When the endpoint was probed |
| `resolver` | The resolver whose answer was probed: `system`, an address from `--resolvers`, or `verify-dns` and its address; empty for address targets (see `dns.resolver`) |
| `covers_name` | Whether the certificate covers the name sent as SNI: `yes` or `no`; empty without SNI or without a certificate (see `cert.covers_name`) |
| `p256_ca` | The strongest ECDSA P-256 CA-key finding in the served chain: `none`, `root_inferred`, `higher`, `issuing_inferred` or `issuing` (see `assessment.p256_ca`); empty when the endpoint wasn't assessed |
| `server_key_p256` | Whether the server certificate's own key is ECDSA P-256: `yes`, `no`, or `not_tested` if no certificate was recorded (see `assessment.server_key_p256`); empty when the endpoint wasn't assessed |
| `openssl_result` | Only with `--openssl`: the cross-check's outcome, `agrees`, `disagrees`, `different_cert` or `failed` (see `openssl_chain.result`); empty if it didn't run because the endpoint's probes didn't complete |
| `openssl_detail` | Only with `--openssl`: the chain openssl was sent, in order, as each certificate's subject and key, then the issuer of the last one; or why the cross-check failed |

### JSON Lines

One complete record per endpoint, streamed as results arrive. A record that could turn out to be in a suspect shared-certificate group is held back until its address's group is decided, so no record is ever written with a verdict and then changed (see [How it works](#how-it-works)).
- `"schema": "pqsweep/2"` identifies the format. `pqsweep/2` added `openssl_chain`, `dns`, `cert.issuer_cn`, `cert.sha256`, `cert.covers_name`, `assessment.p256_ca` and `assessment.server_key_p256`, and the status `intercepted`; nothing else changed from `pqsweep/1`.
- `assessment.tier` is the verdict, and `assessment.reason` the text the table shows after it, notes included. The ECDSA P-256 findings are notes in `assessment.reason`, and fields of their own: `assessment.p256_ca` and `assessment.server_key_p256`. Both are `null` exactly when the endpoint wasn't assessed, which gets no notes; `assessment.p256_ca` is other than `none` for exactly the endpoints the table counts and `--fail-on p256-ca` is met by.
- An `intercepted` record keeps what the probes saw at the address it was sent to, TLS versions and groups included: they describe the block page, not the name. Filter on `assessment.tier` or `status` before counting group support.
- Every yes/no field is `yes`, `no`, `not_tested` or `inconclusive`, never a bare boolean, so "didn't test" can't be misread as "no".
- A probe that got no clear answer (it timed out, its connection was closed with no TLS alert, and the other causes in [What a result tells you](#what-a-result-does-and-doesnt-tell-you)) is `inconclusive`, never `no`: something on the path may have closed it. `error` then names those probes and the cause, even when `status` is `ok`.

The fields, in the order they are written. Every record has every key; a value that doesn't apply is `null`, or an empty list or object.

| Field | Meaning |
|---|---|
| `schema` | The format of the record, `pqsweep/2`. It changes whenever a field is added, removed or changes meaning |
| `inputs` | The targets you gave that led to this endpoint. Several targets that reach the same address, port and SNI give one record |
| `source` | Where the endpoint came from: `input` (you), `subfinder` or `dnsx` (enumeration) |
| `fqdn` | The host name; `null` for an address target |
| `sni` | The server name sent in the handshake; `null` when none was sent |
| `ip` | The address probed; empty when the name didn't resolve |
| `port` | The port probed |
| `cname_chain` | The canonical name the host name resolved through, if any |
| `dns` | Where the address came from; `null` for address targets |
| `dns.resolver` | The resolver whose answer was probed: `system`, an address from `--resolvers` (each name is asked of one, and of the next only after a DNS error), or `verify-dns` and its address |
| `dns.configured_answer` | With `--verify-dns`, when the second resolver's answer replaced it: what the configured resolver answered, as a list of addresses. `null` otherwise |
| `scope` | `in` (inside `--scope` or an address target), `asserted` (a name you typed), `out`, or `unknown` (a found name that didn't resolve) |
| `status` | How probing ended: `ok`, or why not (`closed`, `timeout`, `no_tls`, `handshake_failed`, `nxdomain`, `dns_error`, `intercepted`, `skipped_out_of_scope`, `error`) |
| `error` | The failure, when `status` isn't `ok` (`null` for `intercepted`: `assessment.reason` gives the evidence). With `ok` it is `null`, or names the probes that were inconclusive, and why |
| `tls` | TLS version support |
| `tls.max_version` | The highest TLS version accepted, such as `1.3`; `null` if none was |
| `tls.versions` | Whether each of `1.3`, `1.2`, `1.1`, `1.0` and `ssl3` is accepted. `ssl3` is always `not_tested` |
| `tls.confirmed_by` | For each version that is `yes`, the TLS library that completed the handshake: `crypto/tls` (Go's own) or `zcrypto` |
| `pq` | Key-exchange group support |
| `pq.default_group` | The key-exchange group a browser-like client negotiated; `null` if the handshake didn't complete |
| `pq.groups` | Whether each PQ key-exchange group is supported, by name |
| `pq.confirmed_by` | For each group that is `yes`, the TLS library that negotiated it |
| `pq.classical_accepted` | Whether a handshake without any PQ group is accepted; `no` only when every classical offer was refused with a refusal alert (`handshake_failure`, `insufficient_security` or `protocol_version`) |
| `flags` | Observations that qualify the verdict |
| `flags.large_clienthello_intolerance` | Whether the path drops the larger handshake that PQ key exchange needs |
| `flags.mtls_required` | Whether the server requires a client certificate |
| `flags.legacy_tls` | Whether TLS 1.0 or 1.1 is accepted |
| `cert` | The server's own certificate, recorded but not validated; `null` if none was seen. Its chain is checked only for ECDSA P-256 keys: see `assessment.p256_ca` and `assessment.server_key_p256` |
| `cert.subject_cn` | Its subject common name, cut to 255 bytes (ending `…`) if longer |
| `cert.sans` | Its subject alternative names, each cut to 255 bytes (ending `…`) if longer. At most 100 are listed, and at most 8 KiB of them; a last entry `… (N more not recorded)` then says how many more there were |
| `cert.not_after` | When it expires |
| `cert.public_key_alg` | Its public key algorithm, such as `ECDSA-P256` |
| `cert.signature_alg` | The algorithm it was signed with, such as `ECDSA-SHA256` |
| `cert.issuer_cn` | Its issuer's common name, cut to 255 bytes (ending `…`) if longer |
| `cert.sha256` | Its SHA-256 fingerprint, in hex |
| `cert.covers_name` | Whether it covers the name sent as SNI (`yes` or `no`), by its DNS subject alternative names, or by its common name only if it has no DNS names; a wildcard covers one label. `null` when no SNI was sent |
| `assessment` | The verdict (see [Verdicts](#verdicts)) |
| `assessment.classification` | The fact behind the verdict; `null` when none applies |
| `assessment.tier` | The verdict: `GOOD`, `RECONFIGURE`, `UPGRADE` or `NOT_ASSESSED` |
| `assessment.tier_rank` | The verdict as a number, for sorting: 1, 2, 3 or 9 |
| `assessment.reason` | Why it has that verdict, ending with the next action for RECONFIGURE and UPGRADE, then any notes, such as an ECDSA P-256 key in the certificate chain |
| `assessment.p256_ca` | The strongest ECDSA P-256 CA-key finding in the chain `pqsweep` was served, the one its note gives: `none`, `root_inferred`, `higher`, `issuing_inferred` or `issuing` (see [What a result tells you](#what-a-result-does-and-doesnt-tell-you)). `null` when the endpoint wasn't assessed |
| `assessment.server_key_p256` | Whether the server certificate's own key is ECDSA P-256: `yes` or `no`; `not_tested` if no certificate was recorded. `null` when the endpoint wasn't assessed |
| `openssl_chain` | The `--openssl` cross-check of the served chain. `null` without `--openssl`, and for endpoints whose probes didn't complete (`status` other than `ok`) |
| `openssl_chain.result` | `agrees` (the same server certificate, and the same ECDSA P-256 findings), `disagrees` (the same server certificate, but different CA certificates, so the findings differ), `different_cert` (openssl was sent another server certificate, or `pqsweep` recorded none, so there is nothing to compare) or `failed` |
| `openssl_chain.error` | Why it failed; `null` otherwise. For example a timeout, openssl's exit status and the end of its error output, output with no certificates, or a server name that isn't a valid DNS name, which is never passed to openssl |
| `openssl_chain.tool` | What `openssl version` printed, such as `LibreSSL 3.3.6` |
| `openssl_chain.tool_path` | The openssl binary that ran |
| `openssl_chain.server_cert` | `same` or `different`: whether openssl was sent the server certificate `pqsweep` recorded, by SHA-256 fingerprint. `null` if it failed |
| `openssl_chain.p256_ca` | The strongest ECDSA P-256 CA-key finding from each copy of the chain. `null` if it failed |
| `openssl_chain.p256_ca.pqsweep` | From `pqsweep`'s copy: `none`, `root_inferred`, `higher`, `issuing_inferred` or `issuing`, as in the notes (see [What a result tells you](#what-a-result-does-and-doesnt-tell-you)) |
| `openssl_chain.p256_ca.openssl` | The same, from openssl's copy |
| `openssl_chain.server_key_p256` | Whether each copy's server certificate has an ECDSA P-256 key. `null` if it failed |
| `openssl_chain.server_key_p256.pqsweep` | `yes` or `no`; `not_tested` if `pqsweep` recorded no certificate |
| `openssl_chain.server_key_p256.openssl` | `yes` or `no` |
| `openssl_chain.certs` | The certificates openssl was sent, in the order sent (at most the first 16). Each has `subject` and `issuer` (RFC 4514 strings, cut to 255 bytes, ending `…`, if longer), `public_key_alg`, `signature_alg` and `sha256` (the fingerprint, in hex). `[]` if it failed |
| `probes` | How many TCP connections were made to the endpoint |
| `duration_ms` | How long the endpoint took, in milliseconds, including time spent waiting for its turn and any `--openssl` cross-check |
| `scanned_at` | When the endpoint was probed |
| `tool` | The `pqsweep` build that wrote the record |
| `tool.version` | Its version |
| `tool.go` | The Go version it was built with |

`error`, `fqdn`, `sni`, `cname_chain`, `cert.subject_cn`, `cert.issuer_cn`, `cert.sans` and the text in `openssl_chain` can carry text from a server, from DNS or from an external tool, and `inputs` text from a targets file. Control characters, invisible and bidirectional Unicode characters and invalid UTF-8 in them are written as visible escapes such as `\x1b` and `\u{202E}`, never raw, in every output.

<details>
<summary>Example record (from the loopback demo, run with <code>-delay 0</code>, on a development build)</summary>

```json
{
  "schema": "pqsweep/2",
  "inputs": ["127.0.0.1:37575"],
  "source": "input",
  "fqdn": null,
  "sni": null,
  "ip": "127.0.0.1",
  "port": 37575,
  "cname_chain": [],
  "dns": null,
  "scope": "in",
  "status": "ok",
  "error": null,
  "tls": {
    "max_version": "1.3",
    "versions": {"1.0": "no", "1.1": "no", "1.2": "yes", "1.3": "yes", "ssl3": "not_tested"},
    "confirmed_by": {"1.2": "crypto/tls", "1.3": "crypto/tls"}
  },
  "pq": {
    "default_group": "X25519MLKEM768",
    "groups": {
      "MLKEM1024": "no", "MLKEM512": "no", "MLKEM768": "no",
      "SecP256r1MLKEM768": "yes", "SecP384r1MLKEM1024": "yes", "X25519MLKEM768": "yes"
    },
    "confirmed_by": {
      "SecP256r1MLKEM768": "crypto/tls", "SecP384r1MLKEM1024": "crypto/tls", "X25519MLKEM768": "crypto/tls"
    },
    "classical_accepted": "yes"
  },
  "flags": {"large_clienthello_intolerance": "no", "mtls_required": "no", "legacy_tls": "no"},
  "cert": {
    "subject_cn": "demo.test",
    "sans": ["demo.test"],
    "not_after": "2026-12-09T02:52:00Z",
    "public_key_alg": "ECDSA-P384",
    "signature_alg": "ECDSA-SHA384",
    "issuer_cn": "demo.test",
    "sha256": "f0179d017c7172d89a83a0b391fea54b616c4a1855bb8982cd7f5cbed201e97d",
    "covers_name": null
  },
  "assessment": {
    "classification": "PQ_PREFERRED",
    "tier": "GOOD",
    "tier_rank": 1,
    "reason": "PQ preferred (X25519MLKEM768); classical also accepted",
    "p256_ca": "none",
    "server_key_p256": "no"
  },
  "openssl_chain": null,
  "probes": 9,
  "duration_ms": 40,
  "scanned_at": "2026-12-08T02:52:01.668341658Z",
  "tool": {"version": "v0.0.0-20261208025115-908ece458a58+dirty", "go": "go1.27.4"}
}
```

</details>

Some `jq` recipes:

```sh
# every endpoint that needs an upgrade, as host:port
pqsweep -f targets.txt | jq -r 'select(.assessment.tier == "UPGRADE") | "\(.fqdn // .ip):\(.port)"'

# count endpoints by verdict
pqsweep -f targets.txt | jq -r '.assessment.tier' | sort | uniq -c

# endpoints that still accept TLS 1.0 or 1.1
pqsweep -f targets.txt | jq -r 'select(.flags.legacy_tls == "yes") | "\(.fqdn // .ip):\(.port)"'

# endpoints whose chain has an ECDSA P-256 CA key, and the finding
pqsweep -f targets.txt | jq -r 'select(.assessment.p256_ca | . != null and . != "none") | "\(.fqdn // .ip):\(.port) \(.assessment.p256_ca)"'

# with --openssl: endpoints where openssl's copy of the chain disagrees, or it was sent another certificate
pqsweep --openssl -f targets.txt | jq -r 'select(.openssl_chain.result == "disagrees" or .openssl_chain.result == "different_cert") | "\(.fqdn // .ip):\(.port) \(.openssl_chain.result)"'

# with --openssl: each certificate served, as subject <- issuer [key]
pqsweep --openssl -f targets.txt | jq -r 'select(.openssl_chain.certs != null) | "\(.fqdn // .ip):\(.port)", (.openssl_chain.certs[] | "  \(.subject) <- \(.issuer) [\(.public_key_alg)]")'
```

## Flags

`pqsweep --help` prints the same list.

**Targets and discovery**

| Flag | Default | Meaning |
|---|---|---|
| `-f`, `--file FILE` | | Read targets from FILE (`-` for standard input) |
| `-p`, `--ports LIST` | `443` | Ports to probe, such as `443,8443,9000-9010` |
| `--scope FILE` | | In-scope IP addresses, CIDRs and ranges |
| `--include-out-of-scope` | | Also probe enumerated names outside `--scope` (except at loopback, private and other special-purpose addresses) |
| `--no-enum` | | Never enumerate subdomains of domain targets |
| `--active` | | Also brute-force subdomains with dnsx (needs `--wordlist`) |
| `--wordlist FILE` | | Wordlist for `--active` |
| `--resolvers FILE` | system | DNS resolvers to use instead of the system's, for pqsweep's own lookups and for dnsx |
| `--verify-dns RESOLVER` | | Off by default. Ask a second resolver (`IP` or `IP:port`, plain DNS) about the names marked `intercepted`, and only those, at most 10 a second, and not after 3 lookups in a row get no answer; probe what it answers instead, within `--max-hosts`. Those names are sent to it, including names you typed. Use a resolver that doesn't filter: some public ones do (Quad9's default service answers NXDOMAIN for names it blocks). A filter on the network path can rewrite plain DNS to any resolver, so the same answer from both doesn't prove it genuine |
| `--ipv6` | | Also resolve and probe IPv6 (AAAA) addresses of names |
| `--all-ips` | | Probe every resolved address, not just the first of each family |
| `--max-hosts N` | `65536` | Refuse to probe more than N endpoints (addresses × ports, names included) |
| `--force` | | Lift `--max-hosts` and allow IPv6 prefixes wider than /112 |
| `--strict` | | Stop on any invalid target |

**Speed and politeness**

| Flag | Default | Meaning |
|---|---|---|
| `-c`, `--concurrency N` | `100` | Endpoints probed at once |
| `--per-host N` | `2` | Connections at once to one IP address |
| `--parallel-probes N` | `1` | Probes at once for one endpoint. 1 is safest: some devices reset a second connection, which leaves that probe `inconclusive` |
| `--rate N` | `200` | New connections per second, up to 1000000; also the rate given to naabu and dnsx (0: no limit, and those tools use their own defaults) |
| `--connect-timeout DUR` | `2s` | Give up on a TCP connection |
| `--timeout DUR` | `5s` | Give up on a TLS handshake |
| `--quick` | | Same verdict, fewer handshakes. TLS 1.0/1.1 and spare key-exchange groups are reported `not_tested` |
| `--prescan SCANNER` | | Find open ports first with an external scanner (`naabu`) |

**Certificate chains**

| Flag | Default | Meaning |
|---|---|---|
| `--openssl` | | Also fetch each completed endpoint's served certificate chain with `openssl s_client` (one more connection each), and cross-check `pqsweep`'s reading of it. Disagreements are noted. It confirms what was served, not the path Chrome would build, and changes no verdict. See [Install](#install) for which openssl is used |

**Output**

| Flag | Default | Meaning |
|---|---|---|
| `--format MODE` | `auto` | Standard output: `auto` (a table on a terminal, JSON Lines when piped), `table`, `jsonl` or `csv` |
| `-o`, `--jsonl FILE` | | Also write JSON Lines to FILE |
| `--csv FILE` | | Also write CSV to FILE |
| `--sort ORDER` | `best` | Table and CSV order: `best` or `worst` first |
| `--show-unassessed` | | When enumerating, also show endpoints that couldn't be assessed in the table |
| `--colour MODE` | `auto` | `auto`, `always` or `never`; `NO_COLOR` is respected. `--color` works too |
| `--fail-on CONDITIONS` | | Exit 2 if any endpoint meets one of these, comma-separated: `amber` or `reconfigure` (RECONFIGURE or worse), `red` or `upgrade` (UPGRADE), `legacy` (TLS 1.0/1.1 enabled), `p256-ca` (the certificate chain has, or for its root looks to have, an ECDSA P-256 CA key, which Chrome intends to distrust), `intercepted` (a name wasn't assessed because its DNS answer looks like a filter's: a known block-page address, the unspecified address, the answer for names that can't exist, or one certificate covering none of 10 or more names at one address, which may instead be a front end's default certificate; with `--verify-dns`, only names the second resolver didn't clear). Apart from `intercepted`, a condition is never met by an endpoint that couldn't be assessed, or by an inconclusive check |
| `--no-progress` | | Don't show the progress bar and running results |
| `-q`, `--quiet` | | Only report errors on standard error |
| `-v`, `--verbose` | | Explain each endpoint that couldn't be assessed (not with `-q`) |
| `--version` | | Print the version and exit |

## Exit status

| Code | Meaning |
|---|---|
| 0 | The scan completed |
| 1 | Usage or configuration error, including a missing subfinder, dnsx, naabu or (with `--openssl`) openssl |
| 2 | A `--fail-on` condition was met |
| 3 | Interrupted, an output failed, or a fatal error. The results so far are written. A run that stops while it reads targets, enumerates or resolves names, or runs `--prescan`, has no results, and leaves existing `--jsonl` and `--csv` files as they were. |
| 4 | No endpoint could be assessed (all NOT_ASSESSED), and no `--fail-on` condition was met |
| 130 | Stopped at once by a second Ctrl-C (the shell's status for a process killed by SIGINT). The table and the CSV are not written; JSON Lines already written are kept. A second SIGTERM, SIGHUP or SIGQUIT stops it at once in the same way, with 143, 129 or 131. |

When more than one applies, 3 takes precedence over 2, and 2 over 4. So with `--fail-on intercepted`, a run in which every endpoint was intercepted exits 2, not 4.

`--fail-on` tests what was found, not what was proved absent. A condition is never met by an endpoint that couldn't be assessed (`NOT_ASSESSED`: unreachable, handshake failed, PQ probes inconclusive), and `legacy` is met only by `legacy_tls: yes`, not by `inconclusive` or `not_tested`. `intercepted` is the one condition met by `NOT_ASSESSED` endpoints: those whose status is `intercepted`. `p256-ca` is met by any of the four CA notes (see [What a result tells you](#what-a-result-does-and-doesnt-tell-you)), including the "may" and "inferred" ones, but not by the server-key note. So status 0 means "nothing that was assessed met a condition", not "every endpoint passed". Status 4 covers only the case where nothing at all could be assessed and no condition was met. For a strict gate, also check the summary line, or count `NOT_ASSESSED` rows in the CSV or JSON Lines.

On Ctrl-C, `pqsweep` says what it's doing, stops starting new probes, lets running ones finish within `--timeout`, writes everything it has, and exits 3. Before probing starts (while it reads targets from standard input, enumerates or resolves names, or runs `--prescan`), it stops at once and exits 3. Press Ctrl-C again to stop at once: that discards the table and the CSV, which are only written at the end, keeps the JSON Lines already written, and exits with status 130. A closed terminal or dropped SSH session (SIGHUP), SIGTERM and SIGQUIT are handled the same way, and any subfinder, dnsx, naabu or openssl that is running is stopped with it. An `--openssl` cross-check is stopped at once, not after the grace period, and none is started after Ctrl-C; the endpoint's own result stands, and its cross-check is recorded as failed (`interrupted`).

If an output fails, `pqsweep` stops early, still writes the other outputs, and exits 3. The table's summary line then says `stopped early by an error, partial` (after Ctrl-C it says `interrupted, partial`). For example, `| head` closes standard output early, and the `--csv` file is still written.

## How it works

"Post-quantum ciphersuites" is a misnomer. In TLS 1.3, PQ protection is negotiated in the **key-exchange group**, so `pqsweep` reports groups. It tests six:
- the three hybrids `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`;
- the three pure ML-KEM groups `MLKEM512`, `MLKEM768` and `MLKEM1024`.

The probes for one endpoint run one at a time by default (`--parallel-probes N` overlaps steps 3 and 4):

1. **Browser-like handshake:** it offers `X25519MLKEM768`, X25519, P-256 and P-384, much as current Chrome and Firefox do.
2. **Classical fallback:** if that handshake is dropped, a small classical handshake follows. If that one succeeds, the browser-like handshake is tried once more. If it is dropped again, and no larger handshake gets an answer later, something on the path is choking on the large PQ ClientHello (about 1.5 KB).
3. **One TLS 1.3 handshake per PQ group.**
4. **TLS 1.2, 1.1 and 1.0 checks.** A refused one is retried with [zcrypto](https://github.com/zmap/zcrypto), which still offers some things Go's TLS stack has dropped (SHA-1 signatures in TLS 1.2, which a few old servers need).
5. **A classical-only TLS 1.3 handshake,** used to tell "PQ only" from "PQ preferred".

`--quick` skips every probe that can't change the verdict.

No application data is sent. Certificates are recorded, not validated.

**DNS-filter block pages.** A filtering resolver (FortiGuard DNS filtering, for example) can answer for every name it blocks with the address of its own block page. Probed, that page gets a verdict like any server, and each blocked name would be reported with it. `pqsweep` looks for this in four ways, and marks the names it finds `intercepted`, `NOT_ASSESSED`, with a reason saying why:
- **A shared certificate that covers none of them.** For each address and port where at least 10 names are planned, the records of names whose certificate doesn't cover them are held back until every name planned there is in. If at least 10 distinct names got one certificate (by SHA-256 fingerprint) that covers none of them, and no name there got that certificate and is covered by it, those names are `intercepted`. A filter's block page looks like that, but so does a load balancer, ingress or hosting platform serving a default or misconfigured certificate, and the reason says it may be either. If the certificate is the FortiGuard block page's (common name `Fortiguard SDNS Blocked Page`), the reason names it; that name alone marks nothing, because any server can put it in a certificate. Inside `--scope` the names keep their verdicts, with a note, because the device is your own; the table still gets its summary line. A shared CDN address whose certificates cover each name doesn't trigger it. Names are resolved before anything is probed, so the count planned at each address is known in advance, and only records that could be in such a group wait.
- **Known block-page addresses.** An answer that is the FortiGuard block-page address (`208.91.112.55`) or one of the Cisco Umbrella block-page addresses (`146.112.61.104`–`108` and `110`), or the IPv4-mapped IPv6 form of any of these, marks even a single name, inside `--scope` too, and the name isn't probed. Sources: Fortinet's FortiOS 7.2.0 Administration Guide (DNS filter), and Cisco Umbrella's knowledge-base list of block-page addresses. Other filters' signatures aren't known to `pqsweep`.
- **The unspecified address.** An answer of `0.0.0.0`, `::` or `::ffff:0.0.0.0` is how sinkhole filters such as Pi-hole, AdGuard and NextDNS block a name, and a connection there reaches the scanning machine itself. It marks even a single name, typed or found, inside `--scope` too, and the name isn't probed.
- **A made-up name.** Before probing, `pqsweep` looks up one made-up name that can't exist (20 random letters as a top-level domain), and one under each domain it enumerates. If the resolver answers the first, it answers names that don't exist, and names resolving to that answer are `intercepted` and not probed, unless the answer is inside `--scope`. Under an enumerated domain, an answer means the domain has wildcard DNS: names found only by dnsx (`--active`) that resolve only there are dropped, with a warning, because they may not exist.

With `--verify-dns`, the names marked `intercepted`, and no others, are asked of the second resolver, at most 10 a second:
- **No such name:** the record becomes `nxdomain`. But if the configured resolver also gave the name addresses that didn't look suspect, those keep their records, and the suspect ones stay `intercepted` with a note: which resolver is right isn't known.
- **An address that can replace the suspect one:** it is probed, and `dns.resolver` says so. These probes count towards `--max-hosts` like any other. A name asked about after probing (one in a shared-certificate group) whose new answer would go over it isn't probed there, and stays `intercepted`, saying so; `--force` lifts this.
- **Anything else:** the name stays `intercepted`, and the reason says what it answered. An address can't replace the suspect one if it is the same address, the unspecified address, a known block-page address, the configured resolver's answer for names that can't exist, an address the name was already planned at, of the other address family only, or, for a name you didn't type, a special-purpose address outside `--scope`.

After 3 lookups in a row get no answer, the second resolver isn't asked again, and a warning says so. The lookups are plain DNS, which a filter on the network path (a FortiGate DNS-filter profile, for example) can intercept and rewrite whatever the resolver. So the same answer from both resolvers doesn't prove it genuine. For a shared-certificate group it makes a default or misconfigured certificate likelier than a filter, and the reason says so, unless the certificate is a known block page's.

**Interrupted runs.** Records held back for a group that wasn't decided when the run was cut short are never written with a verdict: a group already 10 strong is decided as usual, and the rest are `NOT_ASSESSED`, status `error`, saying that the run was interrupted before it could be decided. Inside `--scope`, where a group keeps its verdicts anyway, they keep them, and so does a record whose certificate covered another name at that address. Names whose `--verify-dns` replacement wasn't written keep their `intercepted` records.

**The ECDSA P-256 check** needs no extra handshakes. It uses the served chain from the same handshake as the recorded certificate. Starting at the server certificate, it finds each issuer among the certificates sent, by name and by checking the signature, so certificates sent out of order are put in order and ones that aren't on the path are ignored. It reads each CA's key directly. The one key not sent, usually the root's, is inferred from the signature it made on the topmost certificate sent:
- an RSA or Ed25519 signature isn't P-256;
- an ECDSA signature is two numbers, r and s, each smaller than the order of the signer's curve. A P-256 signature always fits in 256 bits. For a P-384 signer, the chance that both fit in 256 bits is about 2^-256. So a signature whose r and s both fit in 256 bits was made with a 256-bit curve, which in the public web PKI means P-256.

A self-signed server certificate has no CA, so it gets no CA note. Signatures made with SHA-1 or MD5, which Go's certificate library won't check, are checked here, so a CA certificate that merely has the issuer's name isn't taken for the issuer. Only the first 16 certificates sent are looked at, which keeps the work small whatever a server sends.

**The `--openssl` cross-check** runs after an endpoint's probes, for each endpoint whose probes completed (`status` `ok`):
- **Where it connects:** `openssl s_client -host ADDRESS -port PORT -showcerts`, to the address and port that were probed, with `-showcerts` so it prints every certificate the server sent. The name is never looked up again. `-servername` is added only when `pqsweep` sent SNI, with the same name, and only if it is a plain DNS name: letters, digits and hyphens, with no label starting with `-`, so nothing can reach openssl as an option. Names with underscores aren't passed either, because LibreSSL refuses them as SNI; the cross-check is then recorded as failed without connecting. Address targets get no SNI. `-host` and `-port` are used rather than `-connect` because LibreSSL's `s_client` doesn't accept the `[address]:port` form OpenSSL needs for IPv6; both accept `-host` and `-port`.
- **How it runs:** without a shell, with an empty standard input (`/dev/null`), so it ends once the handshake is done and sends no application data. Its connection waits for `--rate` and `--per-host` like any other, and counts in `probes`. It has `--connect-timeout` plus `--timeout` plus one second; then it, and any child process, is killed. On Ctrl-C it is killed at once: unlike a probe, it has no grace period. At most 1 MiB of its output is read.
- **What is read:** the PEM certificate blocks in the "Certificate chain" section openssl prints once the handshake is done, up to the `---` line that ends it, in order, at most the first 16, parsed with Go's certificate parser. Anything openssl prints after it, including data the server sends after the handshake, is ignored: a certificate there wasn't served in the handshake. openssl's own text, which differs between OpenSSL and LibreSSL and between versions, and its verification result are ignored: `pqsweep` makes an inventory, it doesn't validate.
- **The comparison:** the server certificates are compared by SHA-256 fingerprint, and openssl's copy of the chain goes through the same code as `pqsweep`'s own (`certKeys`), including Go's certificate parser. What is independent is the TLS client and how the list of certificates is taken off the wire, not the parsing or the P-256 rules. So in practice `disagrees` means openssl was sent the same server certificate but different CA certificates.
- **If openssl exits with an error after printing the chain**, as it does when the server requires a client certificate and refuses the rest of the handshake, the chain still counts.
- **If openssl fails** (a timeout, a refused handshake, unreadable output), the record says so and why. The probe's own result stands: a failed or interrupted cross-check never makes an endpoint `NOT_ASSESSED`.

## Performance and large sweeps

`pqsweep` already probes up to `-c` endpoints at once (default 100) across every CPU core. Running more copies or threads wouldn't help; it would only get around `--rate`. A full probe of one endpoint costs a few milliseconds of CPU. What decides the speed:

| Cost | Rough time | What helps |
|---|---|---|
| Addresses that don't answer (filtered or unused) | each waits `--connect-timeout` (2 s), divided by `-c` | `--prescan naabu`; `--connect-timeout 1s` on a LAN |
| Live endpoints | handshakes per endpoint ÷ `--rate` (200/s by default) | `--quick` (2 handshakes instead of 9 for a typical PQ-preferred server, 1 instead of 3 for TLS 1.2 only, 7 instead of 10 for TLS 1.3 without PQ); a higher `--rate` |
| A few endpoints over a slow link | each probe waits for the last | `--parallel-probes 4 --per-host 4` (about 2.5× faster at 50 ms round trip); avoid on small devices, which may reset the extra connections |

Take a /16 with 5% of addresses live:
- **At the defaults:** about 22 minutes, almost all of it waiting on dead addresses.
- **With `--prescan naabu --quick`:** about 6 minutes. naabu checks the 65,536 addresses at `--rate`, then only about 6,600 handshakes remain.
- **The same at `--rate 1000`:** under 2 minutes.

**For large sweeps of your own networks,** something like:

```sh
pqsweep 10.0.0.0/16 --prescan naabu --quick --rate 1000 -c 500
```

A large sweep spreads across many addresses, so `--per-host` and `--parallel-probes` don't need raising.

- **`--openssl`** adds one connection and one openssl process for each endpoint whose probes completed, run after its probes while it keeps its place in `-c`. Each takes about as long as one handshake, plus starting the process.
- **Politeness:** `--per-host` caps how many connections any one IP address sees at once (default 2), and `--rate` caps new connections per second across the whole run.
- **Memory:** the table and CSV keep every result in memory, about 2.5 KB per assessed endpoint, so roughly 160 MB for 65,536 endpoints. For very large sweeps, stream JSON Lines only (`--format jsonl`, no `--csv`).
- **Limits outside pqsweep:**
  - `-c` is lowered automatically to fit the open-file limit; `ulimit -n` raises that.
  - Very high rates can exhaust ephemeral ports, which shows up as `cannot assign requested address` (on Linux).
  - They can also fill NAT or firewall connection tables, or trip IDS/IPS alerts. Tell your network team before a big sweep.

## Known limitations

- **Key exchange only:** PQ certificates and signatures (ML-DSA) aren't assessed. The certificate's algorithms are recorded in the JSON Lines, and its chain is checked for ECDSA P-256 keys, nothing more.
- **The ECDSA P-256 check sees one handshake's chain:** a server with both an RSA and an ECDSA certificate picks one from what the client offers. `pqsweep`'s browser-like offer is close to Chrome's, but which certificate Chrome gets from every server stack hasn't been checked. Probes without SNI (address targets) may get a default certificate that real visitors never see, and behind a CDN or a TLS-inspecting proxy the chain is the edge's or the proxy's. Chrome builds its own certificate path, which is why a P-256 key above the issuing CA gets only a "may". How Chrome will treat locally installed or enterprise roots wasn't announced. In a private PKI, an inferred key on another 256-bit curve (such as brainpoolP256r1) would also be reported as P-256. The check has been tested only against chains made in its own tests; see [What a result tells you](#what-a-result-does-and-doesnt-tell-you).
- **The `--openssl` cross-check makes its own handshake.** openssl's offer differs from `pqsweep`'s browser-like one, and differs between OpenSSL and LibreSSL and between their versions. So a server with both an RSA and an ECDSA certificate may send openssl a different server certificate from the one `pqsweep` was sent. That is reported as `different_cert`, not as an error, and then neither confirms nor contradicts `pqsweep`'s finding. OpenSSL 3's default security level refuses some old endpoints (TLS 1.0 or 1.1, small RSA keys, SHA-1 signatures), which then show as `failed`. So do servers openssl can't negotiate with at all, such as PQ-only servers with a LibreSSL or an OpenSSL older than 3.5. openssl's own configuration (`OPENSSL_CONF`) applies. OpenSSL's help marks `-host` and `-port` "Use -connect instead"; OpenSSL 3.x still accepts them, and the tests would fail if a release stopped doing so. CI runs the cross-check against LibreSSL (macOS) and OpenSSL 3 (Linux and Homebrew), against test servers only; the IPv6 path is tested only where the machine has an IPv6 loopback.
- **Probes are run from outside the system:** `UPGRADE` for TLS 1.3 without PQ can't distinguish "software too old" from "PQ disabled in a capable stack".
- **`GOOD` describes this handshake path only:** a browser-like client got PQ on it. Other clients and other load-balancer members may differ. `--all-ips` probes every resolved address.
- **PQ-only servers:** a server that accepts only pure ML-KEM is `GOOD`, but today's browsers can't connect to it. The reason text says so.
- **SNI:** IP and subnet targets are probed without SNI, so servers that need SNI may answer with a default configuration.
- **Exotic groups:** a TLS 1.3 server offering only groups Go lacks (for example FFDHE or Brainpool) may be under-reported.
- **The pre-standard Kyber draft isn't recognised:** `X25519Kyber768Draft00` (0x6399), which browsers offered before `X25519MLKEM768`, isn't offered or tested. A server whose only PQ group is that draft reports as TLS 1.3 without PQ (`UPGRADE`).
- **Not covered:** STARTTLS, QUIC, DTLS and SSLv2. SSLv3 is `not_tested`.
- **CNAMEs:** only the final canonical name is recorded, not each CNAME hop.
- **DNS substitution that isn't detected:** a filter `pqsweep` has no signature for, sending fewer than 10 names to one address, isn't detected; one inside `--scope` is detected, but the verdicts are kept. That includes FortiGuard's block page served at an address other than `208.91.112.55` to fewer than 10 names: its certificate's name alone marks nothing. The made-up-name check asks one of the `--resolvers` servers, so with a mix of filtering and non-filtering resolvers it may ask one that doesn't filter. Nor is TLS inspection or any other interception on the network path that serves a certificate covering each name: the checks rest on whether the certificate covers the name, so such a device's verdict is reported as the endpoint's.
- **A shared certificate can be your own misconfiguration:** a load balancer, ingress or hosting platform that serves its default or a misconfigured certificate, one that covers none of the names, for 10 or more of your names at one address and port looks just like a block page. Those names are `intercepted` and `NOT_ASSESSED` unless the address is in `--scope`, so their real verdicts, UPGRADE ones included, drop out of `--fail-on` (except `intercepted`). `--verify-dns` normally gets the same answer for them, which leaves them `intercepted` (the reason then says a default or misconfigured certificate is likelier); listing the address in `--scope` keeps their verdicts.
- **DHE-only servers aren't detected:** no probe offers finite-field DHE cipher suites (`TLS_DHE_…`). A TLS 1.2-or-older server that accepts nothing else is reported as `NOT_ASSESSED`, `handshake failed: received TLS alert: …`, where `UPGRADE` would be the right verdict. Its record shows every TLS version as `no`, which there means "no handshake in common with pqsweep's probes", not "the server doesn't speak it". If old equipment shows up as `handshake failed`, check it with another tool such as `testssl.sh`.
- **Less-tested paths:** `MLKEM512`, `MLKEM768` and the retried TLS 1.2, 1.1 and 1.0 checks use zcrypto rather than Go's own TLS stack. These paths have had less interoperability testing, so a surprising result there is worth a second check.
- **A server can make zcrypto use CPU past `--timeout`, and hold up zcrypto probes of other endpoints:** zcrypto, which `pqsweep` uses for the pure ML-KEM groups (`MLKEM512`, `MLKEM768`) and the TLS ≤ 1.2 retries, checks signatures during the handshake and allows huge RSA exponents, so a server can make one handshake compute for minutes, which no timeout interrupts. `pqsweep` stops waiting for it at the timeout, records the probe as `inconclusive`, and makes no further zcrypto probe of that endpoint; the computation keeps a CPU core busy until it finishes or `pqsweep` exits. While abandoned handshakes take half the CPU cores (at least one), zcrypto probes of every endpoint are declined, and are `inconclusive`: an endpoint that would have been UPGRADE may show `NOT_ASSESSED` instead, which the table hides for names found by enumeration and `--fail-on red` doesn't count. Probes with Go's own TLS stack carry on. `pqsweep` warns when this starts, names the endpoints whose handshakes were abandoned at the end of the run, and counts the endpoints affected under the table's summary. Their `error` says "too many abandoned zcrypto handshakes"; scan them again without the endpoints named.
- **naabu's own configuration can still upload:** `pqsweep` sets `ENABLE_CLOUD_UPLOAD=false` for naabu, but doesn't override a dashboard or upload setting in naabu's own configuration file. Whether naabu would honour one there over the environment hasn't been checked. If you use `--prescan naabu`, check its configuration.

## Development

```sh
make check        # gofmt, go vet, staticcheck, then go test ./...
go test -race ./...
```

The table, CSV and JSON golden files under `testdata/` are generated from the tool's own assessment. After an intended change, regenerate them with `go test ./internal/report ./internal/model -update` and review the diff.

Development follows strict TDD. Every test runs against in-process servers on `127.0.0.1`, and nothing external is contacted. Smoke tests against public endpoints use the `live` build tag. They never run in CI, and they should only be run deliberately.

[`demo/`](demo/README.md) starts slow TLS servers on `127.0.0.1`, for trying the live view without scanning anything real. [`docs/img/demo.cast`](docs/img/demo.cast) is the source of the recording above; [`demo/README.md`](demo/README.md) explains how to re-record it.

## Licence

`pqsweep` is released under the BSD 3-Clause licence (see [`LICENSE`](LICENSE)). Third-party licences are listed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
