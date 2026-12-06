# demo: watch pqsweep's live view safely

`demo` starts a few dozen deliberately slow TLS servers on **127.0.0.1 only**, so you can watch pqsweep's progress bar and running results without scanning anyone else's systems.

Each round starts one server of each kind below, plus one closed port:

| Server | pqsweep's verdict |
|---|---|
| Go defaults (`X25519MLKEM768` preferred) | GOOD: PQ preferred |
| TLS 1.3 only, `X25519MLKEM768` only | GOOD: PQ only |
| `SecP256r1MLKEM768` and X25519, no `X25519MLKEM768` | RECONFIGURE: PQ supported, but browser-like clients get X25519 |
| TLS 1.3 with X25519 and P-256 only | UPGRADE: TLS 1.3 without PQ |
| TLS 1.2 only | UPGRADE: max TLS 1.2 |
| Closed port | NOT_ASSESSED (left out of the live window) |

## Running it

From the repository root, in one terminal:

```sh
go run ./demo > demo-targets.txt
```

It writes the addresses to `demo-targets.txt` and keeps serving until you press Ctrl-C.

In a second terminal:

```sh
go run ./cmd/pqsweep -f demo-targets.txt
```

The live view is drawn on standard error, so keep that on the terminal. It's off when standard error is redirected, with `-q` or `--no-progress`, or when JSON Lines or CSV go to the same terminal. With the defaults (12 rounds, 300 ms per handshake) a full scan takes about 75 seconds.

## Options

- `-n N`: rounds (default 12), so `5 × N` servers and `N` closed ports.
- `-delay DUR`: pause before each handshake (default `300ms`). Raise it for a slower scan, or use `0` for a fast one.

Things to try:
- `--quick`: fewer handshakes, so a much faster run.
- `--sort worst`: UPGRADE first in the final table.
- `--no-progress`: compare with the live view off.
- Press Ctrl-C mid-scan: the bar says `stopping`, pqsweep waits up to `--timeout` (5 s) for the probes already running, then erases the view and prints the partial results.

The certificate is self-signed and made fresh on each start. pqsweep records certificates but doesn't validate them, so that's fine. `demo-targets.txt` is listed in `.gitignore`.

## Re-recording the README animation

`docs/img/demo.gif` is made from a scan of these servers, and nothing else. Never record a scan of real hosts for the README: it would publish their names and weaknesses.

You need [asciinema](https://asciinema.org) 3 and [agg](https://github.com/asciinema/agg). From the repository root:

```sh
go build -o /tmp/pqsweep-rec/bin/pqsweep ./cmd/pqsweep
go run ./demo -n 4 > /tmp/pqsweep-rec/demo-targets.txt     # leave running; 4 rounds take about 25 s
```

In a second terminal:

```sh
cd /tmp/pqsweep-rec
cat > run.sh <<'SH'
#!/bin/sh
export PATH="$(pwd)/bin:/usr/bin:/bin" TERM=xterm-256color
printf '\033[1;32m$\033[0m pqsweep -f demo-targets.txt\n'
sleep 1
pqsweep -f demo-targets.txt
sleep 4
SH
chmod +x run.sh
asciinema rec --headless --window-size 140x32 --overwrite -q -c ./run.sh demo.cast
agg --idle-time-limit 2 --last-frame-duration 8 --font-size 14 --theme github-dark demo.cast demo.gif
```

Recording `run.sh` rather than a shell keeps your prompt, host name and paths out of the recording. Before copying `demo.cast` and `demo.gif` into `docs/img/`, watch the GIF through and check that `grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' demo.cast | sort -u` prints only `127.0.0.1`.
