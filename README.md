# Farwatch -- Scan Alert (Noob tier)

![banner](banner.jpeg)

**Difficulty: Noob tier.** The first box of **Farwatch**, a new 8-tier
game -- a separate ladder from every other game on this platform, and
the one genuinely *defensive* game here: you play a SOC analyst at
Northbeacon Security Operations, not an attacker. There is no live
exploitation anywhere in this box.

This box: a synthetic firewall deny/allow log covering one hour at a
small company's edge gateway. Most of the traffic is background noise.
One IP is a heavy but entirely legitimate single-service client (a
health-check poller) -- a deliberate red herring. One IP is running a
real port scan. 10 questions walk you through correctly separating the
two and identifying the one port the real attacker found open. Each
correct answer reveals that step's flag.

> See [`STORY.md`](STORY.md) for the case file.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
backend) -- this repo holds the box's own source, which the orchestrator
pulls in as a git submodule under its own
`boxes-src/farwatch-noob-scanalert/`.

To build and run it standalone for testing (run from this repo's root):
```bash
docker build -t ctf-boxes/farwatch-noob-scanalert:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/farwatch-noob-scanalert:latest
```
Then visit `http://localhost:5000/`.

It's also available as a standalone VM/OVA -- see [`vm/README.md`](vm/README.md).

## Flags

10 scoring flags, no decoys (the "decoys" in this box's design are
decoy *answers* within the analysis itself, not unscored bonus flags).
Flags follow the platform-wide scheme: `HLC{HMAC-SHA256(secret,
"farwatch-noob-scanalert:<n>")[:10]}`. The live orchestrator injects a
fresh per-team `CTF_SECRET`; the standalone VM/OVA uses one fixed
secret recorded (gitignored) in `organizer/release-secret.txt` -- use
`organizer/verify.py` to check a submitted flag against it.
