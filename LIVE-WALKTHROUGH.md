# Live Walkthrough (verified 2027-01-01)

This is a real, as-performed walkthrough of every flag in this box,
written after actually building the Docker image via `docker build -f
docker/Dockerfile .`, running it with a test `CTF_SECRET`, and
answering each of the 10 analyst questions against the live container
using real log analysis. No flag below was read off disk as a
shortcut -- each was obtained by submitting a derived answer to
`/answer/<n>` and reading the `flag` field of the JSON response.

## Before you start

Build and run the box per the main [README](README.md#running-it):

```bash
docker build -t ctf-boxes/farwatch-noob-scanalert:latest -f docker/Dockerfile .
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 ctf-boxes/farwatch-noob-scanalert:latest
```

Download the log once and work from the local copy:

```bash
curl -s http://localhost:5000/firewall.log -o firewall.log
```

## Flag 1 -- total log lines

```
$ wc -l firewall.log
165 firewall.log
```

```
$ curl -s -X POST http://localhost:5000/answer/1 --data-urlencode "answer=165"
{"correct":true,"flag":"HLC{80d6e8fa22}"}
```

## Flag 2 -- loudest source IP

Count log lines per source IP -- this is the "busy isn't the same as
malicious" red herring the STORY warns about:

```
$ awk -F'src=' '{print $2}' firewall.log | awk '{print $1}' | sort | uniq -c | sort -rn | head -3
     55 198.51.100.77
     47 203.0.113.44
      3 198.51.100.39
```

`198.51.100.77` is loudest by raw count.

```
$ curl -s -X POST http://localhost:5000/answer/2 --data-urlencode "answer=198.51.100.77"
{"correct":true,"flag":"HLC{b0f3184944}"}
```

## Flag 3 -- distinct ports for the loud IP

```
$ grep "src=198.51.100.77" firewall.log | grep -oE 'dport=[0-9]+' | sort -u
dport=443
```

Just one distinct port -- 55 connections, all to 443. That's a single
heavy legitimate client (a health-check poller), not a scanner.

```
$ curl -s -X POST http://localhost:5000/answer/3 --data-urlencode "answer=1"
{"correct":true,"flag":"HLC{7d0206c919}"}
```

## Flag 4 -- IP touching the most distinct ports

Re-run the distinct-port count per source IP, this time sorting by
*distinct ports* rather than raw line count:

```
$ for ip in $(awk -F'src=' '{print $2}' firewall.log | awk '{print $1}' | sort -u); do
    n=$(grep "src=$ip " firewall.log | grep -oE 'dport=[0-9]+' | sort -u | wc -l)
    echo "$ip $n"
  done | sort -k2 -rn | head -3
203.0.113.44 47
198.51.100.39 3
198.51.100.38 3
```

`203.0.113.44` touched 47 distinct ports while generating only 47 log
lines total for itself -- every single connection went to a different
port. That's the actual scanner, quieter per-entry than the poller but
structurally very different.

```
$ curl -s -X POST http://localhost:5000/answer/4 --data-urlencode "answer=203.0.113.44"
{"correct":true,"flag":"HLC{5f0b144d76}"}
```

## Flag 5 -- how many distinct ports

Already computed above: 47.

```
$ curl -s -X POST http://localhost:5000/answer/5 --data-urlencode "answer=47"
{"correct":true,"flag":"HLC{e8f1b580b1}"}
```

## Flag 6 -- first entry timestamp

```
$ grep "src=203.0.113.44 " firewall.log | awk '{print $1}' | sort | head -1
2026-11-02T14:30:03Z
```

```
$ curl -s -X POST http://localhost:5000/answer/6 --data-urlencode "answer=2026-11-02T14:30:03Z"
{"correct":true,"flag":"HLC{28b970af56}"}
```

## Flag 7 -- last entry timestamp

```
$ grep "src=203.0.113.44 " firewall.log | awk '{print $1}' | sort | tail -1
2026-11-02T14:31:35Z
```

```
$ curl -s -X POST http://localhost:5000/answer/7 --data-urlencode "answer=2026-11-02T14:31:35Z"
{"correct":true,"flag":"HLC{2a7ee83886}"}
```

## Flag 8 -- the one allowed port

```
$ grep "src=203.0.113.44 " firewall.log | grep ALLOW
2026-11-02T14:31:15Z src=203.0.113.44 dst=10.0.5.10 dport=8080 proto=tcp action=ALLOW
```

Out of 47 attempts across 47 ports, exactly one (8080) got an ALLOW --
the one open door the scan actually found.

```
$ curl -s -X POST http://localhost:5000/answer/8 --data-urlencode "answer=8080"
{"correct":true,"flag":"HLC{81c62ffb57}"}
```

## Flag 9 -- confirm the benign heavy client

Submitting the poller's own IP back confirms it's correctly identified
as benign, not the attacker:

```
$ curl -s -X POST http://localhost:5000/answer/9 --data-urlencode "answer=198.51.100.77"
{"correct":true,"flag":"HLC{c60abfdb56}"}
```

## Flag 10 -- full identification

Combine the scanning IP (flag 4) and the one open port (flag 8) into
the required `<ip>:<port>` format:

```
$ curl -s -X POST http://localhost:5000/answer/10 --data-urlencode "answer=203.0.113.44:8080"
{"correct":true,"flag":"HLC{b47ad5c4d6}"}
```

All 10 flags obtained, no decoys to avoid (this box's "decoys" are
wrong analytical conclusions within the log itself, not separate
unscored flags).
