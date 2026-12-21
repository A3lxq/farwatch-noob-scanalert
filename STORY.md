# Scan Alert

Your first shift at Northbeacon Security Operations starts with a
queue, not a crisis: the overnight firewall log from a small client's
edge gateway, flagged by nobody, waiting for a human to actually read
it.

Your supervisor's only advice: "Busy isn't the same as malicious. Read
the whole hour before you decide who the bad actor is." It's a fair
warning -- the log's loudest IP by far is a monitoring poller nobody
remembered to document, hammering the same port every few seconds,
looking exactly like the kind of thing a junior analyst flags and
escalates by mistake.

Underneath that noise, quieter and far less frequent per entry, is
something that actually matters: one address trying dozens of
different doors in under two minutes, and finding exactly one of them
answering.

That's the job. Not reacting to volume -- reading the log closely
enough to tell the two apart, and reporting exactly what you found.
