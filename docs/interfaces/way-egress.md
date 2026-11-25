# The egress relay: where a networked builder or test guest may fetch from

A control at run time on **where** a build fetches from (decision 10: the finished published
build and its tests fetch only from approved sources). A builder or test guest that is given the
network is to reach nothing but a small relay of this project on the build machine. The relay
lets through only connections to a fixed list of host and port pairs derived from the tree's
pins, records every connection, and its record fails the run on any refusal.

This is slice E0: the relay, its connector, its judge, the runner's helper and their host
suite. They are not yet wired into `tools/instance/boot.sh` or `tools/instance/run-instance.sh`;
until they are (slice E1), a guest with `WL_INSTANCE_NET=1` still has the emulator's ordinary
user network.

## The pieces

| File | What it is |
|---|---|
| `tools/egress-sources` | The one tracked place the lists come from: per list (named after a base) a pin file and the variables whose https addresses give the pairs. |
| `tools/egress-relay.py` | The relay (Python standard library only). |
| `tools/egress-connect.c` | The connector the emulator starts for each guest connection: it joins that connection to the relay's socket. |
| `tools/check-egress.py` | The judge of the relay's record. |
| `tools/instance/egress.sh` | The runner's helper: start, the socket, the emulator's option, seal, stop, judge. |
| `tests/way-egress/host_test.py` | The host suite (no guest, no network), run by `tests/way-tools/run.sh` (its part 14). |

At this tree the one list is `debian` (`snapshot.debian.org` port 443, from `WL_ARCHIVE_URL` and
`WL_ARCHIVE_SECURITY_URL` of `tools/instance/debian/image.env`); the retired earlier base has
none (its environment file left the tree, and `--print-list ubuntu` is refused):
`python3 -I tools/egress-relay.py --print-list <list>` prints it. A pin file whose variable is
not set once, as one plain quoted value, to an https address that names its host by a name
(and not port 0) refuses the list, and the relay does not start. A run is bound to its base's
list: the helper takes the base's word as the runner has it from its own selection
(`INSTANCE_DIST`), never a list or a path, and derives the list from `tools/egress-sources`; the
Debian base cannot reach the earlier base's host, nor the reverse.

## How a guest is meant to reach it (slice E1)

The emulator runs the guest's user network in its restricted mode, without IPv6, with one
forwarded address, `egress_netdev` printing the option:

    -netdev user,id=net0,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:3128-cmd:<run>/egress/connect <run>/egress/sock
    -device virtio-net-pci,netdev=net0

For every connection the guest opens to `10.0.2.100:3128` the emulator starts the connector with
that connection on its standard input and output; the connector connects to the relay's socket
and passes bytes both ways unchanged. It is a two-direction pump: guest to relay and relay to
guest, each with its own 64 KiB buffer and state (its source has ended; its destination is
closed). A direction reads only into its empty buffer, writes what it holds, and passes its end
on (a half-close) once its source has ended and nothing is held; a destination that fails ends
that direction only. One poll waits for what the two directions need, with one deadline, and no
read or write happens outside it. The connector ends when both directions are done, or on the
deadline; in no order of events does it drop a byte already on its way to a side that still
reads (the host suite runs every order of seven events, on two schedules).

The relay's end of stream is one of two closes, told apart. A **half-close**: the far host has
finished sending, the relay shut down only its sending side and still reads; the connector
passes the end on to the guest and keeps carrying the guest's bytes to the relay. A **full
close**: the relay has closed the connection (its socket hangs up); the guest's direction is
done at once (the relay reads nothing more), and the connector ends as soon as everything the
relay sent before its close has reached the guest. The promise on the slot, exactly: once the
relay's direction is done, a guest that is **silent for 5 s** (`CLOSE_SECONDS`) loses its
connection and its slot; a guest that keeps uploading keeps them, up to the idle bound and the
lifetime; a guest whose bytes the relay no longer reads is silent to the connector (it reads
nothing more from a guest it cannot deliver for) and loses them after those 5 s. After a
refusal (a full close) the slot is free as soon as the refusal has reached the guest.

Each connector is bounded in itself: at most 64 alive at once (each holds one of 64 lock files in
the socket's folder; released however it ends), the relay reached within 5 s, the relay's first
byte (or its end) within 45 s (the relay answers every request well within it), 600 s without a
byte moved either way, the 5 s above, and a lifetime of 6 h counted from when the relay has
been reached (an alarm set at the connector's start, 10 s longer, backs it). Every read and
write is non-blocking. Exit status: 0 when both directions are done, 1 on a failure other than
a closed peer (or the relay not reached), 2 called wrongly, 3 on the deadline, 4 without a free
slot.

The guest's package tools use the address as their proxy.

**What no connector can bound, and the rule for it.** The emulator starts one connector for each
connection the guest opens, before any code of this project runs; nothing inside the connector
can cap how often it is started. The bound is that the run ends. A connector that finds no free
slot, or cannot reach the relay, makes one mark in the socket's folder (`overflow`, made once,
its word `slots` or `unreached`; it never grows); the relay, while it runs, records it as one
`limit` line (`connector-slots`, `connector-unreached`) and ends. `egress_tripped` is true as
soon as that mark exists, the relay has recorded a limit, or the relay has ended for any reason
while the run goes on. **When it trips, the runner ends the guest at once; that, and only that,
bounds how many connectors a guest can make the emulator start.** The runner polls it while the
guest runs (slice E1).
A run would use the helper in a few lines:

    . "$HERE/egress.sh"
    egress_start "$RUN" "$INSTANCE_DIST" "$SECONDS_LIMIT" || fail "the egress relay did not start"
    ...  boot.sh with -netdev "$(egress_netdev)" -device virtio-net-pci,netdev=net0  ...
    while the guest runs:  egress_tripped && <end the guest now>
    egress_stop
    egress_judge "$ID" "$INSTANCE_DIST" || fault "egress: the run's network did not pass its record"

`egress_judge` folds the relay's exit status (and whether it was stopped) into the judge's one
verdict line: a relay that could not write its record out gives `FAIL` there, not only a failing
exit status.

A run with an offline phase (slice E3) calls `egress_seal` before it and goes on only when it
returns success: the relay's acknowledgement, written after every tunnel that was open has been
closed and has ended.

## What the relay enforces

- **Where it listens.** Only on a UNIX socket in a folder of this user that only this user may
  enter (mode 0700, not a link), at most 107 bytes long, made fresh; it refuses to start
  otherwise. It opens no network listener (the suite checks its sockets in the kernel's tables).
- **What it serves.** Only a tunnel request, `CONNECT <host>:<port> HTTP/1.1` (or 1.0), whose
  host is a name (no address, no trailing dot) and whose pair is on its list, compared whole.
  Everything else is refused with an HTTP status and recorded: another method (405), a malformed
  request or header (400), an unlisted pair (403). The request and its headers are read within
  4096 bytes, 32 header lines and a deadline for the whole of them (`--head-timeout`, 10 s): a
  request that is too long, has too many lines, stops or drips is refused (431, 408).
- **The addresses.** The name is resolved once on the build machine; every address it gives
  must be globally routable: not loopback, link-local, private, shared, reserved, multicast or
  unspecified, not in a range that embeds another address, and not one of the build machine's
  own addresses (read from the kernel's tables). One such address refuses the tunnel. The
  connection goes to an address so checked, never to the name again.
- **TLS.** The listed ports carry TLS. After the tunnel opens, the first bytes must be a TLS
  ClientHello (in one record or several, 16 KiB at most, within `--hello-timeout`) with exactly
  one server name, equal to the tunnel's host. Anything else closes the connection, and nothing
  of it reaches the host. The relay parses that one plain-text message and nothing after it: it
  never decrypts, and passes every byte on as it came.
- **Bounds.** Tunnels at once (`--max-concurrent`, 16), connections in all
  (`--max-connections`, 2000), bytes up and bytes down over the run (`--max-bytes-up` 256 MiB,
  `--max-bytes-down` 2 GiB; no byte past a bound is passed on), the run's duration
  (`--max-duration`, the helper passes the run's time limit). Reaching one is an event of its
  own kind, `limit`. The total bound ends the run's network: it is checked first, whatever state
  the relay is in (sealed or not), the relay records the first connection over it once, closes
  the tunnels still open and stops listening, so the record and the work stay bounded whatever
  the guest does after it. The bytes a line counts are those each send delivered, also when a
  send fails part way (that tunnel is then an `error`).
- **A guest that stalls.** A tunnel that carries nothing for `--idle-timeout` (60 s) is closed
  and recorded as `idle`, which is no failure: a client may keep a connection open between
  fetches. A send that cannot go on for that time (the side it goes to stopped reading) is the
  same, and meant to be: it is also recorded as `idle`, not as an `error`, as nothing failed but
  a reader's pace. What bounds a guest that opens tunnels and sends nothing, or stops reading, is
  the bound on tunnels at once and the run's duration.
- **The seal.** A barrier, on SIGUSR1 (`egress_seal`): from the signal on no connection is
  admitted; every tunnel open is closed; once each has ended the relay writes the
  acknowledgement, a `seal` line of reason `closed-all` (`incomplete` if one had not ended in
  5 s, which fails the run). `egress_seal` waits for that line, up to a deadline (10 s by
  default), and fails without it. A connection after the seal is refused (`sealed`).
- **The end.** The relay ends when the descriptor it watches reaches its end (the helper's
  pipe, held by the runner's shell and what it starts), when its parent goes away, when the
  duration bound is reached, or on SIGTERM, SIGINT or SIGHUP. It then closes every tunnel,
  removes its socket and exits; it runs with a core limit of 1 byte. The helper starts it under
  a time limit of its own as well.

It reads no environment variable, and no command-line flag lets a non-global address through.

## The record

`<run>/egress.log`, on the build machine, out of the guest's reach. One JSON object per line,
each written whole with one `write(2)` to a file opened for appending (it must not exist when
the relay starts). Fields: `seq` (0, 1, 2 ...), `time` (UTC, milliseconds), `kind`, `host`,
`port`, `up` and `down` (bytes), `reason`, and by kind `address`, `ms`, `pairs` and `pid`
(start), `open` (seal), `events` and `connections` (end).

| Kind | When |
|---|---|
| `start` | first line: the list and its pairs, the relay's process number |
| `allow` | a tunnel that ran, written when it ends, with its bytes and address; reason `closed`, `guest-closed`, `sealed`, `stopped` |
| `idle` | a tunnel closed after it carried nothing for the idle time, with its bytes |
| `error` | a tunnel whose transfer to or from the approved host failed (`send-failed`, `receive-failed`), with the bytes that did pass |
| `refuse` | a connection not let through, with its reason (`not-listed`, `not-a-tunnel`, `malformed-request`, `bad-authority`, `head-too-long`, `too-many-headers`, `head-timeout`, `non-global-address`, `own-address`, `not-tls`, `bad-hello`, `no-server-name`, `server-name-mismatch`, `hello-timeout`, `sealed`, `closed-early`, `internal-error`, ...) |
| `limit` | a bound reached: `concurrent`, `connections`, `bytes-up`, `bytes-down`, `duration` |
| `unreached` | an approved host that could not be reached (`resolve-failed`, `connect-failed`) |
| `seal` | the seal's acknowledgement (`closed-all` or `incomplete`), and how many tunnels it closed |
| `end` | last line: why the relay ended (`run-ended` or `signal` when a run ends as it should), the bytes and the connections of the run, and how many lines stand before it |

The relay's exit status says whether the record was written and written out to disk (4 when not);
`egress_judge` fails a run whose relay was not stopped or did not exit with 0, whatever the
record says.

## The judge

`python3 -I tools/check-egress.py --name <run> (--expect <host>:<port>... | --expect-none)
[--may-be-quiet] <record>` (the helper's `egress_judge` passes the base's pairs; `--may-be-quiet`
only as the caller's named argument). It reads the record with bounds (16 MiB, 100,000 lines,
4096 bytes a line) and fails closed: a missing, empty, linked, truncated (no end line, or a last
line without its line break), damaged or malformed record, a gap in the sequence, an end line
that miscounts its lines, whose byte totals are not the sums of the lines' bytes or whose count
of connections is not the number of connection lines; an end other than `run-ended` or
`signal` (a relay that never listened, whose parent went away, that hit a bound or could not
write its record); any `refuse`, `limit`, `unreached` or `error` line (a fetch that failed is not
hidden by another that worked); a seal that is not `closed-all`; a tunnel to a pair outside the
expected set or a relay list wider than it; with `--expect-none` any tunnel; without
`--may-be-quiet` a run in which no tunnel ran. `idle` and `seal` (`closed-all`) lines do not
fail the run. One verdict line on standard output:

    WAY-VERDICT egress/<run> PASS|FAIL lines=N tunnels=N refused=N limits=N unreached=N errors=N idle=N sealed=yes|no up=N down=N pairs=<host:port,...|->

the reasons on standard error; exit 0 (pass), 1 (fail), 2 (called wrongly).

## What it does not do

It is a control on where a build fetches from, and nothing more:

- after a valid TLS hello it does not look at what passes through the tunnel: a guest can speak
  any protocol to the SAME approved host and port, send it data and fetch whatever it serves,
  and cannot reach another host or port that way. What is fetched is judged by the archive's
  pins and signatures (`tools/instance/debian/check-run.sh`, the guest's own checks);
- traffic the emulator's restricted mode drops never reaches the relay and leaves no line in its
  record (slice E1 has a guest control for it);
- it does not by itself bound how often the emulator starts connectors: the runner must end the
  guest when `egress_tripped` says so. The first guest run (slice E1) must also show that real
  package traffic passes whole through both closes (an upload after the far host's half-close
  arrives whole; whether any client pauses for more than 5 s after a half-close, which would
  close its connection there); and it must prove that the runner ends the guest,
  with the measured number of connector starts between the trip and the guest's end;
- it does not confine the build machine's own fetchers (slice E4).

## The host suite

`python3 -B tests/way-egress/host_test.py [--tools <folder>] [<case>...]` (scratch under
`WL_TOOLS_TEST_SCRATCH`), about two and a half minutes; `--tools` runs the cases on another copy
of the four tools, to show what a case says of an earlier version. No guest and no network: the stand-in servers listen on `127.0.0.1` and the
relay on a socket in the scratch folder. The relay is started through a launcher the suite
writes into its scratch folder; it calls the relay's `main()` with a stand-in resolver, a dialer
that connects to the case's stand-ins alone, and the loopback exception (the exact address and
port pairs of those stand-ins). That exception exists only in the suite's own configuration:
the relay's command line has no flag for it and the relay reads no environment (a case shows
both), and the launcher replaces the socket module's lookup functions, its connection helper
and the socket's own connect, connect_ex, sendto and sendmsg with ones that refuse anything but
the stand-ins (a case shows a raw connect refused): for the code the suite runs (its cases and
the mutations of its table) no lookup or connection beyond them is made. It is an in-process
guard of this suite, not a sandbox for arbitrary code. The connector's waits are built shorter for its cases (`-D`),
and the suite checks that the shipped values stand in the source. Each case is listed in the suite's header. After the cases, every requirement of the
relay, of the connector and of the judge's rules is switched off in a copy of the tool and the
case written for it must then fail; a mutation whose text is no longer in the tool fails the
suite.
