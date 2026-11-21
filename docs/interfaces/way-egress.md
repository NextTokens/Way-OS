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

At this tree the lists are `debian` (`snapshot.debian.org` port 443, from `WL_ARCHIVE_URL` and
`WL_ARCHIVE_SECURITY_URL` of `tools/instance/debian/image.env`) and `ubuntu`
(`snapshot.ubuntu.com` port 443, from `WL_ARCHIVE_URL` of `tools/instance/image.env`):
`python3 -I tools/egress-relay.py --print-list <list>` prints them. A pin file whose variable is
not set once, as one plain quoted value, to an https address that names its host by a name
refuses the list, and the relay does not start.

## How a guest is meant to reach it (slice E1)

The emulator runs the guest's user network in its restricted mode, without IPv6, with one
forwarded address, `egress_netdev` printing the option:

    -netdev user,id=net0,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:3128-cmd:<run>/egress/connect <run>/egress/sock
    -device virtio-net-pci,netdev=net0

For every connection the guest opens to `10.0.2.100:3128` the emulator starts the connector with
that connection on its standard input and output; the connector connects to the relay's socket
and passes bytes both ways unchanged. The guest's package tools use the address as their proxy.
A run would use the helper in a few lines:

    . "$HERE/egress.sh"
    egress_start "$RUN" "$INSTANCE_DIST" "$SECONDS_LIMIT" || fail "the egress relay did not start"
    ...  boot.sh with -netdev "$(egress_netdev)" -device virtio-net-pci,netdev=net0  ...
    egress_stop
    egress_judge "$ID" || fault "egress: the run reached what its list does not hold"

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
  (`--max-duration`, the helper passes the run's time limit), a tunnel idle for
  `--idle-timeout` (60 s) is closed. Reaching one of the first five is an event of its own kind,
  `limit`.
- **The seal.** On SIGUSR1 (`egress_seal`) every tunnel open is closed and every new connection
  refused (`refuse`, `sealed`).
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
| `allow` | a tunnel that ran, written when it ends, with its bytes and address; reason `closed`, `idle`, `sealed`, `stopped` |
| `refuse` | a connection not let through, with its reason (`not-listed`, `not-a-tunnel`, `malformed-request`, `bad-authority`, `head-too-long`, `too-many-headers`, `head-timeout`, `non-global-address`, `own-address`, `not-tls`, `bad-hello`, `no-server-name`, `server-name-mismatch`, `hello-timeout`, `sealed`, `closed-early`, `internal-error`, ...) |
| `limit` | a bound reached: `concurrent`, `connections`, `bytes-up`, `bytes-down`, `duration` |
| `unreached` | an approved host that could not be reached (`resolve-failed`, `connect-failed`) |
| `seal` | the seal, and how many tunnels it closed |
| `end` | last line: why the relay ended, the bytes, and how many lines stand before it |

## The judge

`python3 -I tools/check-egress.py --name <run> (--expect <host>:<port>... | --expect-none)
[--may-be-quiet] <record>` (the helper's `egress_judge` passes the list's pairs). It reads the
record with bounds (16 MiB, 100,000 lines, 4096 bytes a line) and fails closed: a missing,
empty, linked, truncated (no end line, or a last line without its line break), damaged or
malformed record, a gap in the sequence or an end line that miscounts; any `refuse` or `limit`
line; a tunnel to a pair outside the expected set or a relay list wider than it; with
`--expect-none` any tunnel; without `--may-be-quiet` a run in which no tunnel ran. `unreached`
and `seal` lines are counted and do not fail the run. One verdict line on standard output:

    WAY-VERDICT egress/<run> PASS|FAIL lines=N tunnels=N refused=N limits=N unreached=N sealed=yes|no up=N down=N pairs=<host:port,...|->

the reasons on standard error; exit 0 (pass), 1 (fail), 2 (called wrongly).

## What it does not do

It is a control on where a build fetches from, and nothing more:

- it does not inspect what passes through a tunnel to an approved host: what is fetched is
  judged by the archive's pins and signatures (`tools/instance/debian/check-run.sh`, the guest's
  own checks), and a guest can still send data to an approved host;
- traffic the emulator's restricted mode drops never reaches the relay and leaves no line in its
  record (slice E1 has a guest control for it);
- it does not confine the build machine's own fetchers (slice E4).

## The host suite

`python3 -B tests/way-egress/host_test.py [<case>...]` (scratch under `WL_TOOLS_TEST_SCRATCH`),
about two minutes. No guest and no network: the stand-in servers listen on `127.0.0.1` and the
relay on a socket in the scratch folder. The relay is started through a launcher the suite
writes into its scratch folder; it calls the relay's `main()` with a stand-in resolver, a dialer
that connects to the case's stand-ins alone, and the loopback exception (the exact address and
port pairs of those stand-ins). That exception exists only in the suite's own configuration:
the relay's command line has no flag for it and the relay reads no environment (a case shows
both), and the launcher replaces the socket module's lookup and connection functions with ones
that refuse, so no lookup or connection beyond the stand-ins can be made even by a mutated
relay. Each case is listed in the suite's header. After the cases, every requirement of the
relay, of the connector and of the judge's rules is switched off in a copy of the tool and the
case written for it must then fail; a mutation whose text is no longer in the tool fails the
suite.
