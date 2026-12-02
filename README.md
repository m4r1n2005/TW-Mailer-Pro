# TW-Mailer Pro — implementation reference

C++17 adaptation of the existing TW-Mailer Basic project. The original GitHub repository was reviewed but not changed. The reference keeps its command handlers, Message structure, sendAll/sendLine functions and numeric per-message .mail file layout. The implementation is reorganized and simplified for Pro; it is not a byte-for-byte patch.

**Course rules:** This version was produced with AI assistance. The assignment requires understanding the entire submitted implementation, mandatory code review, and compliance with the course's AI rules. Use this as a reference and verify permitted use with your supervisor before submitting. Do not claim unperformed tests or unaided authorship.

## Build and run (Linux / Kali / Ubuntu)

```sh
sudo apt update
sudo apt install build-essential libldap2-dev ca-certificates
make clean
make all
```

The included executables are x86-64 Linux binaries built in the development container. Rebuild them on your own Linux machine to match its LDAP and C++ runtime versions.

Terminal 1:

```sh
./twmailer-server 5000 mail-spool
```

Terminal 2:

```sh
./twmailer-client 127.0.0.1 5000
```

The server listens on all IPv4 interfaces; the client accepts a numeric IPv4 address as specified by Basic. Use an isolated, trusted or FH-approved network. The assignment's client-to-mailer protocol transmits passwords in plain text, so never expose it publicly or use it across an untrusted network. The LDAP connection uses mandatory StartTLS with certificate verification. Never disable verification to make it work.

The client starts with LOGIN and QUIT. After LOGIN succeeds, enter SEND, LIST, READ, DEL or QUIT. To SEND, enter recipient username, subject and body lines; finish with a dot on its own line. The recipient need not be online. For READ or DEL, first use LIST and enter a current 1-based position.

## FH LDAP authentication

The production server uses OpenLDAP. There is no test-password override or mock login mode in that binary.

The revised `twmailer-ldap.cpp` uses direct LDAP bind with the DN pattern from lecture `LDAP.pdf`, slide 34:

```text
uid=<username>,ou=People,dc=technikum-wien,dc=at
```

The endpoint is `ldap.technikum-wien.at:389`. The server validates the username, establishes verified StartTLS, constructs the DN and calls `ldap_sasl_bind_s()` using the supplied password. Anonymous directory search is not needed: the live FH server rejected it with `Insufficient access`. Passwords are never stored. Install the trusted university CA if required; do not disable certificate checks.

Access requires the FH internal network or an approved VPN configuration that also reaches Kali. Check connectivity with:

```sh
getent hosts ldap.technikum-wien.at
nc -vz -w 5 ldap.technikum-wien.at 389
```

On 2 December 2026, a real FH student LOGIN returned `OK` in Kali using the direct-bind DN template. This verified connectivity, StartTLS and the DN pattern for that account. The subsequent source simplification makes that pattern the default and removes the environment-variable requirement. After applying that change, rebuild and retest without `TWMAILER_LDAP_DN_TEMPLATE`:

```sh
unset TWMAILER_LDAP_DN_TEMPLATE
make clean
make all
./twmailer-server 5000 mail-spool
```

Start the client in another terminal and use LOGIN with your own FH credentials. The revised build's live login still needs confirmation. Use only accounts you are authorized to use; do not repeatedly fail real credentials to test the blacklist.

## Files

| File | Responsibility |
| --- | --- |
| `twmailer-common.hpp/.cpp` | Message and Connection structs, partial sends, buffered line reads, body framing, validation, mutex scope guard |
| `twmailer-server.cpp` | IPv4 listening socket, detached pthread workers, session authorization, command handlers, persistent inbox operations |
| `twmailer-client.cpp` | Terminal interface, numeric IPv4 connect, LOGIN and mail commands |
| `twmailer-auth.hpp/.cpp` | Shared per-(username, IP) failure counters and persistent IP blacklist |
| `twmailer-ldap.cpp` | Production direct LDAP bind over StartTLS |
| `Makefile` | `all`, `clean`, optional `test` |
| `twmailer-server`, `twmailer-client` | Linux executables |
| `twmailer_pro_protocol.pdf` | Two-page architecture and protocol description |
| `tests/` | Separate mock authenticator, integration tests, actual local test results |

## Wire protocol

Each row below represents literal newline-terminated fields. The `.` line ends a body. There is no length prefix, no null terminator, and no extra blank line required. READ and DEL numbers are 1-based positions in the currently sorted inbox. QUIT has no reply.

| Request | Successful response | Error |
| --- | --- | --- |
| `LOGIN\nusername\npassword\n` | `OK\n` | `ERR\n` |
| `SEND\nreceiver\nsubject\n<body lines>\n.\n` | `OK\n` | `ERR\n` |
| `LIST\n` | `count\n` then exactly count subject lines | Close on storage failure (no error format specified) |
| `READ\nnumber\n` | `OK\nsender\nreceiver\nsubject\n<body lines>\n.\n` | `ERR\n` |
| `DEL\nnumber\n` | `OK\n` | `ERR\n` |
| `QUIT\n` | Connection closes | — |

For an empty body the dot follows the subject newline directly. The implementation also accepts CRLF, normalizing the final CR on each line. A dot on a line by itself is reserved; the specification does not define dot escaping. Other dots are ordinary text.

**READ ambiguity:** Pro says the successful response contains the complete message "as defined in SEND", but its SEND request omits the sender. This reference preserves Basic's complete READ response (sender, receiver, subject, body), so the recipient can see the authenticated sender. Confirm with the supervisor. If the expected READ response is strictly the Pro SEND fields, remove the sender line in both `handleRead()` and `clientRead()` and adjust the tests/documentation. Sender metadata must still be stored.

**Authorization:** Successful LOGIN is required before all mail commands, including LIST. An unauthorized or unknown command receives ERR and closes the TCP connection to prevent stream desynchronization. A second LOGIN on the same authenticated connection is rejected after consuming its two fields. A disconnected user needs to log in again. LOGIN does not issue tokens; every worker stores its own username and authenticated flag.

## Persistent data and synchronization

The server creates `mail-spool/username/1.mail`, `2.mail`, etc. Each file stores the authenticated sender, receiver and subject on separate lines, then the body. `blacklist.txt` contains failure-count records and absolute expiration timestamps; no credentials are stored. Failure counts are scoped by username + peer IPv4 address and survive reconnects/restarts; successful authentication resets that pair. The third invalid-credential attempt creates an IP-wide 60-second login block and clears that IP's counters. Login during a block does not extend it. LDAP service errors do not count as credential failures. Invalid usernames outside the permitted 1–8 lowercase alphanumeric format are rejected before contacting LDAP. Previously authenticated sessions are not revoked by a later login block; new logins from the blocked IP are denied. A persistence write failure disables new logins until restart.

A single mail mutex covers each complete directory/file operation. The ID is chosen and the complete mail is written to a temporary file before renaming it while the lock is held. LIST reads only headers. READ copies a message into memory before replying. No socket I/O is performed under the mail lock. A separate auth mutex protects the complete login check, LDAP call and state update, preventing overlapping attempts from evading the block. The simple choice serializes LDAP logins; OpenLDAP timeouts are configured. The worker's socket and receive buffer are local. pthread attributes create workers already detached, avoiding a separate detach race. `MutexGuard` is a small C++ scope guard that calls pthread lock/unlock in its constructor/destructor, preventing missed unlocks on early returns.

The mailbox numbers are current sorted positions, not immutable global message IDs. Deletion can change subsequent positions, so LIST again before READ/DEL when a mailbox may have changed. The implementation uses one server process per private spool directory; it does not coordinate two independent servers writing to the same spool. Run the server as an unprivileged user, keep the spool private, and do not manually edit it while running. Temporary-file rename protects against exposing incomplete files on ordinary process interruption; no full power-loss durability guarantee (fsync) is claimed. Mailbox file format remains compatible with Basic, except that new bodies retain their trailing newline and empty lines more precisely.

## Optional automated verification

Python is only used by the optional test runner, not by the C++ client or server. To run it, install Python separately:

```sh
sudo apt install python3
make test
```

This builds a **separate** test server in `tests/test-server` using `tests/mock-ldap.cpp`. It uses synthetic users and credentials exclusively on loopback. `make all` builds the genuine LDAP-linked server instead. The Python script checks protocol, authorization, client UI, large messages, invalid inputs, simultaneous clients, persistence, mixed concurrent mail operations, three-attempt lockout and restart persistence. The expiration test simulates time passing by replacing the saved expiry while stopped; it checks the actual 60-second timestamp but does not wait a full minute. No real FH credentials were used. `tests/TEST_RESULTS.txt` records the successful development-container run. All 14 test groups also passed on the user’s Kali machine before the direct-bind source simplification.

## Before submission

- Confirm the course permits your use of this AI-assisted reference; understand and, as required, implement/adapt the code yourself.
- Rebuild on the target Linux environment and run `make test`.
- Retest live LOGIN after the direct-bind source change, using an authorized account. The previous direct-bind configuration successfully authenticated one FH student account. Confirm the READ wire format with the supervisor.
- Run a live lockout-expiration test using synthetic test credentials rather than repeated failures against university LDAP.
- Use `make clean && make all` to produce the two target executables; clean removes binaries but not the spool.
- Include commented source, Makefile, the two real executables and the two-page PDF. Do not hand in the generated mock test executable as production. The mandatory code review must be completed.
