# recursive-dns-resolver-rust

**A recursive DNS resolver written from scratch in Rust: it starts at the root servers, follows referrals down to the answer, and refuses forged replies.** No DNS libraries. The packet encoder and decoder, the resolution algorithm, the cache and the transport are all in this repo, on top of the Rust standard library. The one dependency is `getrandom`, for query IDs and source ports.

It is built to show what happens underneath `dig +trace`: how a name is resolved one referral at a time, what glue is and what goes wrong without it, why a big answer moves from UDP to TCP, and what stops someone off-path from poisoning a resolver's cache.

```text
$ dnsr resolve www.github.com A --trace --repeat 2
;; www.github.com. A @198.41.0.4 (a.root-servers.net.) zone . 53.6 ms -> referral to com. (13 NS, 26 glue)
;; www.github.com. A @192.41.162.30 (l.gtld-servers.net.) zone com. 194.1 ms -> referral to github.com. (8 NS, 2 glue)
;; www.github.com. A @205.251.193.165 (ns-421.awsdns-52.com.) zone github.com. 9.4 ms -> CNAME github.com.
;; github.com. A cache hit: 1 record(s)
;; www.github.com. A: NOERROR
www.github.com.                3600   IN  CNAME  github.com.
github.com.                    59     IN  A      20.6.7.17
;; run 1: 258.172 ms, 3 queries sent

;; www.github.com. A cache hit: CNAME github.com.
;; github.com. A cache hit: 1 record(s)
;; www.github.com. A: NOERROR
www.github.com.                3599   IN  CNAME  github.com.
github.com.                    59     IN  A      20.6.7.17
;; run 2: 0.014 ms, 0 queries sent
```
(Real output from 2026-11-19. github.com's server sent the CNAME together with the target's A record. The A record is inside its own zone, so it was cached, and chasing the CNAME needed no more queries.)

**Status:** the offline test suite (45 tests) passes locally on Windows, and the live test resolves real names. The CI workflow has **not run on GitHub yet**. See [Limits](#limits-and-next-steps).

## How a name gets resolved

```text
resolve(name, type)
  │
  ├─ cache: RRset? CNAME? NXDOMAIN / NODATA still within its negative TTL? ──► answer, 0 packets
  │
  ├─ start at the deepest cached delegation above the name (else the 13 root servers)
  │
  └─ loop (at most 16 referrals):
       ask one server of the current zone over UDP (random ID, random source port, EDNS 1232)
         │  timeout / SERVFAIL / REFUSED / lame answer ──► next address, then next server
         │  TC=1 ──► same question again over TCP
         ▼
       answer for (name, type)          ──► cache, return
       CNAME at name                    ──► cache, restart at the target (≤ 8 links, loop check)
       NXDOMAIN + SOA                   ──► negative-cache for min(SOA TTL, SOA MINIMUM), return
       NS for a zone below this one     ──► referral: take the glue that is in bailiwick, cache it,
                                            and resolve NS names that came without glue (nested
                                            lookup, ≤ 6 deep, with dependency-loop detection)
       NOERROR, no answer, SOA          ──► NODATA, negative-cache per type, return
```

| Module | What it does |
|---|---|
| `src/wire.rs` | RFC 1035 messages: header, questions, A/AAAA/NS/CNAME/SOA/MX/TXT/PTR records, unknown types as opaque bytes (RFC 3597), EDNS(0) OPT. Name compression in both directions. |
| `src/net.rs` | One query to one server: UDP from a random port, TCP fallback on TC=1, and response matching (source, ID, question). |
| `src/resolver.rs` | Iterative resolution, bailiwick rules, limits, the trace. |
| `src/cache.rs` | TTL cache for RRsets plus RFC 2308 negative caching. TTLs count down; size is bounded. |
| `src/server.rs` | `dnsr serve`: a UDP server on localhost that answers stub queries with RA=1. |

## Why it checks every reply: the spoofing defence

A resolver sends a question over UDP and waits. Anyone on the internet can send packets to that socket, and UDP has no handshake, so the source address proves nothing. An off-path attacker who can't see our traffic can still try to land a forged reply before the real one. If one is accepted, the forged record goes into the cache and every user of the resolver is sent to the attacker's address until the TTL runs out. That is the Kaminsky attack (2008).

What the forger has to get right, and what we do about each part:

| The forged reply must… | Defence here |
|---|---|
| reach the port we sent from | each query uses a new socket on a **random port** in 1024–65535, chosen with OS randomness (`getrandom`), not the OS's ephemeral port, which some systems hand out sequentially |
| carry our **16-bit query ID** | random per query, from the same source |
| come from the server's address and port | `recv_from` source must equal the server we asked |
| echo the **exact question** (name, type, class) | compared case-insensitively; QR must be set |
| be for a name the server is responsible for | **bailiwick**: only records inside the queried zone are used or cached, so a server for `example.com` can't plant records for `bank.com` |

With random ports and IDs, a blind attacker has to guess about 64,511 × 65,536 ≈ 4.2 billion combinations per query, instead of 65,536. A packet that fails any check is dropped and the resolver **keeps listening** until its timeout. If a junk packet made it give up instead, an attacker could block resolution just by sending junk.

**The test shows the defence is what blocks the attack.** In `tests/hierarchy.rs` the fake `example.test` server sends 50 forged replies with wrong IDs (poisoned address `6.6.6.6`) just before its real answer:

- `forged_replies_with_wrong_id_are_dropped`: the resolver returns the real `192.0.2.10`, and the trace shows `[dropped 50 mismatched packets]`.
- `without_response_matching_the_same_attack_poisons_the_cache`: the same attack, with `QueryOptions::insecure_accept_any_response = true` (a switch that exists only for this test and turns off the source, ID and question checks). The resolver returns `6.6.6.6`, and the **next lookup is a cache hit for the poisoned record**.

Three more tests cover the other checks: a forged reply with the right ID but the wrong question, one from the right host but the wrong source port, and an out-of-bailiwick record slipped into a CNAME answer. Each one is dropped or ignored.

## Other things a hostile or broken network can do

| Problem | What stops it |
|---|---|
| Compression pointer loop (`C0 0C` pointing at itself, two names pointing at each other) | a pointer must point **strictly before** the start of the label run that contains it, so every jump moves backwards and the chain must end; at most 32 jumps on top |
| Name that decompresses to more than 255 bytes, label over 63 | checked while decoding, across pointers |
| Section counts that lie (`ANCOUNT = 65535` in a 40-byte packet) | nothing is pre-allocated from counts; every read is bounds-checked |
| RDATA that doesn't match RDLENGTH | known types must fill RDLENGTH exactly |
| Server that times out | per-query timeout (1.5 s default), then the next address, then the next server |
| Lame server (REFUSED, SERVFAIL, referral up or sideways) | treated as a failure; next server |
| NS names with no glue | resolved first as a nested lookup; an NS name *inside* the zone being delegated with no glue can't be found and is skipped |
| `a.test`'s servers are in `b.test` and `b.test`'s are in `a.test` | dependency-loop detection (a name already being resolved further up is skipped), nesting ≤ 6 |
| CNAME loops and long chains | loop detection, ≤ 8 links |
| Answers bigger than the UDP buffer | EDNS(0) asks for 1232 bytes; on TC=1 the query is repeated over TCP |
| A stale cached delegation | if every server of a cached zone fails, start again from the root once |

## Measured results

All numbers come from runs on 2026-11-19 (Windows 11, Rust 1.99.1, `x86_64-pc-windows-gnu`).

**Tests: 45 pass, 0 fail** (`cargo test`), plus one live test that is ignored by default:

| Suite | Tests | What it covers |
|---|---|---|
| unit (`src/`) | 17 | name parsing and limits, byte-exact query encoding, compression, pointer loops, forward pointers, 40-pointer chains, 256-byte names, RDLENGTH mismatch, round trip of every type; cache TTL countdown, RRset min-TTL, RFC 2308 negative TTL, NODATA per type, size bound |
| `tests/packets.rs` | 7 | **12 real packets** captured from a root server, a `.com` server and 8.8.8.8 (`tests/fixtures/*.hex`): root and TLD referrals, A, AAAA, MX, CNAME, SOA, TXT, NS, NXDOMAIN, Cloudflare's NOERROR-instead-of-NXDOMAIN, and a TC=1 reply. All 12 decode, and **re-encoding gives the same bytes**: the compressor makes the same choices as the servers' did. In the 489-byte root referral the names alone would take more than the whole packet without compression. Every one of the 1,878 prefixes of these packets decodes or fails without panicking. |
| `tests/robustness.rs` | 2 | **300,000 mutated packets** (seeded xorshift; bit flips, random and boundary bytes, truncation, insertion, deletion, random compression pointers, lying section counts, duplicated slices) and **50,000 random buffers**: **0 panics**. 48,906 mutants were still valid DNS, and each one survived encode → decode unchanged. 4.7 s in a debug build. |
| `tests/hierarchy.rs` | 19 | fake root → TLD → authoritative servers on 127.0.0.1 (UDP + TCP on one port each): referrals with glue, reuse of cached delegations, NS without glue, in-zone NS without glue, circular glueless delegation (stops after ≤ 10 queries), in-zone and cross-zone CNAMEs, CNAME loop, TC → TCP, timeout → next server, REFUSED and lame servers, the five spoofing tests above, random IDs/ports, NXDOMAIN cached for exactly the SOA minimum (2 s) then re-asked, NODATA cached per type, and the stub server answering a client |

**Live resolution, cold vs. cached** (`cargo test --release --test live -- --ignored --nocapture`, home broadband; three runs, ranges shown):

| Name | Type | First lookup | Queries | Repeat lookup | Queries |
|---|---|---|---|---|---|
| example.com | A | 250–254 ms | 3 (root → com → cloudflare) | 0.018–0.032 ms | 0 |
| www.github.com | A | 198–203 ms | 2 | 0.015–0.018 ms | 0 |
| gmail.com | MX | 247–251 ms | 2 | 0.024–0.040 ms | 0 |
| wikipedia.org | AAAA | 350–366 ms | 3 | 0.013–0.014 ms | 0 |
| ubuntu.com | NS | 350–353 ms | 2 | 0.011–0.017 ms | 0 |
| google.com | TXT | 247–277 ms | 2 | 0.025–0.042 ms | 0 |

Only the first row is fully cold. After it the `com.` delegation is cached, so later `.com` names skip the root (2 queries, not 3). A cached answer is about **10,000× faster** than resolving from the root. Most of the cold time is a single server: `l.gtld-servers.net` took ~190 ms every time from here, because the resolver always tries the first listed server instead of the fastest one (see Limits).

**TCP fallback, live.** Without EDNS, both the root's referral and google.com's 17 TXT records are too big for 512 bytes:

```text
$ dnsr resolve google.com TXT --trace --no-edns
;; google.com. TXT @198.41.0.4 (a.root-servers.net.) zone . 156.4 ms [TC=1, retried over TCP] -> referral to com. (13 NS, 26 glue)
;; google.com. TXT @192.41.162.30 (l.gtld-servers.net.) zone com. 189.2 ms -> referral to google.com. (4 NS, 8 glue)
;; google.com. TXT @216.239.34.10 (ns2.google.com.) zone google.com. 159.0 ms [TC=1, retried over TCP] -> ANSWER 17 record(s) (aa)
```
With EDNS (the default) the same lookup fits in UDP and the run took 299 ms instead of 505 ms.

**Glueless delegation, live.** `example.org`'s servers are in `cloudflare.com`, so the `.org` referral has no glue and the resolver looks them up first:

```text
$ dnsr resolve does-not-exist.example.org AAAA --trace
;; does-not-exist.example.org. AAAA @198.41.0.4 (a.root-servers.net.) zone . 52.5 ms -> referral to org. (6 NS, 12 glue)
;; does-not-exist.example.org. AAAA @199.19.57.1 (v0n3.pir-ns.org.) zone org. 39.7 ms -> referral to example.org. (2 NS, 0 glue)
;; no glue for katelyn.ns.cloudflare.com.; resolving it first
;;   katelyn.ns.cloudflare.com. A @198.41.0.4 (a.root-servers.net.) zone . 50.8 ms -> referral to com. (13 NS, 26 glue)
;;   katelyn.ns.cloudflare.com. A @192.41.162.30 (l.gtld-servers.net.) zone com. 191.6 ms -> referral to cloudflare.com. (5 NS, 20 glue)
;;   katelyn.ns.cloudflare.com. A @162.159.0.33 (ns3.cloudflare.com.) zone cloudflare.com. 4.6 ms -> ANSWER 3 record(s) (aa)
;; does-not-exist.example.org. AAAA @172.64.34.235 (katelyn.ns.cloudflare.com.) zone example.org. 5.2 ms -> NXDOMAIN
;; does-not-exist.example.org. AAAA: NXDOMAIN
;; authority: example.org.                   1800   IN  SOA    katelyn.ns.cloudflare.com. dns.cloudflare.com. 2420076294 10000 2400 604800 1800
```

## Run it

```bash
cargo build --release
./target/release/dnsr resolve example.com              # A by default
./target/release/dnsr resolve gmail.com MX --trace     # every referral, like dig +trace
./target/release/dnsr resolve example.com --repeat 3   # watch the cache
./target/release/dnsr resolve google.com TXT --no-edns --trace   # force TC -> TCP
./target/release/dnsr serve --listen 127.0.0.1:5353    # then: dig @127.0.0.1 -p 5353 ubuntu.com

cargo test                                             # 45 offline tests, no network needed
cargo test --release --test live -- --ignored --nocapture   # real names from the real root
DNSR_FUZZ_ITERS=5000000 cargo test --release --test robustness   # fuzz longer
```
Exit code: 0 for an answer or NODATA, 1 for NXDOMAIN or SERVFAIL, 2 for usage errors.

## Repository layout

```text
src/wire.rs          RFC 1035 encode/decode, compression, limits (+ unit tests)
src/net.rs           UDP/TCP exchange, random ID/port, response matching
src/resolver.rs      iterative resolution, bailiwick, limits, trace
src/cache.rs         TTL + RFC 2308 negative cache (+ unit tests)
src/server.rs        localhost stub-resolver mode
src/main.rs          the dnsr CLI
tests/fixtures/      12 real response packets as hex, with where and when each was captured
tests/packets.rs     parser tests on those packets
tests/robustness.rs  300k mutated + 50k random packets, seeded
tests/common/mod.rs  fake authoritative servers and the fake root/TLD/zone hierarchy
tests/hierarchy.rs   resolution, failure and spoofing tests against that hierarchy
tests/live.rs        real-internet test, #[ignore]d by default
```

## Limits and next steps

- **No DNSSEC validation.** This is the real fix for spoofing; the checks above only make blind forgery expensive. An on-path attacker who sees the query can forge a matching reply and this resolver will accept it. Next step: request DO, validate RRSIGs up a chain of DS/DNSKEY from the root trust anchor.
- **No 0x20 case randomisation.** Randomising the letter case of the query name adds about one bit of entropy per letter for the forger to match. The question check here is case-insensitive, so adding it would mean making the check case-exact and randomising the case on send.
- **Server selection is naive.** Servers are tried in the order the referral lists them. Real resolvers track a smoothed RTT per server and prefer the fastest. The live numbers show the cost: one `.com` server added ~190 ms to every cold lookup.
- **IPv4 transport only.** AAAA records are resolved and AAAA glue is parsed and cached, but queries are only sent to IPv4 addresses (`Config::use_ipv6` exists, but is off and untested).
- **The cache is simple.** It doesn't rank data by credibility (RFC 2181 s5.4.1): NS records from a parent's referral are cached like the child's authoritative NS. Nothing is prefetched or served stale. Eviction is "expired first, then soonest to expire".
- **Single question in flight per lookup.** It doesn't ask several servers in parallel, and in server mode two clients asking the same name at once both resolve it (no deduplication).
- **Stub server is UDP only.** Replies over 512 bytes get TC=1, with no TCP listener to retry on. It is meant for localhost. It has no rate limiting, so don't expose it.
- **Fuzzing is mutation-based with a fixed seed, not coverage-guided.** 300k cases is a regression test, not a guarantee. `cargo fuzz` with libFuzzer would be the next step (it needs nightly and a non-Windows host).
- **CI hasn't run yet.** `.github/workflows/ci.yml` runs `cargo fmt --check`, `clippy -D warnings` and `cargo test` on Linux, macOS and Windows. Locally the same three commands pass on Windows; the other two OSes are untested.
- **Live timings are from one home connection.** They show the shape (cold ≈ 200–370 ms, cached ≈ 0.02 ms), not a benchmark.
