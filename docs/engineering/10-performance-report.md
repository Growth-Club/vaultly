# 10. Performance report

> This report describes the original Rust implementation. Use the
> [Blood benchmark suite](15-blood-port.md#platform-database-website-and-benchmarks)
> to measure the current implementation.

What Vaultly costs in time and memory, what was slow, and what was done about it. The
current numbers for 10 to 50,000 credentials are in
[scenario B09](benchmarks/results.md#b09); this page explains them.

## In short

- For the usual store (up to about 100 credentials in a vault) an MCP call needs one to
  six milliseconds of processor time. The network and the build decide how long a
  deployment takes.
- Starting the program needs about 0.1 seconds. Nearly all of it is the key derivation
  (600,000 rounds of PBKDF2-SHA256), which is slow on purpose. An MCP server pays it once.
- Two things were slow or unreliable. Both are fixed; the released 1.2.4 still has them.

## Fixed: the output check

Before anything leaves the program, Vaultly searches it for every stored value, also in
encoded form (Base64, hexadecimal, URL, JSON) and in pieces. It built its search tables from
scratch at each start, with one string for each piece.

Now one index holds all pieces. It is built once, and one pass over the text finds them.

| Stored values | Processor time before | After | Memory before | After |
|---|---|---|---|---|
| 1,000 | 0.39 s | 0.02 s | 61 MB | 8 MB |
| 10,000 | 8.5 s | 0.47 s | 471 MB | 63 MB |
| 50,000 | 101 s | 3.0 s | 2.2 GB | 305 MB |

The check has to find exactly what it found before. Old and new code were therefore run on
240,000 random texts with random values in them: the results were identical, for the
121,018 texts with something to remove as well as for the others.

## Fixed: waiting for the store

Processes take turns writing. A waiting process used to look every 50 milliseconds whether
the store was free, and gave up after three seconds. Another process that writes in a loop
leaves it free only for microseconds, so the waiting one rarely saw it.

Now they line up, for up to ten seconds. The next one holds a second lock while it waits.
Without that, waiting in the operating system is not enough: it only wakes a process, and
until that process runs, the one with the loop has often taken the store again. In a test
with one looping process, a waiting write was overtaken up to 12 times; now at most twice.

| 12 writes while other processes write in a loop, measured twice | Before | After |
|---|---|---|
| Failed with 1 other process | 8 and 6 | 0 and 0 |
| Failed with 3 others | 10; the second time the unlock failed, which ended the test | 0 and 0 |
| Failed with 7 others | The unlock failed | 0 and 0 |
| Slowest successful write with 1, 3 and 7 others | - | 0.25, 0.45 and 1.0 s |

**The price:** when several processes write without a pause, each write now waits its turn,
so a single one takes longer than for a process that used to win every time. For agents
that store something now and then, this does not matter.

The same problem had a worse side: an unlock that could not get the lock reported an
integrity problem. A false alarm about tampering teaches people to ignore the real one. It
now says that the store is busy.

## What grows with the store

One vault is one encrypted file. Reading one name decrypts all of it, and changing one value
writes all of it again. That is simple, and an attacker cannot see which credential changed.
It is also why time grows with the number of credentials in a vault. Up to 1,000 this is not
noticeable; with 10,000 a change takes about 0.2 seconds of processor time.

Many small vaults are therefore better than one large one, which is also better for
permissions. A different file format is not worth it: nobody is known to have 10,000
credentials in one vault.

## Concurrency and crashes

Eight processes that write at the same time lose nothing. A server that is killed while it
writes keeps every write it had confirmed, and the audit chain stays intact. A power failure
was not simulated.

## Not changed

- **The key derivation.** A faster one would be faster for an attacker as well. The number
  of rounds follows the
  [OWASP recommendation](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- **Writing to disk before answering.** Every change is synced first. That costs a few
  milliseconds on an SSD, and is why a confirmed write survives a crash.

## How it was measured

On a shared machine with 16 processors on which 35 to 160 programs wanted to run. The
times that pass on the clock are therefore too long and vary. Processor time does not depend
on the others, so the comparisons above use it where possible. The rows about waiting are
clock time by nature; old and new were measured in turns within ten minutes.
