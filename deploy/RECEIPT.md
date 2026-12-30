# The scan receipt

After every scan the box hands over a receipt, like a shop: how many packets the scan has sent, to
which device, how fast, and whether one of them left the network it was allowed in.

"Gentle" and "only your network" are promises of the program that scans. The receipt does not ask
that program. An independent witness inside the Linux kernel counts every packet that leaves the
box, and knows which program sent it. The network card's own counter is printed beside it.

**Contents:** [What it says](#what-it-says) · [Show it in two minutes](#show-it-in-two-minutes) ·
[How it works](#how-it-works) · [It never harms a scan](#it-never-harms-a-scan) ·
[What it cannot see](#what-it-cannot-see) · [How it was proven](#how-it-was-proven) ·
[Install it, and take it away](#install-it-and-take-it-away) ·
[A program for the kernel, by hand](#a-program-for-the-kernel-by-hand) ·
[For developers](#for-developers)

## What it says

- **One of four verdicts.** The scan sent nothing at all. Or everything stayed in the network it was
  allowed in. Or beside that it only asked for names and for the way to the router. Or something
  else left that network; then there is a row for each: where to, by which program, in which step.
- **How much and how fast:** all packets, those of each step and each program, and the fastest second.
- **Each device:** how many packets it got, of which kind, in its fastest second, and how many came
  back.
- **Devices that fell silent.** Only a device that was answering, was then asked at least 20 times
  over at least 20 seconds, and gave nothing back. "Our packets" and "it fell silent" stand side by
  side. The receipt does not say that the scan was the reason: it cannot know that.
- **What else the box sent meanwhile:** the tunnel, remote access, its own pages, the clock.
- **The check:** for each network card our count and the card's own.

"Inside" is the scope of the run, the same one that holds the follow-ups of a scan. Things meant for
everybody (broadcast, multicast) have a number of their own.

## Show it in two minutes

1. In a terminal on the box: `sentinel receipt test`. It plays a small scan that may talk to the
   router and to nobody else. It sends 120 packets there and a single one to 192.0.2.1, an address
   that exists only in documents. The receipt has to find exactly these, and to say of the last one
   that it left the network. That takes about two seconds.
2. Start a scan of one device on the page *Scan*, and open the live page. The strip counts along.
3. While it runs, open a second terminal and send something yourself: `ping -c 20` and the address of
   the router.
4. When the scan is over, open the report, section *Scan receipt*. Your 20 packets are not among
   those of the scan. They are in the list of what else the box sent, under "Somebody signed in on
   the box".
5. Compare the last lines: our count, and the counter of the network card.

## How it works

1. A scan begins. Its thread knocks at `/run/sentinel-witness.sock`. systemd starts one process of
   `sentinel-witness`, as root, for this scan.
2. The witness puts the thread of the scan into a small **control group** of its own. Everything the
   scan starts from now on is born into the same group: helper threads, `nmap` through `sudo`, a
   program that lives ten milliseconds. Each socket carries the group of whoever made it. So the
   kernel can tell for every single packet whether the scan sent it or somebody else, although both
   may be threads of the same dashboard.
3. It loads four small programs into the kernel (eBPF). One hangs at the way out of every network
   card and adds up; one at the way in; one notes the name of a program when it makes a socket; one
   notes which addresses the scan is asking. They always say "go on": they cannot change a packet or
   hold it back.
4. Once a second the witness hands over the sums of the seconds that are over, as a line of JSON.
   The scan (`core/receipt/`) keeps the book.
5. The scan ends, hangs up, gets the rest of the numbers, and writes the record into the run. The
   witness takes everything away and ends. Between two scans nothing of it runs.

**Questions of the kernel.** Before a packet can go to a device, the kernel asks the network who has
its address. No program sends that question. It counts as the scan's when the scan has sent something
to this address within the last ten seconds. The same holds for the short refusals that the kernel
sends by itself.

**What root's program accepts.** One line with one number: the thread that wants to be counted. The
kernel itself says which process is at the other end, and only a thread of that very process is taken.
There are no other orders. Only root and the group `sentinel` may open the socket.

## It never harms a scan

- The receipt never raises an error into the scan. If something in it breaks, the record says "The
  receipt could not be written", and the scan goes on.
- A scan waits for the witness 1.2 seconds at most when it begins, and 1.2 at most when it ends.
  Usually it is about half a second and a tenth.
- If the witness is not ready by then, the scan goes on without it, and there is no receipt. What the
  scan has started by then is outside of the group for good. A receipt would say "nothing was sent"
  while nmap sends.
- Counting costs each packet one to two millionths of a second. The adding up is done in the kernel.
- Without a witness (not installed, switched off, another system, an older kernel) scans run as
  before, and the report says in one line why there is no receipt.
- If the witness dies in the middle, the record holds what was counted until then, and says so.
- If the scan is killed, the kernel closes its end of the line. The witness then takes all away. If
  the witness is killed, the kernel removes the programs, and systemd calls it once more to remove
  the group.

## What it cannot see

- **What is inside a packet to port 53.** Every packet to that port counts as a question for a name.
  When it goes out of the network, it is in the number "Questions for names", not in "Left the network".
- **The box talking to itself** (`lo`). Nothing of that leaves the box.
- **What the dashboard sends for a scan.** The radio features live in the dashboard's own process and
  not in the scan. What they send counts as "its own pages". They only listen.
- **Whose fault a silence was.** It shows what was asked and what came back, second by second.
- **Addresses, when there are too many.** 32,768 different lines fit into one second. A scan with
  more is still counted to the last packet, but the rest has no address, and the receipt says how many.
- **The port, sometimes.** When several ports of one address were asked in the same second, there is
  no single one to name.
- **Exactly which step, at the border.** A second belongs to the step that worked in it for the longest
  time. A step that is shorter than half a second may be counted with its neighbour.
- **Wi-Fi frames without an address.** An adapter in monitor mode has no IP packets. If something is
  sent there, it is counted, but nobody can say to whom.
- **For whom a packet was passed on.** When the box has a hotspot, it also sends the packets of the
  devices there. They are never counted as the scan's, only as "what it passed on for others".
- **Cards that stand on others,** a bridge for example: each packet is counted once, at the card
  below. What goes through a VPN is counted at the VPN, and once more, as a packet of the VPN's own
  program, at the card.
- **Root.** Whoever is root on this box can stop the witness, or replace it. It is a witness against
  mistakes, not against the owner of the box.

## How it was proven

Measured on the Pi 4 (kernel 6.18) on 30 December 2026, with the real units under the real systemd,
in a network that exists only inside the Pi: two computers on one pretended cable. The other end
of the cable has a counter of its own. "Four times" means: the sum of the receipt, the count of the
witness at the card, the card's own counter, and the counter at the other end.

| What | Result |
|---|---|
| nmap, 300 packets a second | 1,513, four times |
| nmap, 3,000 a second | 15,059, four times |
| nmap, 12,000 a second | 60,548, four times |
| 25,000 different targets, 15,020 of them in one second | 25,001, four times, each with its address |
| 6,000 targets, with a table made too small on purpose | 6,000, four times; 5,501 without an address, and it says so |
| The scan's own packets, two helper threads, `sudo nmap`, `ping`, 20 programs that live a moment, and another thread and its `ping` at the same time | 798, four times; each at the right place |
| The same with IPv6 | 314, four times |
| Packets cut into pieces (`nmap -f`) | 151, four times |
| A network card that comes later and goes again | 25 of 25 |
| A whole run, *quick_recon* on four devices | 4,163, four times |
| Waiting at the beginning, at the end | 0.3 to 0.9 s, 0.04 to 0.1 s |
| 24 beginnings, 12 of them with four other programs at full speed | 24 whole receipts |
| 40 packets of somebody behind the box, to a device that is being scanned | none of them the scan's |
| Work of the witness | about 0.3 s of one core for a scan of 7 s |
| Cost for each packet, in the kernel | 0.6 to 0.9 millionths of a second at the card, 0.5 to 1.2 where the scan sends it |
| 30,000 ports at 12,000 a second, without and with a receipt | 2.90 s and 2.87 s |

Also tried: a scan that is killed while its nmap runs on; a witness that is killed; two scans at the
same time; somebody who holds all places; a dozen kinds of nonsense as a question; a dashboard that
is stopped in the middle of a scan; a scan in another network; Ctrl-C. After each of them no program
was left in the kernel, and no group.

Repeat it (it needs root, takes about four minutes, and touches neither the real network cards nor
the services): `sudo tests/core/receipt/trial.sh`. With names of parts, it runs only these.

Once, with an earlier version, the witness was not ready within 1.2 seconds, and the receipt said that
nothing was sent. The cause of the delay is not known. Since then a late witness gives no receipt, and
systemd no longer slows it down.

**Not proven:** a real Wi-Fi card under a long scan. There its own counter may differ by a few packets,
because it looks at another moment than we do. Other kernels than 6.18; it needs 6.6 at least.

## Install it, and take it away

[`install.sh`](RESTORE.md) does it on a new appliance, and puts it back from a backup. By hand:

```
cd /home/sentinel/sentinel
sudo install -D -o root -g root -m 0755 -t /usr/local/libexec deploy/sentinel-witness
sudo install -o root -g root -m 0644 deploy/systemd/sentinel-witness.socket \
     deploy/systemd/sentinel-witness@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-witness.socket
venv/bin/sentinel receipt test
```

All three files are copies, on purpose: whoever can write in the Sentinel folder must not become root by
it. Repeat the lines after an update of Sentinel that changed them. When the versions do not fit,
the receipt says "The witness is from another version of Sentinel".

What it did, and what went wrong: `journalctl -u 'sentinel-witness@*'`. To take it away:

```
sudo systemctl disable --now sentinel-witness.socket
sudo rm /etc/systemd/system/sentinel-witness.socket /etc/systemd/system/sentinel-witness@.service
sudo rm /usr/local/libexec/sentinel-witness
sudo systemctl daemon-reload
```

## A program for the kernel, by hand

Programs for the kernel are usually written in C and need a compiler of several hundred megabytes.
The box has none. The four programs are short, so they are put together from single instructions, in
Python. An instruction is eight bytes: what to do, two of eleven variables (`R0` to `R10`), an offset
and a number. This is the whole program that notes the name of a program when it makes a socket:

```python
p = Program()
_begin(p)                                        # clear the memory, remember the packet
p.do(R1, "=", PACKET)                            # here it is the new socket
p.call(SOCKET_NUMBER)                            # a function of the kernel; the answer is in R0
p.store(LONG, FRAME, AT_NUMBER, R0)              # keep it in our memory
p.do(R1, "=", FRAME)
p.do(R1, "+", AT_KEY + PROGRAM)                  # where the name shall be written ...
p.do(R2, "=", 16)                                # ... and how long it may be
p.call(PROGRAM_NAME)
p.table_call(TABLE_SET, tables.names, AT_NUMBER, AT_KEY + PROGRAM)      # names[number] = name
p.end(LET_IT_PASS)
```

`Program` turns each line into its eight bytes, and one system call (`bpf`) hands them to the kernel.
Before the kernel takes a program, it follows every way through it: does it end, does it read only what
it may, does it write only into its own memory and tables? Only then is it hung on a card or a group.
It hangs there as long as a file is open in the process that brought it. That is why nothing can be left.

To read more: `deploy/sentinel-witness`, from top to bottom. It is one file, and uses nothing but the
standard library.

## For developers

| File | What |
|---|---|
| `deploy/sentinel-witness` | root's program |
| `deploy/systemd/sentinel-witness.socket`, `sentinel-witness@.service` | the way in, and its limits |
| `core/receipt/run.py` | `begin`, `finish`, `live`: talks with the witness; the only part with threads and time limits |
| `core/receipt/book.py` | adds up, and makes the record; no input or output |
| `core/receipt/places.py`, `senders.py`, `silence.py` | inside or outside; who else was sending; when a device fell silent |
| `core/receipt/tryout.py` | `sentinel receipt test` |
| `core/orchestrator.py` | begins before the first step, finishes before the alert is sent |
| `tests/core/receipt/` | the tests; `kernel.py` is a tiny kernel, so that root's programs can be tried without root |

**The conversation.** The scan sends `{"thread": 812}`. The witness answers once
`{"version": 1, "ready": 5120.4, "group": 7301, "network": "net:[4026531840]"}`, or
`{"version": 1, "no": "why not"}`. Then once a second:

```
{"second": 5121,
 "sent":  [[address, kind, port, packets, bytes, card, group, program, for the scan, asks for a name], ...],
 "heard": {address: packets}, "cards": {card: its own count since the beginning}, "blind": [card]}
```

When the scan closes its half of the line, the rest follows, and `{"end": true, "missed": 0}`. All
times are seconds since the start of the machine. That clock is never set, so a clock that jumps does
no harm. Only the finished record has times of day.

**The record** is `stats["receipt"]` of a run:

| Field | What |
|---|---|
| `state`, `why` | `ok`; `partly`: something was not counted, and `why` says what; `none`: no witness, and why |
| `verdict` | `listened`, `inside`, `lookups`, `outside` |
| `total` | `packets` = `to_devices` + `to_empty` + `to_all` + `lookups` + `outside` + `lost` |
| `kinds`, `programs`, `steps` | the same packets, sorted in other ways |
| `devices`, `devices_more` | those that answered; `others` are packets that the box sent to it, but not for the scan |
| `empty` | addresses that never answered |
| `outside`, `outside_more` | `port` 0: none, or several within a second |
| `own` | what else the box sent |
| `timeline` | at most 600 steps of `step` seconds |
| `cards` | our count, and the card's |

It stays below 150 kB. When it would be larger, the pictures of silent devices go first, then the devices
with the fewest packets. The sums stay right.

**While a scan runs** the event `receipt` comes once a second, and `core.receipt.live(config)` gives the
same numbers to any other process. They lie in memory, never on the card.
