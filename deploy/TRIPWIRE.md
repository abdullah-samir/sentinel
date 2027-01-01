# The Tripwire

Whoever gets into a home network, by a guessed Wi-Fi password or by a program on a device, first
looks around: which devices are here, and which of them let me in? The Tripwire notices exactly that.
It hears a device that asks for all addresses of the network, and it keeps a few false doors open that
nobody at home needs. A device that knocks there is worth a look, and you are told who it was within
a second.

It is off until you switch it on, on the page **Tripwire** of the dashboard.

**Contents:** [What it notices](#what-it-notices) · [The false doors](#the-false-doors) ·
[Three levels](#three-levels) · [Being told](#being-told) · [That is all right](#that-is-all-right) ·
[What it cannot see](#what-it-cannot-see) · [Show it in two minutes](#show-it-in-two-minutes) ·
[In scans](#in-scans) · [What it keeps](#what-it-keeps) · [The service](#the-service) ·
[Measured, and not proven](#measured-and-not-proven) · [For developers](#for-developers)

## What it notices

- **A search of the network.** Before a device can talk to another one, it has to ask loudly who has
  that address (ARP), and everybody hears the question, this box too. One question is ordinary. The
  same device asking for dozens of different addresses is a search.
- **A try of the box's doors.** A scan program tries many ports. Five different closed ones within a
  minute, or ten within an hour, are a search, and so are three of the false doors.
- **A visit at a false door.** Who came, when, what kind of program it was if it says so, and whether
  a name or a password was typed. Never what was typed.

Everything one device does in one go is one story with a time line, until it has been quiet for ten
minutes. The device has the name that you or a scan gave it. A phone that makes up its address is "a
device with a changing address", never a guess.

## The false doors

| Door | Port | It pretends to be | At first |
|---|---|---|---|
| Camera page | 8080 | the sign-in page of a network camera | on |
| Telnet | 23 | the text login of an old camera or router | on |
| File transfer (FTP) | 21 | the file server of a camera's recorder | on |
| File sharing (SMB) | 445 | a shared folder of a Windows computer | on |
| Camera stream (RTSP) | 554 | the live picture of a camera | on |
| Remote desktop (RDP) | 3389 | the remote desktop of a Windows computer | off |
| Screen sharing (VNC) | 5900 | the shared screen of a computer | off |
| Remote login (SSH) | 2222 | the remote login of a small server | off |

Each has its own switch. Behind them is nothing: every password is wrong, no file and no picture
exists, and nothing that a visitor sends is ever run, opened or answered with more than a few fixed
sentences. When another program of the box already uses a port, the page says so and leaves it alone.
The box's own ports (22, 53, 80, 8000) are never false doors.

The doors open only on the box's address in your home network: not on its hotspots, not in a VPN, and
not for an address from outside that network.

## Three levels

| Level | It takes | You are told by |
|---|---|---|
| A note | one or two false doors touched, or a device that asks for many addresses on its first day here | the page |
| It searches the network | many addresses, many ports, or three false doors | the page, the panel, a message |
| It tries to get in | a name or a password typed, or a search and then a talk with a false door | the page, the panel, a message |

How many different addresses are a search:

| Within | Any device | The router, and at most what a device's first day can raise it to |
|---|---|---|
| a minute | 20 | 100 |
| an hour | 60 | 120 |
| a day | 120 | 200 |

A device's own limit is one and a half times the most that it did on its first day, but never more
than the last column. In a small network, for example behind a phone's hotspot, 6 in 10 of all
addresses are a search, and at least six.

What follows from these numbers. **These sequences are invented**, not recorded in a home; a test runs
each of them:

| Somebody asks for | Called a search |
|---|---|
| a quick search: 254 addresses in 5 seconds | yes |
| a usual search: 254 in 30 seconds | yes |
| a gentle one: one address every 2 seconds | yes |
| a slow one: one address every 30 seconds | yes |
| a patient one: one address every 5 minutes | yes |
| a very patient one: one address every 15 minutes | no |
| a phone that joins: its router and 8 others | no |
| a TV that asks for 12 devices, every minute | no |
| a laptop that uses 15 devices in a day | no |
| the router, 60 devices every hour | no |
| the router after a restart: 90 at once | no |
| the router, all 254 at once | yes |
| a smart home hub, 18 devices every 5 minutes | no |
| a smart home hub, 40 devices every 5 minutes | yes |

The last one is only a note on the hub's first day. After that the Tripwire knows that it always does
so, and says nothing.

## Being told

- **The page** changes by itself, without a reload, and nearly every other page shows a bar.
- **The front panel** lights up, names the device, and OK opens the story. On *System*, *Screen* you
  can choose that it stays dark. Somebody who is using the panel is not interrupted.
- **A message** by the ways that you have set up for alerts (e-mail or a webhook), at most
  three a day on each, and none about something older than half an hour. A name that a device has
  given itself is left out of it.

*I have seen it* ends the alarms that you were shown, everywhere. If the same device then does
something worse, it is an alarm again.

## That is all right

Your own scan program, a smart home hub, an app that looks for printers: mark the case, and choose
whether this device may search the network, open that door, or do anything. It is then listed as
expected and never alarms. The mark belongs to the device's hardware address, and you can take it
back. When a device that you know has searched three times in a week and never tried a door, the page
asks you whether that is its work.

## What it cannot see

**Silence proves nothing.** It means that nobody searched loudly or touched this box.

- A quiet attack on one other device: the box is not on the way between two others.
- Anything that happens through the internet, or behind another router.
- On a Wi-Fi that keeps its devices apart (guest networks, "client isolation") hardly any question
  reaches the box, and nobody reaches the doors.
- A search by IPv6 is not heard: such questions are asked in another way.
- Some Wi-Fi repeaters give all devices behind them their own hardware address. For the Tripwire
  these are then one device, and what you allow one of them holds for all.
- Somebody very patient: less than 120 addresses in a day are not a search.
- Whoever looks closely sees that the doors are false. Programs do not look closely.
- Who it really was. An address can be borrowed: a single knock can carry the address of a device that
  sent nothing. A real visit at a door cannot. So a case says "this device", not "this person".
- What happens in the first day after the switch is judged more mildly, because the box does not know
  the devices yet. Half a network at once is a search on the first day too.

When it cannot hear the network at all, the page says so in place of "nobody has touched it", and so
do the panel and the report.

It blocks nobody and fights nobody. What to do stands beside each case: find out whose device it is,
take it off the Wi-Fi, update it, change the password.

## Show it in two minutes

1. Switch it on, on the page Tripwire. Leave the page open.
2. Press *Test it myself*. The box touches its own doors, and the page says how long that took. The
   test is marked as one and alarms nobody.
3. On your phone, in the same Wi-Fi, open the address that the page shows under *Try it*. Type any
   name and any password. The answer is "wrong", and before you look up, the box has the case, the
   panel lights up, and the message is on its way.
4. For a search use any network scanner app, or on a computer `nmap -sn` with your network.
5. Then mark the phone: *That is all right*.

In a terminal: `sentinel tripwire` (state), `cases`, `on`, `off`, `test`.

## In scans

The step `blue.tripwire` puts the cases since the last scan into the report, with the time that
somebody really listened. It asks no device. It is in *full_audit*, *vuln_audit*, *watch* and
*full_spectrum*. Two rules join it with other findings:

- a device that searched **and** has a weakness that is known to be exploited is probably under
  somebody else's control (critical). This needs the device itself: a scan that meets it by its
  hardware address, not another one that has its network address today;
- a device that the radio guard has never met **and** that searched or touched a false door (high).

The box's own scans do not take its false doors for open services of the box.

## What it keeps

In `data/state/tripwire/`: `settings.json` (switches, what is all right), one file of cases for each
day, `usual.json` (how many addresses each device asked for on its first day), `listened.json` (from
when to when it listened), `reported.json` (up to when a scan has told it) and `told.json` (which messages
went out). Cases are deleted after 30 days, and a day keeps at most one megabyte: when that is full,
the oldest of the least serious cases go first. A small backup holds only `settings.json`; it names the
devices that you have marked.

After a power cut a Pi believes for some seconds that it is still the time of the cut. The Tripwire
sets its own records right as soon as the clock is set, so the page still says from when to when
nobody listened.

What somebody typed is thrown away at once. It is in no file, no log and no message.

## The service

`sentinel-tripwire.service` is a program of its own, because strangers talk to it. It runs as the user
`sentinel` with two rights only (ports below 1024, and hearing the questions), sees nothing of the
home folder except its code and its own folder, and can talk to private addresses only, never to the
internet. While the switch is off it holds nothing open.

A new appliance has it. On one that was installed before:

```
sudo install -m 0644 deploy/systemd/sentinel-tripwire.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sentinel-tripwire
sudo systemctl restart sentinel-dashboard sentinel-panel
```

To take it away: `sudo systemctl disable --now sentinel-tripwire`. Why something does not work says
the page, and `journalctl -u sentinel-tripwire`.

Limits against a flood: 32 visits at the same time and 6 from one address; 4 KB and 45 seconds for one
visit; 500 heard messages a second, the rest is only sampled. More than 30 new visitors in an hour
become one case, "many addresses". The service gets at most 40 % of one core and 96 MB of data.

## Measured, and not proven

Measured on the Pi 4 on 30 December 2026, in a network that exists only inside the Pi, with two
computers on one pretended cable:

| What | Result |
|---|---|
| From the touch of a door to the news on the open page | half of 20 within 0.14 s, the slowest 0.22 s |
| ... until the new page was there | half within 0.16 s, the slowest 0.24 s |
| `nmap -sn` on the whole network, 2 seconds long | noticed, 255 addresses in 0.6 s |
| `nmap -sS`, 100 ports | noticed, 100 ports |
| `nmap -sV` on the five doors, 131 seconds long | "It tries to get in"; nmap took them for vsftpd, a printer's Telnet, a camera stream |
| 20,000 forged knocks at once | 31 cases, 0.6 s of one core |
| Memory, and work at rest | 29 MB, half a percent of one core |
| The service as systemd starts it, with all its limits | the five doors open; a search, 774 ports and a typed password became one case, "It tries to get in"; *Test it myself* worked |
| 1,500 connections from one device within 5.5 seconds | it went on as before, with 19 MB of data |

The tests also cut the power in the middle of a case, start with the wrong clock afterwards, fill the
card, move the clock by a year, restart the router and send broken messages to every door.

**Not proven:** how often it is wrong in a real home. The limits are chosen, not measured there. Which
of your devices search by themselves you will see in the first days, and can mark. How loudly the
questions of Wi-Fi devices arrive at the box depends on the router.

## For developers

`core/tripwire/`: `ears.py` hears (packet sockets with a filter in the kernel), `search.py` decides
what a search is, `doors.py` and `faces.py` are the doors, `cases.py` makes the stories, `shelf.py`
keeps them, `service.py` puts it together. `view.py` reads everything for the page, the panel and the
command line, `notices.py` sends the messages from inside the dashboard. All numbers are in
`limits.py`, all sentences in `words.py`. Tests: `tests/tripwire/`.
