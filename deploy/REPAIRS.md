# Repairs

A scan can end with two hundred findings. The page **Repairs** turns them into a short list of
things to do, the best first, and proves afterwards whether a repair worked.

**Contents:** [What it does](#what-it-does) · [The five answers](#the-five-answers) ·
[The rules of proof](#the-rules-of-proof) · [What it cannot prove](#what-it-cannot-prove) ·
[Show it in two minutes](#show-it-in-two-minutes) · [On the command line](#on-the-command-line) ·
[Files](#files) · [For developers](#for-developers)

## What it does

- **One entry is one thing to do**, however many findings it ends. "Update the software of this
  device" can end twenty. No two entries ask for the same thing.
- **What if.** Tick what you would repair, and the page shows at once which grade the devices and the
  network would have. *Best three* ticks the three that bring most.
- **How to do it**, in plain words: what is wrong, who could use it, the steps, and what to do when
  that is not possible. The steps depend on the kind of device. The exact model is usually not known;
  the page says so and names no menus that may not exist.
- **Check again** scans only this device, and only what the entry is about. It takes one to a few
  minutes and shows before and after side by side.
- **Leave it** takes an entry off the list, with your reason, for 30 days, for 90 days or until you
  change it. It still counts in the grade.
- **Repaired** is the history: what was proven gone, when, and whether it came back.

The page of each device and the report of each scan show their part of it, and so does the front
panel, under *Results*: the three first things.

A check is no ordinary scan. It never counts as the last scan, changes no baseline, sends no alert
and moves no grade on the Overview. It has its place in *Runs*, as "check after a repair".

## The five answers

| Answer | It means |
|---|---|
| Repaired, proven | A later scan looked at the same place of the same device and saw that it is gone. |
| Still there | The check found it again. |
| Not proven | The check could not tell. The page says why: no answer, another device, an unfinished scan. |
| Came back | It was proven gone once, and a later scan found it again. |
| Not checked yet | Nobody has looked since it was found. |

Ordinary scans prove repairs too, by the same rules. *Check again* is only faster.

## The rules of proof

"Not found any more" is not enough. A device that sleeps is not repaired.

1. **The device has answered** in the same scan, at this port or at another one. A device with several
   addresses is asked at the one where the fault was found.
2. **It is the same device.** Its hardware address says so. Another device that has its address now
   proves nothing. Behind a router no scan learns the hardware address: there the name must be the
   same, or another service of the device must answer as before.
3. **A closed port refused the connection.** A port that gives no answer may be behind a firewall, or
   the answer was lost: that takes a second scan, at least ten minutes later, with the same result.
4. **The service has not moved.** If the same program answers at another port, nothing is repaired. For
   that, *Check again* also asks the other usual ports of such a service, for a web server 80, 443,
   8000, 8080, 8443 and 8888. A service that takes another port each time counts as gone only when all
   ports were asked.
5. **For known holes (CVE), the version has changed**, and the new one is not on the list. The page
   shows both versions. If only the list changed, nothing was repaired. A version that the scan knows
   only as a range ("3.X - 4.X") is not compared.
6. **A check of its own** (an old encryption, a file that everybody can read) must have run again and
   ended. A web server that answers with an error, as one does while it starts, was not checked.
7. **The scan has ended.** One that was cut short proves nothing.

## What it cannot prove

- A new version number does not prove that the hole is closed. The numbers were compared; the hole
  was not tried out. The page says that too.
- Some makers repair a hole without changing the number. Then the entry stays, although it is done.
  *Leave it*, with the reason, moves it out of the way.
- What is only heard, such as a password on the network or the protection of your Wi-Fi, cannot be
  asked for. In the place of *Check again* there is a sentence that says why, and the button *I have
  done this*. That takes the entry off the list; the page never calls it a proof. Such an entry ends
  when a later scan hears that it is different, or when the service that took the password is closed.
  A password that went to a server on the internet is an entry of its own, because no port of your
  device has to do with it.
- It repairs nothing itself, and changes nothing on any device.
- It knows the usual steps for a kind of device, not your model.

What nobody can repair is not on the list: notes for information, news such as an alarm, and other
people's Wi-Fi. The page counts them in one line.

## Show it in two minutes

You need a laptop with Python in the same Wi-Fi as the box. The laptop plays a device with an old
web server. The server is harmless: it answers every request with an error page, gives out no file
and only *says* that it is nginx 1.18.0, a version with known holes.

**1. Open the old server** on the laptop, in a terminal. On macOS and Linux:

```
python3 -c "import http.server as h; h.BaseHTTPRequestHandler.version_string=lambda s:'nginx/1.18.0'; h.ThreadingHTTPServer(('',8080),h.BaseHTTPRequestHandler).serve_forever()"
```

On Windows it is the same line with `py` instead of `python3`. If the firewall of the laptop asks,
allow it in private networks. The server runs until you press Ctrl+C.

**2. Scan the laptop.** Page *Scan*, *Assess for vulnerabilities*, the address of the laptop as the
target. To be quick, write `8080` into *Custom ports*. After the scan the page *Repairs* has a new
entry: update nginx (or: the software of this device), used by real attackers.

**3. Switch the laptop's Wi-Fi off** and press *Check again*. The answer is **Not proven**: the
device did not answer, and silence is not a repair.

**4. Switch the Wi-Fi on again.** Stop the server with Ctrl+C and start the "updated" one: the same
line with `1.28.0` instead of `1.18.0`.

**5. Press *Check again*.** The answer is **Repaired, proven**, with both versions side by side.

Stop the server with Ctrl+C at the end.

- The scan and each check take about a minute, so start the first scan before you begin to talk.
- It needs the list of known holes on the box (`sentinel vuln-sync`). If the list has learned of a hole
  in 1.28.0 by then, use the newest number of nginx.org.
- The updated server shows more than a closed one. A Windows laptop with its firewall on gives no
  answer at a closed port, so closing it is proven only by a second check ten minutes later (rule 3).

## On the command line

```
sentinel repairs                 the list, with the id of each entry
sentinel repairs --all           also the small things, and devices that are away
sentinel repairs check ID        check one of them again (the first letters of the id are enough)
```

Exit status of the list: 0 nothing to do, 1 something to do, 2 no scan yet. Of a check: 0 repaired
and proven, 1 still there, 2 not proven or not started, 3 another scan is running.

## Files

| File | What is in it |
|---|---|
| `workflows/repairs.yaml` | which finding belongs to which thing to do, and all steps and explanations |
| `data/state/repairs.json` | what you left as it is, what you marked as done, and the last check of each entry; it is in both backups |

Everything else is worked out from the saved scans each time. If you delete a scan, what it proved is
gone too.

## For developers

`reporting/repairs/` does the work: `rules.py` reads the table, `cases.py` goes through the saved
scans, `proof.py` holds the rules above, `whatif.py` the grades, `check.py` plans a check and gives
the answer, `words.py` has every sentence, `board.py` puts them together. The page is
`dashboard/repairs.py`. A finding of a new module needs no change: without a rule of its own it
appears as "Look into this", with the module's own words.

The tests in `tests/repairs/` use invented devices. `python tests/repairs/prove_on_localhost.py`
goes the whole way with a real nmap in a network that has only localhost: open, found, asleep (not
proven), repaired, proven, and back again.
