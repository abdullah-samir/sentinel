# The movement radar

An experiment. A body that moves changes the radio waves that arrive from the devices around. The box
makes a picture of it: over which lines something moves, in which direction, and in how many places at
least. It is a feature of the dashboard's page **Radio** and of the front panel. This paper says how it
works, what it does to your network, and what is proven. The short version is in [`RADIO.md`](RADIO.md).

## What you do

1. Put the box where it is to stay and press **Switch on**. No scan, no list and no certain network is
   needed. The first answer comes within seconds, and after a minute it knows how restless each line
   usually is.
2. Press **Look round** once. Hold the box at your chest and turn with the mark on the screen: 40 seconds
   to the right, 40 seconds back.
3. Walk about, and look at the cloud.
4. Keep still beside a line for one to two minutes, and look whether it finds your breath.
5. Press **Test it** to see how often it is right in this place. The box says what to do: an empty room,
   keep still, walk, and with a second person both at once. It compares and says "Right in 9 of 10".
   Nothing is learned from it, and nothing needs it.
6. If you want numbers of people, press **Teach**: one minute for each number, and then all of it again.

**Begin anew** forgets the directions and the curve: press it when you have put the box somewhere else.

It stays on until you switch it off. A scan, *Find it* and the *Reach test* only pause it. It never
starts by itself, and a restart of the board ends it.

## What it knows, and from what

| It says | It knows it from |
|---|---|
| Movement, quiet, cannot tell | how much the shape of each device's waves changes, against a limit that fits itself to each line. One line alone must be clearly above it for 3 seconds, several together for 2 |
| Who is around | everybody whom the board hears on its channel. Devices of your network have their name, senders of other networks are lights without an address |
| Near, middle, far | the strength. It is never a distance |
| Directions | *Look round*: your body is in the way of what stands behind you, so a device arrives strongest when you face it. A direction counts only when the shadow is deep enough and both turns say the same |
| The cloud | the lines that are restless now, less the calm ones beside them. It is where waves change, not a person |
| At least so many | the largest of these: one when something moves; the phones that are carried; those who keep still and breathe at different rates; and one more than those when somebody walks meanwhile (see below). Never from two clouds: one person who walks is often two of them |
| Somebody keeps still, about 15 breaths a minute | the raw waves of the last minute: a chest moves by some millimetres, evenly but not as evenly as a machine |
| Walking, slowly, quickly | how soon the waves of a line forget what they were. Only where the board can send 50 waves a second of it |
| Something turns steadily | the same again and again for a minute, or quicker than any body: a fan, a pump. Its line then counts only when more than that happens |
| About so many people | only after *Teach*. The second round is the examination: every number that was taught must be right in 7 of 10 pieces of 5 seconds, else none is ever said |
| A phone that moves | its changing strength. Its direction only when one phone is carried and something moves in one place. With the page open on it, its steps and compass, when *Look round* was done with such a phone |

When many devices suddenly arrive with quite another strength for a minute, the box was moved: then
directions and examples are thrown away, and it says so. That is also noticed when it was moved while the
radar was off. In another network the directions are forgotten at once, and the examples wait until the
devices arrive as they did when it was taught.

**What gives more** stands in one sentence on the page: another channel, a Wi-Fi on 2.4 GHz instead of a
cable, the newer addition on the board, *Look round*. It works without any of it, with less.

**What helps by itself:** the USB adapter, while somebody looks at the radar and nobody else needs it
(it confirms or doubts a line by its strength); the two small radios, which look at the band once a
minute and when all lines become restless at once (a microwave oven is told as *Disturbed*); the
jamming alarm, the ear check, the address book, and the places that you gave to devices.

## How it calibrates itself

The part that listens to the raw waves (`core/radio/signals/`) is a process of its own. It starts and ends
with the radar. If it falls it is started again three times, and without it the radar works as before.
It needs the newest addition on the board and the quick cable, which the radar keeps while it is on.
Nobody teaches it, and no number in it was made for one home:

1. **Clean.** Gain, phase and delay of the receiver are taken out of each wave, by comparing it with the
   still picture of the same line. The picture follows slowly. When the room has become another one, it
   is learned anew.
2. **Noise.** The calmest tenth of the last five minutes says how large pure noise is on this line. All
   that follows is measured in this unit. People may be in the room from the beginning.
3. **Movement.** A body changes neighbouring carriers alike, noise does not. So the noise of the same
   second is the limit, and what is said is a chance: how rarely noise alone would look like that.
4. **Breath.** The spectrum of the last 64 seconds, each rate against its neighbours, all lines together,
   followed for longer than one look. The limit is set for less than one false breath a day in pure noise.
5. **It watches itself.** Where rare things come too often in calm hours, that line counts for less.

Movement is seen after about half a second, a breath after one to two minutes. The page says how long is left.

**What it cannot see.** Most people who keep still: on one line of a stranger's recordings a breath was
found in 7 of 31. Two who walk: they look like one. One who keeps still while somebody walks in the same
room: the walk hides him; from the next room both were found in 10 of 12 invented places, for a part of
the time. A cat at rest breathes, too. It says nothing about anybody's health.

## The pings

Devices must speak to be measured. One small ping after the other goes round the devices of the network
that the box is on, in the order of their directions, 45 a second for all together. That grows up to 200
while the answers stay as quick as before, fewer than 2 of 100 stay away, and the board loses nothing.
At the first sign of trouble it is halved, and stays below that for 5 minutes. A device that is slow or
silent gets fewer. Where something moves or somebody seems to breathe, one or two lines get up to 90 a
second of these, and the others keep at least 4 each. Every ping comes up to 10 ms early or late by chance:
at even times the hum of a lamp would look like something slow. After every pause, and in another network, it begins with 45 again. If there are more devices than the pings allow, they take turns.

- They go only to addresses that the scope allows, and never while a scan runs.
- A smart-home hub is always left alone. **Whom else it must never ping** stands in
  `data/state/radio/settings.json`: `"leave_alone": ["192.0.2.7", "02:00:00:00:00:01"]`.
- When it hears a device of your network that no scan has found, it asks once through the 254 addresses
  around the router, two a second, to learn its address. Whom it must leave alone it leaves out, by both
  addresses. If only his hardware address is in the settings and nobody knows where he is, it does not
  ask through at all. So write down both.
- Devices of other networks are only listened to.

## Privacy

What it sees is in memory only and gone when it is switched off. Kept are the examples of *Teach*
(`motion-teach.json`): numbers without a time, and the strengths by which it knows that the box still
stands there. *Forget* deletes them. Nobody's breath is written down: it is the last minute, in memory. A
read-only dashboard shows only whether it is on. A pet or somebody behind the wall counts too. It is no
alarm system.
Tell the people there that it is on.

## What is proven

- **On the real board** (26 December 2026): the line of the router alone. Calm seconds had 0 to 18,
  seconds with movement 10 to 102. Everything else below has never met a real room.
- **Only calculated**, with invented rooms, people and devices around those real calm seconds: the lines
  of all devices, directions, clouds, places, phones, people. That shows that the rules hold together,
  not how often they are right in your house.
- **The cloud is weaker than it looks.** In simple invented rooms it lay on the side of a person in nearly
  every second. In rooms where walls throw the waves back, reckoned by physics (12 rooms, 8 devices with
  known directions, one person), a cloud lay within 60 degrees of him in only 63 of 100 seconds, by
  chance it would be 33. And he was two clouds in 24 of 100 seconds. So the page names the disturbed
  lines, not his place, and does not count clouds.
- In none of eight invented places the examination for 0, 1, 2 and 3 people was passed, for 0 and 1 in six
  of ten. That is what it is for.
- **The raw waves** were tried with recordings that others made with boards like ours, and with invented
  rooms, never with our own board. Empty rooms of others: no false breath in 1.3 hours, but one unclear one
  in another recording; 11 times movement in 1.6 hours, half of it by a router with two antennas, which is
  not solved. "At least 2" was said of one person in 1 of 84 invented places, one with a weak fan.

Try it like this: *Look round*, then walk about with your phone in your hand. The cloud should be on
your side in more than half of the seconds, and stay away for an hour when nobody is there.

## For developers

`core/radio/part_motion.py` holds it together; the files `motion_*.py` beside it each do one thing and
say it in their first lines. `tests/radio/simworlds.py` has whole invented places to try it in,
`tests/radio/simwaves.py` rooms by physics, and `tests/radio/simsignals.py` puts the two together. The
board's lines are `guard_motion` (the router, every addition), `guard_who`, `guard_lines` and
`guard_shape` or, from the newest one, `guard_raw` (everybody; asked for with `guard waves on` for 20
seconds at a time, and `guard beam` for more waves of up to three lines). `motion_signals.py` is the only
file that talks to the process; `inside.py` there collects how it calculated on one line.
