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
4. If you want numbers of people, press **Teach**: one minute for each number, and then all of it again.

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
| At least so many | the larger of the places with movement (far apart, with calm lines between them, known directions) and the phones that are carried |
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

## The pings

Devices must speak to be measured. One small ping after the other goes round the devices of the network
that the box is on, in the order of their directions, 45 a second for all together. That grows up to 200
while the answers stay as quick as before, fewer than 2 of 100 stay away, and the board loses nothing.
At the first sign of trouble it is halved, and stays below that for 5 minutes. A device that is slow or
silent gets fewer. After every pause, and in another network, it begins with 45 again. If there are more devices than the pings allow, they take turns.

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
stands there. *Forget* deletes them. A read-only dashboard shows only whether it is on. Whoever sits
still is not noticed, and a fan, a pet or somebody behind the wall counts too. It is no alarm system.
Tell the people there that it is on.

## What is proven

- **On the real board** (26 December 2026): the line of the router alone. Calm seconds had 0 to 18,
  seconds with movement 10 to 102. Everything else below has never met a real room.
- **Only calculated**, with invented rooms, people and devices around those real calm seconds: the lines
  of all devices, directions, clouds, places, phones, people. That shows that the rules hold together,
  not how often they are right in your house.
- In the invented rooms a cloud lay on the side of a person in nearly every second that it was
  there, and never showed more places than people. The number of places was often too small. In
  none of eight invented places the examination for 0, 1, 2 and 3 people was passed, for 0 and 1 in six
  of ten. That is what it is for.

Try it like this: *Look round*, then walk about with your phone in your hand. The cloud should be on
your side in more than two of three seconds, and stay away for an hour when nobody is there.

## For developers

`core/radio/part_motion.py` holds it together; the files `motion_*.py` beside it each do one thing and
say it in their first lines. `tests/radio/simworlds.py` has whole invented places to try it in. The
board's lines are `guard_motion` (the router, every addition), `guard_who`, `guard_lines` and
`guard_shape` (everybody, the newer one; asked for with `guard waves on` for 20 seconds at a time).
