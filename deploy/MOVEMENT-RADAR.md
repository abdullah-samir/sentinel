# The movement radar

An experiment. A body that moves changes the radio waves that arrive from the devices around. The box makes
a picture of it: over which lines something moves, in which direction, and in how many places at least. It
has a page of its own in the dashboard, **Radar** (`/radar`), and one on the front panel. This paper says
how it works, what it does to your network, and what is proven. The short version is in
[`RADIO.md`](RADIO.md).

## What you do

The page **Radar** is one picture with the answer beside it. The bar at its edge (on a phone the lower one) has
six buttons: *Rooms*, *History*, *Devices*, *Set up*, *Details* and *Help*. Each opens its view beside the picture;
the same button, the cross or Escape closes it again. *Switch off* stands apart from them; on a phone it is under
*More*, with *Details* and *Help*. What is named below as something to press, to teach or to choose is under *Set up*
or *Devices*.

1. Put the box where it is to stay and press **Switch on**. No scan, no list and no certain network is
   needed. The first answer usually comes within half a minute, and after a minute it knows how
   restless each line usually is.
2. Press **Look round** once. Hold the box at your chest and turn with the mark on the screen: 40 seconds
   to the right, 40 seconds back.
3. Walk about, and look at the picture: the lines that you disturb light up.
4. Keep still beside a line for one to two minutes, and look whether it finds your breath.
5. Press **Test it** under *Set up* to see how often it is right in this place. The box says what to do: an empty room,
   keep still, walk, and with a second person both at once. It compares and says "Right in 9 of 10".
   Nothing is learned from it, and nothing needs it.
6. If you want numbers of people, press **Teach**: one minute for each number, and then all of it again.
7. If it is to name rooms, walk through them once with your phone: see *Which room* below.

**Which devices count** you choose under *Devices*: press *Choose*, then tick devices and press *Watch only
these*, or switch *Near*, *Middle* or *Far* off (strength, not metres). Every other device is out at once: not
asked, in no answer, only a faint sign in the picture. But it stays known, so nothing begins anew when it is
back. Single lines beat the rings, and what was left out by hand stays out. The box keeps the choice for each
network. On the panel the row *Lines* goes from all to near, near and middle, and the chosen ones.

**One device, several lines.** A router with two bands is heard twice, and a name for guests is a third line. Each
line is measured and learned by itself, always; but on the page a device is one row with one name, one room and one
switch, and where devices are counted it counts once, because three lines of a restless router are one witness and
not three. The box puts radios together by itself when their addresses follow each other and no other radio could be
meant, and only when all of them have been known for a day. It never does so when you have given them two names or two
rooms. Where it is not sure it asks once, and a *No* holds for ever. You can put together what you want: choose the
rows and press *These are one device*. *Take apart* gives each its old name, room and switch back. Two access points
that call the same name on one channel are two boxes, a router and a repeater for example. The box says so, and you may
still put them together.

**Ask more often**, in the row of a device, has the box ask it up to 25 times a second. That helps a weak line; in
recordings of others 25 of 30 lines showed a walk with 5 answers a second already, and in invented flats the rooms were
named no better. The box goes up in three steps, goes back by itself when the device answers late, when the board has
just restarted or when the air is full, and says so. Five devices at most; a phone gets 10 a second. The router has no
such switch: it sends with every question to anybody.

**The view Rooms** lists your rooms in your own order: how well movement in each was noticed on your walk, what stands
there, and when something moved there last. A tap opens a row: *Rename*, *Join with*, *Delete*, and two buttons for the order.
*Last hour* shows for each room the minutes in which the radar named it; what it could not name stands below as *Room not
known*, and minutes without a measurement stay empty. *Watch* has only movement in this room told. On the panel the row
*Rooms* does the same, one room after the other, and the large word there is about the watched room.

**Begin anew**, at the end of *Set up*, learns again what is usual on each line: press it when something runs now that belongs to
the place, a fan for example. The room of the box, the directions, the walk and everything else stay.

It stays on until you switch it off. After a restart of the program or of the whole box, also after a
power cut, it goes on by itself, with the same names, places and directions, with the last ten minutes, and
with what it had learned of each line. When that happens again and again it waits for 5, 10 and at last 30
minutes before the next try, and says so. A scan, *Find it* and the *Reach test* only pause it.

So does a restart of the sensor board. With an addition from before 2 January 2027 the board fell now and then
while it measured waves, and at some times every few seconds: on the evening of 1 January 186 times in 33
minutes of measuring. The cause is a mistake in the Wi-Fi library of the chip's maker. Now and then the chip
hands it a piece of what it heard that is shorter than it says, and then the library copies over the whole
memory. Today's addition looks at each piece first and gives a damaged one back; nothing that the radar could
have used is in it. In its first night it caught more than 900 of them in five hours, and the board did not restart once.
*More about this radar* says how many it was. How it was found and what was tried stands in
`deploy/esp-guard/README.md`. An older addition on your board? The same page says how the new one comes onto it.

Should the board fall all the same, the box takes 1.2 seconds of silence for it and presses the board's reset
over the cable, the same way as a tool that writes a program to it. Nothing is learned anew. Without that the
board would hang for 9 to 15 seconds and then refuse to measure for a minute, ten minutes or an hour.

| Measured with the real board | 29 December 2026 | 30 December 2026 |
|---|---|---|
| After a fall it answers again in | 26 and 40 s | 6 to 9 s, in each of ten falls that followed each other closely |
| After a restart of the program | stayed off | 24 and 38 s, all 20 own devices in their places |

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
| Kitchen, likely | only after a walk through your rooms: how loud all lines are now, each beside what is usual on it, against how loud they were in every room. See *Which room* |
| A phone that moves | its changing strength. Its direction only when one phone is carried and something moves in one place. With the page open on it, its steps and compass, when *Look round* was done with such a phone |

**Where the box stands.** The room of the box, the directions, the walk, the lessons of *Teach* and the results of *Test it*
belong to the place where they were made. When many devices suddenly arrive with quite another strength for a
minute, the box was moved: nothing is thrown away, all of it waits at the old place, and the page asks whether that
is so. *No* brings all of it back with one tap. A box that was moved while the radar was off is noticed, too.
When the box is back at a place that it knows, it finds that out by itself, a minute or two after it was put there, by
how strong the devices arrive (three at least, and more than half of those of that place). In doubt it asks. Only
one thing nobody can measure: whether it still faces the same way. So the directions wait for that answer. In another
network it is the same; behind a new router at home the place goes along. Ten places of a home are kept.

**What the page shows** is measured, all of it. A light that runs along a line is a wave that has arrived (a
slow computer shows one for several). A line that trembles is disturbed. The wreath around a device is its
pattern in the waves. The *Sonar* shows the place from above, and *From the side* when you press that. The strip under it
goes back ten minutes, *Last hour* warms the lines that were busy, and *Details*, *How it calculates* shows one line
step by step, from the raw waves to the word; its numbers are sent only while it is open.

**What gives more** stands in one sentence on the page: another channel, a Wi-Fi on 2.4 GHz instead of a
cable, the newer addition on the board, *Look round*. It works without any of it, with less.

**What helps by itself:** the USB adapter, while somebody looks at the radar and nobody else needs it
(it confirms or doubts a line by its strength); the two small radios, which look at the band once a
minute and when all lines become restless at once (a microwave oven is told as *Disturbed*); the
jamming alarm, the ear check, the address book, and the places that you gave to devices.

## Which room

Nobody has to draw a plan, and nobody types metres. Without any of this the radar says what it always said.

**The rooms of the devices.** In the list under *Devices*, and on a device that you tap in the picture, stands
the room it is in. It is the same place as on *Assets* and in *Find it*. The room of the box stands above the
list under *Rooms*; it belongs to the place where the box stands, and comes back with it. Both help, neither is
needed.

**A room is a thing of its own.** Add one by its name, call it otherwise, delete it, join it to another one. The new
name is on every page at once, on *Assets*, in *Find it*, in reports and on the panel, and nothing that was learned
there is lost. A deleted room can be brought back with all that stood in it.

**Another home.** A room belongs to a home, and the box knows a home by its router. In a new network the list is empty
at first. When three devices that stand in rooms of your home are there, and they are more than half of all that stand
anywhere, it is your home with a new router, and everything is back. Else the box asks once: *It is the same home*, or
*Another place*. A wrong answer is put right by *This is another place*: then each of the two has again what was made
there.

**Watch only some rooms.** Then only movement in them is told aloud; everything goes on being measured and noted.
"Movement in Study" is said only in seconds in which the radar names the study. It never says that a watched room is
quiet while anything moves, and as long as no walk has shown that your rooms can be told apart, every movement is told.
In 6 invented flats, with the box alone, the word was true in 67 of 100 of its seconds, 86 of 100 stays of four seconds
and more were told, and it came wrongly 31 times in an hour of movement elsewhere. It is no alarm system.

**The walk** (*Set up*). Leave the box where it is and take a phone with this page along. Choose your rooms (2 to 12),
press *Begin*, and tap each room when you go in. Walk about there as usual for half a minute, and go through all rooms
three times; twice is the least. You need not count: when the half minute is over the room says *long enough, go on*,
and a phone that can vibrate does so. *Take back* undoes a tap by mistake. A scan, a restart of the board or
*Pause* only ends the visit: tap the room that you are in, and it goes on. The screen may lock and the page may
be loaded again. When the phone's Wi-Fi is weak, a tap is sent again for up to 15 seconds and counts from the
moment of the touch. After five minutes without a tap nothing more is learned from that visit, and after half an
hour the walk ends by itself. *Stop* leaves everything as it was before.

**When something comes between.** Each visit is on the card as soon as it has ended. When the power goes, the radar is
switched off or the box is carried away in the middle of a walk, only the visit that was going on is missing. For half
an hour, and at the same place of the box, you can *Go on*. Later, or elsewhere, you can still *Finish with what there
is*: rooms in which you were twice count.

**The examination.** Every visit is judged by a model that knows nothing of the whole round it belongs to. You
see in how many looks it was right, and beside it how often it would be right to name always the same room. A
look is two seconds. Only when it is right in 7 of 10 looks in which it is sure, and clearly better than always
the same room, in five visits at least, does it name one afterwards: "Kitchen, likely". Then the devices of that room have a green ring
in the picture, and a second room is told when it is close. When it is not sure enough it says "Not sure which
room". When the examination is not passed it never names one. After a short walk it says that this was not enough
to tell your rooms apart, after twenty visits that the box alone cannot. Both happen: one box hears the home from one
place only. In 36 invented flats it passed 30 times after about 20 visits, but after two short rounds, 13 seconds in each
room, only 3 times in 10. Luck passes, too: with invented lines that say nothing, one walk of eleven did in a home of two
rooms, one of 24 with three. So a second walk helps: it is added to the first. A room in which nobody walked, or too little
was noticed, is never named, and the page says which one that is. "Kitchen" and "kitchen" are one room.

**Daily life is harder than the walk.** In 6 invented flats, with the box alone, the room that it named was the right one in
65 of 100 seconds, where the examination had said 89. In the first two seconds after somebody goes into another room it is
27, and while somebody stands still 60. The right room was named, or stood beside it as "or here", in 85 of 100.

**What it is worth.** A walk counts at the place of the box where it was made, for the lines that you watched then, and as
long as the devices arrive as strong as they did on that day. When one of these is not so it waits, and the page says why;
when the box is back it counts again. Each place has its own walk, and twelve of them are kept. A second walk at the
same place adds to the first, and one for which you watch other lines replaces it. A new name for a room, a deletion or a
join changes only what is said. Nothing else throws a walk away but *Forget the walk*, and a place that is forgotten with
all its rooms. After a walk, and after a start, the page says "One moment" until the examination is ready.
Phones and laptops never count: whoever carries one would teach where the phone is. When a device lies still at
first and is carried about later in the walk, all that it had taught on this walk goes. In *What happened* (*History*) and in
the table for a spreadsheet a movement has its room when one was named for more than half of it; who went through several
has those, up to three.

**A doubt that is only told.** Whoever walks through the home makes some line nearly as loud as walking usually
does there. When not a single one is, step 8 of *How it calculates* says so. The movement counts all the same.
In a recording that others made of one empty room this doubt took away nearly all false movement: 37 and 65 of
100 seconds became 1. But of real walks it took up to 8 of 100 looks with four boards, and up to 30 with one
line alone. Up to 1 was allowed, so it is switched off.

## The plan of the home

The first of the three pictures is a plan: your rooms, and in them the box and every device at its place. As soon as two
rooms are known the box lays them out by itself. That is a guess, so its walls are dashed. **Edit the plan** makes it yours: drag
each room to where it lies, stretch it at a corner, let a small room lie over a large one for a corner that is cut out.
Nothing is measured; a rough sketch is enough. A device whose room is known stands in it by itself; drag it to its exact place if you
like. All of that can be done by taps alone, with the keys, or as a list without a picture. There can be six floors.

It is saved after every change, and *Undo* takes back fifty steps. *As it was before* goes back to the plan of before this sitting. Two
pages may edit at once: both changes count. **Save as a file** keeps the plan with the names of rooms and devices, without any address.
Keep that file: the small backup that may lie on the internet leaves the plan out.

**What is lit.** The room that is likeliest is bright and says "likely"; one or two others may be faint, "or here". One of them was
the right one in 85 of 100 seconds (invented flats); which of them, nobody can say. A room is only lit
after a walk that passed its examination; before that only the lines show where something moves, and a room that few lines
pass is hatched. "6 min ago" stands in a room where it moved within the last hour. A line runs from the device that sends to the
box or the extra ear that hears it: not a way that somebody walked. While somebody looks back, all of it is amber.

**A tap** on a room says what stands in it and how well the box notices movement there, and it can be watched alone, renamed, joined with
another one or deleted. A tap on a device shows its lines and its room. A tap on the box shows for all rooms at once how well it notices them.

The plan never takes part in the judgement: with a wrong plan, or none, the radar answers the same.

## What stays, whatever happens

What you have made is on the card before the page says so, and the box throws none of it away by itself. When the card is full
the page says that it is not saved, and offers to try again.

| | Board, program or Pi begins anew, power cut, radar off and on | In another network, or carried away, and back | *Look round* | *Begin anew* |
|---|---|---|---|---|
| Rooms, the plan, names, what is one device, watched rooms, records | stays | stays | stays | stays |
| Devices chosen, left out or asked more often | stays | stays | stays | stays |
| The room of the box, the finished walk, *Teach*, *Test it* | stays | rests, and comes back with the place | stays | stays |
| Directions, places by hand on the *Sonar* | stays | comes back after one question: does the box face the same way? | directions anew | stays |
| A walk that goes on | waits: *Go on*, or *Finish with what there is* | waits: *Finish with what there is* | not possible meanwhile | not possible meanwhile |

Behind a new router at home all of it goes along: the box knows your home by its devices, and in doubt it asks. When only the
sensor board begins anew, a walk goes on with your next tap. Not kept are the clouds of the last ten minutes and the curve of the last one.

## How it calibrates itself

The part that listens to the raw waves (`core/radio/signals/`) is a process of its own. It starts and ends
with the radar. If it falls or hangs it is started again three times. Without it the page says so and names no
movement, unless the simple measure of the board is switched on as a backup.
It needs the newest addition on the board and the quick cable, which the radar keeps while it is on.
Nobody teaches it, and no number in it was made for one home:

1. **Whose wave is it?** Many small devices are heard only by their receipts: the short frame with which
   a device confirms that it got something. It does not say who sent it. But a device that stands still has
   a pattern of its own in the waves, like a fingerprint, and a strength of its own. So receipts that are
   alike are put together. The name comes from the pings: the receipt just before the answer of a device is
   its own. In doubt a wave is thrown away. What gets no name is shown as *A device*. When a device or
   something beside it is moved, its pattern is learned anew.
2. **Clean.** Gain, phase and delay of the receiver are taken out of each wave, by comparing it with the
   still picture of the same line. The picture follows slowly. When the room has become another one, it
   is learned anew.
3. **Noise.** The calmest tenth of the last five minutes says how large pure noise is on this line. All
   that follows is measured in this unit. People may be in the room from the beginning.
4. **Movement.** A body changes neighbouring carriers alike, noise does not. So the noise of the same
   second is the limit, and what is said is a chance: how rarely noise alone would look like that.
5. **Breath.** The spectrum of the last 64 seconds, each rate against its neighbours, all lines together,
   followed for longer than one look. The limit is set for less than one false breath a day in pure noise.
6. **It watches itself.** Where rare things come too often in calm hours, that line counts for less.
7. **It keeps what it has learned.** The pattern, the still picture and the noise of each device of your
   network are written to the card after two minutes, then every 20 minutes and at the end
   (`data/state/radio/learned/`, a file of less than a megabyte for each network, the last 12 networks).
   After a restart a line goes on with them at once when it still looks the same, else it is learned
   anew. *Begin anew* throws them away, and nothing else.

Movement is seen after half a second to five seconds, a breath after one to two minutes. The page says how
long is left.

**What it cannot see.** Most people who keep still: on one line of a stranger's recordings a breath was
found in 2 to 5 of 31, and with few waves hardly ever. Two who walk: they look like one. Who walks from the
moment on at which it is switched on, on lines with few waves: it takes them for noise until they pause. So
keep still for the first half minute. Who goes on moving for many minutes is told less and less: 84 of 100 seconds in
the first three minutes, about 70 after eight (invented flats). A fan that has just begun can count as movement for two
minutes, and a pump for a breath. One who keeps still while somebody walks in the same
room: the walk hides them; from the next room both were found in 10 of 12 invented places, for a part of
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
  addresses. If only its hardware address is in the settings and nobody knows where it is, it does not
  ask through at all. So write down both.
- What does not count by the choice of lines is not asked, and the others get its share, up to 20 a second
  each (30 to 90 where the calculation wants more). Only when the rings decide and nobody knows yet how strong
  a device is, it gets one a second for at most 20 seconds, then a pause of two minutes.
- Devices of other networks are only listened to.

## Both bands

The sensor board hears 2.4 GHz only. The Pi has a Wi-Fi chip of its own, which nobody uses when the box
is connected over a USB adapter. With another firmware it measures the waves on 5 GHz. How to make, try
and install that firmware stands in [`measure/README.md`](measure/README.md). Without it nothing changes,
and the page says so in one sentence.

- **Both ears at once** is the rule. Under *Devices* stands a switch: *Both*, *2.4 GHz*, *5 GHz*; on the
  panel it is the row *Bands*. Every line says its band. In the picture a line on 5 GHz is dashed.
- **One never stops the other.** When the sensor board restarts, or hangs, or is pulled out, the lines on
  5 GHz go on, and the radar says no "Paused". When the other ear falls, or is missing, the board goes on as
  before. A microwave oven silences only 2.4 GHz.
- **A scan comes first.** When something else needs the chip, the radar gives it back with its usual
  firmware, which takes some seconds, and takes it again afterwards. It goes back, too, when the radar is
  switched off, when the program stops and when it falls.
- It listens on the channel of your own network, wherever the box is connected. When nobody knows that
  channel, or your network has left it, the chip looks for it with a search that sends nothing, every
  quarter of an hour at most.
- A device on 5 GHz gets pings as the others do, and from the same amount.
- One device can have two lines, when it changes between the bands. Each has its own picture and noise.
- The waves are half as long (5.6 cm). So a small movement changes them more. But senders there do two
  things that look like somebody who walks: they send from two antennas, and a device answers sometimes
  20 MHz wide and sometimes 80. So frames are compared only with frames of the same width, and of an access
  point only its calls count. Until a line knows its sender well, for a minute or two, only a very clear
  change counts: in this time it sees less than a line on 2.4 GHz.
- A percentage beside the word comes from lines on 2.4 GHz only. When only lines on 5 GHz show something, the
  page says that instead.

## Extra ears

One box hears the home from one place only. A second small board in another room, an *ear*, hears the same
devices from there and tells the box how their waves arrive. Up to eight are possible, and none is needed:
who has none sees one line about it on the page.

**Not tried on a real board yet.** All that is said here was tried with the board's own program and with
invented boards, in invented flats. There, after a walk of about 20 visits, the likeliest room was the right
one in so many of 100 seconds:

| | the box alone | with one ear | with two ears | always the largest room |
|---|---|---|---|---|
| 12 invented flats | 64 | 83 | 86 | 37 |
| the same, made harder: thick walls, few answers | 50 | 74 | 79 | 37 |
| 12 other harder ones, with which no rule was chosen | 36 | 60 | 71 | 30 |

Right means here: the room in which somebody was one second before. For so long the answer takes; compared with the
same moment it is right less often (with two ears 77, 68 and 60 instead of 86, 79 and 71). So the first ear helps
much, a second one little more. With ears a room that was named was right about as often as the walk had promised:
79 instead of 82 of 100 with one, 85 and 85 with two (18 invented flats, without the box's quick asking). That
somebody walked was told in 92 of 100 seconds with one ear or two, and in 78 with the box alone.

Never put an ear beside a fan, an air conditioner or a washing machine: what turns or shakes looks like movement. How
often an ear takes a fan for somebody was not measured with the present program.

**What you need.** An ESP32-S3 board with the module WROOM-1, best the one called N16R8, with 4 MB of flash
or more. Not one with the module WROOM-2: the program does not start there. A USB cable that carries data, a
phone charger for the room, and your Wi-Fi on 2.4 GHz there. Root's helper has to be installed once on the box:
[An extra ear](README.md#an-extra-ear-of-the-radar).

**How it goes**, once for each board, on the page *Radar*, *Set up*, card *Ears*:
1. Press *Add an ear*. The sensor board stays plugged in where it is: the box makes sure that it never
   writes on that one.
2. Plug the new board into a free USB socket of the box. When it does not answer, the page says what to try.
3. Choose its room. It gets the name and the password of the box's own Wi-Fi. When that one does not suit,
   because it is on 5 GHz only for example, the page says why and offers the others that the box knows.
4. Wait while the board is written. Then pull it out, and plug it into the charger in its room.
5. The page says when the box hears it from there, and after a minute whether the place is good: it is when
   the ear hears at least half of the devices that keep their place, three times a second. Else move it higher,
   away from televisions and cupboards, nearer to the middle of the home. Never beside a fan, an air
   conditioner or a washing machine.
6. Walk through the rooms once more. The result says how often it was right with the ears, and beside it how
   often the box alone would have been. If the ears do not help, it says that, too.

**What it does.** An ear listens to the devices of your own network that keep their place, to your access points
and to the other ears. Never to phones, never to other networks, and it keeps nothing of what is said. It rests
when the radar is off or paused, also during a scan. Its packets are signed, so nobody else can speak for it.
In the picture it is a device with a sign of its own. A device has one line, whoever hears it: the ear that is
surest stands for it, and *How it calculates* lets you choose another one. When the sensor board restarts, the
ears go on. When only an ear shows a movement, the page says which one and gives no percentage: how often that
is right was never measured.

**Another room, or none.** *Room* tells the box where an ear stands now, *Forget* ends it. In both cases what it
heard on your walk does not count, and a new walk is worth it; when it is back in its room, that counts again. One that
comes after the walk counts for the rooms from the next walk on. When you forget an ear it is told to delete the password of the Wi-Fi. If the box
cannot reach it, the page says so until it is plugged in once more. When an ear was stolen or is lost, give your
Wi-Fi a new password. A new program for the ears comes with an update of Sentinel: the box gives it to one after
the other, and an ear on which it does not work goes back to the old one.

## Privacy

The box notes on its card what the radar noticed, so that a restart loses nothing and you can look back:
for every second whether something moved, how much each line was disturbed and that somebody kept still
near one; for every movement when it began, how long it lasted, which lines trembled and, after a walk
through your rooms, in which room it probably was. After 7 days that is deleted. Under *History*, *What the box keeps by itself*, you choose 1, 7 or 30 days or nothing, and
delete all of it at once. What you save yourself (up to 24 hours in one record) stays until you delete
it; the devices' addresses are not in a saved record, so you can give it to somebody.

Never noted are the breath of somebody (only that somebody kept still), and anything about devices of
other networks. Kept are also the examples of *Teach* and of the walk through the rooms: numbers without a
time, and when the walk ended (*Forget* deletes them). And the room of each device and of the box, which lines
you chose, where the devices stand around the box, and how their waves usually look, all of it for your own
network. And your rooms, also the deleted ones, and the plan that you drew. A read-only dashboard shows only whether
the radar is on, and in which rooms extra ears stand and whether they work. A pet or somebody behind the wall counts
too. It is no alarm system.
Tell the people there that it is on.


### Only the signal processing decides

The board also reckons a simple score by itself. Since 27 December 2026 it decides nothing any more. A
line counts as soon as the signal processing knows its noise; until then the page says "Still learning"
with how far it is. If the processing stops, the page says that, never "Quiet now". The switch "Use the
old simple measure as a backup" under *Set up* (`radar_simple` in the radio settings) brings the
score back for lines that are not known yet or get too few waves. The cloud in the picture is then drawn
by the score, too: in invented rooms it showed one person as two clouds less often (24 instead of 54 of
100 seconds).

## How sure, and how exact

Beside the word stands a percentage. The signal chain knows how unlikely it is that noise alone looks like
what it sees. That says nothing about somebody who only shifts on a chair, so it is not shown. Instead
recordings were counted in which it was known when somebody walked: with evidence as strong as now, in how
many of 100 such seconds did they really? Walking and not walking count as equally likely.

| Noise alone looks like this once in | Somebody really walked in |
|---|---|
| 10 million (from here on it says movement) | 65 of 100 |
| 1,000 million | 80 of 100 |
| 1 with 40 zeros | 92 of 100 |
| 1 with 60 zeros | 95 of 100 |

*Quiet now* has a number of another kind: in how many of 10 cases a walk near these lines would show. It
depends on how small a change each line shows, and only lines count that know their noise and get at least
1.4 waves a second. It is the middle of the lines: who walks beside one may be far from the others.

Who presses *Test it* gets a result of their own beside it, and it counts more: one step of the test weighs twice as
much as all recordings. Where, how quickly, at least 2 and *something turns steadily* have no
percentage, because they were only tried with invented people. Nor has movement that only the simple
measure of the board shows, or only lines on 5 GHz.

All figures here are for 2.4 GHz; only your own test counts every line. On 5 GHz it said no movement in two quiet recordings of this box, 10 minutes each, by night; its rules were mended with the first one. How often it finds somebody there has not been measured yet.

The same stands on the page, under *Details*, *How exact is it?*:

| It says | How often it is right | How that was tried | What makes it wrong |
|---|---|---|---|
| Quiet now | your board: In quiet recordings it said movement in 3 to 8 of 100 seconds, with the old simple measure as a backup in 6 to 12. | This box by night and early in the morning, 15 minutes in three pieces, played again. It was not written down who was up. | Somebody who got up or turned in bed may be in these numbers. It says nothing until it knows the noise of a line: on this box for 17 to 28 seconds, in recordings of others for up to 91. |
| Movement now | other boards with this chip: Who walked was seen in 91 to 99 of 100 looks, for the first time after 0.5 to 3.8 seconds. While they only sat, the raw waves never said movement, in empty rooms in 0.4 of 100 looks. | 10 times somebody sat and then walked, with one line. 14 recordings of empty rooms, 1.2 hours, some of them with two sister chips. | Who walks from the first second on is taken for noise. With only 1.5 to 2 waves a second a line saw them in 83 to 87 of 100 seconds, weak ones much less. |
| How sure, for movement | other boards with this chip: Where it said 65, 80, 92 and 95 of 100, somebody really walked in 79, 89, 91 and 98 of 100 such seconds. | 16 recordings in three rooms that were kept apart when the curve was made. They hold only the strength of the waves, which is half of what this box uses. | Somebody who only shifts on a chair counts as not walking. Movement that only the simple measure shows has no percentage. |
| How often a walk would show, for quiet | other boards with this chip: On lines that hear very clearly 100 of 100 walks showed, on the others 57. | 21 recordings that were kept apart, one line each. 7 of them were clear ones, all with a sister chip. | On a weak line it can be every walk or none, that depends on the place. Your own test says how it is here. |
| Where | simulated only: The green fog lay on the side of whoever walked in 63 of 100 looks. By chance it would be 33. | 12 invented rooms with 8 devices and one who walks. | Walls throw the waves back, so lines on the other side tremble, too. Which lines tremble is measured, the fog is only a hint. |
| Which room | simulated only: After a walk of half a minute in each room, three times, one box alone named a room in 91 of 100 seconds with movement. It was the right one in 65 of 100; by chance it would be 22. In 85 of 100 the right one was named or stood beside it as "or here". | 6 invented flats with 4 or 5 rooms and 12 devices, with which no rule was chosen. After the walk somebody lived there for 4 minutes. All 6 walks passed their examination, after two rounds 5. Of 10 short ones, two rounds and 13 seconds in each room, 7 did not, so no room was named. | The first two seconds in another room (right in 27 of 100), somebody who stands still (60), few devices, moved furniture, two who walk in different rooms. The walk had promised 89 of 100: expect less than it says. |
| At least 2 | simulated only: Never said of one alone in the last check. One who walks while another one sits: found in 10 of 12 places, there for 3 to 37 of 100 seconds. | Invented rooms. | Two who walk look like one. Before the last check a fan was once taken for a second one. |
| Somebody keeps still | other boards with this chip: 2 to 5 of 31 who sat there were found, the others not. In empty rooms it was never said, and never in 67 quiet minutes on this box. | 31 recordings of somebody who sits, 3 minutes each, with one line. 14 of empty rooms, 1.2 hours. Some of them with two sister chips. | Most are missed, and small differences in the waves decide who is found. A pump that swings slowly, or a resting pet, can look the same. |
| Breaths a minute | other boards with this chip: The right number was said in 7 of 16 recordings, a wrong one in none, and nothing in the other 9. | Somebody breathed to a metronome, 6 to 20 times a minute, 2 minutes each. | Below 6 breaths a minute nothing is said. A machine that swings slowly has a rate, too. |
| Slowly, walking, quickly | simulated only: Slowly was right in 85 of 100 looks, walking in 86, quickly in 56. | Invented people at 0.3, 1.1 and 2.3 metres a second, 12 lines each. | It needs a line with 50 waves a second, else it says nothing. |
| Something turns steadily | simulated only: A fan that started was told as movement in 11 of 100 seconds of its first two minutes: in 8 of 10 flats never, in one for 19 seconds, in one for nearly two minutes. Then it is known. It was never a breath. | 10 fans in 10 invented flats, the box alone. For the breath 8 fans and 8 pumps in other invented rooms. | A weak fan far from the lines is often not recognised. |
| Whose a wave is | your board: 4 of 1,000 waves were given to another device. | 5 minutes on this box, with names that the board knew and kept to itself. Three pairs that are most likely one device each are not counted. | While somebody walks beside a device: up to 43 of 1,000, in recordings of others that were mixed to one place. |

It is blind while a scan runs, and for some seconds should the sensor board restart by itself. With one line only it sees who walks near that one way. It never knows who it is.

## What is proven

- **On the real board** (26 December 2026): the line of the router alone. Calm seconds had 0 to 18,
  seconds with movement 10 to 102. Only this and the raw waves below have met a real room.
- **Only calculated**, with invented rooms, people and devices around those real calm seconds: the lines
  of all devices, directions, clouds, places, phones, people. That shows that the rules hold together,
  not how often they are right in your house.
- **The cloud is weaker than it looks.** In simple invented rooms it lay on the side of a person in nearly
  every second. In rooms where walls throw the waves back, reckoned by physics (12 rooms, 8 devices with
  known directions, one person), a cloud lay within 60 degrees of that person in only 63 of 100 seconds, by
  chance it would be 33. And one person was two clouds in 24 of 100 seconds. So the page names the disturbed
  lines, not a place, and does not count clouds.
- In none of eight invented places the examination for 0, 1, 2 and 3 people was passed, for 0 and 1 in six
  of ten. That is what it is for.
- **The raw waves, on our own board** (27 December 2026): 67 minutes by night and in the early morning. About
  a dozen times it said movement, some 100 seconds in all, and never a breath. Nobody wrote down who moved, so none of it
  is proven right or wrong. Of receipts whose sender the board knew but kept to itself, 93 of 100 got an
  owner. 6 of 100 of these went to another device: nearly all in three pairs that are probably one device
  under two addresses each.
- **In recordings that others made** with the same chip, somebody sat there and then walked, 10 times. They
  were seen in 91 to 99 of 100 looks, with 3 waves a second as with 12, and never while they only sat.
- **In invented rooms** a fan that started was movement in 11 of 100 seconds of its first two minutes, and never a
  breath. "At least 2" was said of one person in 1 of 84 places.

Try it like this: *Look round*, then walk about with your phone in your hand. The cloud should be on
your side in more than half of the seconds, and stay away for an hour when nobody is there.

## For developers

`core/radio/part_motion.py` holds it together. What a person can ask of it stands by subject in the files
`motion_do_*.py`, and `motion_run.py` says what these share and when each is called. Who is who and in which
room everybody stands is in `motion_things.py`, the list of rooms in `room_book.py`. `motion_five.py` has the ear for 5 GHz and `measure.py`
reads what root's helper sends; `motion_ears.py` has the extra ears, `outposts.py` talks to them,
`outpost_kit.py` sets one up, and `ear/README.md` describes the board's side; the files `motion_*.py` beside it each do one thing and say
it in their first lines. `tests/radio/simworlds.py` has whole invented places to try it in,
`tests/radio/simrooms.py` somebody who goes from room to room, `tests/radio/simwaves.py` rooms by physics, `simfive.py` the second ear, and `tests/radio/simsignals.py` puts the two together. The
board's lines are `guard_motion` (the router, every addition), `guard_who`, `guard_lines` and
`guard_shape` or, from the newest one, `guard_raw` (everybody; asked for with `guard waves on` for 20
seconds at a time, and `guard beam` for more waves of up to three lines). `motion_signals.py` is the only
file that talks to the process; `inside.py` there collects how it calculated on one line. What stays on
the card has six files of its own: `motion_place.py` (who had which key, where each stands, and that
somebody wants the radar on), `motion_kept.py` (whom it asks more often, watched rooms), `signals/shelf.py` (what the waves of each device look like; the process
writes it), `motion_walks.py` (the walks through the rooms, and work beside the engine; the walk itself is in
`motion_walk.py`, its arithmetic in `motion_rooms.py`),
`motion_record.py` (the writer of the days) and `motion_book.py` (the files and how to read
them). `GET /api/radar/log?from=...&to=...` gives a stretch of time, `POST /api/radio/motion/record_save`
saves one. The curve and the table above stand in `motion_sure.py` and nowhere else; a test compares this
paper with them.
