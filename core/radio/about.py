# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What each radio feature is, for somebody who sees it for the first time: what it does, how it
works, which hardware it uses, how to use it, and what it cannot know.

One text for each feature, shown on the dashboard's pages Radio and Modules. The long version for
people who want all of it is ``deploy/RADIO.md``; when a feature changes, both change.
"""
from __future__ import annotations

from typing import Dict, NamedTuple, Tuple

ADDITION = "the radio addition on the board"
STICK = "USB Wi-Fi stick that can listen on 5 GHz, for the same there"      # deploy/FIVE-GHZ.md


class About(NamedTuple):
    what: str                              # one or two sentences
    how: str
    hardware: Tuple[str, ...]              # what it uses, the most important first
    use: Tuple[str, ...]                   # one step after the other
    limits: str                            # what it cannot do or know
    step: str = ""                         # the module that brings it into a scan


ABOUT: Dict[str, About] = {
    "guard": About(
        "Listens to your Wi-Fi all day and tells you when a device shows up that it has never "
        "met.",
        "The board hears which devices send on your Wi-Fi. For the first 24 hours it only "
        "learns who belongs here. After that it compares every device with your scans and with "
        "the days before, and reports each unknown one once.",
        ("ESP32-S3 board with the big antenna",
         f"{ADDITION}, to tell devices apart",
         STICK),
        ("Leave the box where it stands. It listens by itself.",
         "Look at \"Heard now\" during the first 24 hours: who is there then is not reported "
         "later.",
         "When a new device is shown, press \"I know it\" if it is yours. If it is not, change "
         "your Wi-Fi password."),
        "It cannot stop anybody. Phones that hide their address are only counted, not named. Each "
        "ear hears one channel, that of your router.",
        "blue.radio_guard"),
    "rollcall": About(
        "Finds devices that are on your Wi-Fi but did not answer the scan.",
        "It holds two lists beside each other: who answered the newest scan of the whole "
        "network, and who was heard by radio. Whoever is only on the second list is named, "
        "with a likely reason, for example that it sleeps.",
        ("ESP32-S3 board with the big antenna",
         f"{ADDITION}, for the time between scans",
         "USB Wi-Fi adapter, during a scan",
         STICK),
        ("Start the scan \"Roll call\", or any scan of your whole network.",
         "Open this section and look at \"Heard, no answer\".",
         "Wake a silent device, for example by using its app, and scan again."),
        "It hears no device on a cable, and on 5 GHz only with such a stick.",
        "blue.roll_call"),
    "proof": About(
        "Tells you whether a Wi-Fi alarm is a real attack or only your own router.",
        "An attacker can throw devices off a Wi-Fi with fake disconnect messages, but routers "
        "send such messages too. At an alarm the box looks at the messages themselves: do "
        "their numbers and their strength fit your router? It says \"attack\" only when at least "
        "two signs do not fit.",
        ("ESP32-S3 board with the big antenna",
         f"{ADDITION}, which keeps the messages as proof",
         STICK),
        ("Do nothing. Alarms are checked by themselves, day and night.",
         "When something stands under \"Needs a look\", open \"Why, and what to do\".",
         "If it shows a second access point that is yours, press \"It is mine\"."),
        "It cannot say who the attacker is or where. Slow attacks go unnoticed, and so do attacks "
        "on a channel where nobody listens.",
        "blue.radio_guard"),
    "find": About(
        "Leads you to a device in your home, like \"hot and cold\".",
        "It asks the device for small answers and measures how strong they arrive. The "
        "stronger, the nearer: one word goes from Very cold to Very hot while you carry the "
        "box around.",
        (f"ESP32-S3 board with the big antenna and {ADDITION}, or",
         "USB Wi-Fi adapter, when the board cannot follow the device, or",
         STICK,
         "Pi's own Wi-Fi, for the router only"),
        ("Choose the device and press \"Start\".",
         "Walk slowly through the rooms with the box and follow the word.",
         "Turn round once where it gets hotter: your body is in the way of the signal, too.",
         "At the device press \"Here it is\" and choose the room. The place then stands on the "
         "map and in reports."),
        "It knows nearer and farther, never a direction or metres. It does not follow phones or "
        "strangers, and devices on 5 GHz only with such a stick.",
        ""),
    "ears": About(
        "Checks how well the box hears, so that you know what \"nothing found\" is worth.",
        "A router calls \"I am here\" about ten times a second. The box counts how many of these "
        "calls each of its radios heard. From 80 of 100 on it hears well, below 50 badly.",
        ("ESP32-S3 board with the big antenna and its two small nRF24 radios",
         f"{ADDITION}, for the number of the big antenna",
         "USB Wi-Fi adapter",
         STICK,
         "Pi's own Wi-Fi"),
        ("Press \"Check all ears\" and leave the box alone for about a minute.",
         "Read the number beside each radio.",
         "If one hears badly, move the box, keep it away from metal, and check whether the "
         "antenna is screwed on. Then check again."),
        "The router's calls are slow and easy to hear, so this is the best case. Fast or "
        "distant devices are lost earlier.",
        "blue.ear_check"),
    "doors": About(
        "Finds devices of yours that opened a hotspot of their own, which others could use to "
        "get in.",
        "Lamps, plugs and cameras often open a hotspot when they lose your Wi-Fi, some without "
        "a password. The box compares every hotspot it hears with the addresses and names of "
        "your devices and says how sure it is.",
        ("USB Wi-Fi adapter, which can listen on all channels",
         f"ESP32-S3 board with {ADDITION}, between scans on its own "
         "channel",
         STICK),
        ("Press \"Listen now\". It takes about 3 minutes.",
         "When a device is named, open \"What it means, and what to do\".",
         "Usually it helps to bring the device back into your Wi-Fi and to set a password for "
         "its hotspot."),
        "It never tries a password, and hears hotspots on 5 GHz only with an adapter for it. A "
        "hotspot that is not heard any more is not proven to be closed.",
        "blue.side_doors"),
    "air": About(
        "Shows live what is sending around you: Wi-Fi, Bluetooth or a microwave oven on 2.4 GHz, "
        "and Wi-Fi on 5 GHz.",
        "Two small radios listen to about 80 channels one after the other, three to nine times a second, "
        "and say for each one whether there is a strong signal. From shape and rhythm the box tells "
        "what is probably sending. The graph counts the Wi-Fi traffic that the big antenna hears. A "
        "recording keeps every look, and the box then studies it: how busy each channel was, what "
        "came and went, and what repeats.",
        ("Two nRF24L01+ radios on the ESP32-S3 board, for the picture",
         "The board's own Wi-Fi with the big antenna, for the traffic graph",
         f"{ADDITION}, for ten traffic values a second",
         "USB Wi-Fi adapter, to listen closely to one channel and see who sends",
         "USB Wi-Fi stick that can listen on 5 GHz, for the picture there"),
        ("Press \"Show the picture\". Left to right are the channels, the newest row is on top, and "
         "brighter means more often. Names come after about 20 seconds.",
         "Under \"Show\" choose your Wi-Fi channel or a range to see it larger, with how busy it is.",
         "Press \"Listen closely\" to see which of your devices use a Wi-Fi channel.",
         "For the other band choose \"5 GHz\" above the picture and press \"Show 5 GHz\". Each "
         "column is a channel, and its height the share of the time in use.",
         "Press \"Record a minute\", or choose a longer time and press \"Record\". When the study is "
         "done, open the recording: you can zoom, compare it with another one, and download it."),
        "Only strong senders nearby show up. It tells the kind of sender, never which device it is. "
        "The radios say yes or no for each channel, so there is no wave form in a recording. On "
        "5 GHz it sees Wi-Fi frames only, because the two small radios hear 2.4 GHz.",
        "ml.air_recogniser"),
    "jam": About(
        "Warns you when something blocks the Wi-Fi around the box.",
        "In its first 6 hours it learns how much Wi-Fi is usual here. If the Wi-Fi falls "
        "silent later, the two small radios look for strong signals at the same moment. Only "
        "both together are an alarm.",
        ("ESP32-S3 board with the big antenna, to hear the silence",
         "Its two nRF24L01+ radios, to find the strong signal",
         f"{ADDITION}, so that it notices more",
         "Pi's own Wi-Fi, as a second witness",
         "USB Wi-Fi stick that can listen on 5 GHz, to hear a silence there"),
        ("Leave the box in one place for 6 hours while it learns.",
         "After that it looks by itself. Press \"Look now\" for a check at once.",
         "At an alarm open the live picture: it may name the cause."),
        "It notices a disturbance, not who causes it or whether it is on purpose. A microwave "
        "oven can look the same. On 5 GHz it notices a silence, but no radio here can measure what "
        "caused it.",
        "blue.jam_check"),
    "reach": About(
        "Shows in which rooms your Wi-Fi is weak, and how far it can be heard outside.",
        "At every spot it measures for some seconds how strong your router arrives and gives "
        "the spot one word, from Very strong to Nothing heard.",
        ("USB Wi-Fi adapter, or",
         "Pi's own Wi-Fi when the adapter is not free",
         f"ESP32-S3 board with {ADDITION}, as a second value"),
        ("Choose \"Inside\" or \"Outside\".",
         "Carry the box to a spot, press \"Measure here\" and turn round once.",
         "Give the spot a name and go to the next one.",
         "Press \"Finish\". The weak rooms and what helps are shown."),
        "It measures strength, not speed, and 5 GHz only with an adapter that hears it. A phone "
        "may hear a little better or worse than this box.",
        "blue.reach_test"),
    "motion": About(
        "Shows where something moves around the box, by the radio waves of all devices near it. It "
        "is an experiment.",
        "Waves reach the box directly and over walls and people. When somebody moves, this mix changes. "
        "The board measures that for every device on its channel, the Pi's own Wi-Fi on 5 GHz where "
        "that is installed. Where lines become restless, something moves. Breathing bends them a "
        "little, too: so who keeps still can be found. The Pi asks the devices for small answers, so "
        "that they speak often enough. Every limit comes from the noise here. No camera, no microphone.",
        ("ESP32-S3 board with the big antenna, which measures the waves",
         f"{ADDITION}; the newer one hears all devices, the older one only the router",
         "Pi's own Wi-Fi, to ask the devices, or to measure on 5 GHz while another adapter has the "
         "connection",
         "USB Wi-Fi adapter when it is free, as a second opinion",
         "Two nRF24L01+ radios, which tell a microwave oven from a movement",
         "A phone with this page open, for its compass and steps",
         "Extra ears, if you want: ESP32-S3 boards in other rooms, not tried on a real board yet"),
        ("Put the box where it is to stay and press \"Switch on\". Nothing has to be prepared: whatever "
         "can be heard joins by itself, on any Wi-Fi. The first answer usually comes within half a minute.",
         "Press \"Look round\" and turn with the box at your chest, once round and once back. Then the "
         "picture knows left and right.",
         "Watch only a part of the place if you want: under Devices press \"Choose\" and tick them, or "
         "switch Near, Middle or Far off. One that does not count is neither asked nor shown as "
         "movement, and its pings go to the others. With an ear for 5 GHz there is a switch for the "
         "bands, too: both, or one of them.",
         "Walk through the room: a cloud appears over the lines that are disturbed. Then keep still "
         "beside a line for one to two minutes: perhaps it finds your breath.",
         "Press \"Test it\" to see how often it is right here: the box says what to do, a minute or "
         "two for each step. The percentage beside the word then counts your test, too. What is known "
         "without it stands under \"How exact is it?\".",
         "If you want numbers, press \"Teach\": one minute for each number of people, and all of it "
         "twice. The second round is an examination, and only what passes it is ever shown.",
         "If it is to name rooms, press \"Walk through the rooms\" and take your phone along: go through "
         "all of them twice, better three times, half a minute each, and tap each room when you go in. "
         "Then it says in how many looks it was right, and names a room only when that was often enough.",
         "Tell the people there that it is on. It stays on until you switch it off."),
        "The cloud is where waves change, not a person, and whoever walks is often on another side of "
        "the box. Who keeps still is found only now and then, and two who walk look like one. One box "
        "alone sometimes cannot tell rooms apart, and then it names none. A room that it names was "
        "the right one in about two of three cases, in invented flats. A "
        "pet counts too, and a fan until it is known. How often it is right was measured on 2.4 GHz "
        "only, for 5 GHz there are no figures yet. It is no alarm system.",
        ""),
}
