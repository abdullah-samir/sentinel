#!/bin/bash
# trial.sh [PART...]: the witness and the receipt on a real kernel, under the real systemd.
#
# Not one of the ordinary tests: it needs root, and they have none. The units are the ones that get
# installed. Only their names are others, and they work in a network that exists only here: two
# computers on one cable, "the box" (192.168.77.10) and everybody else (the router .1, the devices
# .20 to .23, and 192.0.2.1 behind the router). The other end of the cable has a counter of its
# own: what it got is what the receipt has to say. The live network cards, the live services and
# the settings of this machine are not touched, and everything made here is taken away again.
#
#   sudo tests/core/receipt/trial.sh                 all parts, about four minutes
#   sudo tests/core/receipt/trial.sh rates who       these parts (see trial.py)
HERE=$(cd "$(dirname "$0")" && pwd); CODE=${CODE:-$(cd "$HERE/../../.." && pwd)}
PYTHON=${PYTHON:-/home/sentinel/sentinel/venv/bin/python}; WHO=${SUDO_USER:-sentinel}
U=sentinel-witness-test; BOX=rcbox; GUEST=rcguest; PLACE=/var/lib/$U; UNITS=/run/systemd/system
# The folder in memory that a run below $PLACE/root makes (core/radio/files.py names it so).
MEMORY=/dev/shm/sentinel-radio-$(printf %s "$PLACE/root" | sha256sum | cut -c1-12)
[ "$(id -u)" = 0 ] || { echo "this needs root"; exit 2; }

clean() {
  systemctl stop $U.socket ${U}few.socket 2>/dev/null; systemctl stop "$U@*" "${U}few@*" "rctrial-*" 2>/dev/null
  rm -f $UNITS/$U.socket "$UNITS/$U@.service" $UNITS/${U}few.socket "$UNITS/${U}few@.service"; systemctl daemon-reload
  [ -z "$SLEEP" ] || kill "$SLEEP" 2>/dev/null
  ip netns del $BOX 2>/dev/null; ip netns del $GUEST 2>/dev/null; ip netns del rcinner 2>/dev/null
  rm -rf $PLACE "$MEMORY" /run/$U.sock /run/${U}few.sock; true
}
trap clean EXIT; clean; set -e

# --- two computers on one cable
# The kernel has sockets of its own in every network: IPv6 asks "who has this address?" through one.
# It carries the group of whoever made the network. The real one is made by the kernel itself when
# the machine starts, in the group above all others; so this one is made from there, too.
bash -c 'echo $$ > /sys/fs/cgroup/cgroup.procs; ip netns add '$BOX
ip netns add $GUEST
for n in $BOX $GUEST; do
  ip netns exec $n sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  ip netns exec $n sysctl -q -w net.ipv4.ping_group_range="0 2147483647" net.ipv4.icmp_ratelimit=0; ip -n $n link set lo up
done
ip link add eth0 netns $BOX type veth peer name eth0 netns $GUEST
ip -n $BOX addr add 192.168.77.10/24 dev eth0; ip -n $BOX link set eth0 up; ip -n $BOX route add default via 192.168.77.1
for i in 1 20 21 22 23; do ip -n $GUEST addr add 192.168.77.$i/24 dev eth0; done
ip -n $GUEST addr add 192.0.2.1/32 dev lo; ip -n $GUEST link set eth0 up
ip netns exec $GUEST setpriv --reuid=$WHO --regid=$WHO --clear-groups sleep 900 & SLEEP=$!      # its counters are read through this

# --- the units as they are in the repository, under other names. "few": a table that is soon full
install -d -m 0755 $PLACE; install -d -o $WHO -g $WHO $PLACE/root
make() { # name, how many lines the table holds
  install -d -m 0755 $PLACE/$1; sed "s/^MANY = 32768 /MANY = $2 /" $CODE/deploy/sentinel-witness > $PLACE/$1/sentinel-witness; chmod 0755 $PLACE/$1/sentinel-witness
  sed -e "s#^ListenStream=.*#ListenStream=/run/$1.sock#" $CODE/deploy/systemd/sentinel-witness.socket > $UNITS/$1.socket
  sed -e "s#/usr/local/libexec/#$PLACE/$1/#" -e "s#^\[Service\]#[Service]\nNetworkNamespacePath=/run/netns/$BOX#" \
      "$CODE/deploy/systemd/sentinel-witness@.service" > "$UNITS/$1@.service"
}
make $U 32768; make ${U}few 500
systemctl daemon-reload; since=$(date '+%Y-%m-%d %H:%M:%S'); systemctl start $U.socket ${U}few.socket

# --- the parts. Each is a service of its own in the network of the box, as the dashboard is one.
set +e; failed=0
for part in ${@:-start rates who odd trouble groups cost run tryout six}; do
  echo "=== $part"; case $part in run|tryout) user="User=$WHO";; *) user=User=root;; esac
  systemd-run --quiet --pipe --wait --collect --unit=rctrial-$part -p NetworkNamespacePath=/run/netns/$BOX \
    -p WorkingDirectory=$CODE -p $user -E PYTHONPATH=$CODE -E PYTHONDONTWRITEBYTECODE=1 -E SENTINEL_WITNESS_SOCKET=/run/$U.sock \
    -E GUEST=$SLEEP -E WHO=$WHO -E PLACE=$PLACE -E UNIT=$U -E PYTHON=$PYTHON timeout 200 $PYTHON $HERE/trial.py $part || failed=1
done
sleep 1
echo "=== what is left behind"
PYTHONPATH=$CODE PYTHONDONTWRITEBYTECODE=1 $PYTHON $HERE/trial.py left || failed=1
echo "--- what the witness wrote to the journal"
journalctl -u "$U@*" -u "${U}few@*" -u $U.socket --since "$since" --no-pager -o cat | grep -vE "^(Started|Starting|Listening|Closed)|Deactivated success|Consumed" | sort | uniq -c | tail -20
[ $failed = 0 ] && echo "ALL AS IT SHOULD BE" || echo "SOMETHING IS WRONG, see above"
exit $failed
