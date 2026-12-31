# arp-ping

A command-line tool for Windows that "pings" a host using ARP instead of ICMP.

Hosts on your local network have to answer ARP to communicate over IPv4, so
arp-ping can often find a machine whose firewall blocks ordinary pings. It also
shows the MAC address that answered.

```
> arp-ping -n 2 192.168.1.1
Reply that 00:11:22:33:44:55 is 192.168.1.1 in 1.204ms
Reply that 00:11:22:33:44:55 is 192.168.1.1 in 1.187ms

Ping statistics for 192.168.1.1/arp
     2 probes sent.
     2 successful, 0 failed.
Approximate trip times in milli-seconds:
     Minimum = 1.187ms, Maximum = 1.204ms, Average = 1.196ms
```

ARP doesn't cross routers, so this only works for IPv4 hosts on the same local
network as you.

## Usage

```
arp-ping.exe [options] target
```

The target can be an IPv4 address or a host name. By default it is pinged 4
times, once per second.

| Option | Meaning |
|---|---|
| `-n X` | Ping X times |
| `-t` | Ping until stopped with Ctrl-C |
| `-i X` | Ping every X seconds (whole numbers) |
| `-x` | Exit after the first successful ping |
| `-w X` | Exit with code 3 after waiting a total of X milliseconds without a response. Each response restarts the count. |
| `-p X` | Wait at most X milliseconds for each ping, then count it as failed and carry on |
| `-m X` | Ignore failures that take less than X milliseconds, and try again |
| `-.` | Print a dot for every ignored failure |
| `-s ip` | Use this source IP address |
| `-c` | Show the date and time on each line |
| `-l` | Print a debug log |
| `-v` | Print the version and exit |
| `-d` | Obsolete, does nothing. Accepted so that old scripts keep working. |

Press Ctrl-C once to stop and see the statistics, or twice to quit immediately.

### Examples

Wait for a machine to come online, giving up after about 60 seconds of waiting
for a response:

```
arp-ping -t -x -w 60000 192.168.1.50
```

Watch a host, with a timestamp on each line:

```
arp-ping -t -c 192.168.1.50
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | All pings were answered |
| 1 | None were answered, or the usage or version was shown |
| 2 | Some were answered |
| 3 | The `-w` limit was reached |
| 4 | The target can't be tested |
| 255 | Startup error, such as a host name that can't be found |

### Targets that can't be tested

Some addresses can't be tested with ARP: broadcast, network, multicast and
loopback addresses, and the computer's own addresses. arp-ping says so and exits
with code 4:

```
> arp-ping 192.168.1.255
Not tested: 192.168.1.255 is the broadcast address of a local network.
```

### A note on `-p`

Windows has no way to cancel an ARP lookup. After a ping times out, the next one
has to wait for the earlier lookup to finish, and may time out as well.

## Building

Open `arp-ping.sln` in Visual Studio 2022 with the "Desktop development with C++"
workload, choose **Release** and **x64**, and build. The result is
`x64\Release\arp-ping.exe`, a single file that needs no extra DLLs.

arp-ping is 64-bit only and is supported on Windows 11.

## License

GNU General Public License v3. See [LICENSE](LICENSE).

By Eli Fulkerson. More at <http://www.elifulkerson.com/projects/>.
