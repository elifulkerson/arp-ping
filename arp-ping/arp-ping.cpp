#include "stdafx.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
//#include <stdio.h>
//#include <stdlib.h>

#include <iostream>
#include <vector>
#include <cstring>
#include <cstdlib>
using namespace std;

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

int CTRL_C_ABORT;

#include <thread>
#include <mutex>
#include <condition_variable>
#include <memory>
#include <chrono>

// --- Timed ARP probe ------------------------------------------------------
// SendARP() is synchronous and uninterruptible: it blocks until the target
// resolves or the Windows stack's own ARP timeout elapses, and there is no
// way to cancel it or hand it a deadline.  To honour the -w option we run each
// SendARP on a throwaway worker thread and have the main thread wait on it for
// at most wait_ms.  If the worker doesn't finish in time we abandon it (it is
// detached and left to finish and free itself once SendARP finally returns)
// and carry on.  This bounds how long we WAIT, not the call itself.

// Shared between the main thread and one worker.  Held via shared_ptr so it
// outlives an abandoned worker: the detached thread keeps the last reference
// until SendARP returns, so writing into it after a timeout is always safe.
struct ArpProbeState {
	std::mutex m;
	std::condition_variable cv;
	bool done;
	DWORD ret;
	ULONG mac[2];
	ULONG physLen;
	double response_ms;

	ArpProbeState() : done(false), ret(0), physLen(6), response_ms(0.0) {
		memset(mac, 0xff, sizeof(mac));
	}
};

// What the main loop gets back from one probe.
struct ArpResult {
	bool completed;     // true if SendARP returned before the deadline
	DWORD ret;          // SendARP return code (meaningful only if completed)
	ULONG mac[2];       // resolved MAC (meaningful if completed && ret==NO_ERROR)
	ULONG physLen;      // MAC length
	double response_ms; // measured duration in milliseconds
};

// Worker body: do the one blocking SendARP, time it, publish the result.
static void arp_worker(std::shared_ptr<ArpProbeState> st, IPAddr dest, IPAddr src) {
	ULONG mac[2];
	memset(mac, 0xff, sizeof(mac));
	ULONG physLen = 6;

	LARGE_INTEGER freq, t1, t2;
	QueryPerformanceFrequency(&freq);
	QueryPerformanceCounter(&t1);
	DWORD ret = SendARP(dest, src, mac, &physLen);
	QueryPerformanceCounter(&t2);

	double ms = (double) ((t2.QuadPart - t1.QuadPart) * 1000.0 / (double) freq.QuadPart);

	{
		std::lock_guard<std::mutex> lk(st->m);
		st->ret = ret;
		memcpy(st->mac, mac, sizeof(mac));
		st->physLen = physLen;
		st->response_ms = ms;
		st->done = true;
	}
	st->cv.notify_one();
}

// Issue one ARP probe and wait up to wait_ms for it.  wait_ms < 0 means wait
// indefinitely (equivalent to a plain blocking SendARP).  Never blocks longer
// than wait_ms; on timeout result.completed is false.
static ArpResult send_arp_timed(IPAddr dest, IPAddr src, int wait_ms) {
	std::shared_ptr<ArpProbeState> st = std::make_shared<ArpProbeState>();

	LARGE_INTEGER freq, t1;
	QueryPerformanceFrequency(&freq);
	QueryPerformanceCounter(&t1);

	std::thread(arp_worker, st, dest, src).detach();

	ArpResult r;
	r.completed = false;
	r.ret = WAIT_TIMEOUT;
	r.physLen = 6;
	r.response_ms = 0.0;
	memset(r.mac, 0xff, sizeof(r.mac));

	std::unique_lock<std::mutex> lk(st->m);
	bool finished;
	if (wait_ms < 0) {
		st->cv.wait(lk, [&st]{ return st->done; });
		finished = true;
	} else {
		finished = st->cv.wait_for(lk, std::chrono::milliseconds(wait_ms),
								   [&st]{ return st->done; });
	}

	if (finished) {
		r.completed = true;
		r.ret = st->ret;
		memcpy(r.mac, st->mac, sizeof(r.mac));
		r.physLen = st->physLen;
		r.response_ms = st->response_ms;
	} else {
		// Timed out: record how long we actually waited and move on.  The
		// detached worker keeps st alive until SendARP eventually returns.
		LARGE_INTEGER t2;
		QueryPerformanceCounter(&t2);
		r.response_ms = (double) ((t2.QuadPart - t1.QuadPart) * 1000.0 / (double) freq.QuadPart);
	}
	return r;
}

void controlc() {
	if (CTRL_C_ABORT == 1) {
		cout << "Hard Abort." << endl;
		exit(1);
	}
	cout << "Soft abort.  CTRL-C again for Hard abort." << endl;
	CTRL_C_ABORT = 1;
	//return true;
	
}

void version()
{
		cout << "arp-ping.exe 0.6  December 30 2026" << endl;
		cout << "compiled: " << __DATE__ << " " << __TIME__ << endl;
		cout << endl;
		cout << "arp-ping.exe by Eli Fulkerson " << endl;
		cout << "Please see http://www.elifulkerson.com/projects/ for updates. " << endl;
		cout << endl;
		exit(1);
	
}

void usage()
{
	printf("\n");
	printf("Usage: arp-ping.exe [options] target\n");
	printf("\t-s ip : specify source ip\n");
	printf("\t-n X  : ping X times\n");
	printf("\t-t    : ping until stopped with CTRL-C\n");
	printf("\t-x    : exit immediately after successful ping\n");
	printf("\t-i X  : ping every X seconds\n");
	printf("\t-d    : do an 'arp -d *' between pings (requires Administrator)\n");
	printf("\t        (-d prevents cached ARP responses on Windows XP.)\n");
	printf("\t-c    : include date and time on each line\n");
	printf("\t-m X  : ignore failures that take less than X milliseconds\n");
	printf("\t-.	: print a dot (.) for every ignored failure\n");
	printf("\t-w X  : wait at most X milliseconds for each probe; if it takes\n");
	printf("\t        longer, give up on that probe and continue\n");
	printf("\t-l    : print debug log\n");
	printf("\t-v    : print version and exit\n");
	printf("\n");

	exit(1);
}

// Return the value that follows a value-taking option, after confirming one
// actually exists.  Without this guard, "arp-ping.exe -n" (with nothing after
// it) would read argv[argc] (NULL) and crash.  usage() exits, so on the
// missing-value path this never returns.
char* require_value(int argc, char **argv, unsigned int &i, char opt) {
	if (i + 1 >= (unsigned int) argc) {
		cout << "Error: option -" << opt << " requires a value." << endl;
		usage();
	}
	return argv[++i];
}

void print_error( DWORD errcode) {
	switch (errcode) {
	case ERROR_BAD_NET_NAME:
		cout << "SendARP returned ERROR_BAD_NET_NAME.\n";
		break;
	case ERROR_BUFFER_OVERFLOW:
		cout << "SendARP returned ERROR_BUFFER_OVERFLOW.\n";
		break;
	case ERROR_GEN_FAILURE:
		cout << "SendARP returned ERROR_GEN_FAILURE.\n";
		break;
	case ERROR_INVALID_PARAMETER:
		cout << "SendARP returned ERROR_INVALID_PARAMETER.\n";
		break;
	case ERROR_INVALID_USER_BUFFER:
		cout << "SendARP returned ERROR_INVALID_USER_BUFFER.\n";
		break;
	case ERROR_NOT_FOUND:
		cout << "SendARP returned ERROR_NOT_FOUND.\n";
		break;
	case ERROR_NOT_SUPPORTED:
		cout << "SendARP returned ERROR_NOT_SUPPORTED.\n";
		break;
	default:
		cout << "SendARP returned other error: " << errcode << ".\n";
		break;
	}

}

// Physical (MAC) addresses of this machine's own network adapters.  Populated
// once at startup by collect_local_macs().
struct LocalMac {
	BYTE bytes[8];
	ULONG len;
};
std::vector<LocalMac> local_macs;

// Enumerate the local adapters and remember each adapter's MAC address.
// This is the basis of the defensive validation: SendARP answers certain
// destinations (subnet broadcast, the network address, the host's own IP,
// etc.) internally by handing back the local adapter's MAC without ever
// emitting an ARP request.  By knowing our own MACs we can recognise and flag
// those replies instead of presenting them as a genuine remote host.
void collect_local_macs() {
	ULONG buflen = 15000;
	IP_ADAPTER_ADDRESSES *addrs = NULL;
	ULONG ret = ERROR_BUFFER_OVERFLOW;
	int tries = 0;

	while (ret == ERROR_BUFFER_OVERFLOW && tries < 3) {
		addrs = (IP_ADAPTER_ADDRESSES *) malloc(buflen);
		if (addrs == NULL) {
			return;
		}
		ret = GetAdaptersAddresses(AF_UNSPEC,
			GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST |
			GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
			NULL, addrs, &buflen);
		if (ret == ERROR_BUFFER_OVERFLOW) {
			free(addrs);
			addrs = NULL;
			tries++;
		}
	}

	if (ret == NO_ERROR && addrs != NULL) {
		for (IP_ADAPTER_ADDRESSES *a = addrs; a != NULL; a = a->Next) {
			if (a->PhysicalAddressLength == 0) {
				continue;
			}
			LocalMac m;
			m.len = a->PhysicalAddressLength;
			if (m.len > sizeof(m.bytes)) {
				m.len = sizeof(m.bytes);
			}
			memcpy(m.bytes, a->PhysicalAddress, m.len);
			local_macs.push_back(m);
		}
	}

	if (addrs != NULL) {
		free(addrs);
	}
}

// True if the given MAC belongs to one of this machine's own adapters.
bool is_local_mac(const BYTE *mac, ULONG len) {
	for (size_t j = 0; j < local_macs.size(); j++) {
		if (local_macs[j].len == len &&
			memcmp(local_macs[j].bytes, mac, len) == 0) {
			return true;
		}
	}
	return false;
}

// Resolve pcHost (a dotted IPv4 literal or a DNS name) to an IPv4 address.
// Returns true on success and writes the address (network byte order) to out.
// Uses inet_pton()/getaddrinfo()/inet_ntop() rather than the deprecated,
// IPv4-only, non-thread-safe inet_addr()/gethostbyname()/inet_ntoa().  ARP is
// an IPv4 protocol, so resolution is deliberately restricted to AF_INET.
bool LookupAddress(const char* pcHost, IPAddr &out)
{
	in_addr addr;

	// Is it already a dotted IPv4 literal?  (inet_pton returns 1 on success.)
	if (inet_pton(AF_INET, pcHost, &addr) == 1) {
		out = addr.s_addr;
		return true;
	}

	// Otherwise resolve it through DNS, IPv4 only.
	struct addrinfo hints;
	struct addrinfo *result = NULL;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;

	if (getaddrinfo(pcHost, NULL, &hints, &result) != 0 || result == NULL) {
		return false;
	}

	struct sockaddr_in *sa = (struct sockaddr_in *) result->ai_addr;
	out = sa->sin_addr.s_addr;

	char ipstr[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &sa->sin_addr, ipstr, sizeof(ipstr));
	cout << "DNS: " << pcHost << " is " << ipstr << endl;

	freeaddrinfo(result);
	return true;
}

int __cdecl main(int argc, char **argv)
{
    DWORD dwRetVal;
    IPAddr DestIp = 0;
    IPAddr SrcIp = 0;       /* default for src ip */
    ULONG MacAddr[2];       /* for 6-byte hardware addresses */
    ULONG PhysAddrLen = 6;  /* default to length of six bytes */

    char *DestIpString = NULL;
    char *SrcIpString = NULL;

    BYTE *bPhysAddr;
    unsigned int i;


	int times_to_ping = 4;
	int auto_exit_on_success = 0;
	int ping_interval = 1;
	int clear_arp = 0;
	int show_timestamp = 0;

	int loopcounter = 0;
	double response_time;

	int number_of_pings = 0;	// total number of tcpings issued
	double running_total_ms = 0;	// running total of values of pings... divide by number_of_pings for avg
	double lowest_ping = 50000;		// lowest ping in series ... starts high so it will drop
	double max_ping = 0;			// highest ping in series
	
	int success_counter = 0;
	int failure_counter = 0;
	int deferred_counter = 0;

	int minimum_milliseconds = 0;
	bool verbose = false;
	bool print_dots = false;

	SetConsoleCtrlHandler((PHANDLER_ROUTINE)&controlc, TRUE);
	CTRL_C_ABORT = 0;

	int wait_milliseconds = -1;

	// Start Winsock up
    WSAData wsaData;
	int nCode;
    if ((nCode = WSAStartup(MAKEWORD(2, 2), &wsaData)) != 0) {
		cout << "WSAStartup() returned error code " << nCode << "." <<
				endl;
        return 255;
    }

	// Remember our own adapter MACs so we can flag SendARP replies that are
	// answered locally rather than by a real remote host (see below).
	collect_local_macs();

    if (argc > 1) {
        for (i = 1; i < (unsigned int) argc; i++) {
            if ((argv[i][0] == '-') || (argv[i][0] == '/')) {
                switch (tolower(argv[i][1])) {
                /*case 'l':
                    PhysAddrLen = (ULONG) atol(argv[++i]);
                    break;*/
				case '.':
					print_dots = true;
					break;
				case 'm':
					minimum_milliseconds = atoi(require_value(argc, argv, i, 'm'));
					break;
				case 'l':
					verbose = true;
					break;
				case 'd':
					clear_arp = 1;
					break;
                case 's': {
                    SrcIpString = require_value(argc, argv, i, 's');
                    in_addr srcAddr;
                    if (inet_pton(AF_INET, SrcIpString, &srcAddr) == 1) {
                        SrcIp = srcAddr.s_addr;
                    } else {
                        cout << "Error: invalid source IP address: " << SrcIpString << endl;
                        usage();
                    }
                    break;
                }
				case 'n':
					times_to_ping = atoi(require_value(argc, argv, i, 'n'));
					break;
				case 't':
					times_to_ping = -1;
					break;
				case 'x':
					auto_exit_on_success = 1;
					break;
				case 'i':
					ping_interval = atoi(require_value(argc, argv, i, 'i'));
					break;
				case 'w':
					wait_milliseconds = atoi(require_value(argc, argv, i, 'w'));
					break;
				case 'v':
					version();
					break;
				case 'c':
					show_timestamp = 1;
					break;
                case 'h':
                default:
                    usage();
                    break;
                }               /* end switch */
            } else
                DestIpString = argv[i];
        }                       /* end for */
	} else {
        usage();
	}

	
	if (verbose) {
		cout << "Debug logging is on.  This is developer debugging information more so than network debugging information.  You may look the error codes up at http://msdn.microsoft.com/en-us/library/windows/desktop/aa366358(v=vs.85).aspx if you wish.  Some have several possible interpretations.\n\n";
	}


    if (DestIpString == NULL || DestIpString[0] == '\0')
        usage();

	if (!LookupAddress(DestIpString, DestIp)) {
		cout << "Error: could not determine IP address for " << DestIpString << endl;
		return 255;
	}

	while ( (loopcounter < times_to_ping || times_to_ping == -1 ) && CTRL_C_ABORT == 0) {

		if (clear_arp == 1) {
			system("arp -d * > NUL");
		}

		// Run the probe with the (optional) -w deadline.  SendARP itself can't
		// be interrupted, so wait_milliseconds bounds how long we wait, not the
		// call; on timeout we abandon the attempt and treat it as a failure.
		bool done = false;
		bool timed_out = false;
		while (!done) {

			ArpResult probe = send_arp_timed(DestIp, SrcIp, wait_milliseconds);

			dwRetVal = probe.ret;
			response_time = probe.response_ms;
			timed_out = !probe.completed;

			memset(&MacAddr, 0xff, sizeof (MacAddr));
			PhysAddrLen = probe.physLen;
			if (probe.completed) {
				memcpy(&MacAddr, probe.mac, sizeof (MacAddr));
			}

			if ( !timed_out && (dwRetVal != NO_ERROR) && (response_time < minimum_milliseconds)) {
				// we got an error, but it happened faster than our minimum so lets ignore it.
				if (print_dots && !verbose) {
					cout << ".";
				}
				if (verbose) {
					cout << "(Error ignored due to minimum time threshold.)\n";
					print_error(dwRetVal);
				}
			} else {
				done = true;
			}

		}

		

		// Timestamp variables
		time_t rawtime;
		struct tm timeinfo;
		char dateStr [11];
		char timeStr [9];
		if (show_timestamp == 1) {
			time ( &rawtime );
			localtime_s( &timeinfo, &rawtime );
			strftime(dateStr, sizeof(dateStr), "%Y:%m:%d", &timeinfo);
			strftime(timeStr, sizeof(timeStr), "%H:%M:%S", &timeinfo);
			cout << dateStr << " " << timeStr << " ";
		}


		if (dwRetVal == NO_ERROR) {
			success_counter++;

			running_total_ms += response_time;

			if (response_time < lowest_ping)
			{
				lowest_ping = response_time;
			}

			if (response_time > max_ping)
			{
				max_ping = response_time;
			}

			cout << "Reply that ";

			bPhysAddr = (BYTE *) & MacAddr;
			if (PhysAddrLen) {
				for (i = 0; i < (int) PhysAddrLen; i++) {
					if (i == (PhysAddrLen - 1))
						printf("%.2X", (int) bPhysAddr[i]);
					else
						printf("%.2X:", (int) bPhysAddr[i]);
				}
			} else {
				cout << "[No MAC Address]";
			}
			cout << " is " << DestIpString << " in ";

	    } else {
			failure_counter++;
			if (timed_out) {
				cout << "No response (timed out after " << wait_milliseconds << "ms).  ";
			} else {
				cout << "No response.  ";
			}
			if (verbose && !timed_out) {
					print_error(dwRetVal);
			}
		}


		cout.precision(3);
		cout.setf(ios::showpoint);
		cout.setf(ios::fixed);
		
		cout << response_time << "ms";
		cout << endl;

		// Defensive validation of the reply.  SendARP resolves some
		// destinations internally and returns a MAC without ever putting an
		// ARP request on the wire, so the "reply" does not identify a remote
		// host.  Known cases: the subnet broadcast (e.g. 192.168.1.255), the
		// network address, multicast, and the host's own IP.  Flag them so the
		// MAC above is not mistaken for a genuine on-segment neighbour.
		if (dwRetVal == NO_ERROR) {
			unsigned char first_octet = (unsigned char) (DestIp & 0xFF);
			BYTE *replyMac = (BYTE *) &MacAddr;

			if (DestIp == INADDR_BROADCAST) {
				// inet_pton() parses 255.255.255.255 correctly, so this target
				// now reaches SendARP (which answers it locally).
				cout << "  Note: " << DestIpString << " is the limited broadcast "
					<< "address; SendARP does not ARP for it, so the MAC above is "
					<< "local, not a remote host." << endl;
			} else if (first_octet >= 224 && first_octet <= 239) {
				cout << "  Note: " << DestIpString << " is a multicast address; "
					<< "SendARP does not use ARP to resolve multicast, so the MAC "
					<< "above does not identify a host." << endl;
			} else if (is_local_mac(replyMac, PhysAddrLen)) {
				cout << "  Note: the reply MAC matches a local network adapter.  "
					<< "The target is likely a broadcast, network, or local "
					<< "address that SendARP answered internally without sending "
					<< "an ARP request on the wire." << endl;
			}
		}

		number_of_pings++;
		loopcounter++;
		if ((loopcounter == times_to_ping) || ((auto_exit_on_success == 1) && (success_counter > 0))) {
			break;
		}

		int zzz = 0;
		double wakeup = (ping_interval * 1000) - response_time;
		if (wakeup > 0 )
		{
			while (zzz < wakeup && CTRL_C_ABORT ==0) {
				Sleep(10);
				zzz += 10;
			}
		}
	}

cout << endl << "Ping statistics for " << DestIpString << "/arp" << endl;
	cout << "     " << number_of_pings << " probes sent. "<< endl;
	cout << "     " << success_counter << " successful, " << failure_counter << " failed." << endl;

	if (success_counter > 0) {
		if ( failure_counter > 0) {
			cout << "Approximate trip times in milli-seconds (successful connections only):" << endl;
		} else {
			cout << "Approximate trip times in milli-seconds:" << endl;
		}
		cout.precision(3);
		cout << "     Minimum = " << lowest_ping << "ms, Maximum = " << max_ping << "ms, Average = " << running_total_ms/success_counter << "ms" <<endl;
	} else {
		cout << "Was unable to connect, cannot provide trip statistics." << endl;
	}
	
    WSACleanup();

	// report our total, abject failure.
	if (success_counter == 0) {
		return 1;
	}
	
	// return our intermittent failure
	if (success_counter > 0 && failure_counter > 0) {
		return 2;	
	}

    return 0;
}

