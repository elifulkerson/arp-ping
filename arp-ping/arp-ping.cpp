#include "stdafx.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cmath>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <mutex>
#include <system_error>
#include <thread>
#include <vector>
using namespace std;

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

// Set by the console control handler, which Windows runs on its own thread.
std::atomic<int> CTRL_C_ABORT(0);

typedef std::chrono::steady_clock Clock;

static double ms_since(Clock::time_point start) {
	return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

// What the main loop gets back from one probe.
struct ArpResult {
	bool completed;     // true if SendARP returned before the deadline
	DWORD ret;          // SendARP return code (WAIT_TIMEOUT if not completed)
	ULONG mac[2];       // resolved MAC (meaningful if completed && ret==NO_ERROR)
	ULONG physLen;      // MAC length
	double response_ms; // duration of the call, or how long we waited for it
};

// SendARP() blocks until it is finished and can't be cancelled or given a
// deadline.  To support -w and -p, one worker thread makes the calls and the
// main thread waits on it for as long as it is willing to.
//
// There is only ever one worker.  If a probe times out, its SendARP call is
// still running, so the next probe first waits (within its own deadline) for
// that call to finish.  The stale result is thrown away.
class ArpWorker {
public:
	ArpWorker() : busy(false), dest(0), src(0) {
		std::thread(&ArpWorker::run, this).detach();
	}

	// Wait at most wait_ms for a reply.  wait_ms < 0 means no limit.
	ArpResult probe(IPAddr dest_ip, IPAddr src_ip, int wait_ms) {
		Clock::time_point start = Clock::now();
		std::unique_lock<std::mutex> lk(m);

		if (wait_idle(lk, start, wait_ms)) {
			dest = dest_ip;
			src = src_ip;
			busy = true;
			cv.notify_all();
			if (wait_idle(lk, start, wait_ms)) {
				return result;
			}
		}

		ArpResult r;
		r.completed = false;
		r.ret = WAIT_TIMEOUT;
		memset(r.mac, 0xff, sizeof(r.mac));
		r.physLen = 6;
		r.response_ms = ms_since(start);
		return r;
	}

private:
	std::mutex m;
	std::condition_variable cv;
	bool busy;          // a request is waiting for, or being run by, the worker
	IPAddr dest;
	IPAddr src;
	ArpResult result;

	bool wait_idle(std::unique_lock<std::mutex> &lk, Clock::time_point start, int wait_ms) {
		if (wait_ms < 0) {
			cv.wait(lk, [this]{ return !busy; });
			return true;
		}
		return cv.wait_until(lk, start + std::chrono::milliseconds(wait_ms),
			[this]{ return !busy; });
	}

	void run() {
		std::unique_lock<std::mutex> lk(m);
		for (;;) {
			cv.wait(lk, [this]{ return busy; });
			IPAddr d = dest;
			IPAddr s = src;
			lk.unlock();

			ArpResult r;
			r.completed = true;
			memset(r.mac, 0xff, sizeof(r.mac));
			r.physLen = 6;
			Clock::time_point start = Clock::now();
			r.ret = SendARP(d, s, r.mac, &r.physLen);
			r.response_ms = ms_since(start);

			lk.lock();
			result = r;
			busy = false;
			cv.notify_all();
		}
	}
};

BOOL WINAPI controlc(DWORD event) {
	if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT) {
		return FALSE;	// window closing, logoff etc: let Windows end us
	}
	if (CTRL_C_ABORT.exchange(1) == 1) {
		cout << "Hard Abort." << endl;
		fflush(stdout);
		_exit(1);	// not exit(): the main thread is still running
	}
	cout << "Soft abort.  CTRL-C again for Hard abort." << endl;
	return TRUE;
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
	printf("\t-d    : clear the ARP cache before each ping (requires Administrator)\n");
	printf("\t-c    : include date and time on each line\n");
	printf("\t-m X  : ignore failures that take less than X milliseconds\n");
	printf("\t-.	: print a dot (.) for every ignored failure\n");
	printf("\t-w X  : exit the program (code 3) after waiting a total of X milliseconds\n");
	printf("\t        without a response.  Each response restarts the count.\n");
	printf("\t-p X  : wait at most X milliseconds for each ping, then count it as\n");
	printf("\t        failed and carry on\n");
	printf("\t-l    : print debug log\n");
	printf("\t-v    : print version and exit\n");
	printf("\n");
	printf("Exit codes: 0 all pings answered, 1 none answered (or usage/version shown),\n");
	printf("            2 some answered, 3 -w limit reached, 255 startup error\n");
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

// As require_value(), but the value must be a whole number from lo to hi.
int require_number(int argc, char **argv, unsigned int &i, char opt, long lo, long hi) {
	const char *text = require_value(argc, argv, i, opt);
	char *end = NULL;
	errno = 0;
	long value = strtol(text, &end, 10);
	if (end == text || *end != '\0' || errno == ERANGE || value < lo || value > hi) {
		cout << "Error: option -" << opt << " needs a whole number from " << lo
			<< " to " << hi << ", not '" << text << "'." << endl;
		usage();
	}
	return (int) value;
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
// SendARP answers some destinations (such as the subnet broadcast address) by
// handing back the local adapter's MAC without sending an ARP request.  Knowing
// our own MACs lets us flag those replies.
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

	int minimum_milliseconds = 0;
	bool verbose = false;
	bool print_dots = false;

	SetConsoleCtrlHandler(controlc, TRUE);

	int wait_milliseconds = -1;		// -w: total wait without a response before we exit
	int probe_milliseconds = -1;	// -p: longest wait for any one ping
	double waited_ms = 0;			// time spent waiting since the last response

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
				case '.':
					print_dots = true;
					break;
				case 'm':
					minimum_milliseconds = require_number(argc, argv, i, 'm', 0, INT_MAX);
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
					times_to_ping = require_number(argc, argv, i, 'n', 1, INT_MAX);
					break;
				case 't':
					times_to_ping = -1;
					break;
				case 'x':
					auto_exit_on_success = 1;
					break;
				case 'i':
					ping_interval = require_number(argc, argv, i, 'i', 0, INT_MAX / 1000);
					break;
				case 'w':
					wait_milliseconds = require_number(argc, argv, i, 'w', 1, INT_MAX);
					break;
				case 'p':
					probe_milliseconds = require_number(argc, argv, i, 'p', 1, INT_MAX);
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

	// Never deleted: its thread may still be inside SendARP when we exit.
	ArpWorker *worker = NULL;
	try {
		worker = new ArpWorker();
	} catch (const std::system_error &) {
		cout << "Error: could not start the ARP worker thread." << endl;
		return 255;
	}

	bool flush_warned = false;

	while ( (loopcounter < times_to_ping || times_to_ping == -1 ) && CTRL_C_ABORT == 0) {

		if (clear_arp == 1) {
			// index 0 means every interface
			DWORD flush_ret = FlushIpNetTable2(AF_INET, 0);
			if (flush_ret != NO_ERROR && !flush_warned) {
				flush_warned = true;
				if (flush_ret == ERROR_ACCESS_DENIED) {
					cout << "Warning: could not clear the ARP cache.  -d requires Administrator." << endl;
				} else {
					cout << "Warning: could not clear the ARP cache (error " << flush_ret << ")." << endl;
				}
			}
		}

		bool done = false;
		bool timed_out = false;
		while (!done) {

			// Wait no longer than -p allows, or than what is left of -w.
			int limit = probe_milliseconds;
			if (wait_milliseconds > 0) {
				int left = (int) ceil(wait_milliseconds - waited_ms);
				if (limit < 0 || left < limit) {
					limit = left;
				}
			}

			Clock::time_point attempt = Clock::now();
			ArpResult probe = worker->probe(DestIp, SrcIp, limit);

			dwRetVal = probe.ret;
			response_time = probe.response_ms;
			timed_out = !probe.completed;
			memcpy(&MacAddr, probe.mac, sizeof (MacAddr));
			PhysAddrLen = probe.physLen;

			// We got an error, but if it happened faster than our minimum we ignore it.
			bool ignored = !timed_out && (dwRetVal != NO_ERROR) && (response_time < minimum_milliseconds);
			if (ignored) {
				if (print_dots && !verbose) {
					cout << "." << flush;
				}
				if (verbose) {
					cout << "(Error ignored due to minimum time threshold.)\n";
					print_error(dwRetVal);
				}
				Sleep(10);	// don't spin if the errors come back instantly
			}

			if (dwRetVal == NO_ERROR) {
				waited_ms = 0;
			} else {
				waited_ms += ms_since(attempt);
				if (wait_milliseconds > 0 && waited_ms >= wait_milliseconds) {
					cout << "Timeout Abort" << endl;
					WSACleanup();
					return 3;
				}
			}

			done = !ignored;
			if (ignored && CTRL_C_ABORT != 0) {
				break;
			}
		}

		if (!done) {
			break;	// CTRL-C while retrying ignored errors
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
				for (i = 0; i < PhysAddrLen; i++) {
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
				cout << "No response (timed out after " << probe_milliseconds << "ms).  ";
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

		// A MAC doesn't always mean a remote host answered: Windows can answer
		// for broadcast addresses and our own IP without sending an ARP request.
		if (dwRetVal == NO_ERROR) {
			unsigned char first_octet = (unsigned char) (DestIp & 0xFF);

			if (DestIp == INADDR_BROADCAST) {
				cout << "  Note: " << DestIpString << " is the limited broadcast address, "
					<< "so this MAC does not identify a single host." << endl;
			} else if (first_octet >= 224 && first_octet <= 239) {
				cout << "  Note: " << DestIpString << " is a multicast address, "
					<< "so this MAC does not identify a single host." << endl;
			} else if (is_local_mac((BYTE *) &MacAddr, PhysAddrLen)) {
				cout << "  Note: this MAC belongs to one of this computer's own adapters.  "
					<< "The target is probably a broadcast address or this computer's "
					<< "own address." << endl;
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

