package netscan

// TopPorts is the TCP port list in the order a job's top_ports takes from
// (most common first, by how often each port is found open on internal
// networks), followed by the ports
// the built-in checks need. A job's top_ports picks a prefix of it.
var TopPorts = []int{
	80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993, 5900,
	1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
	26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800, 106,
	2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009,
	7070, 5190, 3000, 5432, 1900, 3986, 13, 1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
	// Ports the standard profile's checks know how to speak.
	6379, 27017, 636, 5985, 5986, 9200, 11211, 8880, 4443, 9443, 3268, 1521, 50000, 2375, 2376, 6443,
	10250, 15672, 5672, 9000, 9090, 8086, 8161, 7001, 4848, 8500, 2379, 5601,
}

// CheckPorts are always scanned by the standard and tls-only profiles,
// whatever top_ports says: the weak-configuration checks need them.
var CheckPorts = []int{21, 22, 23, 25, 80, 443, 445, 3389, 3306, 5432, 6379, 27017, 389, 636, 8080, 8443}

// WebPorts are the ports the web profile probes: every port the runner
// treats as plain HTTP or HTTPS.
var WebPorts = []int{80, 443, 8080, 8443, 8000, 8008, 8081, 8888, 8880, 4443, 9443, 81, 3000, 5000, 9000, 9090,
	8086, 8161, 7001, 4848, 8500, 5601, 15672, 9200}

// DiscoveryPorts are tried, in order, to decide that a host is alive. A
// refused connection (RST) counts: something answered.
var DiscoveryPorts = []int{80, 443, 22, 445, 3389, 139, 135, 21, 25, 8080, 53, 23}

// portsFor returns the de-duplicated port list a job scans.
func portsFor(profile Profile, topN int) []int {
	seen := map[int]bool{}
	var out []int
	add := func(p int) {
		if p > 0 && p < 65536 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if profile == ProfileWeb {
		// Only the HTTP(S) ports, whatever top_ports says.
		for _, p := range WebPorts {
			add(p)
		}
		return out
	}
	for i := 0; i < topN && i < len(TopPorts); i++ {
		add(TopPorts[i])
	}
	if profile != ProfileDiscovery {
		for _, p := range CheckPorts {
			add(p)
		}
	}
	return out
}
