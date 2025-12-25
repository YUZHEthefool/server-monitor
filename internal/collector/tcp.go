package collector

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TCP connection states
const (
	TCP_ESTABLISHED = 1
	TCP_SYN_SENT    = 2
	TCP_SYN_RECV    = 3
	TCP_FIN_WAIT1   = 4
	TCP_FIN_WAIT2   = 5
	TCP_TIME_WAIT   = 6
	TCP_CLOSE       = 7
	TCP_CLOSE_WAIT  = 8
	TCP_LAST_ACK    = 9
	TCP_LISTEN      = 10
	TCP_CLOSING     = 11
)

type TCPMetrics struct {
	Timestamp            time.Time
	Established          int
	SynSent              int
	SynRecv              int
	TimeWait             int
	TotalConnections     int
	RetransmitSegs       int64
	RetransmitRate       float64 // per minute
	HandshakeSuccessRate float64
}

type TCPCollector struct {
	mu                sync.Mutex
	lastRetransmitSegs int64
	lastCheckTime      time.Time
	procPath          string
}

func NewTCPCollector() *TCPCollector {
	return &TCPCollector{
		procPath: "/proc",
	}
}

// SetProcPath allows setting custom proc path (for testing or container usage)
func (c *TCPCollector) SetProcPath(path string) {
	c.procPath = path
}

func (c *TCPCollector) Collect() *TCPMetrics {
	c.mu.Lock()
	defer c.mu.Unlock()

	metrics := &TCPMetrics{
		Timestamp: time.Now(),
	}

	// Collect connection states
	c.collectConnectionStates(metrics)

	// Collect retransmit statistics
	c.collectRetransmitStats(metrics)

	// Calculate handshake success rate
	// Success rate = Established / (Established + SynRecv + recent retransmits)
	total := float64(metrics.Established + metrics.SynRecv)
	if total > 0 {
		metrics.HandshakeSuccessRate = float64(metrics.Established) / total
	} else {
		metrics.HandshakeSuccessRate = 1.0 // No connections, assume healthy
	}

	return metrics
}

func (c *TCPCollector) collectConnectionStates(metrics *TCPMetrics) {
	// Read /proc/net/tcp for IPv4
	c.readTCPFile(c.procPath+"/net/tcp", metrics)
	// Read /proc/net/tcp6 for IPv6
	c.readTCPFile(c.procPath+"/net/tcp6", metrics)
}

func (c *TCPCollector) readTCPFile(filepath string, metrics *TCPMetrics) {
	file, err := os.Open(filepath)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	// Skip header line
	scanner.Scan()

	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		// State is in the 4th field (index 3), in hex
		stateHex := fields[3]
		state, err := strconv.ParseInt(stateHex, 16, 32)
		if err != nil {
			continue
		}

		metrics.TotalConnections++

		switch int(state) {
		case TCP_ESTABLISHED:
			metrics.Established++
		case TCP_SYN_SENT:
			metrics.SynSent++
		case TCP_SYN_RECV:
			metrics.SynRecv++
		case TCP_TIME_WAIT:
			metrics.TimeWait++
		}
	}
}

func (c *TCPCollector) collectRetransmitStats(metrics *TCPMetrics) {
	// Read /proc/net/snmp for TCP statistics
	file, err := os.Open(c.procPath + "/net/snmp")
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var tcpHeader []string

	for scanner.Scan() {
		line := scanner.Text()

		if strings.HasPrefix(line, "Tcp:") {
			fields := strings.Fields(line)
			if tcpHeader == nil {
				// This is the header line
				tcpHeader = fields
			} else {
				// This is the values line
				for i, header := range tcpHeader {
					if header == "RetransSegs" && i < len(fields) {
						val, err := strconv.ParseInt(fields[i], 10, 64)
						if err == nil {
							metrics.RetransmitSegs = val
						}
						break
					}
				}
			}
		}
	}

	// Calculate retransmit rate (per minute)
	now := time.Now()
	if !c.lastCheckTime.IsZero() && c.lastRetransmitSegs > 0 {
		elapsed := now.Sub(c.lastCheckTime).Minutes()
		if elapsed > 0 {
			delta := metrics.RetransmitSegs - c.lastRetransmitSegs
			if delta > 0 {
				metrics.RetransmitRate = float64(delta) / elapsed
			}
		}
	}

	c.lastRetransmitSegs = metrics.RetransmitSegs
	c.lastCheckTime = now
}

// GetConnectionsByPort returns connections for a specific local port
func (c *TCPCollector) GetConnectionsByPort(port int) []ConnectionInfo {
	var connections []ConnectionInfo

	c.readConnectionsForPort(c.procPath+"/net/tcp", port, &connections)
	c.readConnectionsForPort(c.procPath+"/net/tcp6", port, &connections)

	return connections
}

type ConnectionInfo struct {
	LocalAddr  string
	LocalPort  int
	RemoteAddr string
	RemotePort int
	State      int
	StateName  string
}

func (c *TCPCollector) readConnectionsForPort(filepath string, targetPort int, connections *[]ConnectionInfo) {
	file, err := os.Open(filepath)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Scan() // Skip header

	for scanner.Scan() {
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		// Parse local address:port
		localParts := strings.Split(fields[1], ":")
		if len(localParts) != 2 {
			continue
		}
		localPort, _ := strconv.ParseInt(localParts[1], 16, 32)

		if int(localPort) != targetPort {
			continue
		}

		// Parse remote address:port
		remoteParts := strings.Split(fields[2], ":")
		remotePort, _ := strconv.ParseInt(remoteParts[1], 16, 32)

		// Parse state
		state, _ := strconv.ParseInt(fields[3], 16, 32)

		conn := ConnectionInfo{
			LocalAddr:  parseHexIP(localParts[0]),
			LocalPort:  int(localPort),
			RemoteAddr: parseHexIP(remoteParts[0]),
			RemotePort: int(remotePort),
			State:      int(state),
			StateName:  stateToName(int(state)),
		}
		*connections = append(*connections, conn)
	}
}

func parseHexIP(hexIP string) string {
	if len(hexIP) == 8 {
		// IPv4
		b1, _ := strconv.ParseInt(hexIP[6:8], 16, 32)
		b2, _ := strconv.ParseInt(hexIP[4:6], 16, 32)
		b3, _ := strconv.ParseInt(hexIP[2:4], 16, 32)
		b4, _ := strconv.ParseInt(hexIP[0:2], 16, 32)
		return strconv.FormatInt(b1, 10) + "." +
			strconv.FormatInt(b2, 10) + "." +
			strconv.FormatInt(b3, 10) + "." +
			strconv.FormatInt(b4, 10)
	}
	// IPv6 or other - return as is
	return hexIP
}

func stateToName(state int) string {
	names := map[int]string{
		TCP_ESTABLISHED: "ESTABLISHED",
		TCP_SYN_SENT:    "SYN_SENT",
		TCP_SYN_RECV:    "SYN_RECV",
		TCP_FIN_WAIT1:   "FIN_WAIT1",
		TCP_FIN_WAIT2:   "FIN_WAIT2",
		TCP_TIME_WAIT:   "TIME_WAIT",
		TCP_CLOSE:       "CLOSE",
		TCP_CLOSE_WAIT:  "CLOSE_WAIT",
		TCP_LAST_ACK:    "LAST_ACK",
		TCP_LISTEN:      "LISTEN",
		TCP_CLOSING:     "CLOSING",
	}
	if name, ok := names[state]; ok {
		return name
	}
	return "UNKNOWN"
}
