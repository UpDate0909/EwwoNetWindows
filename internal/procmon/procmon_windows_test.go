//go:build windows

package procmon

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestGetProcessInfoByPortTCPAndUDP(t *testing.T) {
	wantPID := uint32(os.Getpid())
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	wantExe := filepath.Base(exePath)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp4 failed: %v", err)
	}
	defer ln.Close()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	pid, exe := GetProcessInfoByPort("tcp", tcpPort)
	if pid != wantPID {
		t.Fatalf("TCP GetProcessInfoByPort(%d) PID = %d, want %d", tcpPort, pid, wantPID)
	}
	if !strings.EqualFold(exe, wantExe) {
		t.Fatalf("TCP GetProcessInfoByPort(%d) exe = %q, want %q", tcpPort, exe, wantExe)
	}

	// Verify IPv4-specific GetProcessInfoByAddr matches 127.0.0.1 and rejects ::1.
	pid4, exe4 := GetProcessInfoByAddr("tcp", "127.0.0.1", tcpPort)
	if pid4 != wantPID || !strings.EqualFold(exe4, wantExe) {
		t.Fatalf("GetProcessInfoByAddr(127.0.0.1:%d) = (%d, %q), want (%d, %q)", tcpPort, pid4, exe4, wantPID, wantExe)
	}
	if pid6, _ := GetProcessInfoByAddr("tcp6", "::1", tcpPort); pid6 != 0 {
		t.Fatalf("expected tcp6 ::1 lookup on IPv4-only port %d to return 0, got %d", tcpPort, pid6)
	}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket udp4 failed: %v", err)
	}
	defer pc.Close()
	udpPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	pid, exe = GetProcessInfoByPort("udp", udpPort)
	if pid != wantPID {
		t.Fatalf("UDP GetProcessInfoByPort(%d) PID = %d, want %d", udpPort, pid, wantPID)
	}
	if !strings.EqualFold(exe, wantExe) {
		t.Fatalf("UDP GetProcessInfoByPort(%d) exe = %q, want %q", udpPort, exe, wantExe)
	}

	pidU4, exeU4 := GetProcessInfoByAddr("udp", "127.0.0.1", udpPort)
	if pidU4 != wantPID || !strings.EqualFold(exeU4, wantExe) {
		t.Fatalf("GetProcessInfoByAddr UDP(127.0.0.1:%d) = (%d, %q), want (%d, %q)", udpPort, pidU4, exeU4, wantPID, wantExe)
	}

	dPID, dExe, dPath := GetProcessDetailsByPort("tcp", tcpPort)
	if dPID != wantPID || !strings.EqualFold(dExe, wantExe) || !strings.EqualFold(filepath.Clean(dPath), filepath.Clean(exePath)) {
		t.Fatalf("GetProcessDetailsByPort(tcp:%d) = (%d, %q, %q), want (%d, %q, %q)", tcpPort, dPID, dExe, dPath, wantPID, wantExe, exePath)
	}
	uDPID, uDExe, uDPath := GetProcessDetailsByAddr("udp", "127.0.0.1", udpPort)
	if uDPID != wantPID || !strings.EqualFold(uDExe, wantExe) || !strings.EqualFold(filepath.Clean(uDPath), filepath.Clean(exePath)) {
		t.Fatalf("GetProcessDetailsByAddr(udp:%d) = (%d, %q, %q), want (%d, %q, %q)", udpPort, uDPID, uDExe, uDPath, wantPID, wantExe, exePath)
	}
}

func TestTCPStateRankingAndConcurrentGetExeByPID(t *testing.T) {
	if tcpStateRank(tcpStateTimeWait) != 0 || tcpStateRank(tcpStateClosed) != 0 {
		t.Fatal("expected TIME_WAIT and CLOSED sockets to be ignored (rank 0)")
	}
	if tcpStateRank(tcpStateEstab) <= tcpStateRank(tcpStateListen) {
		t.Fatal("expected ESTABLISHED to outrank LISTEN")
	}

	wantPID := uint32(os.Getpid())
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	wantExe := filepath.Base(exePath)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := GetExeByPID(wantPID)
			if !strings.EqualFold(got, wantExe) {
				t.Errorf("GetExeByPID(%d) = %q, want %q", wantPID, got, wantExe)
			}
		}()
	}
	wg.Wait()
}
