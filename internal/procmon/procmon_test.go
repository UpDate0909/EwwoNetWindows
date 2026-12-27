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

func TestGetProcessInfoByPortConcurrentStress(t *testing.T) {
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

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.ListenPacket udp4 failed: %v", err)
	}
	defer pc.Close()
	udpPort := uint16(pc.LocalAddr().(*net.UDPAddr).Port)

	const workers = 16
	const iters = 15

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				pid, exe := GetProcessInfoByPort("tcp", tcpPort)
				if pid != wantPID || !strings.EqualFold(exe, wantExe) {
					t.Errorf("worker %d iter %d TCP GetProcessInfoByPort(%d) = (%d, %q), want (%d, %q)", workerID, i, tcpPort, pid, exe, wantPID, wantExe)
					return
				}

				uPID, uExe := GetProcessInfoByPort("udp", udpPort)
				if uPID != wantPID || !strings.EqualFold(uExe, wantExe) {
					t.Errorf("worker %d iter %d UDP GetProcessInfoByPort(%d) = (%d, %q), want (%d, %q)", workerID, i, udpPort, uPID, uExe, wantPID, wantExe)
					return
				}

				if i%3 == 0 {
					// Churn ephemeral sockets concurrently so kernel table sizes shift while querying.
					tmpLn, lErr := net.Listen("tcp4", "127.0.0.1:0")
					if lErr == nil {
						tmpPort := uint16(tmpLn.Addr().(*net.TCPAddr).Port)
						tPID, tExe := GetProcessInfoByAddr("tcp", "127.0.0.1", tmpPort)
						if tPID != wantPID || !strings.EqualFold(tExe, wantExe) {
							_ = tmpLn.Close()
							t.Errorf("worker %d iter %d ephemeral GetProcessInfoByAddr(%d) = (%d, %q), want (%d, %q)", workerID, i, tmpPort, tPID, tExe, wantPID, wantExe)
							return
						}
						_ = tmpLn.Close()
					}
				}
			}
		}(w)
	}
	wg.Wait()
}
