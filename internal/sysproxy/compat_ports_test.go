package sysproxy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseCompatProxyPortFromCmdLine(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		want []int
	}{
		{
			name: "electron http loopback",
			cmd:  `"C:\Users\u\Gemini.exe" --proxy-server=http://127.0.0.1:43129 --disable-quic`,
			want: []int{43129},
		},
		{
			name: "socks5 quoted space-separated",
			cmd:  `app.exe --proxy-server "socks5://localhost:2080" --foo`,
			want: []int{2080},
		},
		{
			name: "wininet semicolon multi-scheme dedup",
			cmd:  `app.exe --proxy-server="http=127.0.0.1:10809;https=127.0.0.1:10809;socks=127.0.0.1:10808"`,
			want: []int{10809, 10808},
		},
		{
			name: "ipv6 loopback",
			cmd:  `app.exe --proxy-server=http://[::1]:7890`,
			want: []int{7890},
		},
		{
			name: "ignores non-loopback privileged and direct",
			cmd:  `app.exe --proxy-server=http://10.0.0.2:8080 --proxy-server=http://127.0.0.1:80 --proxy-server=direct://`,
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseCompatProxyPortFromCmdLine(tc.cmd)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHasStrictNoDNSFlag(t *testing.T) {
	if !HasStrictNoDNSFlag(`Gemini.exe --host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1"`) {
		t.Fatal("expected strict no-DNS flag detected")
	}
	if HasStrictNoDNSFlag(`chrome.exe --disable-quic`) {
		t.Fatal("must not flag normal chrome command line")
	}
}

func TestDiscoverAGUnlockerMarkerPorts(t *testing.T) {
	root := t.TempDir()
	agDir := filepath.Join(root, "AGUnlocker")
	if err := os.MkdirAll(agDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	_ = os.WriteFile(filepath.Join(agDir, "proxy_port"), []byte("43129\r\n"), 0o644)
	_ = os.WriteFile(filepath.Join(agDir, "free-gemini-enabled"), []byte(`{"port":43129}`), 0o644)
	_ = os.WriteFile(filepath.Join(agDir, "paid-wfp-state.json"), []byte(`{"port":43130,"apps":["gemini-desktop"]}`), 0o644)

	got := DiscoverAGUnlockerMarkerPorts(root)
	want := []int{43129, 43130}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DiscoverAGUnlockerMarkerPorts = %v, want %v", got, want)
	}

	// Malformed or privileged ports are ignored cleanly.
	badRoot := t.TempDir()
	badDir := filepath.Join(badRoot, "AGUnlocker")
	_ = os.MkdirAll(badDir, 0o755)
	_ = os.WriteFile(filepath.Join(badDir, "proxy_port"), []byte("80"), 0o644)
	_ = os.WriteFile(filepath.Join(badDir, "free-gemini-enabled"), []byte(`{bad json`), 0o644)
	if badGot := DiscoverAGUnlockerMarkerPorts(badRoot); len(badGot) != 0 {
		t.Fatalf("expected empty ports for invalid markers, got %v", badGot)
	}
}

func TestFilterSafeCompatPortsAndCapturedState(t *testing.T) {
	got := FilterSafeCompatPorts(
		[]int{80, 9090, 53129, 43129, 43129, 2080, 7890, 10808, 10809, 10810, 10811, 10812, 10813, 10814},
		[]int{9090, 9099, 53129},
		MaxCompatRelayPorts,
	)
	want := []int{43129, 2080, 7890, 10808, 10809, 10810, 10811, 10812}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FilterSafeCompatPorts = %v, want %v", got, want)
	}

	ClearCapturedDeadCompatPorts()
	t.Cleanup(ClearCapturedDeadCompatPorts)
	RecordCapturedDeadCompatPort(80)    // ignored (<1024)
	RecordCapturedDeadCompatPort(43129) // kept
	RecordCapturedDeadCompatPort(43129) // deduped
	RecordCapturedDeadCompatPort(2080)  // kept
	if snap := SnapshotCapturedDeadCompatPorts(); !reflect.DeepEqual(snap, []int{43129, 2080}) {
		t.Fatalf("SnapshotCapturedDeadCompatPorts = %v, want [43129 2080]", snap)
	}
}
