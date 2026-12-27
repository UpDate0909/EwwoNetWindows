package dns

import (
	"net"
	"testing"
)

func TestRussianIPAndSharedCDNCIDRs(t *testing.T) {
	ruIPs := []string{
		"77.88.8.8",      // Yandex DNS
		"87.250.250.242", // Yandex
		"185.33.229.14",  // RU ISP
		"194.186.207.1",  // Sberbank RU
		"5.255.255.70",   // Yandex
		"213.180.204.62", // Yandex
	}
	for _, s := range ruIPs {
		if !IsRussianIP(net.ParseIP(s)) || !IsRussianIPStr(s+":443") {
			t.Fatalf("expected %s to be recognized as Russian IP", s)
		}
	}

	foreignAndPrivate := []string{
		"8.8.8.8",
		"1.1.1.1",
		"8.47.69.0",
		"104.21.1.132",
		"142.250.74.14",
		"149.154.167.91",
		"2.26.101.147",
		"127.0.0.1",
		"192.168.1.1",
		"10.0.0.1",
		"198.18.0.1",
	}
	for _, s := range foreignAndPrivate {
		if s == "198.18.0.1" {
			// Ensure FakeIP / synthetic TUN subnet never matches RIPE RU table
			if IsRussianIP(net.ParseIP(s)) {
				t.Fatalf("did not expect synthetic TUN IP %s in RussianIP table", s)
			}
			continue
		}
		if IsRussianIP(net.ParseIP(s)) {
			t.Fatalf("did not expect %s to be treated as Russian IP", s)
		}
	}
	if IsRussianIP(nil) || IsRussianIP(net.ParseIP("2001:4860:4860::8888")) {
		t.Fatal("expected nil and IPv6 to return false in IsRussianIP")
	}

	cdnIPs := []string{"104.21.1.132", "172.67.1.1", "8.47.69.0", "1.1.1.1", "151.101.1.1", "8.8.8.8"}
	for _, s := range cdnIPs {
		if !IsSharedCDNIPStr(s + ":443") {
			t.Fatalf("expected %s to match IsSharedCDNIP", s)
		}
	}
	nonCDN := []string{"95.129.236.149", "5.255.97.22", "185.33.229.14"}
	for _, s := range nonCDN {
		if IsSharedCDNIP(net.ParseIP(s)) {
			t.Fatalf("did not expect %s to match IsSharedCDNIP", s)
		}
	}
}
