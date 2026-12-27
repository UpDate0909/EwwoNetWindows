package harvester

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestParseVlessURL_TransportsModeAndServiceName(t *testing.T) {
	t.Run("xhttp with explicit mode", func(t *testing.T) {
		raw := "vless://11111111-2222-3333-4444-555555555555@de1.example.com:443?type=xhttp&mode=packet-up&path=%2Fxhttp&host=cdn.example.com&security=reality&sni=www.microsoft.com&pbk=PUBKEY1&sid=01ab&fp=chrome#%F0%9F%87%A9%F0%9F%87%AA%20DE-XHTTP"
		n, err := ParseVlessURL(raw)
		if err != nil {
			t.Fatalf("ParseVlessURL failed: %v", err)
		}
		if n.Transport != "xhttp" || n.Mode != "packet-up" || n.ServiceName != "" {
			t.Fatalf("unexpected xhttp fields: transport=%q mode=%q serviceName=%q", n.Transport, n.Mode, n.ServiceName)
		}
		if n.Path != "/xhttp" || n.HostHeader != "cdn.example.com" || n.SNI != "www.microsoft.com" ||
			n.Security != "reality" || n.PublicKey != "PUBKEY1" || n.ShortID != "01ab" || n.Fingerprint != "chrome" {
			t.Fatalf("existing VLESS fields altered: %+v", n)
		}
		if n.CountryCode != "DE" || n.ID != makeNodeIDForNode(*n) {
			t.Fatalf("unexpected country/ID: cc=%q id=%q want=%q", n.CountryCode, n.ID, makeNodeIDForNode(*n))
		}
	})

	t.Run("splithttp normalized to xhttp with extra json mode fallback", func(t *testing.T) {
		extra := url.QueryEscape(`{"mode":"stream-up","xPaddingBytes":"100-1000"}`)
		raw := "vless://11111111-2222-3333-4444-555555555555@nl1.example.com:443?type=splithttp&path=%2Fsplit&security=tls&sni=nl1.example.com&extra=" + extra + "#NL"
		n, err := ParseVlessURL(raw)
		if err != nil {
			t.Fatalf("ParseVlessURL failed: %v", err)
		}
		if n.Transport != "xhttp" {
			t.Fatalf("expected splithttp normalized to xhttp, got %q", n.Transport)
		}
		if n.Mode != "stream-up" {
			t.Fatalf("expected Mode=stream-up from extra JSON, got %q", n.Mode)
		}
		if n.CountryCode != "NL" {
			t.Fatalf("expected NL, got %q", n.CountryCode)
		}

		// Explicit mode takes precedence over extra.mode, and invalid extra JSON is ignored cleanly.
		rawExplicit := "vless://11111111-2222-3333-4444-555555555555@nl1.example.com:443?type=splithttp&mode=stream-one&extra=" + extra + "#NL"
		nExplicit, err := ParseVlessURL(rawExplicit)
		if err != nil {
			t.Fatalf("ParseVlessURL explicit mode failed: %v", err)
		}
		if nExplicit.Mode != "stream-one" {
			t.Fatalf("expected explicit mode=stream-one to override extra, got %q", nExplicit.Mode)
		}

		rawBadExtra := "vless://11111111-2222-3333-4444-555555555555@nl1.example.com:443?type=xhttp&extra=%7Bbadjson#NL"
		nBadExtra, err := ParseVlessURL(rawBadExtra)
		if err != nil {
			t.Fatalf("expected malformed extra JSON to be ignored cleanly, got err=%v", err)
		}
		if nBadExtra.Mode != "" || nBadExtra.Transport != "xhttp" {
			t.Fatalf("unexpected mode/transport on malformed extra: mode=%q transport=%q", nBadExtra.Mode, nBadExtra.Transport)
		}
	})

	t.Run("httpupgrade transport", func(t *testing.T) {
		raw := "vless://11111111-2222-3333-4444-555555555555@se1.example.com:443?type=httpupgrade&path=%2Fupgrade&host=edge.se1.example.com&security=tls&sni=edge.se1.example.com#SE"
		n, err := ParseVlessURL(raw)
		if err != nil {
			t.Fatalf("ParseVlessURL httpupgrade failed: %v", err)
		}
		if n.Transport != "httpupgrade" || n.Path != "/upgrade" || n.HostHeader != "edge.se1.example.com" || n.SNI != "edge.se1.example.com" || n.CountryCode != "SE" {
			t.Fatalf("unexpected httpupgrade node: %+v", n)
		}
	})

	t.Run("grpc serviceName and lowercase servicename fallback", func(t *testing.T) {
		rawCamel := "vless://11111111-2222-3333-4444-555555555555@fr1.example.com:443?type=grpc&serviceName=MyCustomGrpc&mode=multi&security=tls&sni=fr1.example.com#FR"
		n1, err := ParseVlessURL(rawCamel)
		if err != nil {
			t.Fatalf("ParseVlessURL grpc serviceName failed: %v", err)
		}
		if n1.Transport != "grpc" || n1.ServiceName != "MyCustomGrpc" || n1.Mode != "multi" || n1.CountryCode != "FR" {
			t.Fatalf("unexpected grpc camel node: %+v", n1)
		}

		rawLower := "vless://11111111-2222-3333-4444-555555555555@fr1.example.com:443?type=grpc&servicename=lowerSvc&security=tls#FR"
		n2, err := ParseVlessURL(rawLower)
		if err != nil {
			t.Fatalf("ParseVlessURL grpc servicename fallback failed: %v", err)
		}
		if n2.ServiceName != "lowerSvc" || n2.Transport != "grpc" {
			t.Fatalf("unexpected grpc lower node: %+v", n2)
		}
	})
}

func TestParseTuicURL_FullAndValidation(t *testing.T) {
	raw := "tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:tuicSecret%21@de1.tuic.example.com:8443?congestion_control=bbr&udp_relay_mode=quic&sni=cdn.de1.example.com&alpn=h3&allow_insecure=1&fp=chrome#%F0%9F%87%A9%F0%9F%87%AA%20DE-TUIC"
	n, err := ParseTuicURL(raw)
	if err != nil {
		t.Fatalf("ParseTuicURL failed: %v", err)
	}
	if n.Protocol != "tuic" || n.UUID != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" || n.Password != "tuicSecret!" {
		t.Fatalf("unexpected tuic credentials: %+v", n)
	}
	if n.Host != "de1.tuic.example.com" || n.Port != 8443 || n.SNI != "cdn.de1.example.com" {
		t.Fatalf("unexpected tuic endpoint: %+v", n)
	}
	if n.Method != "bbr" || n.Mode != "quic" || n.Security != "tls" || n.Transport != "udp" || n.Fingerprint != "chrome" {
		t.Fatalf("unexpected tuic options: method=%q mode=%q sec=%q tr=%q fp=%q", n.Method, n.Mode, n.Security, n.Transport, n.Fingerprint)
	}
	if n.RawURL != raw || !strings.Contains(n.RawURL, "alpn=h3") || !strings.Contains(n.RawURL, "allow_insecure=1") {
		t.Fatalf("RawURL did not preserve alpn/allow_insecure: %q", n.RawURL)
	}
	if n.CountryCode != "DE" || n.ID != makeNodeIDForNode(*n) {
		t.Fatalf("unexpected country/ID: cc=%q id=%q want=%q", n.CountryCode, n.ID, makeNodeIDForNode(*n))
	}

	// Passwordless uuid@host without port (defaults to 443 and SNI fallback to host).
	rawNoPass := "tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@nl1.tuic.example.com?congestion_control=new_reno&udp_relay_mode=native#NL"
	n2, err := ParseTuicURL(rawNoPass)
	if err != nil {
		t.Fatalf("ParseTuicURL passwordless failed: %v", err)
	}
	if n2.Password != "" || n2.Port != 443 || n2.SNI != "nl1.tuic.example.com" || n2.Method != "new_reno" || n2.Mode != "native" {
		t.Fatalf("unexpected passwordless tuic node: %+v", n2)
	}

	// Non-priority overseas country (Zero Whitelist) must succeed.
	nBR, err := ParseProxyLine("tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@br1.example.com:443?congestion_control=cubic#%F0%9F%87%A7%F0%9F%87%B7%20Brazil")
	if err != nil || nBR.CountryCode != "BR" || nBR.Method != "cubic" {
		t.Fatalf("expected BR TUIC node accepted via ParseProxyLine, err=%v node=%+v", err, nBR)
	}

	// Blacklist rejection directly in ParseTuicURL and ParseProxyLine.
	for _, bad := range []string{
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@ru1.example.com:443#%F0%9F%87%B7%F0%9F%87%BA%20RU",
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@ru1.example.ru:443#DE",
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@cn1.example.cn:443#CN",
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@ir1.example.ir:443#IR",
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@by1.example.by:443#BY",
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@kp1.example.kp:443#KP",
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@app.streamru9.net:443#DE",
		"tuic://@de1.example.com:443",
		"tuic://:pw@de1.example.com:443",
		"tuic://de1.example.com:443",
		"tuic://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:pw@de1.example.com:0",
	} {
		if _, err := ParseTuicURL(bad); err == nil {
			t.Fatalf("expected ParseTuicURL to reject %q", bad)
		}
		if _, err := ParseProxyLine(bad); err == nil {
			t.Fatalf("expected ParseProxyLine to reject %q", bad)
		}
	}
}

func TestParseAnyTLSURL_FullAndValidation(t *testing.T) {
	raw := "anytls://secretPass99@us1.anytls.example.com:8443?sni=cdn.us1.example.com&fp=chrome&alpn=h2,http/1.1&insecure=1#%F0%9F%87%BA%F0%9F%87%B8%20US-AnyTLS"
	n, err := ParseAnyTLSURL(raw)
	if err != nil {
		t.Fatalf("ParseAnyTLSURL failed: %v", err)
	}
	if n.Protocol != "anytls" || n.Password != "secretPass99" || n.Host != "us1.anytls.example.com" || n.Port != 8443 {
		t.Fatalf("unexpected anytls endpoint/creds: %+v", n)
	}
	if n.SNI != "cdn.us1.example.com" || n.Fingerprint != "chrome" || n.Security != "tls" || n.Transport != "tcp" || n.RawURL != raw {
		t.Fatalf("unexpected anytls tls/transport fields: %+v", n)
	}
	if n.CountryCode != "US" || n.ID != makeNodeIDForNode(*n) {
		t.Fatalf("unexpected country/ID: cc=%q id=%q want=%q", n.CountryCode, n.ID, makeNodeIDForNode(*n))
	}

	// Empty user and default port 443 + SNI fallback to host.
	nEmptyUser, err := ParseAnyTLSURL("anytls://jp1.anytls.example.com?fp=firefox#JP")
	if err != nil {
		t.Fatalf("ParseAnyTLSURL empty user failed: %v", err)
	}
	if nEmptyUser.Password != "" || nEmptyUser.Port != 443 || nEmptyUser.SNI != "jp1.anytls.example.com" || nEmptyUser.Fingerprint != "firefox" || nEmptyUser.CountryCode != "JP" {
		t.Fatalf("unexpected empty-user anytls node: %+v", nEmptyUser)
	}

	// Empty user before colon (:pass@host) and user:pass fallback.
	nColonOnly, err := ParseAnyTLSURL("anytls://:onlyPass@fi1.example.com#FI")
	if err != nil || nColonOnly.Password != "onlyPass" || nColonOnly.Port != 443 {
		t.Fatalf("unexpected :pass anytls node: err=%v node=%+v", err, nColonOnly)
	}
	nUserPass, err := ParseProxyLine("anytls://user1:pass2@fr1.example.com:443?fp=safari#FR")
	if err != nil || nUserPass.Password != "user1:pass2" || nUserPass.Fingerprint != "safari" || nUserPass.CountryCode != "FR" {
		t.Fatalf("unexpected user:pass anytls node via ParseProxyLine: err=%v node=%+v", err, nUserPass)
	}

	// Blacklist rejection directly in ParseAnyTLSURL.
	for _, bad := range []string{
		"anytls://pw@ru1.example.com:443#%F0%9F%87%B7%F0%9F%87%BA%20RU",
		"anytls://pw@cn1.example.cn:443#DE",
		"anytls://pw@app.streamru9.net:443#DE",
		"anytls://pw@:443",
		"anytls://pw@de1.example.com:70000",
	} {
		if _, err := ParseAnyTLSURL(bad); err == nil {
			t.Fatalf("expected ParseAnyTLSURL to reject %q", bad)
		}
	}
}

func TestParseAmneziaWGURL_AWG15AndInjectionRejection(t *testing.T) {
	priv := "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/ABcDE="
	pub := "zYxWvUtSrQpOnMlKjIhGfEdCbA9876543210+/ZyXwV="
	i1 := "<b 0x160301007f0100007b0303><r 32><t><c><rc 8>"
	i2 := "<b 0xc700000001><r 16>"
	i3 := "<b 0x01020304>"
	i4 := "<c><t><r 8>"
	i5 := "<rc 12>"

	raw := "amneziawg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub +
		"&jc=4&jmin=40&jmax=70&h1=100&h2=200&h3=300&h4=400" +
		"&s1=15&s2=32&s3=64&s4=65535" +
		"&i1=" + url.QueryEscape(i1) +
		"&i2=" + url.PathEscape(i2) +
		"&i3=" + i3 +
		"&i4=" + url.QueryEscape(i4) +
		"&i5=" + url.QueryEscape(i5) +
		"#%F0%9F%87%A9%F0%9F%87%AA%20DE-AWG2"

	n, err := ParseAmneziaWGURL(raw)
	if err != nil {
		t.Fatalf("ParseAmneziaWGURL AWG1.5/2.0 failed: %v", err)
	}
	if n.AWGS1 != 15 || n.AWGS2 != 32 || n.AWGS3 != 64 || n.AWGS4 != 65535 {
		t.Fatalf("unexpected S1..S4: %d %d %d %d", n.AWGS1, n.AWGS2, n.AWGS3, n.AWGS4)
	}
	if n.AWGI1 != i1 || n.AWGI2 != i2 || n.AWGI3 != i3 || n.AWGI4 != i4 || n.AWGI5 != i5 {
		t.Fatalf("CPS hex/tags not preserved:\n got:  %q | %q | %q | %q | %q\n want: %q | %q | %q | %q | %q",
			n.AWGI1, n.AWGI2, n.AWGI3, n.AWGI4, n.AWGI5, i1, i2, i3, i4, i5)
	}
	if n.ID != makeNodeIDForNode(*n) {
		t.Fatalf("AWG1.5 node ID mismatch: %q vs %q", n.ID, makeNodeIDForNode(*n))
	}

	// Exact max boundary 2048 must be accepted.
	maxI1 := strings.Repeat("a", 2048)
	okMax := "awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i1=" + maxI1
	nMax, err := ParseAmneziaWGURL(okMax)
	if err != nil || len(nMax.AWGI1) != 2048 {
		t.Fatalf("expected 2048-char i1 accepted, err=%v len=%d", err, len(nMax.AWGI1))
	}

	// Negative/out-of-range s1..s4 and multiline/control/overlong i1..i5 MUST be rejected.
	invalid := []string{
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&s1=-1",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&s2=65536",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&s3=abc",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&s4=-5",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i1=%3Cb%200x01%3E%0Aprivate_key=evil",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i2=%3Cb%200x01%3E%0D%0Aset_peer=1",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i3=%3Cb%200x01%3E%0A",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i4=%0D%3Cb%200x01%3E",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i5=%3Cb%200x01%3E%00",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i1=ok&i1=bad%0Aline",
		"awg://" + priv + "@de1.awg.example.com:51820?publicKey=" + pub + "&i1=" + strings.Repeat("x", 2049),
	}
	for _, bad := range invalid {
		if _, err := ParseAmneziaWGURL(bad); err == nil {
			t.Fatalf("expected ParseAmneziaWGURL to reject %q", bad)
		}
	}
}

func TestUniqueNonCollidingIDsAndLegacyCompatibility(t *testing.T) {
	// 1. VLESS xhttp modes must produce distinct IDs.
	vPacket, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=xhttp&mode=packet-up&path=%2Fx&sni=cdn.example.com&security=tls#DE")
	if err != nil {
		t.Fatalf("vPacket: %v", err)
	}
	vStream, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=xhttp&mode=stream-one&path=%2Fx&sni=cdn.example.com&security=tls#DE")
	if err != nil {
		t.Fatalf("vStream: %v", err)
	}
	vSplit, err := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?type=splithttp&mode=packet-up&path=%2Fx&sni=cdn.example.com&security=tls#DE")
	if err != nil {
		t.Fatalf("vSplit: %v", err)
	}
	if vPacket.ID == vStream.ID {
		t.Fatalf("xhttp nodes with different modes collided on ID %q", vPacket.ID)
	}
	if vPacket.ID != vSplit.ID {
		t.Fatalf("normalized splithttp and xhttp with identical params should share ID: %q vs %q", vPacket.ID, vSplit.ID)
	}

	// 2. VLESS gRPC serviceNames must produce distinct IDs.
	g1, _ := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@grpc.example.com:443?type=grpc&serviceName=svcA&security=tls#DE")
	g2, _ := ParseVlessURL("vless://11111111-1111-1111-1111-111111111111@grpc.example.com:443?type=grpc&serviceName=svcB&security=tls#DE")
	if g1.ID == g2.ID {
		t.Fatalf("grpc nodes with different serviceName collided on ID %q", g1.ID)
	}

	// 3. TUIC congestion_control & udp_relay_mode must produce distinct IDs.
	t1, _ := ParseTuicURL("tuic://11111111-1111-1111-1111-111111111111:pw@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=native#DE")
	t2, _ := ParseTuicURL("tuic://11111111-1111-1111-1111-111111111111:pw@tuic.example.com:443?congestion_control=cubic&udp_relay_mode=native#DE")
	t3, _ := ParseTuicURL("tuic://11111111-1111-1111-1111-111111111111:pw@tuic.example.com:443?congestion_control=bbr&udp_relay_mode=quic#DE")
	if t1.ID == t2.ID || t1.ID == t3.ID || t2.ID == t3.ID {
		t.Fatalf("tuic nodes with different cc/mode collided: %q, %q, %q", t1.ID, t2.ID, t3.ID)
	}

	// 4. AnyTLS passwords & SNI must produce distinct IDs.
	a1, _ := ParseAnyTLSURL("anytls://p1@any.example.com:443?sni=a.example.com#DE")
	a2, _ := ParseAnyTLSURL("anytls://p2@any.example.com:443?sni=a.example.com#DE")
	a3, _ := ParseAnyTLSURL("anytls://p1@any.example.com:443?sni=b.example.com#DE")
	if a1.ID == a2.ID || a1.ID == a3.ID || a2.ID == a3.ID {
		t.Fatalf("anytls nodes collided: %q, %q, %q", a1.ID, a2.ID, a3.ID)
	}

	// 5. AWG 1.5/2.0 params must produce distinct IDs vs AWG 1.0 and each other.
	awgBase, _ := ParseAmneziaWGURL("awg://privKey@awg.example.com:51820?publicKey=pubKey&jc=4&jmin=40&jmax=70&h1=1&h2=2&h3=3&h4=4#DE")
	awgS1, _ := ParseAmneziaWGURL("awg://privKey@awg.example.com:51820?publicKey=pubKey&jc=4&jmin=40&jmax=70&h1=1&h2=2&h3=3&h4=4&s1=15#DE")
	awgI1, _ := ParseAmneziaWGURL("awg://privKey@awg.example.com:51820?publicKey=pubKey&jc=4&jmin=40&jmax=70&h1=1&h2=2&h3=3&h4=4&s1=15&i1=%3Cb%200x01%3E#DE")
	if awgBase.ID == awgS1.ID || awgS1.ID == awgI1.ID || awgBase.ID == awgI1.ID {
		t.Fatalf("AWG 1.0 vs 1.5/2.0 IDs collided: %q, %q, %q", awgBase.ID, awgS1.ID, awgI1.ID)
	}

	// 6. Backward compatibility of legacy VLESS & AWG 1.0 IDs.
	legacyVLESS, err := ParseVlessURL("vless://8da0029e-6ff3-49cc-8b4d-120432cc6414@de1.example.com:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=ABC123#DE")
	if err != nil {
		t.Fatalf("legacyVLESS: %v", err)
	}
	wantLegacyVLESSID := makeNodeID("vless", "de1.example.com", 443, "tcp", "8da0029e-6ff3-49cc-8b4d-120432cc6414", "", "", "www.microsoft.com", "reality", "ABC123")
	if legacyVLESS.ID != wantLegacyVLESSID {
		t.Fatalf("legacy VLESS ID broken: got %q want %q", legacyVLESS.ID, wantLegacyVLESSID)
	}
	wantLegacyAWG10ID := makeNodeID(
		"amneziawg", "awg.example.com", 51820,
		"udp", "privKey", "", "", "", "", "", "noise", "pubKey", "", "",
		"privKey", "4:40:70:1:2:3:4",
	)
	if awgBase.ID != wantLegacyAWG10ID {
		t.Fatalf("legacy AWG 1.0 ID broken: got %q want %q", awgBase.ID, wantLegacyAWG10ID)
	}
	if got := makeNodeIDForNode(*awgBase); got != awgBase.ID {
		t.Fatalf("makeNodeIDForNode mismatch for AWG 1.0: got %q want %q", got, awgBase.ID)
	}

	// Verify JSON roundtrip preserves AWG 1.5/2.0 & Mode/ServiceName and omits them when empty.
	rawAWG15, err := json.Marshal(awgI1)
	if err != nil {
		t.Fatalf("marshal awgI1: %v", err)
	}
	for _, wantKey := range []string{`"awg_s1":15`, `"awg_i1":"\u003cb 0x01\u003e"`} {
		if !strings.Contains(string(rawAWG15), wantKey) {
			t.Fatalf("expected %s in AWG 1.5 JSON, got %s", wantKey, string(rawAWG15))
		}
	}
	var decodedAWG15 ProxyNode
	if err := json.Unmarshal(rawAWG15, &decodedAWG15); err != nil {
		t.Fatalf("unmarshal awgI1: %v", err)
	}
	if decodedAWG15.AWGS1 != 15 || decodedAWG15.AWGI1 != "<b 0x01>" {
		t.Fatalf("AWG 1.5 JSON roundtrip mismatch: %+v", decodedAWG15)
	}
	rawLegacy, _ := json.Marshal(legacyVLESS)
	if strings.Contains(string(rawLegacy), `"mode"`) || strings.Contains(string(rawLegacy), `"service_name"`) || strings.Contains(string(rawLegacy), `"awg_s1"`) || strings.Contains(string(rawLegacy), `"awg_i1"`) {
		t.Fatalf("expected empty v174 fields omitted from legacy JSON, got %s", string(rawLegacy))
	}

	// 7. Mixed base64 subscription with all new protocols + RU filter.
	subLines := strings.Join([]string{
		"vless://11111111-1111-1111-1111-111111111111@de1.example.com:443?type=xhttp&mode=packet-up#DE",
		"tuic://11111111-1111-1111-1111-111111111111:pw@nl1.example.com:443?congestion_control=bbr#NL",
		"anytls://secret@us1.example.com:443#US",
		"awg://privKey@fi1.example.com:51820?publicKey=pubKey&s1=10&i1=%3Cr%2016%3E#FI",
		"tuic://11111111-1111-1111-1111-111111111111:pw@ru1.example.com:443#%F0%9F%87%B7%F0%9F%87%BA%20RU",
	}, "\n")
	parsed := ParseSubscriptionBody([]byte(base64.StdEncoding.EncodeToString([]byte(subLines))), "https://sub.example.com/v174")
	if len(parsed) != 4 {
		t.Fatalf("expected 4 valid nodes from mixed subscription, got %d: %+v", len(parsed), parsed)
	}
}

func TestDiscoverMultiProtocolQueriesAndRotation(t *testing.T) {
	// Verify all legacy queries remain present alongside new multi-protocol queries.
	if len(githubDiscoverySearchQueries) < 10 {
		t.Fatalf("expected at least 10 discovery queries, got %d", len(githubDiscoverySearchQueries))
	}
	joined := strings.ToLower(strings.Join(githubDiscoverySearchQueries, "\n"))
	for _, kw := range []string{
		"v2ray+or+vless",
		"hysteria2+or+reality",
		"europe+or+de+or+nl",
		"tuic",
		"anytls",
		"xhttp",
		"splithttp",
		"ss2022",
	} {
		if !strings.Contains(joined, kw) {
			t.Fatalf("expected discovery queries to contain %q", kw)
		}
	}

	// Verify cursor rotation visits every query across cycles.
	origCursor := githubSearchCursor.Load()
	origSearch := githubDiscoverySearchURL
	githubDiscoverySearchURL = defaultGitHubSearchURL
	githubSearchCursor.Store(0)
	defer func() {
		githubSearchCursor.Store(origCursor)
		githubDiscoverySearchURL = origSearch
	}()

	seen := make(map[string]bool, len(githubDiscoverySearchQueries))
	cycles := (len(githubDiscoverySearchQueries) + 1) / 2
	for i := 0; i < cycles; i++ {
		batch := selectGitHubDiscoverySearchURLs()
		for _, u := range batch {
			seen[u] = true
		}
	}
	for _, q := range githubDiscoverySearchQueries {
		if !seen[q] {
			t.Fatalf("query was not visited during full rotation: %q", q)
		}
	}

	// Verify inspectGitHubRepoContents picks up extensionless tuic/anytls/xhttp/ss2022 feeds.
	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/testorg/multi-proto/contents", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]ghContentItem{
			{Name: "protocols", Path: "protocols", Type: "dir"},
		})
	})
	mux.HandleFunc("/repos/testorg/multi-proto/contents/protocols", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]ghContentItem{
			{Name: "tuic", Path: "protocols/tuic", Type: "file", DownloadURL: srvURL + "/raw/tuic"},
			{Name: "anytls", Path: "protocols/anytls", Type: "file", DownloadURL: srvURL + "/raw/anytls"},
			{Name: "vless_xhttp", Path: "protocols/vless_xhttp", Type: "file", DownloadURL: srvURL + "/raw/xhttp"},
			{Name: "ss2022", Path: "protocols/ss2022", Type: "file", DownloadURL: srvURL + "/raw/ss2022"},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	origContents := githubContentsBaseURL
	githubContentsBaseURL = srv.URL
	defer func() { githubContentsBaseURL = origContents }()

	found := inspectGitHubRepoContents(context.Background(), srv.Client(), "testorg/multi-proto", "main")
	if len(found) != 4 {
		t.Fatalf("expected 4 multi-protocol feeds from repo inspection, got %d: %v", len(found), found)
	}
}
