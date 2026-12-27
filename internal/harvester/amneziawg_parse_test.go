package harvester

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseAmneziaWGURL_AllSchemesAndAliases(t *testing.T) {
	rawPriv := "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/ABcDE="
	rawPub := "zYxWvUtSrQpOnMlKjIhGfEdCbA9876543210+/ZyXwV="

	cases := []struct {
		name      string
		raw       string
		wantProto string
		wantHost  string
		wantPort  int
		wantPriv  string
		wantPub   string
		wantCC    string
		wantRem   string
		wantJc    int
		wantJmin  int
		wantJmax  int
		wantH1    int
		wantH2    int
		wantH3    int
		wantH4    int
	}{
		{
			name:      "amneziawg with publicKey and raw base64 chars",
			raw:       "amneziawg://" + rawPriv + "@de1.awg.example.com:51820?publicKey=" + rawPub + "&jc=4&jmin=40&jmax=70&h1=1001&h2=2002&h3=3003&h4=2958172911#%F0%9F%87%A9%F0%9F%87%AA%20Frankfurt-AWG",
			wantProto: "amneziawg",
			wantHost:  "de1.awg.example.com",
			wantPort:  51820,
			wantPriv:  rawPriv,
			wantPub:   rawPub,
			wantCC:    "DE",
			wantRem:   "🇩🇪 Frankfurt-AWG",
			wantJc:    4,
			wantJmin:  40,
			wantJmax:  70,
			wantH1:    1001,
			wantH2:    2002,
			wantH3:    3003,
			wantH4:    2958172911,
		},
		{
			name:      "awg with private_key and public_key query params",
			raw:       "awg://198.51.100.44:2408?private_key=privKey%2B123%2F%3D&public_key=pubKey%2B456%2F%3D&jc=3&jmin=10&jmax=50&h1=11&h2=22&h3=33&h4=44#Netherlands",
			wantProto: "amneziawg",
			wantHost:  "198.51.100.44",
			wantPort:  2408,
			wantPriv:  "privKey+123/=",
			wantPub:   "pubKey+456/=",
			wantCC:    "NL",
			wantRem:   "Netherlands",
			wantJc:    3,
			wantJmin:  10,
			wantJmax:  50,
			wantH1:    11,
			wantH2:    22,
			wantH3:    33,
			wantH4:    44,
		},
		{
			name:      "wireguard with pbk and default port",
			raw:       "wireguard://wgPrivKey%2BTest%3D@[2001:db8::5]?pbk=wgPubKeyTest%3D#Finland",
			wantProto: "wireguard",
			wantHost:  "2001:db8::5",
			wantPort:  51820,
			wantPriv:  "wgPrivKey+Test=",
			wantPub:   "wgPubKeyTest=",
			wantCC:    "FI",
			wantRem:   "Finland",
		},
		{
			name:      "wg with pk and trailing slash",
			raw:       "wg://privShort@us1.example.org:51821/?pk=pubShort#US",
			wantProto: "wireguard",
			wantHost:  "us1.example.org",
			wantPort:  51821,
			wantPriv:  "privShort",
			wantPub:   "pubShort",
			wantCC:    "US",
			wantRem:   "US",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node, err := ParseAmneziaWGURL(tc.raw)
			if err != nil {
				t.Fatalf("ParseAmneziaWGURL(%q) error: %v", tc.raw, err)
			}
			if node.Protocol != tc.wantProto || node.Host != tc.wantHost || node.Port != tc.wantPort {
				t.Fatalf("unexpected endpoint: got proto=%q host=%q port=%d", node.Protocol, node.Host, node.Port)
			}
			if node.PrivateKey != tc.wantPriv || node.UUID != tc.wantPriv || node.PublicKey != tc.wantPub {
				t.Fatalf("unexpected keys: priv=%q uuid=%q pub=%q", node.PrivateKey, node.UUID, node.PublicKey)
			}
			if node.Transport != "udp" || node.Security != "noise" {
				t.Fatalf("unexpected transport/security: %q/%q", node.Transport, node.Security)
			}
			if node.AWGJc != tc.wantJc || node.AWGJmin != tc.wantJmin || node.AWGJmax != tc.wantJmax ||
				node.AWGH1 != tc.wantH1 || node.AWGH2 != tc.wantH2 || node.AWGH3 != tc.wantH3 || node.AWGH4 != tc.wantH4 {
				t.Fatalf("unexpected AWG params: jc=%d jmin=%d jmax=%d h=[%d %d %d %d]",
					node.AWGJc, node.AWGJmin, node.AWGJmax, node.AWGH1, node.AWGH2, node.AWGH3, node.AWGH4)
			}
			if node.CountryCode != tc.wantCC || node.Remark != tc.wantRem {
				t.Fatalf("unexpected geo/remark: cc=%q remark=%q", node.CountryCode, node.Remark)
			}
			if node.ID != makeNodeIDForNode(*node) {
				t.Fatalf("node.ID %q != makeNodeIDForNode %q", node.ID, makeNodeIDForNode(*node))
			}
		})
	}
}

func TestParseAmneziaWGURL_ValidationAndErrors(t *testing.T) {
	invalid := []string{
		"",
		"vless://uuid@de.example.com:443#DE",
		"amneziawg://priv@:51820?publicKey=pub",
		"amneziawg://priv@de.example.com:0?publicKey=pub",
		"amneziawg://priv@de.example.com:70000?publicKey=pub",
		"amneziawg://priv@de.example.com:notaport?publicKey=pub",
		"amneziawg://de.example.com:51820?publicKey=pub",             // missing private key
		"amneziawg://priv@de.example.com:51820",                      // missing public key
		"amneziawg://priv@de.example.com:51820?publicKey=pub&jc=-1",  // negative jc
		"amneziawg://priv@de.example.com:51820?publicKey=pub&jc=abc", // non-numeric jc
		"amneziawg://priv@de.example.com:51820?publicKey=pub&jmin=80&jmax=40",
		"amneziawg://priv@de.example.com:51820?publicKey=pub&h1=4294967296", // exceeds uint32
	}
	for _, raw := range invalid {
		if _, err := ParseAmneziaWGURL(raw); err == nil {
			t.Fatalf("expected ParseAmneziaWGURL to fail for %q", raw)
		}
	}
}

func TestParseProxyLineAndSubscription_AmneziaWGAndNodeIDs(t *testing.T) {
	// Blacklisted country and broken host must be rejected by ParseProxyLine.
	for _, bad := range []string{
		"amneziawg://priv@ru1.example.com:51820?publicKey=pub#%F0%9F%87%B7%F0%9F%87%BA%20RU",
		"awg://priv@app.streamru9.net:51820?publicKey=pub#DE",
		"wireguard://priv@cn1.example.cn:51820?pbk=pub#DE",
	} {
		if _, err := ParseProxyLine(bad); err == nil {
			t.Fatalf("expected ParseProxyLine to reject %q", bad)
		}
	}

	// Non-priority, non-blacklisted countries (e.g. BR) MUST be allowed (Zero Whitelist).
	brLine := "awg://privA@br1.example.com:51820?pbk=pubB&jc=2&jmin=10&jmax=20&h1=55&h2=66&h3=77&h4=88#%F0%9F%87%A7%F0%9F%87%B7%20Brazil"
	node, err := ParseProxyLine(brLine)
	if err != nil {
		t.Fatalf("expected Brazil AWG node to be accepted, err=%v", err)
	}
	if node.CountryCode != "BR" || node.AWGJc != 2 || node.AWGH4 != 88 {
		t.Fatalf("unexpected parsed node: %+v", node)
	}

	// Base64 subscription feed containing AWG + WG entries.
	subRaw := strings.Join([]string{
		brLine,
		"wg://privC@de2.example.com:51820?pk=pubD#Germany",
		"wireguard://privE@ir1.example.ir:51820?pk=pubF#IR",
	}, "\n")
	b64Sub := base64.StdEncoding.EncodeToString([]byte(subRaw))
	parsed := ParseSubscriptionBody([]byte(b64Sub), "https://sub.example.com/awg")
	if len(parsed) != 2 {
		t.Fatalf("expected 2 valid non-banned nodes from base64 AWG/WG sub, got %d: %+v", len(parsed), parsed)
	}

	// Verify makeNodeIDForNode preserves the exact pre-AWG hash for non-AWG nodes and differentiates AWG params.
	vlessNode, err := ParseVlessURL("vless://8da0029e-6ff3-49cc-8b4d-120432cc6414@de1.example.com:443?security=reality&type=tcp&sni=www.microsoft.com&pbk=ABC123#DE")
	if err != nil {
		t.Fatalf("ParseVlessURL: %v", err)
	}
	wantNonAWGLegacyID := makeNodeID(
		vlessNode.Protocol, vlessNode.Host, vlessNode.Port,
		vlessNode.Transport, vlessNode.UUID, vlessNode.Password, vlessNode.Username,
		vlessNode.Path, vlessNode.HostHeader, vlessNode.SNI, vlessNode.Security,
		vlessNode.PublicKey, vlessNode.Method, vlessNode.Plugin,
	)
	if gotID := makeNodeIDForNode(*vlessNode); gotID != wantNonAWGLegacyID {
		t.Fatalf("non-AWG node ID changed: got %q want %q", gotID, wantNonAWGLegacyID)
	}

	nDiffParams := *node
	nDiffParams.AWGJc = 9
	if makeNodeIDForNode(nDiffParams) == node.ID {
		t.Fatal("expected distinct node ID when AWGJc differs")
	}

	// Verify JSON serialization omits AWG fields for non-AWG nodes and preserves them for AWG nodes.
	nonAWGRaw, err := json.Marshal(vlessNode)
	if err != nil {
		t.Fatalf("marshal non-AWG: %v", err)
	}
	if strings.Contains(string(nonAWGRaw), "awg_jc") || strings.Contains(string(nonAWGRaw), "private_key") {
		t.Fatalf("expected AWG fields omitted for non-AWG node, got %s", string(nonAWGRaw))
	}

	awgRaw, err := json.Marshal(node)
	if err != nil {
		t.Fatalf("marshal AWG: %v", err)
	}
	for _, wantKey := range []string{`"private_key"`, `"awg_jc":2`, `"awg_jmin":10`, `"awg_jmax":20`, `"awg_h1":55`, `"awg_h4":88`} {
		if !strings.Contains(string(awgRaw), wantKey) {
			t.Fatalf("expected %s in AWG JSON, got %s", wantKey, string(awgRaw))
		}
	}
	var decoded ProxyNode
	if err := json.Unmarshal(awgRaw, &decoded); err != nil {
		t.Fatalf("unmarshal AWG: %v", err)
	}
	if decoded.PrivateKey != node.PrivateKey || decoded.AWGJc != 2 || decoded.AWGH4 != 88 {
		t.Fatalf("JSON roundtrip mismatch: %+v", decoded)
	}
}
