package frptunnel

import "testing"

func TestWithServerAddrDerivesBackup(t *testing.T) {
	out, err := WithServerAddr(sampleTOML, "backup.example", 7443)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConfig(out)
	if err != nil {
		t.Fatal(err)
	}
	if c.ServerAddr != "backup.example" || c.ServerPort != 7443 {
		t.Fatalf("override failed: %+v", c)
	}
	if len(c.Proxies) != 2 || c.Proxies[0].RemotePort != 12345 {
		t.Fatalf("proxies changed: %+v", c.Proxies)
	}
	orig, _ := ParseConfig(sampleTOML)
	if orig.ServerAddr != "1.2.3.4" {
		t.Fatal("source config mutated")
	}
	if _, err := WithServerAddr("", "x", 7000); err == nil {
		t.Fatal("empty config should fail")
	}
}
