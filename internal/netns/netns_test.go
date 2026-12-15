package netns

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"testing"
)

func TestLinkValidate(t *testing.T) {
	a := []netip.Prefix{netip.MustParsePrefix("10.0.0.2/24")}
	for _, l := range []Link{{Dev: "", Addrs: a}, {Dev: "-tun", Addrs: a}, {Dev: "tun0 x", Addrs: a}, {Dev: "tun0"}, {Dev: "tun0", Addrs: a, MTU: 100}} {
		if l.Validate() == nil {
			t.Errorf("%+v must be refused", l)
		}
	}
	if err := (Link{Dev: "tun0", Addrs: a, MTU: 1400}).Validate(); err != nil {
		t.Error(err)
	}
}

// Needs root: a namespace adopts a tun device, and sockets made in it see
// its addresses and not the host's.
func TestAdopt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	ctx := context.Background()
	ns, err := New(ctx, Name("test"))
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()
	if out, err := exec.Command("ip", "tuntap", "add", "dev", "kztest0", "mode", "tun").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	defer exec.Command("ip", "link", "del", "kztest0").Run()
	if err := ns.Adopt(ctx, Link{Dev: "kztest0", Addrs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/24")}, MTU: 1400}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("/sys/class/net/kztest0"); err == nil {
		t.Fatal("the device is still on the host")
	}
	pc, err := ns.ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	// The namespace has a route to 10.77.0.0/24 the host lacks.
	if _, err := pc.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("10.77.0.9:9")); err != nil {
		t.Fatalf("send inside the namespace: %v", err)
	}
}
