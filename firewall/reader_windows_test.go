package system

import (
	"errors"
	"flag"
	"os"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var reader = flag.String("reader", "", "expected temporary user SID or admin")

func TestFirewallReader(t *testing.T) {
	if *reader == "" {
		t.Skip("run separately under both Windows identities")
	}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if *reader != "admin" {
		if user.User.Sid.String() != *reader || token.IsElevated() {
			t.Fatal("unexpected user or elevated token")
		}
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, registry.SET_VALUE)
		if err == nil {
			key.Close()
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Fatal("expected write access denied", err)
		}
		t.Log("standard user verified, write access denied")
	} else if !token.IsElevated() {
		t.Fatal("expected elevated administrator")
	}
	app, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := wallRules()
	if err != nil {
		t.Fatal(err)
	}
	if !letsIn(rules, []Door{{app, "28517"}}) || letsIn(rules, []Door{{app, "28518"}}) {
		t.Fatal("wrong firewall verdict")
	}
	t.Log("28517 allowed, 28518 not allowed")
}
