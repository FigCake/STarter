package system

import (
	"strings"
	"testing"
)

func TestTheFirewallOpensNoMoreThanNeeded(t *testing.T) {
	doors := []Door{{`C:\Users\A B\STarter\node\node.exe`, "8000"}, {`D:\STarter.exe`, "28517-28536"}}
	c := wallCommand(`C:\Windows\System32`, doors, 0)
	if strings.Contains(c, "PowerShell") {
		t.Error("the network was not to change")
	}
	adds := 0
	for _, one := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(c, `/d /s /c "`), `"`), " & ") {
		if !strings.HasPrefix(one, `C:\Windows\System32\netsh.exe `) {
			t.Error("not the program of Windows:", one)
		}
		if !strings.Contains(one, "add rule") {
			continue
		}
		adds++
		if !strings.Contains(one, "localport=") || !strings.Contains(one, "remoteip=") || !strings.Contains(one, "program=") {
			t.Error("too wide:", one)
		}
		if strings.Contains(one, "profile=any") && !strings.Contains(one, "localip=100.64.0.0/10") {
			t.Error("open in every network:", one)
		}
	}
	if adds != 4 {
		t.Error(adds, "rules")
	}
	if c := wallCommand(`C:\W`, doors, 12); !strings.HasSuffix(c, `-InterfaceIndex 12 -NetworkCategory Private"`) {
		t.Error(c)
	}
	if Sign(doors) == Sign([]Door{{doors[0].Program, "8001"}, doors[1]}) {
		t.Error("another port needs another permission")
	}
}

func TestWhichNetworkIsPublic(t *testing.T) {
	const out = "12 0\r\n7 1\r\n8 2\r\n9 3\r\n10 -1\r\n11 Public\r\n"
	for _, x := range []struct {
		out           string
		network       int
		public, known bool
	}{{out, 12, true, true}, {out, 7, false, true}, {out, 8, false, true}, {out, 9, false, false}, {out, 10, false, false},
		{out, 11, false, false}, {out, 3, false, false}, {"", 12, false, false}, {out, 0, false, false}} {
		if public, known := isPublic(x.out, x.network); public != x.public || known != x.known {
			t.Error(x, public, known)
		}
	}
}
