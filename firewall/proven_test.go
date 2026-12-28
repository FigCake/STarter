//go:build !hosted

package system

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"
)

// theirs are the rules that wallCommand makes for one program on port 8000.
func theirs(app string) []string {
	return []string{
		`v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Private|LPort=8000|RA4=LocalSubnet|App=` + app + `|Name=STarter|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8000|LA4=100.64.0.0/255.192.0.0|RA4=100.64.0.0/255.192.0.0|App=` + app + `|Name=STarter|`,
		`v2.31|Action=Allow|Active=TRUE|Dir=In|App=C:\private\other.exe|Name=other|`,
	}
}

func TestNotKnowingIsNoYes(t *testing.T) {
	const app = `C:\STarter\node.exe`
	doors := []Door{{app, "8000"}}
	good := theirs(app)
	denied := errors.New("access is denied")
	type seen struct {
		public bool
		err    error
	}
	for name, x := range map[string]struct {
		rules     [][]string // one after the other, then the last one again and again. nil cannot be read
		network   []seen
		want      bool
		why       string
		mostRules int
	}{
		"at once":                       {rules: [][]string{good}, want: true},
		"after a while":                 {rules: [][]string{{}, good[:1], good}, want: true},
		"never":                         {rules: [][]string{good[:1]}, why: "RA4=LocalSubnet"},
		"not readable":                  {rules: [][]string{nil}, why: "denied", mostRules: 3},
		"not readable once":             {rules: [][]string{nil, nil, {}, nil, nil, good}, want: true},
		"the network is private":        {rules: [][]string{good}, network: []seen{{true, nil}, {false, nil}}, want: true},
		"the network stays public":      {rules: [][]string{good}, network: []seen{{true, nil}}, why: "public"},
		"nobody says what it is":        {rules: [][]string{good}, network: []seen{{false, denied}}, why: "network unknown: access is denied"},
		"it says so only later":         {rules: [][]string{good}, network: []seen{{false, denied}, {false, nil}}, want: true},
		"private, but without the rule": {rules: [][]string{good[1:]}, network: []seen{{false, nil}}, why: "missing"},
	} {
		asked, looked := 0, 0
		rules := func() ([]string, error) {
			l := x.rules[min(asked, len(x.rules)-1)]
			asked++
			if l == nil {
				return nil, denied
			}
			return l, nil
		}
		var public func() (bool, error)
		if x.network != nil {
			public = func() (bool, error) {
				s := x.network[min(looked, len(x.network)-1)]
				looked++
				return s.public, s.err
			}
		}
		p := patience{40 * time.Millisecond, 40 * time.Millisecond, time.Millisecond}
		if x.want { // which comes long before, also on a busy computer
			p.rules, p.network = 10*time.Second, 10*time.Second
		}
		sure, why := proven(doors, rules, public, p)
		if all := strings.Join(why, "\n"); sure != x.want || sure != (all == "") || !strings.Contains(all, x.why) || strings.Contains(all, "other.exe") {
			t.Errorf("%s: %v %q", name, sure, all)
		}
		if x.mostRules > 0 && asked != x.mostRules {
			t.Error(name, "asked", asked, "times")
		}
	}
}

// A slow computer: the rules use up most of their time, and the network changes while PowerShell is still looking at how it was before.
func TestWhatComesLateCounts(t *testing.T) {
	began := time.Now()
	after := func(ms time.Duration) bool { return time.Since(began) > ms*time.Millisecond }
	doors := []Door{{`C:\STarter\node.exe`, "8000"}}
	rules := func() ([]string, error) {
		if !after(30) {
			return nil, nil
		}
		return theirs(doors[0].Program), nil
	}
	public := func() (bool, error) {
		was := !after(75)
		time.Sleep(50 * time.Millisecond)
		return was, nil
	}
	if sure, why := proven(doors, rules, public, patience{40 * time.Millisecond, 40 * time.Millisecond, time.Millisecond}); !sure {
		t.Error(why)
	}
}

// The question before the firewall opens.
func TestWhetherTheOwnNetworkIsPublic(t *testing.T) {
	failed := errors.New("PowerShell failed")
	says := func(public bool, err error) func(int) (bool, error) {
		return func(n int) (bool, error) {
			if n != 7 {
				t.Error("asked about", n)
			}
			return public, err
		}
	}
	// What Windows says goes through isPublic, as in networkPublic.
	lines := func(out string) func(int) (bool, error) {
		return func(n int) (bool, error) {
			public, known := isPublic(out, n)
			if !known {
				return false, failed
			}
			return public, nil
		}
	}
	never := func(int) (bool, error) { t.Error("asked"); return true, nil }
	lan := []string{"192.168.0.5", "10.0.0.2"}
	for name, x := range map[string]struct {
		lan           []string
		network       int
		ask           func(int) (bool, error)
		public, known bool
	}{
		"public":                           {lan, 7, says(true, nil), true, true},
		"private":                          {lan, 7, says(false, nil), false, true},
		"PowerShell fails":                 {lan, 7, says(false, failed), false, false},
		"no interface has the address":     {lan, 0, never, false, false},
		"the interface is not in the list": {lan, 7, lines("12 1"), false, false},
		"a new kind of network":            {lan, 7, lines("7 3"), false, false},
		"only Tailscale":                   {nil, 0, never, false, true},
	} {
		public, err := ownPublic(x.lan, func(a string) int {
			if a != lan[0] {
				t.Error("looked for", a)
			}
			return x.network
		}, x.ask)
		if public != x.public || (err == nil) != x.known {
			t.Error(name, public, err)
		}
	}
}

// Rules come and go while they are read. That is no error, and not being allowed to read one is.
func TestRulesThatGoWhileTheyAreRead(t *testing.T) {
	const app = `C:\STarter\node.exe`
	doors, good := []Door{{app, "8000"}}, theirs(app)
	denied := errors.New("access is denied")
	names := []string{"0", "1", "2"}
	read := func(faults map[string]error) func(string) (string, error) {
		return func(n string) (string, error) {
			if err := faults[n]; err != nil {
				return "", fmt.Errorf("rule %s: %w", n, err)
			}
			return good[n[0]-'0'], nil
		}
	}
	if l, err := readAll(names, read(map[string]error{"2": fs.ErrNotExist})); err != nil || !slices.Equal(l, good[:2]) {
		t.Error("deleted meanwhile:", l, err)
	}
	if l, err := readAll(names, read(map[string]error{"2": denied})); !errors.Is(err, denied) || l != nil {
		t.Error("not readable:", l, err)
	}
	p := patience{10 * time.Second, 10 * time.Second, time.Millisecond}
	times := 0
	if sure, why := proven(doors, func() ([]string, error) {
		if times++; times == 1 { // one of ours is being replaced
			return readAll(names, read(map[string]error{"0": fs.ErrNotExist}))
		}
		return readAll(names, read(nil))
	}, nil, p); !sure || times != 2 {
		t.Error("looked", times, "times", why)
	}
	if sure, why := proven(doors, func() ([]string, error) { return readAll(names, read(map[string]error{"1": denied})) }, nil, p); sure || !strings.Contains(strings.Join(why, ""), "denied") {
		t.Error(sure, why)
	}
}
