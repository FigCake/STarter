//go:build !hosted

package system

import (
	"errors"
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
