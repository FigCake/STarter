//go:build !hosted

package system

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestOnlyRulesForTheseProgramsAndPortsCount(t *testing.T) {
	const (
		node = `C:\Users\홍 길동\STarter\node\node.exe`
		me   = `D:\STarter.exe`
	)
	home := func(port, app string) string {
		return `v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|Profile=Domain|Profile=Private|` + port + `|RA4=LocalSubnet|App=` + app + `|Name=STarter|`
	}
	tail := func(port, app string) string {
		return `v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|` + port + `|LA4=100.64.0.0/255.192.0.0|RA4=100.64.0.0/255.192.0.0|App=` + app + `|Name=STarter|`
	}
	block := func(limits, app string) string {
		return `v2.31|Action=Block|Active=TRUE|Dir=In|` + limits + `App=` + app + `|Name=node|`
	}
	const one, many = "LPort=8000", "LPort2_10=28517-28536"
	doors := []Door{{node, "8000"}, {me, "28517-28536"}}
	h, v, m := home(one, strings.ToLower(node)), tail(one, node), []string{home(many, me), tail(many, me)}
	with := func(rules ...string) []string { return append(slices.Clone(m), rules...) }
	for name, x := range map[string]struct {
		rules []string
		want  bool
	}{
		"all there":                    {with(h, v), true},
		"none":                         {nil, false},
		"only the network":             {with(h), false},
		"only the network, twice":      {with(h, h), false},
		"only Tailscale, twice":        {with(v, v), false},
		"twice as many":                {with(h, h, v, v), true},
		"Tailscale as bits":            {with(h, strings.ReplaceAll(v, "255.192.0.0", "10")), true},
		"Tailscale as a range":         {with(h, strings.ReplaceAll(v, "/255.192.0.0", "-100.127.255.255")), true},
		"Tailscale from elsewhere":     {with(h, strings.Replace(v, "RA4=100.64.0.0/255.192.0.0", "RA4=10.0.0.0/255.0.0.0", 1)), false},
		"Tailscale at home only":       {with(h, strings.Replace(v, "Protocol=6|", "Protocol=6|Profile=Private|", 1)), false},
		"the network when public":      {with(strings.Replace(h, "Profile=Domain|Profile=Private", "Profile=Public", 1), v), false},
		"also when public":             {with(strings.Replace(h, "Profile=Domain", "Profile=Public|Profile=Domain", 1), v), false},
		"in every network":             {with(strings.Replace(h, "Profile=Domain|Profile=Private|", "", 1), v), false},
		"private, not of a company":    {with(strings.Replace(h, "Profile=Domain|", "", 1), v), false},
		"wider beside the right one":   {with(strings.Replace(h, "Profile=Domain|Profile=Private|", "", 1), h, v), true},
		"the network for one device":   {with(strings.Replace(h, "LocalSubnet", "192.168.0.7", 1), v), false},
		"left by a moved launcher":     {with(home(one, `E:\old\node.exe`), tail(one, `E:\old\node.exe`)), false},
		"another port with the number": {with(home("LPort=18000", node), tail("LPort=18000", node)), false},
		"switched off":                 {with(strings.Replace(h, "TRUE", "FALSE", 1), v), false},
		"for going out":                {with(strings.Replace(h, "Dir=In", "Dir=Out", 1), v), false},

		"blocked":                           {with(h, v, block("Protocol=6|Profile=Public|", node)), false},
		"blocked for everything":            {with(h, v, block("", node)), false},
		"blocked on the port":               {with(h, v, block("Protocol=6|LPort=8000|", node)), false},
		"blocked in a range":                {with(h, v, block("Protocol=6|LPort2_10=7000-9000|", node)), false},
		"blocked on one of several":         {with(h, v, block("Protocol=6|LPort=80|LPort=8000|", node)), false},
		"a range is blocked in part":        {with(h, v, block("Protocol=6|LPort=28520|", me)), false},
		"blocked on another port":           {with(h, v, block("Protocol=6|LPort=9000|", node)), true},
		"blocked in another range":          {with(h, v, block("Protocol=6|LPort2_10=8001-9000|", node)), true},
		"blocked beside the range":          {with(h, v, block("Protocol=6|LPort=28516|LPort=28537|", me)), true},
		"blocked for UDP":                   {with(h, v, block("Protocol=17|", node)), true},
		"blocked for something with a name": {with(h, v, block("Protocol=6|LPort=RPC|", node)), true},
		"another program is blocked":        {with(h, v, block("Protocol=6|LPort=8000|", `E:\other.exe`)), true},
	} {
		if letsIn(x.rules, doors) != x.want {
			t.Error(name)
		}
	}
}

func TestShortNamesOfFolders(t *testing.T) {
	asked := 0
	long := func(p string) (string, error) { // only these are there
		asked++
		switch p {
		case `C:\Users\RUNNER~1`:
			return `C:\Users\runneradmin`, nil
		case `C:\Users\RUNNER~1\STARTE~1.EXE`:
			return `C:\Users\runneradmin\STarter new.exe`, nil
		}
		return "", errors.New("not there")
	}
	for p, want := range map[string]string{
		`C:\Users\RUNNER~1\STARTE~1.EXE`:          `C:\Users\runneradmin\STarter new.exe`,
		`C:\Users\RUNNER~1\STarter\node\node.exe`: `C:\Users\runneradmin\STarter\node\node.exe`,
		`C:\Users\RUNNER~1\not~there\node.exe`:    `C:\Users\runneradmin\not~there\node.exe`,
		`E:\GONE~1\node.exe`:                      `E:\GONE~1\node.exe`,
		`\\server\SHARE~1\node.exe`:               `\\server\SHARE~1\node.exe`,
		`~`:                                       `~`,
		"":                                        "",
	} {
		if got := spelledOut(p, long); got != want {
			t.Error(p, "became", got)
		}
	}
	asked = 0
	if p := `C:\Users\홍 길동\STarter\node\node.exe`; spelledOut(p, long) != p || asked > 0 {
		t.Error("changed a path that has no short names")
	}
}
