package system

import (
	"errors"
	"strings"
	"testing"
)

// Isolated openWall decision test. App storage, UI, translations and logs
// are in-memory substitutes. No launcher or UAC window is opened.
type settings struct{ Wall string }
type App struct {
	state settings
	notice string
	log []string
}

func (a *App) doors() []Door { return []Door{{"test.exe", "28517"}} }
func (a *App) Settings() settings { return a.state }
func (a *App) Change(f func(*settings)) error { f(&a.state); return nil }
func (a *App) SetNotice(s string) { a.notice = s }
func (a *App) Said() string { return a.notice }
func (a *App) Trouble(int) []string { return a.log }
func (a *App) Log(_ string, s string) { a.log = append(a.log, s) }

func (a *App) openWall(home bool, publicNetwork func() (bool, error), allow func(doors []Door, home, known bool) (bool, []string, error)) (any, error) {
	known := home
	if !home {
		public, err := publicNetwork()
		if err == nil && public {
			return "public", nil // the screen asks whether this is a home
		}
		known = err == nil // if not, the rules still help through Tailscale, and in a network that is private after all
	}
	doors := a.doors()
	sure, why, err := allow(doors, home, known)
	if err != nil {
		return nil, err
	}
	if !sure {
		for _, l := range why {
			a.Log("[런처] %s", l)
		}
		return nil, errors.New("app.wallUnsure")
	}
	a.SetNotice("app.wallOpen")
	return nil, a.Change(func(s *settings) { s.Wall = Sign(doors) })
}

// The button says that the firewall is open only when that is known, and otherwise keeps offering it.
func TestTheFirewallIsOpenOnlyWhenThatIsKnown(t *testing.T) {
	failed := errors.New("PowerShell failed")
	refused := errors.New("the user said no")
	for name, x := range map[string]struct {
		home        bool
		public      bool
		unknown     error
		sure        bool
		err         error
		asks, saved bool
		known       bool // what allow is told
	}{
		"private":                             {sure: true, saved: true, known: true},
		"private, but the rules are missing":  {known: true},
		"public":                              {public: true, asks: true},
		"public, and the user says it's home": {home: true, sure: true, saved: true, known: true},
		"home, but it stays public":           {home: true, known: true},
		"not known, also not afterwards":      {unknown: failed},
		"not known, but afterwards":           {unknown: failed, sure: true, saved: true},
		"public and an error":                 {public: true, unknown: failed},
		"the user says no to Windows":         {err: refused, known: true},
	} {
		a := &App{}
		opened := false
		data, err := a.openWall(x.home, func() (bool, error) {
			if x.home {
				t.Error(name, "asked again")
			}
			return x.public, x.unknown
		}, func(doors []Door, home, known bool) (bool, []string, error) {
			opened = true
			if home != x.home || known != x.known || len(doors) == 0 {
				t.Error(name, "opened with", doors, home, known)
			}
			return x.sure, []string{"what was found"}, x.err
		})
		if (data == "public") != x.asks || opened == x.asks {
			t.Error(name, "asked", data, "opened", opened)
		}
		if saved := a.Settings().Wall != ""; saved != x.saved || (a.Said() == "app.wallOpen") != x.saved || (err == nil) != (x.saved || x.asks) {
			t.Error(name, "saved", saved, "said", a.Said(), err)
		}
		if unsure := !x.asks && !x.saved && x.err == nil; unsure != strings.Contains(strings.Join(a.Trouble(20), "\n"), "what was found") {
			t.Error(name, a.Trouble(20))
		}
	}
}
