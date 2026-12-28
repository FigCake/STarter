package system

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

// AllowFirewall's home=false path, with injected shell and registry calls,
// untranslated error key and a single immediate verification. No real UAC.
func simulate(doors []Door, shell func(string, string, string, int32) error, wallRules func() ([]string, error)) (sure bool, why []string, err error) {
	doors = longDoors(doors)
	private := 0
	var public func() (bool, error)
	if err := shell("runas", systemDir()+`\cmd.exe`, wallCommand(systemDir(), doors, private), windows.SW_HIDE); err != nil {
		return false, nil, errors.New("system.notAllowed")
	}
	sure, why = proven(doors, wallRules, public, patience{rules: -1})
	return sure, why, nil
}

func TestElevationResult(t *testing.T) {
	doors := []Door{{"C:\\STarter\\node.exe", "8000"}}
	for _, tc := range []struct {
		name string
		launch error
		installed bool
	}{
		{"approved_and_verified", nil, true},
		{"approved_but_missing", nil, false},
		{"cancelled", windows.ERROR_CANCELLED, true},
		{"access_denied", windows.ERROR_ACCESS_DENIED, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, reads := 0, 0
			sure, why, err := simulate(doors, func(verb, file, args string, show int32) error {
				calls++
				if verb != "runas" || file != systemDir()+"\\cmd.exe" || args != wallCommand(systemDir(), doors, 0) || show != windows.SW_HIDE {
					t.Fatal("unexpected elevation request")
				}
				return tc.launch
			}, func() ([]string, error) {
				reads++
				if tc.installed {
					return theirs(doors[0].Program), nil
				}
				return nil, nil
			})
			if calls != 1 {
				t.Fatal("launch count", calls)
			}
			if tc.launch != nil {
				if sure || err == nil || err.Error() != "system.notAllowed" || reads != 0 || len(why) != 0 {
					t.Fatal("failed launch", sure, why, err, reads)
				}
			} else if err != nil || reads != 1 || sure != tc.installed || (len(why) == 0) != sure {
				t.Fatal("verification", sure, why, err, reads)
			}
		})
	}
}
