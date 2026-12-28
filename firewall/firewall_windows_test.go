package system

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// The rules that netsh makes are read back as Windows keeps them. It adds rules for programs that do not exist and takes them away
// again, which needs an administrator: set STARTER_FIREWALL=1 and run it as one.
func TestTheRealFirewall(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" && os.Getenv("STARTER_FIREWALL") == "" {
		t.Skip("changes the firewall of this computer")
	}
	// Without longDoors this fails where the folder for temporary files is C:\Users\RUNNER~1\..., as on the computers of GitHub.
	doors := longDoors([]Door{{filepath.Join(t.TempDir(), "홍 길동", "node.exe"), "8000"}, {filepath.Join(t.TempDir(), "STarter.exe"), "28517-28536"}})
	run := func(args string) {
		c := exec.Command(systemDir() + `\cmd.exe`)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: `cmd.exe ` + args}
		if out, err := c.CombinedOutput(); err != nil {
			t.Log(err, string(out)) // there may be nothing to delete
		}
	}
	wallRules := func() []string {
		l, err := wallRules()
		if err != nil {
			t.Fatal("the rules cannot be read: ", err)
		}
		return l
	}
	netsh := systemDir() + `\netsh.exe advfirewall firewall `
	defer func() {
		for _, d := range doors {
			run(`/d /s /c "` + netsh + `delete rule name=all program="` + d.Program + `""`)
		}
		if letsIn(wallRules(), doors) {
			t.Error("still open")
		}
	}()
	if letsIn(wallRules(), doors) {
		t.Error("open before")
	}
	run(wallCommand(systemDir(), doors, 0))
	kept := func() { // to see how this Windows writes them, when something is wrong
		for _, r := range wallRules() {
			for _, d := range doors {
				if strings.Contains(strings.ToLower(r), strings.ToLower(d.Program)) {
					t.Log(r)
				}
			}
		}
	}
	kept()
	if !letsIn(wallRules(), doors) {
		t.Fatal("not open")
	}
	if n := len(about(wallRules(), doors)); n < 4 {
		t.Error("the log would show only", n)
	}
	if letsIn(wallRules(), []Door{{doors[0].Program, "8001"}}) {
		t.Error("open on another port")
	}
	block := netsh + `add rule name="STarter test" dir=in action=block protocol=TCP program="` + doors[0].Program + `" localport=`
	run(`/d /s /c "` + block + `9000-9010"`)
	if !letsIn(wallRules(), doors) {
		kept()
		t.Error("not open because of another port")
	}
	run(`/d /s /c "` + block + `7000-9000"`)
	if letsIn(wallRules(), doors) {
		kept()
		t.Error("open although blocked")
	}
	home := netsh + `add rule name="STarter" dir=in action=allow protocol=TCP program="` + doors[0].Program + `" localport=8000 remoteip=localsubnet profile=private,domain`
	run(`/d /s /c "` + netsh + `delete rule name=all program="` + doors[0].Program + `" & ` + home + ` & ` + home + `"`)
	if letsIn(wallRules(), doors) {
		kept()
		t.Error("open through Tailscale without a rule for it")
	}
}

// What the launcher asks PowerShell. This changes nothing.
func TestTheRealNetwork(t *testing.T) {
	n := mainNetwork()
	if n == 0 {
		t.Skip("no network")
	}
	public, err := networkPublic(n)
	t.Log("network", n, "public", public, err)
	if _, err := networkPublic(1 << 30); err == nil {
		t.Error("knows a network that is not there")
	}
}

// Windows gives a folder a short name, and we get the long one back, also for a file in it that is not there.
func TestShortNamesAreSpelledOut(t *testing.T) {
	dir, err := longPath(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(dir, "a folder with a long name 홍 길동")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	from, _ := windows.UTF16PtrFromString(dir)
	buf := make([]uint16, 1024)
	if _, err := windows.GetShortPathName(from, &buf[0], uint32(len(buf))); err != nil {
		t.Fatal(err)
	}
	short := windows.UTF16ToString(buf)
	t.Log(short)
	if !strings.Contains(filepath.Base(short), "~") {
		t.Skip("this drive makes no short names")
	}
	got := longDoors([]Door{{short, "1"}, {short + `\node\node.exe`, "2"}})
	if got[0] != (Door{dir, "1"}) || got[1] != (Door{dir + `\node\node.exe`, "2"}) {
		t.Error(got)
	}
}
