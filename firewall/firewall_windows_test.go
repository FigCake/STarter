package system

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The rules that netsh makes are read back as Windows keeps them. It adds rules for temporary copies of the test executable and takes them away
// again, which needs an administrator: set STARTER_FIREWALL=1 and run it as one.
func TestTheRealFirewall(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" && os.Getenv("STARTER_FIREWALL") == "" {
		t.Skip("changes the firewall of this computer")
	}
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		// Compare the runner's workspace volume with the Windows system volume.
		t.Log("default temp", os.TempDir())
		dir, err := os.MkdirTemp(filepath.Join(os.Getenv("SystemRoot"), "Temp"), "FirewallTest-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		t.Setenv("TMP", dir)
		t.Setenv("TEMP", dir)
	}
	doors := []Door{{filepath.Join(t.TempDir(), "홍 길동", "node.exe"), "8000"}, {filepath.Join(t.TempDir(), "STarter.exe"), "28517-28536"}}
	// netsh must be able to resolve both application paths.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range doors {
		if err := os.MkdirAll(filepath.Dir(d.Program), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.Program, data, 0700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args string) {
		c := exec.Command(systemDir() + `\cmd.exe`)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: `cmd.exe ` + args}
		if out, err := c.CombinedOutput(); err != nil {
			t.Log(err, string(out)) // there may be nothing to delete
		}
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
	t.Log(wallCommand(systemDir(), doors, 0))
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
