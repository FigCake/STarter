package system

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type Door struct{ Program, Ports string }

func wallCommand(dir string, doors []Door, private int) string {
	netsh, todo := dir+`\netsh.exe advfirewall firewall `, []string{}
	for _, d := range doors {
		todo = append(todo, netsh+`delete rule name=all program="`+d.Program+`"`)
		for _, from := range []string{"remoteip=localsubnet profile=private,domain", "localip=100.64.0.0/10 remoteip=100.64.0.0/10 profile=any"} {
			todo = append(todo, netsh+`add rule name="STarter" dir=in action=allow protocol=TCP program="`+d.Program+`" localport=`+d.Ports+" "+from)
		}
	}
	if private > 0 {
		todo = append(todo, dir+`\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -Command Set-NetConnectionProfile -InterfaceIndex `+strconv.Itoa(private)+` -NetworkCategory Private`)
	}
	return `/d /s /c "` + strings.Join(todo, " & ") + `"`
}

func isPublic(out string, network int) (public, known bool) {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == strconv.Itoa(network) {
			return f[1] == "0", true
		}
	}
	return false, false
}

func mainNetwork() int {
	lan, _ := Addresses()
	if len(lan) == 0 {
		return 0
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		as, _ := i.Addrs()
		for _, x := range as {
			if n, ok := x.(*net.IPNet); ok && n.IP.String() == lan[0] {
				return i.Index
			}
		}
	}
	return 0
}

func systemDir() string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return `C:\Windows\System32`
	}
	return d
}

func wallRules() (out []string, err error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		if s, _, err := k.GetStringValue(n); err == nil { // it can have been deleted since
			if x, err := registry.ExpandString(s); err == nil { // a program can be written as %ProgramFiles%\...
				s = x
			}
			out = append(out, s)
		}
	}
	return out, nil
}

func longDoors(doors []Door) (out []Door) {
	for _, d := range doors {
		out = append(out, Door{spelledOut(d.Program, longPath), d.Ports})
	}
	return
}

func longPath(p string) (string, error) {
	from, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	for size := uint32(windows.MAX_PATH); ; {
		buf := make([]uint16, size)
		n, err := windows.GetLongPathName(from, &buf[0], size)
		if err != nil {
			return "", err
		}
		if n < size {
			return windows.UTF16ToString(buf[:n]), nil
		}
		size = n + 1 // n is what it needs
	}
}

func Hide(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

func networkPublic(network int) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, systemDir()+`\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command",
		"Get-NetConnectionProfile | ForEach-Object { [string]$_.InterfaceIndex + ' ' + [int]$_.NetworkCategory }")
	Hide(c)
	out, err := c.Output()
	if err != nil {
		return false, err
	}
	public, known := isPublic(string(out), network)
	if !known {
		return false, errors.New("network not listed")
	}
	return public, nil
}

func TailscaleExe() string {
	exe := filepath.Join(os.Getenv("ProgramFiles"), "Tailscale", "tailscale.exe")
	if _, err := os.Stat(exe); err == nil {
		return exe
	}
	return ""
}
