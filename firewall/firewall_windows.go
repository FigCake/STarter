package system

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Door is one program and the ports on which other devices may reach it.
type Door struct{ Program, Ports string }

// Sign tells one set of doors from another.
func Sign(doors []Door) string {
	var out []string
	for _, d := range doors {
		out = append(out, d.Program+"|"+d.Ports)
	}
	return strings.Join(out, "\n")
}

// wallCommand opens the Windows firewall for the doors and nothing else: in networks that Windows knows as private, only for devices
// of the same network, and through Tailscale. Older rules for these programs go, also the ones that block them. private is the
// network that the user calls a home; Windows then treats it, and no other, as private. 0 leaves everything as it is.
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

// isPublic reads "interface category" lines. Windows calls a network 0 (public), 1 (private) or 2 (of a company). known is false when
// they say nothing about this network, or something else.
func isPublic(out string, network int) (public, known bool) {
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == strconv.Itoa(network) {
			return f[1] == "0", slices.Contains([]string{"0", "1", "2"}, f[1])
		}
	}
	return false, false
}

// mainNetwork is the number of the interface with the address that other devices use, or 0.
func mainNetwork() int {
	lan, _ := Addresses()
	if len(lan) == 0 {
		return 0
	}
	return interfaceOf(lan[0])
}

func interfaceOf(address string) int {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		as, _ := i.Addrs()
		for _, x := range as {
			if n, ok := x.(*net.IPNet); ok && n.IP.String() == address {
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

func wallRules() ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return rulesIn(k)
}

func rulesIn(k registry.Key) ([]string, error) {
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	return readAll(names, func(n string) (string, error) {
		s, _, err := k.GetStringValue(n)
		if err == registry.ErrUnexpectedType {
			return "", nil // no rule
		}
		if err != nil {
			return "", err
		}
		if x, err := registry.ExpandString(s); err == nil { // a program can be written as %ProgramFiles%\...
			s = x
		}
		return s, nil
	})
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

func PublicNetwork() (bool, error) {
	lan, _ := Addresses()
	return ownPublic(lan, interfaceOf, networkPublic)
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
