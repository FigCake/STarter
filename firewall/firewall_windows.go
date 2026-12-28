package system

import (
	"strconv"
	"strings"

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
