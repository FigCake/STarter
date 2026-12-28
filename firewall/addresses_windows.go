package system

import (
	"net"
	"sort"
	"strings"
)

var tailnet = func() *net.IPNet { _, n, _ := net.ParseCIDR("100.64.0.0/10"); return n }()

// Addresses returns the addresses another device can use: same network first, then Tailscale.
func Addresses() (lan, tail []string) {
	lan, tail = []string{}, []string{}
	main := ""
	// No packet is sent; this only asks which address the system would use.
	if c, err := net.Dial("udp", "192.0.2.1:9"); err == nil {
		main = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.ToLower(i.Name)
		virtual := false
		for _, v := range []string{"vethernet", "virtualbox", "vmware", "wsl", "docker", "hyper-v", "npcap"} {
			virtual = virtual || strings.Contains(name, v)
		}
		as, _ := i.Addrs()
		for _, x := range as {
			n, ok := x.(*net.IPNet)
			if !ok || n.IP.To4() == nil || n.IP.IsLinkLocalUnicast() {
				continue
			}
			ip := n.IP.String()
			switch {
			case tailnet.Contains(n.IP) && (strings.Contains(name, "tailscale") || TailscaleExe() != ""):
				tail = append(tail, ip)
			case !virtual && (n.IP.IsPrivate() || ip == main):
				lan = append(lan, ip)
			}
		}
	}
	sort.SliceStable(lan, func(i, j int) bool { return lan[i] == main && lan[j] != main })
	return
}
