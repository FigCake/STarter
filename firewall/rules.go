//go:build !hosted

package system

import (
	"errors"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Reading the rules of the firewall back. Only Windows has them, and the test runs everywhere; the Android app is built without this.

// rule is what a rule says about each thing. Some things can be there several times.
type rule map[string][]string

// readRule takes a rule apart as Windows writes it: "v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=8000|App=C:\node.exe|...",
// the same in every language. Several ports are LPort2_10=1-9.
func readRule(s string) rule {
	r := rule{}
	for _, f := range strings.Split(s, "|") {
		if k, v, ok := strings.Cut(f, "="); ok {
			if strings.HasPrefix(k, "LPort") {
				k = "LPort"
			}
			r[k] = append(r[k], v)
		}
	}
	return r
}

// only says that these are all the values, and that there are no others.
func (r rule) only(k string, of ...string) bool {
	return len(r[k]) > 0 && !slices.ContainsFunc(r[k], func(v string) bool {
		return !slices.ContainsFunc(of, func(o string) bool { return strings.EqualFold(v, o) })
	})
}

// The addresses of Tailscale, in each way to write them.
var tailnetForms = []string{"100.64.0.0/255.192.0.0", "100.64.0.0/10", "100.64.0.0-100.127.255.255"}

// home and tail are the two rules that wallCommand makes for a door. One that also holds in public networks is not ours: it opens more
// than the user has agreed to, and ours take its place, so finding it means that they are not there.
func (r rule) home() bool {
	return r.only("RA4", "LocalSubnet") && len(r["LA4"]) == 0 &&
		r.only("Profile", "Private", "Domain") && slices.Contains(r["Profile"], "Private") && slices.Contains(r["Profile"], "Domain")
}

func (r rule) tail() bool {
	return r.only("RA4", tailnetForms...) && r.only("LA4", tailnetForms...) && len(r["Profile"]) == 0
}

// meets says whether a rule is about any of these ports. Without ports it is about all of them.
func (r rule) meets(ports string) bool {
	from, to, ok := span(ports)
	return !ok || len(r["LPort"]) == 0 || slices.ContainsFunc(r["LPort"], func(v string) bool {
		a, b, ok := span(v) // Windows also has names, for ports of its own
		return ok && a <= to && from <= b
	})
}

func span(ports string) (from, to int, ok bool) {
	a, b, many := strings.Cut(ports, "-")
	if !many {
		b = a
	}
	from, err := strconv.Atoi(a)
	to, err2 := strconv.Atoi(b)
	return from, to, err == nil && err2 == nil
}

// letsIn says whether the rules that Windows keeps let other devices through every door, both from the own network and through
// Tailscale. A rule that blocks one of its ports wins over all that allow it, wherever it holds.
func letsIn(rules []string, doors []Door) bool {
	for _, d := range doors {
		home, tail := false, false
		for _, s := range rules {
			r := readRule(s)
			if !r.only("App", d.Program) || !r.only("Active", "TRUE") || !r.only("Dir", "In") || len(r["Protocol"]) > 0 && !r.only("Protocol", "6") {
				continue
			}
			if r.only("Action", "Block") && r.meets(d.Ports) {
				return false
			}
			if r.only("Action", "Allow") && r.only("LPort", d.Ports) {
				home, tail = home || r.home(), tail || r.tail()
			}
		}
		if !home || !tail {
			return false
		}
	}
	return true
}

// patience is how long each of the two things may take that wallCommand does one after the other.
type patience struct{ rules, network, pause time.Duration }

// proven waits until what wallCommand does can be seen: first the rules, then that the network is not a public one any more, where they
// would not help. public is nil when there is nothing to ask about it. Not knowing is never taken for a yes; why then tells what was seen.
func proven(doors []Door, rules func() ([]string, error), public func() (bool, error), p patience) (sure bool, why []string) {
	var list []string
	var err error
	unread := 0
	if !within(p.rules, p.pause, func() (done, stop bool) {
		if list, err = rules(); err != nil {
			unread++
			return false, unread == 3 // waiting does not make them readable
		}
		unread = 0
		return letsIn(list, doors), false
	}) {
		if err != nil {
			return false, []string{"rules not readable: " + err.Error()}
		}
		return false, append([]string{"rules missing or blocked"}, about(list, doors)...)
	}
	if public == nil {
		return true, nil
	}
	still := false
	if within(p.network, p.pause, func() (done, stop bool) {
		still, err = public()
		return err == nil && !still, false
	}) {
		return true, nil
	}
	if err != nil {
		return false, []string{"network unknown: " + err.Error()}
	}
	return false, []string{"network still public"}
}

// within asks again and again until it is done. The last time begins after the time is over, so what came late still counts.
func within(limit, pause time.Duration, ask func() (done, stop bool)) bool {
	for end := time.Now().Add(limit); ; {
		time.Sleep(pause)
		last := time.Now().After(end)
		done, stop := ask()
		if done || stop || last {
			return done
		}
	}
}

// ownPublic says whether the network with the first of these addresses is a public one. Without an address there is none that could
// be, as on a computer that others reach only through Tailscale. An error means that it is not known, which is not the same as no.
func ownPublic(lan []string, find func(address string) int, ask func(network int) (bool, error)) (bool, error) {
	if len(lan) == 0 {
		return false, nil
	}
	n := find(lan[0])
	if n == 0 {
		return false, errors.New("network without an interface")
	}
	return ask(n)
}

// readAll reads the rules with these names. One that has been deleted since does not count any more; anything else that cannot be read
// could be a rule that blocks, so then nothing is known.
func readAll(names []string, read func(name string) (string, error)) (out []string, err error) {
	for _, n := range names {
		s, err := read(n)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// about picks the rules for these programs, and those that are called like ours, to see how this Windows writes them.
func about(rules []string, doors []Door) (out []string) {
	for _, s := range rules {
		r := readRule(s)
		if r.only("Name", "STarter") || slices.ContainsFunc(doors, func(d Door) bool { return r.only("App", d.Program) }) {
			if out = append(out, s); len(out) == 12 {
				break
			}
		}
	}
	return
}

// spelledOut writes a path without names like RUNNER~1, which stand for longer ones. The firewall does not take a program that is written
// that way, and Windows itself can hand such paths to the launcher. long asks Windows, which knows only what is there: what is not
// there yet stays as it is, below a folder that is.
func spelledOut(p string, long func(string) (string, error)) string {
	if !strings.Contains(p, "~") {
		return p
	}
	if l, err := long(p); err == nil && l != "" {
		return l
	}
	i := strings.LastIndexByte(p, '\\')
	if i <= 0 {
		return p
	}
	return spelledOut(p[:i], long) + p[i:]
}
