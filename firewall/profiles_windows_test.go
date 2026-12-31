package system

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// Windows directory identity and profile file operations. The fixture
// omits UI, cancellation and progress callbacks.
var errLink = errors.New("non-regular file")

func FolderID(p string) (string, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var i windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &i); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d:%d", i.VolumeSerialNumber, i.FileIndexHigh, i.FileIndexLow), nil
}

func inside(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && filepath.IsLocal(rel)
}

const original = "default"

type profiles struct{ base string }

var profileID = regexp.MustCompile("^[0-9a-f]{24}$")

func (b *profiles) root(id string) string {
	if id == original {
		return b.base
	}
	return filepath.Join(b.base, "profiles", id)
}
func realDir(p string) bool {
	i, err := os.Lstat(p)
	return err == nil && i.IsDir() && i.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0
}
func (b *profiles) available(id string) bool {
	return id == original || profileID.MatchString(id) && realDir(filepath.Join(b.base, "profiles")) && realDir(b.root(id))
}

var secretFile = regexp.MustCompile(`^(?:[^/]+/)?(?:secrets\.json|backups/secrets_migration_[^/]*\.json)$`)

func copyProfileTree(from, to string, program bool) error {
	if !realDir(from) {
		return errors.New("missing directory")
	}
	return filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		slash := strings.ToLower(filepath.ToSlash(rel))
		head, _, _ := strings.Cut(slash, "/")
		if program {
			if head == "plugins" || head == "plugins-apart" || head == "data" || head == ".git" || head == "config.yaml" || head == ".starter-local.cjs" {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		} else {
			if d.IsDir() && (head == "thumbnails" || head == "backups" || head == "_cache") {
				return filepath.SkipDir
			}
			if secretFile.MatchString(slash) || strings.HasPrefix(strings.ToLower(d.Name()), "secrets.") {
				return nil
			}
		}
		if d.Name() == ".bin" && d.IsDir() && strings.Contains(slash, "node_modules/") {
			return filepath.SkipDir
		}
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0700)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errLink
		}
		if err := copyFile(path, dst); err != nil {
			return err
		}
		if info.Mode().Perm()&0111 != 0 {
			return os.Chmod(dst, 0700)
		}
		return nil
	})
}

func copyFile(from, to string) error {
	r, err := os.Open(from)
	if err != nil {
		return err
	}
	defer r.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	w, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(to)
	}
	return err
}

func TestTheRealFolderIdentity(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "한글 & [A]")
	moved := filepath.Join(base, "renamed")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("cannot create fixture")
	}
	id, err := FolderID(dir)
	if err != nil || id == "" {
		t.Fatal("missing folder ID")
	}
	if alias, err := FolderID(strings.ToLower(dir)); err != nil || alias != id {
		t.Fatal("case alias changed identity")
	}
	if os.Rename(dir, moved) != nil || os.Mkdir(dir, 0700) != nil {
		t.Fatal("cannot replace folder")
	}
	if got, err := FolderID(moved); err != nil || got != id {
		t.Fatal("rename changed identity")
	}
	if got, err := FolderID(dir); err != nil || got == id {
		t.Fatal("replacement went undetected")
	}
	if !inside(base, moved) || inside(moved, base) || inside(moved, moved+"-other") {
		t.Fatal("incorrect directory boundary")
	}
}

func TestTheRealProfileClone(t *testing.T) {
	b := profiles{base: filepath.Join(t.TempDir(), "자료 & [1]")}
	id := strings.Repeat("a", 24)
	from, to := b.root(original), b.root(id)
	if os.MkdirAll(to, 0700) != nil || !b.available(id) || b.available("..") || b.available(id+"/..") {
		t.Fatal("profile directory check failed")
	}
	a := &identity{dir: filepath.Join(from, "state")}
	c := &identity{dir: filepath.Join(to, "state")}
	if a.WriteState("a", []byte("original")) != nil {
		t.Fatal("cannot prepare original state")
	}
	for _, tc := range []struct {
		tree, keep string
		omit       []string
	}{
		{"data", "chats/대화 & [2].jsonl", []string{"Secrets.json", "backups/old", "extensions/x/secrets.bak", "_cache/tmp", "thumbnails/x", "user/backups/secrets_migration_a.json"}},
		{"app", "server.js", []string{"plugins/x", "plugins-apart/x", "config.yaml", ".starter-local.cjs", ".git/ref", "data/old", "node_modules/.bin/x"}},
	} {
		src, dst := filepath.Join(from, tc.tree), filepath.Join(to, tc.tree)
		for _, file := range append(tc.omit, tc.keep) {
			p := filepath.Join(src, file)
			if os.MkdirAll(filepath.Dir(p), 0700) != nil || os.WriteFile(p, []byte("before"), 0600) != nil {
				t.Fatal("cannot create clone fixture")
			}
		}
		if copyProfileTree(src, dst, tc.tree == "app") != nil {
			t.Fatal("copy failed")
		}
		for _, file := range tc.omit {
			if _, err := os.Stat(filepath.Join(dst, file)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("excluded file copied")
			}
		}
		p := filepath.Join(dst, tc.keep)
		if got, err := os.ReadFile(p); err != nil || string(got) != "before" {
			t.Fatal("missing copied data")
		}
		if os.WriteFile(p, []byte("after"), 0600) != nil {
			t.Fatal("cannot edit copy")
		}
		if got, err := os.ReadFile(filepath.Join(src, tc.keep)); err != nil || string(got) != "before" {
			t.Fatal("copy modified source")
		}
		if err := copyProfileTree(src, dst, tc.tree == "app"); !errors.Is(err, os.ErrExist) {
			t.Fatal("existing file not protected")
		}
	}
	if _, err := c.ReadState("a"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected state in clone")
	}
	if c.WriteState("a", []byte("other")) != nil || c.WriteState("a", nil) != nil {
		t.Fatal("cannot change clone state")
	}
	if got, err := a.ReadState("a"); err != nil || string(got) != "original" {
		t.Fatal("profile states overlap")
	}
}

func TestTheRealJunctionBoundary(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"src", "outside"} {
		if os.Mkdir(filepath.Join(dir, d), 0700) != nil {
			t.Fatal("cannot create junction fixture")
		}
	}
	// The shell sees only fixed relative names.
	cmd := exec.Command(filepath.Join(systemDir(), "cmd.exe"), "/d", "/c", "mklink", "/J", `src\link`, "outside")
	cmd.Dir = dir
	if cmd.Run() != nil {
		t.Fatal("cannot create junction")
	}
	src := filepath.Join(dir, "src")
	link := filepath.Join(src, "link")
	if !realDir(filepath.Join(dir, "outside")) || realDir(link) {
		t.Fatal("invalid directory check")
	}
	resolved, err := filepath.EvalSymlinks(link)
	if err != nil || inside(src, resolved) {
		t.Fatal("junction did not resolve outside source")
	}
	if err := copyProfileTree(src, filepath.Join(dir, "dst"), false); !errors.Is(err, errLink) {
		t.Fatal("junction not rejected")
	}
}
