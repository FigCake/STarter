package system

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exercise the Windows state store with synthetic bytes and test-only entropy.
// String keys and os.ErrNotExist stand in for the network client's types.
var purpose = []byte("state fixture")
var errUnavailable = errors.New("invalid state")

func dpapi(b []byte, f func(in, purpose, out *windows.DataBlob) error) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty")
	}
	var out windows.DataBlob
	if err := f(&windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}, &windows.DataBlob{Size: uint32(len(purpose)), Data: &purpose[0]}, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return bytes.Clone(unsafe.Slice(out.Data, out.Size)), nil
}

func Protect(b []byte) ([]byte, error) {
	return dpapi(b, func(in, purpose, out *windows.DataBlob) error {
		return windows.CryptProtectData(in, nil, purpose, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, out)
	})
}

func Unprotect(b []byte) ([]byte, error) {
	return dpapi(b, func(in, purpose, out *windows.DataBlob) error {
		return windows.CryptUnprotectData(in, nil, purpose, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, out)
	})
}

func WriteAtomic(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	for i := 0; err == nil; i++ {
		if err = os.Rename(tmp, p); err == nil {
			return nil
		}
		if i < 10 && runtime.GOOS == "windows" {
			time.Sleep(50 * time.Millisecond)
			err = nil
		}
	}
	os.Remove(tmp)
	return err
}

type identity struct {
	dir string
	mu  sync.Mutex
}

func (i *identity) path(k string) string {
	return filepath.Join(i.dir, fmt.Sprintf("%x.bin", sha256.Sum256([]byte(k))))
}

func (i *identity) ReadState(k string) ([]byte, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	b, err := os.ReadFile(i.path(k))
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	raw, err := Unprotect(b)
	if err != nil || len(raw) < 1 || raw[0] != 1 {
		return nil, errUnavailable
	}
	return raw[1:], nil
}

func (i *identity) WriteState(k string, b []byte) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if b == nil {
		err := os.Remove(i.path(k))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	locked, err := Protect(append([]byte{1}, b...))
	if err != nil {
		return err
	}
	return WriteAtomic(i.path(k), locked)
}

func TestTheRealEncryptedState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "테스트 & 저장")
	a, b := &identity{dir: dir}, &identity{dir: dir}
	const key = "fixture"
	for _, value := range [][]byte{[]byte("synthetic state for a disposable test"), {}} {
		if a.WriteState(key, value) != nil {
			t.Fatal("state write failed")
		}
		raw, err := os.ReadFile(a.path(key))
		if err != nil || len(raw) == 0 || (len(value) > 0 && bytes.Contains(raw, value)) {
			t.Fatal("missing or plaintext state")
		}
		if got, err := b.ReadState(key); err != nil || !bytes.Equal(got, value) {
			t.Fatal("state did not survive reopening")
		}
	}
	if os.WriteFile(a.path(key), []byte("damaged"), 0600) != nil {
		t.Fatal("cannot prepare corrupt state")
	}
	if _, err := b.ReadState(key); !errors.Is(err, errUnavailable) {
		t.Fatal("corruption must be distinct from missing state")
	}
	if b.WriteState(key, nil) != nil || b.WriteState(key, nil) != nil {
		t.Fatal("state deletion was not idempotent")
	}
	if _, err := a.ReadState(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("deleted state remained")
	}
}

func TestTheRealLockedReplacement(t *testing.T) {
	i := &identity{dir: t.TempDir()}
	if i.WriteState("a", []byte("first")) != nil {
		t.Fatal("initial write failed")
	}
	p := i.path("a")
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal("invalid fixture path")
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal("cannot lock fixture")
	}
	err = i.WriteState("a", []byte("second"))
	windows.CloseHandle(h)
	if err == nil {
		t.Fatal("replaced an exclusively locked file")
	}
	if _, err := os.Stat(p + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary file remained")
	}
	if got, err := i.ReadState("a"); err != nil || string(got) != "first" {
		t.Fatal("previous state lost after failed write")
	}
	if i.WriteState("a", []byte("second")) != nil {
		t.Fatal("retry failed after unlock")
	}
	if got, err := i.ReadState("a"); err != nil || string(got) != "second" {
		t.Fatal("replacement not persisted")
	}
}
