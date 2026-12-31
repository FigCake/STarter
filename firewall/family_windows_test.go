package system

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Only the test creating a process tree needs the outer job.
var job windows.Handle

func initTestJob() {
	j, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(j, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err == nil {
		job = j
	}
}

var folderLocks []windows.Handle

func LockFolder(root string) bool {
	p, err := windows.UTF16PtrFromString(filepath.Join(root, "launcher.lock"))
	if err != nil {
		return true
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err == nil {
		folderLocks = append(folderLocks, h)
	}
	return err != windows.ERROR_SHARING_VIOLATION
}

func UnlockFolder() {
	for _, h := range folderLocks {
		windows.CloseHandle(h)
	}
	folderLocks = nil
}

func StartFamily(c *exec.Cmd) (end func(), err error) {
	if err := c.Start(); err != nil {
		return nil, err
	}
	Adopt(c)
	j, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return func() {}, nil
	}
	if h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.Process.Pid)); err == nil {
		windows.AssignProcessToJobObject(j, h)
		windows.CloseHandle(h)
	}
	return func() {
		windows.TerminateJobObject(j, 1)
		windows.CloseHandle(j)
	}, nil
}

func Adopt(c *exec.Cmd) {
	if job == 0 {
		return
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.Process.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	windows.AssignProcessToJobObject(job, h)
}

// Start the worker only once the parent has been assigned to its jobs.
// The worker holds an exclusive file lock until Windows ends it.
func TestTheRealProcessCleanup(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal("cannot locate test program")
	}
	child := func(role string) *exec.Cmd {
		c := exec.Command(exe, "-test.run=^TestTheRealProcessCleanup$", role)
		Hide(c)
		return c
	}
	switch flag.Arg(0) {
	case "fixture-parent":
		var start string
		if _, err := fmt.Fscan(os.Stdin, &start); err != nil || start != "start" {
			t.Fatal("missing start signal")
		}
		w := child("fixture-worker")
		w.Stdout = os.Stdout
		if w.Run() != nil {
			t.Fatal("worker failed")
		}
		return
	case "fixture-worker":
		if !LockFolder(".") || len(folderLocks) != 1 {
			t.Fatal("worker lock failed")
		}
		defer UnlockFolder()
		fmt.Println(os.Getpid())
		time.Sleep(30 * time.Second)
		return
	}

	initTestJob()
	if job == 0 {
		t.Fatal("cannot create outer job")
	}
	defer func() { windows.CloseHandle(job); job = 0 }()
	dir := filepath.Join(t.TempDir(), "임시 & [3]")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("cannot create working directory")
	}
	c := child("fixture-parent")
	c.Dir = dir
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal("cannot open control pipe")
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal("cannot open status pipe")
	}
	end, err := StartFamily(c)
	if err != nil {
		t.Fatal("cannot start parent")
	}
	defer func() {
		if end != nil {
			end()
			c.Process.Kill()
			c.Wait()
		}
	}()
	_, err = fmt.Fprintln(in, "start")
	in.Close()
	if err != nil {
		t.Fatal("cannot signal parent")
	}
	var pid uint32
	if _, err := fmt.Fscan(out, &pid); err != nil || pid == 0 {
		t.Fatal("worker did not acquire lock")
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		t.Fatal("cannot observe worker")
	}
	defer windows.CloseHandle(h)
	defer UnlockFolder()
	if LockFolder(dir) {
		t.Fatal("second process acquired exclusive lock")
	}
	end()
	end = nil
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("parent exited normally")
		}
	case <-time.After(10 * time.Second):
		c.Process.Kill()
		<-done
		t.Fatal("parent still running")
	}
	if result, err := windows.WaitForSingleObject(h, 10000); err != nil || result != windows.WAIT_OBJECT_0 {
		t.Fatal("worker still running")
	}
	if !LockFolder(dir) || len(folderLocks) != 1 {
		t.Fatal("worker lock remained after exit")
	}
	UnlockFolder()
	if os.Remove(filepath.Join(dir, "launcher.lock")) != nil {
		t.Fatal("lock file cannot be removed")
	}
}
