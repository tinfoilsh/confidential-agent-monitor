package state

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestWriteAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "secret")
	if err := Write(path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if data, err := Read(path); err != nil || string(data) != "two" {
		t.Fatalf("read %q, %v", data, err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode())
	}
	if info, _ := os.Stat(filepath.Dir(path)); info.Mode().Perm() != 0o700 {
		t.Errorf("directory mode = %v", info.Mode())
	}
	if leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".perimeter-*")); len(leftovers) != 0 {
		t.Errorf("temporary files stayed: %v", leftovers)
	}
	os.Chmod(path, 0o640)
	if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "owner-only") {
		t.Errorf("a group-readable file was read: %v", err)
	}
	os.Chmod(path, 0o600)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("a symbolic link was read: %v", err)
	}
}

func TestKeypair(t *testing.T) {
	path := filepath.Join(t.TempDir(), "id")
	public, err := Keypair(path)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := Keypair(path); err != nil || again != public {
		t.Errorf("the key changed: %q, %v", again, err)
	}
	if fields := strings.Fields(public); len(fields) != 3 || fields[0] != "ssh-ed25519" || fields[2] != "monitor-vm" {
		t.Errorf("public = %q", public)
	}
	if !SameKey(public, strings.Join(strings.Fields(public)[:2], " ")+" other-comment\n") || SameKey(public, "ssh-ed25519 AAAA") {
		t.Error("SameKey compares keys wrongly")
	}
	os.Chmod(path, 0o644)
	if _, err := Keypair(path); err == nil {
		t.Error("a readable private key was used")
	}
	os.Chmod(path, 0o600)

	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("no ssh-keygen to compare with")
	}
	// OpenSSH reads the key this client wrote, and this client reads a key that ssh-keygen wrote.
	derived, err := exec.Command(keygen, "-y", "-f", path).Output()
	if err != nil || !SameKey(string(derived), public) {
		t.Errorf("ssh-keygen read %q, %v", derived, err)
	}
	generated := filepath.Join(t.TempDir(), "id")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "monitor-vm", "-f", generated).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v: %s", err, out)
	}
	fromFile, _ := os.ReadFile(generated + ".pub")
	if got, err := Keypair(generated); err != nil || got != strings.TrimSpace(string(fromFile)) {
		t.Errorf("an OpenSSH key read as %q, %v; its public file says %q", got, err, fromFile)
	}
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks", "one")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(path); err == nil || err.Error() != "another Perimeter setup or launch is using this state" {
		t.Errorf("a held lock was taken: %v", err)
	}
	unlock()
	again, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
