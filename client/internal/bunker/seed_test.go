package bunker

import (
	"archive/tar"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/vm"
)

// gnuTar returns the PATH setting that holds GNU tar and the other named programs. It skips the test without them,
// and where this build has no client to put into a bunker.
func gnuTar(t *testing.T, others ...string) string {
	t.Helper()
	if _, err := guestClient(os.Args[0]); err != nil {
		t.Skip(err)
	}
	name := "tar"
	if _, err := exec.LookPath("gtar"); err == nil {
		name = "gtar"
	}
	path := tools(t, append(others, name)...)
	if version, err := exec.Command(name, "--version").Output(); err != nil || !strings.Contains(string(version), "GNU tar") {
		t.Skip("GNU tar is not installed")
	}
	return path
}

// archived lists the paths in a tar file, relative to its root.
func archived(t *testing.T, path string) []string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	names := []string{}
	for archive := tar.NewReader(file); ; {
		header, err := archive.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, strings.TrimSuffix(strings.TrimPrefix(header.Name, "./"), "/"))
	}
}

// project writes a project, and returns the paths that a bunker gets and those that must stay on the host: what Git
// ignores, secrets and installed packages.
func project(t *testing.T) (directory string, kept, left []string) {
	t.Helper()
	directory = t.TempDir()
	kept = []string{".gitignore", "main.go", "docs/notes.txt", "sub/code.go", "link.go"}
	left = []string{"debug.log", "build", ".env", ".env.local", "sub/.env", "node_modules", ".venv"}
	for _, name := range []string{"main.go", "docs/notes.txt", "sub/code.go", "debug.log", "build/out.bin", ".env", ".env.local", "sub/.env",
		"node_modules/left-pad/index.js", ".venv/bin/activate"} {
		write(t, filepath.Join(directory, name), "content of "+name)
	}
	write(t, filepath.Join(directory, ".gitignore"), "*.log\nbuild\n")
	if err := os.Symlink("main.go", filepath.Join(directory, "link.go")); err != nil {
		t.Fatal(err)
	}
	return directory, kept, left
}

func TestSeedCarriesKeysConfigurationAndProject(t *testing.T) {
	path := gnuTar(t, "git")
	root, runtime := t.TempDir(), t.TempDir()
	directory, self := filepath.Join(root, "instances", "vm-0123abcd"), filepath.Join(root, "perimeter")
	write(t, filepath.Join(root, "host_key"), "  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPerimeter\n\n")
	write(t, self, "\x7fELF the client")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Keypair(filepath.Join(directory, "id")); err != nil {
		t.Fatal(err)
	}
	client, err := guestClient(self)
	if err != nil {
		t.Fatal(err)
	}
	workspace, kept, left := project(t)
	if output, err := exec.Command("git", "-C", workspace, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, output)
	}
	b := &Bunker{settings: Settings{Root: root}, host: newHost([]string{path, "HOME=" + t.TempDir()}), directory: directory,
		workspace: workspace, self: self}
	seed := filepath.Join(runtime, "seed")
	if err := b.writeSeed(context.Background(), seed, true); err != nil {
		t.Fatal(err)
	}

	if info, err := os.Stat(seed); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("seed = %v, %v", info, err)
	}
	entries, err := os.ReadDir(seed)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
		if info, err := entry.Info(); err != nil || info.Mode() != 0o600 {
			t.Errorf("%s = %v, %v", entry.Name(), info, err)
		}
	}
	if want := []string{"authorized_keys", "guest.py", "host_key", "id", "known_hosts", "perimeter", "ssh_config", "workspace.tar"}; !slices.Equal(names, want) {
		t.Fatalf("seed holds %q, want %q", names, want)
	}

	// Both ends of the management connection: the guest admits the host's key, and the host knows the guest's.
	admin, err := state.Keypair(filepath.Join(directory, "admin"))
	if err != nil {
		t.Fatal(err)
	}
	guestKey, err := state.Keypair(filepath.Join(directory, "host_key"))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		filepath.Join(seed, "authorized_keys"):  admin + "\n",
		filepath.Join(directory, "known_hosts"): "monitor-vm " + guestKey + "\n",
		filepath.Join(seed, "host_key"):         read(t, filepath.Join(directory, "host_key")),
		filepath.Join(seed, "id"):               read(t, filepath.Join(directory, "id")),
		filepath.Join(seed, "known_hosts"):      "monitor-server ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPerimeter\n",
		filepath.Join(seed, "perimeter"):        string(client),
		filepath.Join(seed, "guest.py"):         string(vm.GuestShim),
		filepath.Join(seed, "ssh_config"): `Host perimeter-route
  User sandbox-v2:vm-0123abcd
  RemoteForward 127.0.0.1:1080
  PermitRemoteOpen 127.0.0.2:*
  ExitOnForwardFailure yes
Host perimeter perimeter-route
  HostName 127.0.0.1
  Port 2223
  User monitor
  HostKeyAlias monitor-server
  StrictHostKeyChecking yes
  IdentitiesOnly yes
  IdentityAgent none
  ForwardAgent no
  ProxyCommand none
  IdentityFile /home/agent/.config/perimeter/id
  UserKnownHostsFile /home/agent/.config/perimeter/known_hosts
  GlobalKnownHostsFile /dev/null
`,
	} {
		if got := read(t, name); got != want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	if !strings.HasPrefix(admin, "ssh-ed25519 ") || admin == guestKey {
		t.Fatalf("admin key %q, guest key %q", admin, guestKey)
	}

	check := func(names []string) {
		t.Helper()
		for _, name := range kept {
			if !slices.Contains(names, name) {
				t.Errorf("the project archive lacks %s: %q", name, names)
			}
		}
		for _, name := range names {
			if slices.ContainsFunc(left, func(private string) bool { return name == private || strings.HasPrefix(name, private+"/") }) {
				t.Errorf("the project archive holds %s", name)
			}
		}
	}
	names = archived(t, filepath.Join(seed, "workspace.tar"))
	check(names)
	// The repository itself goes along, so that the agent can commit.
	if !slices.Contains(names, ".git/HEAD") {
		t.Errorf("the project archive lacks the repository: %q", names)
	}

	// A project that is no Git work tree is archived whole, but for the same exclusions.
	if err := os.RemoveAll(filepath.Join(workspace, ".git")); err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(seed)
	if err := b.writeSeed(context.Background(), seed, true); err != nil {
		t.Fatal(err)
	}
	check(archived(t, filepath.Join(seed, "workspace.tar")))

	// A bunker that has its workspace gets no project again.
	os.RemoveAll(seed)
	if err := b.writeSeed(context.Background(), seed, false); err != nil {
		t.Fatal(err)
	}
	if names := archived(t, filepath.Join(seed, "workspace.tar")); len(names) != 0 {
		t.Fatalf("a later start archived %q", names)
	}
	if info, err := os.Stat(filepath.Join(seed, "workspace.tar")); err != nil || info.Mode() != 0o600 {
		t.Fatalf("empty archive = %v, %v", info, err)
	}
}

func TestSeedNeedsTheBunkersIdentity(t *testing.T) {
	root := t.TempDir()
	b := &Bunker{settings: Settings{Root: root}, host: newHost(nil), directory: filepath.Join(root, "instances", "vm-1"), self: "/perimeter"}
	if err := os.MkdirAll(b.directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := b.writeSeed(context.Background(), filepath.Join(t.TempDir(), "seed"), false); err == nil {
		t.Fatal("wrote a seed without the bunker's identity key")
	}
}

func TestSeedArchiveForAContainerKeepsNamesAndModes(t *testing.T) {
	seed, target := t.TempDir(), filepath.Join(t.TempDir(), "seed.tar")
	write(t, filepath.Join(seed, "id"), "key")
	write(t, filepath.Join(seed, "nested", "file"), "content")
	if err := archiveTree(seed, target); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var got []string
	for archive := tar.NewReader(file); ; {
		header, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		content, _ := io.ReadAll(archive)
		got = append(got, header.Name+" "+header.FileInfo().Mode().String()+" "+string(content))
	}
	if want := []string{"id -rw------- key", "nested/ drwx------ ", "nested/file -rw------- content"}; !slices.Equal(got, want) {
		t.Fatalf("archive = %q, want %q", got, want)
	}
}
