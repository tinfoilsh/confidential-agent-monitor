package bunker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
)

const fakeContainer = "perimeter-01234567-vm-42"

// engine installs a container engine and an ssh that record their arguments in engine/log and keep, as files of
// engine, what a real engine would know: created and its image and network, and running once the container runs.
func engine(t *testing.T) (settings Settings, directory, tag string) {
	t.Helper()
	image, err := pinnedImage()
	if err != nil {
		t.Skip(err)
	}
	tag = baseImage + image.SHA256[:imageTagHex]
	root, bin := t.TempDir(), t.TempDir()
	known := filepath.Join(root, "engine")
	script(t, bin, "ssh", `echo "ssh $*" >> `+known+`/log`)
	script(t, bin, "docker", `cd `+known+` || exit 1
echo "$*" >> log
case "$1 $2" in
"image inspect") ;;
"inspect -f")
	[ -e created ] || exit 1
	case "$3" in
	"{{.Config.Image}}") cat image ;;
	"{{.Id}}") echo 0123abcd ;;
	"{{.HostConfig.NetworkMode}}") cat network ;;
	esac ;;
"inspect "*) [ -e created ] ;;
"create --init") touch created; echo `+tag+` > image; echo none > network ;;
"rm -f") [ -e stuck ] || rm -f created ;;
"stop -t") [ -e running ] && kill "$(cat running)"; rm -f running ;;
"start --attach") echo $$ > running; echo "container started"; exec sleep 600 ;;
"exec -i") cat > seed.tar ;;
"exec -d") ;;
"exec `+fakeContainer+`") [ -e running ] && [ -e healthy ] ;;
"volume rm") [ ! -e kept ] ;;
"volume ls") [ ! -e kept ] || cat kept ;;
*) exit 64 ;;
esac
`)
	write(t, filepath.Join(known, "healthy"), "")
	write(t, filepath.Join(root, "host_key"), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPerimeter\n")
	write(t, filepath.Join(root, "perimeter"), "the client")
	directory = filepath.Join(root, "instances", "vm-42")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Keypair(filepath.Join(directory, "id")); err != nil {
		t.Fatal(err)
	}
	path := strings.Replace(gnuTar(t, "git", "cat", "touch", "rm", "sleep"), "=", "="+bin+string(os.PathListSeparator), 1)
	return Settings{ProfileID: "0123456789abcdef", Root: root, Backend: "docker", Env: []string{path, "HOME=" + t.TempDir()}}, directory, tag
}

const startContainer = "start --attach " + fakeContainer

// calls returns what the engine and ssh were asked to do since the last call, without the repeated polls and without
// the start of the container, which the engine does beside the client's next steps.
func calls(t *testing.T, settings Settings) []string {
	t.Helper()
	log := filepath.Join(settings.Root, "engine", "log")
	lines := slices.DeleteFunc(strings.Split(strings.TrimSpace(read(t, log)), "\n"), func(call string) bool { return call == startContainer })
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	return slices.Compact(lines)
}

func TestContainerIsCreatedSeededAndStopped(t *testing.T) {
	settings, directory, tag := engine(t)
	known, self := filepath.Join(settings.Root, "engine"), filepath.Join(settings.Root, "perimeter")
	b, err := Start(context.Background(), settings, directory, t.TempDir(), self, &Endpoint{"203.0.113.7", 2022})
	if err != nil {
		t.Fatal(err)
	}
	connection := b.backend.(*container)
	if !strings.Contains(read(t, filepath.Join(known, "log")), startContainer+"\n") {
		t.Fatal("the container was not started")
	}
	got := calls(t, settings)
	want := []string{
		"image inspect " + tag,
		"inspect -f {{.Config.Image}} " + fakeContainer,
		"inspect -f {{.Id}} " + fakeContainer,
		"create --init --name " + fakeContainer + " --hostname vm-42 --network none --tmpfs /run --tmpfs /tmp" +
			" -v " + fakeContainer + "-workspace:/workspace -v " + fakeContainer + "-home:/home/agent -v " + fakeContainer + "-monitor:/var/lib/monitor " +
			tag + " sleep infinity",
		"inspect -f {{.HostConfig.NetworkMode}} " + fakeContainer,
		"stop -t 10 " + fakeContainer,
		"exec " + fakeContainer + " true",
		"exec -i -u root " + fakeContainer + " sh -c mkdir -m 0700 /run/seed && tar -xC /run/seed --no-same-owner" +
			" && install -D -m 0755 /run/seed/perimeter /opt/monitor/perimeter && exec /opt/monitor/perimeter _guest container",
		"exec -d " + fakeContainer + " /opt/monitor/perimeter _guest publish",
		"ssh " + strings.Join(connection.master()[1:], " "),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("the engine was asked:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if names, want := archived(t, filepath.Join(known, "seed.tar")), []string{"authorized_keys", "guest.py", "host_key", "id", "known_hosts", "perimeter", "ssh_config", "workspace.tar"}; !slices.Equal(names, want) {
		t.Fatalf("the container was sent %q, want %q", names, want)
	}
	if err := b.Check(); err != nil {
		t.Fatal(err)
	}
	b.Close()
	if got, want := calls(t, settings), []string{"stop -t 10 " + fakeContainer}; !slices.Equal(got, want) {
		t.Fatalf("closing asked %q, want %q", got, want)
	}
	if b.process.alive() {
		t.Fatal("the engine still runs")
	}

	// The container is kept for the next launch, unless the pinned image has changed since.
	write(t, filepath.Join(known, "image"), "localhost/perimeter-base:0000000000000000\n")
	if b, err = Start(context.Background(), settings, directory, t.TempDir(), self, nil); err != nil {
		t.Fatal(err)
	}
	b.Close()
	got = calls(t, settings)
	if removed, created := slices.Index(got, "rm -f "+fakeContainer), slices.IndexFunc(got, func(call string) bool { return strings.HasPrefix(call, "create ") }); removed != 2 || created != 4 {
		t.Fatalf("a container of another image: %q", got)
	}
	if slices.ContainsFunc(got, func(call string) bool { return strings.HasPrefix(call, "exec -d") }) {
		t.Fatalf("published without a Perimeter link: %q", got)
	}
	if b, err = Start(context.Background(), settings, directory, t.TempDir(), self, nil); err != nil {
		t.Fatal(err)
	}
	b.Close()
	if got = calls(t, settings); slices.ContainsFunc(got, func(call string) bool { return strings.HasPrefix(call, "create ") || strings.HasPrefix(call, "rm ") }) {
		t.Fatalf("the container was replaced: %q", got)
	}

	write(t, filepath.Join(known, "network"), "bridge\n")
	_, err = Start(context.Background(), settings, directory, t.TempDir(), self, nil)
	wantError(t, err, "container "+fakeContainer+" has a network; destroy this bunker and launch it again")
}

func TestStartGivesUpWithItsContext(t *testing.T) {
	settings, directory, _ := engine(t)
	known := filepath.Join(settings.Root, "engine")
	// The container never comes up.
	if err := os.Remove(filepath.Join(known, "healthy")); err != nil {
		t.Fatal(err)
	}
	interrupted := errors.New("interrupted")
	ctx, cancel := context.WithCancelCause(context.Background())
	var interruption time.Time
	go func() {
		// The interruption comes while the client waits for the container that the engine has started.
		for start := time.Now(); time.Since(start) < time.Minute; time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(known, "running")); err == nil {
				break
			}
		}
		interruption = time.Now()
		cancel(interrupted)
	}()
	if _, err := Start(ctx, settings, directory, t.TempDir(), filepath.Join(settings.Root, "perimeter"), nil); err != interrupted {
		t.Fatalf("error = %v", err)
	}
	if elapsed := time.Since(interruption); elapsed > 8*time.Second {
		t.Fatalf("gave up %s after the interruption", elapsed)
	}
	// What the launch had started is stopped and removed, as after any failure.
	if got := calls(t, settings); got[len(got)-1] != "stop -t 10 "+fakeContainer {
		t.Fatalf("the engine was asked %q", got)
	}
	launch, err := runtimeDirectory(runtimeRoot, os.Getuid(), directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{launch, filepath.Join(known, "running"), filepath.Join(directory, "runtime.json"), filepath.Join(directory, "initialized")} {
		if _, err := os.Lstat(name); err == nil {
			t.Errorf("%s is left", name)
		}
	}
	lock, err := lockRun(context.Background(), directory, 0)
	if err != nil {
		t.Fatal("the run lock is still held: ", err)
	}
	lock.Close()
}

func TestRemoveDeletesTheContainerAndItsVolumes(t *testing.T) {
	settings, directory, _ := engine(t)
	known := filepath.Join(settings.Root, "engine")
	write(t, filepath.Join(known, "created"), "")
	if err := Remove(settings, directory); err != nil {
		t.Fatal(err)
	}
	want := []string{"rm -f " + fakeContainer, "inspect " + fakeContainer,
		"volume rm -f " + fakeContainer + "-workspace " + fakeContainer + "-home " + fakeContainer + "-monitor", "volume ls -q"}
	if got := calls(t, settings); !slices.Equal(got, want) {
		t.Fatalf("the engine was asked %q, want %q", got, want)
	}

	write(t, filepath.Join(known, "kept"), "another-home\n"+fakeContainer+"-home\n")
	wantError(t, Remove(settings, directory), "could not remove volume "+fakeContainer+"-home")
	if err := os.Remove(filepath.Join(known, "kept")); err != nil {
		t.Fatal(err)
	}
	calls(t, settings)

	write(t, filepath.Join(known, "created"), "")
	write(t, filepath.Join(known, "stuck"), "")
	wantError(t, Remove(settings, directory), "could not remove container "+fakeContainer)
	if got := calls(t, settings); slices.ContainsFunc(got, func(call string) bool { return strings.HasPrefix(call, "volume ") }) {
		t.Fatalf("removed the volumes of a container that stays: %q", got)
	}

	// The other backends keep nothing outside the bunker's directory.
	settings.Backend = "firecracker"
	if err := Remove(settings, directory); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(known, "log")); err == nil {
		t.Fatal("removing a virtual machine asked the container engine")
	}
}
