package bunker

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	queryTimeout  = 30 * time.Second
	removeTimeout = 60 * time.Second
	createTimeout = 120 * time.Second
	importTimeout = 600 * time.Second

	baseImage        = "localhost/perimeter-base:"
	imageTagHex      = 16
	containerPrefix  = "perimeter-"
	containerNameHex = 8
	noNetwork        = "none"
	// The fields of a container that the engine is asked for.
	imageField   = ".Config.Image"
	idField      = ".Id"
	networkField = ".HostConfig.NetworkMode"
	// A container's own state, kept in volumes of these names so that a new image can replace the container.
	workspaceVolume = "workspace"
	homeVolume      = "home"
	stateVolume     = "monitor"
	// The guest's commands that keep a container running, show that it runs and run the init.
	idleProgram  = "sleep"
	idleForever  = "infinity"
	probeProgram = "true"
	shellProgram = "sh"
	// The engine mounts /run without permission to execute, so the client is installed before it runs as the guest's
	// init.
	containerInit = "mkdir -m 0700 " + guestSeed + " && tar -xC " + guestSeed + " --no-same-owner && install -D -m 0755 " + guestSeedClient + " " +
		guestProgram + " && exec " + guestProgram + " " + guestCommand + " " + containerKind
)

// container is a container with --network none, created from the shared image. The seed and sshd go through the
// engine.
type container struct {
	guest
	engine, name string
}

func openContainer(b *Bunker) backend {
	engine, name := b.settings.Backend, containerName(b.settings, b.directory)
	return &container{guest{b, []string{engine, "exec", "-i", "-u", rootUser, name, guestSSHD, "-i", "-f", guestSSHDConfig}}, engine, name}
}

func preflightContainer(_ context.Context, h host, engine string) error {
	return h.require(engine)
}

func containerName(settings Settings, directory string) string {
	return containerPrefix + settings.ProfileID[:min(len(settings.ProfileID), containerNameHex)] + "-" + filepath.Base(directory)
}

// containerVolumes names the container's volumes, and gives the engine's arguments that mount them.
func containerVolumes(name string) (names, arguments []string) {
	for _, volume := range [][2]string{{workspaceVolume, guestWorkspace}, {homeVolume, guestHome}, {stateVolume, guestState}} {
		names = append(names, name+"-"+volume[0])
		arguments = append(arguments, "-v", name+"-"+volume[0]+":"+volume[1])
	}
	return names, arguments
}

// inspect returns a field of the container, or found false when there is no such container.
func (c *container) inspect(ctx context.Context, field string) (value string, found bool, err error) {
	result, err := c.bunker.host.execute(ctx, queryTimeout, nil, c.engine, "inspect", "-f", "{{"+field+"}}", c.name)
	return strings.TrimSpace(string(result.stdout)), err == nil && result.status == 0, err
}

// importImage returns the engine's tag of the pinned guest image, importing it first when the engine has none.
func importImage(ctx context.Context, h host, engine string) (string, error) {
	image, err := pinnedImage()
	if err != nil {
		return "", err
	}
	tag := baseImage + image.SHA256[:min(len(image.SHA256), imageTagHex)]
	if known, err := h.execute(ctx, queryTimeout, nil, engine, "image", "inspect", tag); err != nil {
		return "", err
	} else if known.status != 0 {
		fmt.Fprintln(os.Stderr, "Importing the bunker base image...")
		path, err := h.fetch(ctx, image)
		if err != nil {
			return "", err
		}
		if _, err := h.run(ctx, importTimeout, nil, engine, "import", path, tag); err != nil {
			return "", err
		}
	}
	return tag, nil
}

func (c *container) boot(ctx context.Context) error {
	b := c.bunker
	image, err := importImage(ctx, b.host, c.engine)
	if err != nil {
		return err
	}
	current, found, err := c.inspect(ctx, imageField)
	if err != nil {
		return err
	}
	if found && current != image {
		if _, err := b.host.run(ctx, removeTimeout, nil, c.engine, "rm", "-f", c.name); err != nil {
			return err
		}
	}
	if _, found, err = c.inspect(ctx, idField); err != nil {
		return err
	}
	if !found {
		_, volumes := containerVolumes(c.name)
		create := []string{c.engine, "create", "--init", "--name", c.name, "--hostname", filepath.Base(b.directory), "--network", noNetwork,
			"--tmpfs", guestRun, "--tmpfs", guestTmp}
		if _, err := b.host.run(ctx, createTimeout, nil, append(append(create, volumes...), image, idleProgram, idleForever)...); err != nil {
			return err
		}
	}
	network, _, err := c.inspect(ctx, networkField)
	if err != nil {
		return err
	}
	if network != noNetwork {
		return fmt.Errorf("container %s has a network; destroy this bunker and launch it again", c.name)
	}
	if _, err := b.host.execute(ctx, removeTimeout, nil, c.engine, "stop", "-t", strconv.Itoa(stopSeconds), c.name); err != nil {
		return err
	}
	b.process, err = b.host.spawn([]string{c.engine, "start", "--attach", c.name}, true)
	return err
}

// ready installs the seed once the container runs, starts the guest's side of the link and opens the master
// connection.
func (c *container) ready(ctx context.Context) error {
	b := c.bunker
	for deadline := time.Now().Add(readyTimeout); ; {
		if !time.Now().Before(deadline) {
			return errors.New("container start timed out. Log: " + text(b.bootLog()))
		}
		if err := b.Check(); err != nil {
			return err
		}
		if running, err := b.host.execute(ctx, queryTimeout, nil, c.engine, "exec", c.name, probeProgram); err != nil {
			return err
		} else if running.status == 0 {
			break
		}
		if !sleep(ctx, readyPoll) {
			return context.Cause(ctx)
		}
	}
	path := filepath.Join(b.runtime, seedArchiveFile)
	if err := archiveTree(filepath.Join(b.runtime, seedDirectory), path); err != nil {
		return err
	}
	seed, err := os.Open(path)
	if err != nil {
		return err
	}
	defer seed.Close()
	if _, err := b.host.run(ctx, seedTimeout, seed, c.engine, "exec", "-i", "-u", rootUser, c.name, shellProgram, "-c", containerInit); err != nil {
		return err
	}
	if b.endpoint != nil {
		if _, err := b.host.run(ctx, queryTimeout, nil, c.engine, "exec", "-d", c.name, guestProgram, guestCommand, publishKind); err != nil {
			return err
		}
	}
	return c.guest.ready(ctx)
}

func (c *container) halt() {
	c.bunker.host.execute(context.Background(), removeTimeout, nil, c.engine, "stop", "-t", strconv.Itoa(stopSeconds), c.name)
}

func removeContainer(ctx context.Context, h host, settings Settings, directory string) error {
	engine, name := settings.Backend, containerName(settings, directory)
	// Podman behind the docker command fails to remove a container that is already gone.
	if _, err := h.execute(ctx, removeTimeout, nil, engine, "rm", "-f", name); err != nil {
		return err
	}
	if left, err := h.execute(ctx, queryTimeout, nil, engine, "inspect", name); err != nil {
		return err
	} else if left.status == 0 {
		return fmt.Errorf("could not remove container %s", name)
	}
	volumes, _ := containerVolumes(name)
	if _, err := h.execute(ctx, removeTimeout, nil, append([]string{engine, "volume", "rm", "-f"}, volumes...)...); err != nil {
		return err
	}
	// Like the container, a volume is gone when the engine no longer lists it, whatever removing it exited with.
	listed, err := h.run(ctx, queryTimeout, nil, engine, "volume", "ls", "-q")
	if err != nil {
		return err
	}
	for _, left := range strings.Fields(string(listed)) {
		if slices.Contains(volumes, left) {
			return fmt.Errorf("could not remove volume %s", left)
		}
	}
	return nil
}

// archiveTree writes the tree under root as a tar file of paths relative to it.
func archiveTree(root, path string) error {
	output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, privateFile)
	if err != nil {
		return err
	}
	archive := tar.NewWriter(output)
	if err = archive.AddFS(os.DirFS(root)); err == nil {
		err = archive.Close()
	}
	if closing := output.Close(); err == nil {
		err = closing
	}
	return err
}
