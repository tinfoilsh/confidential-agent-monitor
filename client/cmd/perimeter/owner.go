package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/tinfoilsh/confidential-agent-monitor/client/activity"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/bunker"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/profile"
	"github.com/tinfoilsh/confidential-agent-monitor/client/internal/state"
	"github.com/tinfoilsh/confidential-agent-monitor/client/owner"
)

const (
	// How long install.sh --daemon waits for the Perimeter it started, and how often it asks.
	daemonStartWait  = 30 * time.Second
	daemonStartEvery = 100 * time.Millisecond
)

// ownerAPI is the owner API at address for the holder of the key in keyFile.
func ownerAPI(address, keyFile string) (owner.API, error) {
	if address == "" || keyFile == "" {
		return owner.API{}, errors.New("provide both --owner-url and --owner-key-file")
	}
	key, err := state.Read(profile.Expand(keyFile))
	if err != nil {
		return owner.API{}, err
	}
	caller, err := owner.WithKey(address, string(key))
	return owner.API{Caller: caller}, err
}

func (in *invocation) ownerShow(address, keyFile string, effective, asJSON bool) error {
	api, err := ownerAPI(address, keyFile)
	if err != nil {
		return err
	}
	policy, err := api.Policy(in.ctx, effective)
	switch {
	case err != nil:
		return err
	case asJSON:
		return printJSON(policy.Raw)
	case effective:
		fmt.Print(policy.Effective)
	default:
		fmt.Print(policy.Source)
	}
	return nil
}

// ownerReplace previews what replacing the whole policy with a file's TOML would change, or applies it.
func (in *invocation) ownerReplace(address, keyFile, file string, apply bool) error {
	api, err := ownerAPI(address, keyFile)
	if err != nil {
		return err
	}
	source, err := readFile(file)
	if err != nil {
		return err
	}
	if apply {
		if err := api.Apply(in.ctx, string(source)); err != nil {
			return err
		}
		fmt.Println("Policy applied")
		return nil
	}
	preview, err := api.Preview(in.ctx, string(source))
	if err != nil {
		return err
	}
	fmt.Println(orElse(preview.SourceDiff, "No source changes."))
	fmt.Println("Effective policy changes:")
	fmt.Println(orElse(preview.EffectiveDiff, "No effective changes."))
	return nil
}

func orElse(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// launchProfile is the profile that perimeter setup saved for this invocation.
func (in *invocation) launchProfile() (profile.Launch, error) {
	name, err := profile.Name(in.profile)
	if err != nil {
		return profile.Launch{}, err
	}
	return profile.LoadLaunch(profile.Resolve(in.clientConfig), name)
}

func (in *invocation) activity(follow, asJSON bool) error {
	launch, err := in.launchProfile()
	if err != nil {
		return err
	}
	opened, err := profile.Open(in.ctx, launch, launch.Root, "")
	if err != nil {
		return err
	}
	defer opened.Close()
	return activity.Run(in.ctx, opened.API, os.Stdin, os.Stdout, follow, asJSON)
}

// daemonOptions name the local Perimeter that install.sh --daemon started.
type daemonOptions struct {
	ownerURL, ownerKeyFile, endpoint, directory string
}

// pairDaemon waits for the local Perimeter to answer, pairs this computer with it in the directory the client reads
// when no profile names another Perimeter, and sets the default profile up unless there is one.
func (in *invocation) pairDaemon(options daemonOptions) error {
	keyFile := profile.Expand(options.ownerKeyFile)
	key, err := state.Read(keyFile)
	if err != nil {
		return err
	}
	var opened *profile.Owner
	for deadline := time.Now().Add(daemonStartWait); ; time.Sleep(daemonStartEvery) {
		// An answer with an error status is the Perimeter's; only its silence is waited out.
		if opened, err = profile.Local(in.ctx, options.ownerURL, string(key), options.endpoint); err == nil || errors.As(err, new(*owner.StatusError)) || in.ctx.Err() != nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the Perimeter did not start at %s; check its service log: %w", options.ownerURL, err)
		}
	}
	if err != nil {
		return err
	}
	if err := profile.Pair(in.ctx, opened, profile.Expand(options.directory)); err != nil {
		return err
	}
	if profile.HasLaunch(profile.Resolve(in.clientConfig), profile.DefaultName) {
		return nil
	}
	return profile.Setup(in.ctx, profile.Options{Config: in.clientConfig, OwnerURL: options.ownerURL, Endpoint: options.endpoint, OwnerKeyFile: keyFile,
		Backend: bunker.DefaultBackend(), CPUs: profile.DefaultCPUs, Memory: profile.DefaultMemory, Disk: profile.DefaultDisk}, os.Stdin, os.Stdout)
}
