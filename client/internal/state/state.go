// Package state keeps the client's files on this computer: credentials and pins that only their owner may read.
package state

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/crypto/ssh"
)

const (
	// The comment of the keys this client makes.
	keyComment = "monitor-vm"
	// A directory and a file that only their owner may use.
	privateDirectory = 0o700
	privateFile      = 0o600
	othersMayAccess  = 0o077
	temporaryPattern = ".perimeter-"
)

// Write replaces path with data in one step, readable by its owner only.
func Write(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), privateDirectory); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), temporaryPattern)
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closing := file.Close(); err == nil {
		err = closing
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// OwnerOnly reports whether info is a regular file of this user that no one else can read.
func OwnerOnly(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && int(stat.Uid) == os.Getuid() && info.Mode().Perm()&othersMayAccess == 0
}

// Read returns a file that must be an owner-only regular file, without following a symlink in its last component.
func Read(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !OwnerOnly(info) {
		return nil, fmt.Errorf("%s must be an owner-only regular file (chmod 600)", path)
	}
	var data bytes.Buffer
	_, err = data.ReadFrom(file)
	return data.Bytes(), err
}

// Keypair returns the public key of the SSH key at path as an authorized_keys line without its newline, making an
// Ed25519 key there first when there is none.
func Keypair(path string) (string, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", err
		}
		block, err := ssh.MarshalPrivateKey(private, keyComment)
		if err != nil {
			return "", err
		}
		if err := Write(path, pem.EncodeToMemory(block)); err != nil {
			return "", err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !OwnerOnly(info) {
		return "", fmt.Errorf("%s must be an owner-only regular file", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " " + keyComment, nil
}

// SameKey reports whether two authorized_keys lines hold the same key, whatever their comments.
func SameKey(a, b string) bool {
	x, _, _, _, errX := ssh.ParseAuthorizedKey([]byte(a))
	y, _, _, _, errY := ssh.ParseAuthorizedKey([]byte(b))
	return errX == nil && errY == nil && bytes.Equal(x.Marshal(), y.Marshal())
}

// Lock holds path's lock until unlock is called. It fails at once when another process holds it.
func Lock(path string) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), privateDirectory); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, privateFile)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another Perimeter setup or launch is using this state")
		}
		return nil, err
	}
	return func() { file.Close() }, nil
}
