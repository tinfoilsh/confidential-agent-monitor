package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"

	"golang.org/x/crypto/ssh"
)

// KeyTypeEd25519 is the one kind of key GenerateKey makes.
const KeyTypeEd25519 = ssh.KeyAlgoED25519

// GenerateKey makes a login key in OpenSSH's private key format, so a key can exist that nobody has ever held.
func GenerateKey(comment string) (string, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(private, comment)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(block)), nil
}

// AuthorizedKey is the authorized_keys line that lets a private key log in, or empty if the key does not parse.
func AuthorizedKey(private, comment string) string {
	signer, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if comment != "" {
		line += " " + comment
	}
	return line
}
