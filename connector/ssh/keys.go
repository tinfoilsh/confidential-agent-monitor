package ssh

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// GenerateKey makes a login key of the given type in OpenSSH's private key format, so a key can exist that nobody has ever held.
func GenerateKey(kind, comment string) (string, error) {
	var key any
	var err error
	switch kind {
	case ssh.KeyAlgoECDSA384:
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case ssh.KeyAlgoED25519:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case KeyAlgoMLDSA44Ed25519:
		key, err = generateComposite()
	default:
		return "", fmt.Errorf("cannot generate a %s key", kind)
	}
	if err != nil {
		return "", err
	}
	block, err := marshalPrivateKey(key, comment)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(block)), nil
}

// AuthorizedKey is the authorized_keys line that lets a private key log in, or empty if the key does not parse.
func AuthorizedKey(private, comment string) string {
	signer, err := parsePrivateKey([]byte(private))
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	if comment != "" {
		line += " " + comment
	}
	return line
}
