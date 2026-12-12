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

func GenerateKey(kind string) (string, error) {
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
	block, err := marshalPrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(block)), nil
}

func CheckKey(private string) error {
	_, err := parsePrivateKey([]byte(private))
	return err
}

func AuthorizedKey(private, comment string) string {
	signer, err := parsePrivateKey([]byte(private))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " " + comment
}
