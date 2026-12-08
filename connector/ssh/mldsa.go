package ssh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"slices"

	"golang.org/x/crypto/ssh"
)

// KeyAlgoMLDSA44Ed25519 is OpenSSH's composite of an ML-DSA-44 and an Ed25519 key, which x/crypto/ssh lacks.
const KeyAlgoMLDSA44Ed25519 = "ssh-mldsa44-ed25519"

const (
	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA44-Ed25519-SHA512"
	privateKeyMagic = "openssh-key-v1\x00"
	privateKeyBlock = 8
)

type compositeKey struct {
	mldsa   *mldsa.PublicKey
	ed25519 ed25519.PublicKey
}

type compositeSigner struct {
	mldsa   *mldsa.PrivateKey
	ed25519 ed25519.PrivateKey
}

type openSSHKey struct {
	Cipher, KDF, KDFOptions string
	Keys                    uint32
	Public, Private         []byte
}

type compositePrivate struct {
	Check1, Check2 uint32
	Type           string
	Public, Seeds  []byte
	Comment        string
	Padding        []byte `ssh:"rest"`
}

func generateComposite() (s compositeSigner, err error) {
	if s.mldsa, err = mldsa.GenerateKey(mldsa.MLDSA44()); err == nil {
		_, s.ed25519, err = ed25519.GenerateKey(rand.Reader)
	}
	return s, err
}

func newComposite(seeds []byte) (compositeSigner, error) {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seeds[:mldsa.PrivateKeySize])
	return compositeSigner{key, ed25519.NewKeyFromSeed(seeds[mldsa.PrivateKeySize:])}, err
}

// composite is what both halves of a signature sign; the zero byte is the length of the empty context SSH uses.
func composite(data []byte) []byte {
	digest := sha512.Sum512(data)
	return slices.Concat([]byte(compositePrefix+compositeLabel+"\x00"), digest[:])
}

func (k compositeKey) Type() string { return KeyAlgoMLDSA44Ed25519 }

func (k compositeKey) raw() []byte { return slices.Concat(k.mldsa.Bytes(), k.ed25519) }

func (k compositeKey) Marshal() []byte {
	return ssh.Marshal(struct {
		Type string
		Key  []byte
	}{KeyAlgoMLDSA44Ed25519, k.raw()})
}

func (k compositeKey) Verify(data []byte, sig *ssh.Signature) error {
	m := composite(data)
	if sig.Format != KeyAlgoMLDSA44Ed25519 || len(sig.Blob) != mldsa.MLDSA44SignatureSize+ed25519.SignatureSize ||
		!ed25519.Verify(k.ed25519, m, sig.Blob[mldsa.MLDSA44SignatureSize:]) {
		return errors.New("ssh: signature did not verify")
	}
	return mldsa.Verify(k.mldsa, m, sig.Blob[:mldsa.MLDSA44SignatureSize], &mldsa.Options{Context: compositeLabel})
}

func (s compositeSigner) PublicKey() ssh.PublicKey {
	return compositeKey{s.mldsa.PublicKey(), s.ed25519.Public().(ed25519.PublicKey)}
}

func (s compositeSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	m := composite(data)
	sig, err := s.mldsa.Sign(nil, m, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, err
	}
	return &ssh.Signature{Format: KeyAlgoMLDSA44Ed25519, Blob: append(sig, ed25519.Sign(s.ed25519, m)...)}, nil
}

// marshalPrivateKey is ssh.MarshalPrivateKey that also writes composite keys, unencrypted as OpenSSH does.
func marshalPrivateKey(key any, comment string) (*pem.Block, error) {
	s, ok := key.(compositeSigner)
	if !ok {
		return ssh.MarshalPrivateKey(key, comment)
	}
	var check uint32
	if err := binary.Read(rand.Reader, binary.BigEndian, &check); err != nil {
		return nil, err
	}
	public := s.PublicKey().(compositeKey)
	private := ssh.Marshal(compositePrivate{check, check, KeyAlgoMLDSA44Ed25519, public.raw(), slices.Concat(s.mldsa.Bytes(), s.ed25519.Seed()), comment, nil})
	for i := byte(1); len(private)%privateKeyBlock != 0; i++ {
		private = append(private, i)
	}
	file := ssh.Marshal(openSSHKey{"none", "none", "", 1, public.Marshal(), private})
	return &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte(privateKeyMagic), file...)}, nil
}

// parsePrivateKey is ssh.ParsePrivateKey that also reads unencrypted composite keys.
func parsePrivateKey(data []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(data)
	block, _ := pem.Decode(data)
	if err == nil || block == nil {
		return signer, err
	}
	var file openSSHKey
	var private compositePrivate
	rest, ok := bytes.CutPrefix(block.Bytes, []byte(privateKeyMagic))
	if !ok || ssh.Unmarshal(rest, &file) != nil || file.Cipher != "none" || file.Keys != 1 ||
		ssh.Unmarshal(file.Private, &private) != nil || private.Check1 != private.Check2 ||
		private.Type != KeyAlgoMLDSA44Ed25519 || len(private.Seeds) != mldsa.PrivateKeySize+ed25519.SeedSize {
		return nil, err
	}
	return newComposite(private.Seeds)
}
