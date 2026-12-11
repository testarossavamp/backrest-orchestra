package portal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"backrest-orchestra/internal/model"
)

// SecretBox keeps stored credentials separate from public profiles and revisions.
// The independently backed-up master key must remain stable across restarts.
type SecretBox struct{ aead cipher.AEAD }

func NewSecretBox(key string) (*SecretBox, error) {
	raw, e := base64.StdEncoding.DecodeString(key)
	if e != nil || len(raw) != 32 {
		return nil, errors.New("CREDENTIALS_KEY must be a base64-encoded 32-byte key")
	}
	block, e := aes.NewCipher(raw)
	if e != nil {
		return nil, e
	}
	aead, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	return &SecretBox{aead: aead}, nil
}
func (b *SecretBox) put(s *model.State, value string) (string, error) {
	if b == nil {
		return "", errors.New("text credentials require CREDENTIALS_KEY")
	}
	if len(value) == 0 || len(value) > 16384 {
		return "", errors.New("credential must contain 1..16384 bytes")
	}
	ref := "secret:" + Token()
	nonce := make([]byte, b.aead.NonceSize())
	if _, e := io.ReadFull(rand.Reader, nonce); e != nil {
		return "", e
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(value), []byte(ref))
	if s.Secrets == nil {
		s.Secrets = map[string]string{}
	}
	s.Secrets[ref] = base64.StdEncoding.EncodeToString(sealed)
	return ref, nil
}
func (b *SecretBox) get(s *model.State, ref string) (string, error) {
	if b == nil {
		return "", errors.New("credential encryption unavailable")
	}
	sealed, e := base64.StdEncoding.DecodeString(s.Secrets[ref])
	n := b.aead.NonceSize()
	if e != nil || len(sealed) < n {
		return "", errors.New("stored credential unavailable")
	}
	plain, e := b.aead.Open(nil, sealed[:n], sealed[n:], []byte(ref))
	if e != nil {
		return "", errors.New("cannot decrypt credential; verify CREDENTIALS_KEY")
	}
	return string(plain), nil
}
func (p *Portal) credential(s *model.State, value, ref string) (string, error) {
	if value != "" {
		if ref != "" {
			return "", errors.New("provide either credential text or file reference")
		}
		return p.Secrets.put(s, value)
	}
	// Clients cannot reference another profile's managed credential.
	if !model.ValidateRef(ref) {
		return "", errors.New("provide credential text or a file:/absolute/path reference")
	}
	return ref, nil
}

// Only credentials referenced by the latest assignment are available to a machine.
func (p *Portal) machineSecrets(s *model.State, id string) (map[string]string, error) {
	out := map[string]string{}
	revs := s.Revisions[id]
	if len(revs) == 0 {
		return out, nil
	}
	d := revs[len(revs)-1].Desired
	refs := []string{}
	for _, profile := range d.Profiles {
		refs = append(refs, profile.AccessKeyRef, profile.SecretKeyRef)
	}
	for _, repo := range d.Repositories {
		refs = append(refs, repo.PasswordRef)
	}
	for _, ref := range refs {
		if strings.HasPrefix(ref, "secret:") {
			value, e := p.Secrets.get(s, ref)
			if e != nil {
				return nil, e
			}
			out[ref] = value
		}
	}
	return out, nil
}
