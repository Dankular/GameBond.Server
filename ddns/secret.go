package ddns

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// SecretStore holds the provider token.
type SecretStore interface {
	Get() (string, error) // "" with a nil error means no token is set
	Set(token string) error
	Clear() error
}

// FileSecret keeps the token in one file, readable only by the server's user (0600), in a 0700 directory.
type FileSecret struct{ Path string }

func (f FileSecret) Get() (string, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errors.New("the ddns token file cannot be read")
	}
	return strings.TrimSpace(string(b)), nil
}

func (f FileSecret) Set(token string) error {
	if err := ValidToken(token); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return errors.New("the ddns token directory cannot be created")
	}
	tmp := f.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return errors.New("the ddns token cannot be saved")
	}
	if err := os.Rename(tmp, f.Path); err != nil {
		os.Remove(tmp)
		return errors.New("the ddns token cannot be saved")
	}
	return nil
}

func (f FileSecret) Clear() error {
	if err := os.Remove(f.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("the ddns token cannot be removed")
	}
	return nil
}

// MemorySecret is a SecretStore for tests.
type MemorySecret struct{ Token string }

func (m *MemorySecret) Get() (string, error) { return m.Token, nil }
func (m *MemorySecret) Set(t string) error {
	if err := ValidToken(t); err != nil {
		return err
	}
	m.Token = t
	return nil
}
func (m *MemorySecret) Clear() error { m.Token = ""; return nil }
