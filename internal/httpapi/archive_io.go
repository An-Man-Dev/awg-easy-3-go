package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"os"

	"awg-panel/internal/portable"
	"github.com/secure-io/sio-go"
)

const transferMetadataLimit = 2 << 20
const transferMediaType = "application/vnd.awg-panel.transfer"

type archiveIO struct {
	file     *os.File
	upload   io.Reader
	hash     [32]byte
	download bool
}

// Unlink before writing any bytes. Closing the descriptor (including on
// process exit) frees the storage. The database mount works with read-only
// container roots and does not rely on /tmp being disk-backed.
func newArchiveIO(dir string) (*archiveIO, error) {
	f, err := os.CreateTemp(dir, ".transfer-*")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	return &archiveIO{file: f}, nil
}

// The length-prefixed JSON stays in RAM. Re-encrypt even arbitrary or malformed
// uploads with an ephemeral key before they touch disk.
func (a *archiveIO) receive(r *http.Request) ([]byte, error) {
	if r.Header.Get("Content-Type") != transferMediaType {
		return nil, errors.New("expected binary transfer")
	}
	var n uint32
	if err := binary.Read(r.Body, binary.BigEndian, &n); err != nil || n == 0 || n > transferMetadataLimit {
		return nil, errors.New("invalid metadata length")
	}
	metadata := make([]byte, n)
	if _, err := io.ReadFull(r.Body, metadata); err != nil {
		clear(metadata)
		return nil, err
	}
	key := make([]byte, 32)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return metadata, err
	}
	stream, err := sio.XChaCha20Poly1305.Stream(key)
	if err != nil {
		return metadata, err
	}
	nonce := make([]byte, stream.NonceSize())
	// A fresh random key is used for exactly one stream.
	encrypted := stream.EncryptWriter(struct{ io.Writer }{a.file}, nonce, nil)
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(encrypted, hash), io.LimitReader(r.Body, portable.MaxSize+1))
	if err != nil {
		return metadata, err
	}
	if written == 0 || written > portable.MaxSize {
		return metadata, errors.New("invalid archive length")
	}
	if err = encrypted.Close(); err != nil {
		return metadata, err
	}
	if _, err = a.file.Seek(0, io.SeekStart); err != nil {
		return metadata, err
	}
	copy(a.hash[:], hash.Sum(nil))
	a.upload = stream.DecryptReader(a.file, nonce, nil)
	r.Body = io.NopCloser(bytes.NewReader(metadata))
	r.Header.Set("Content-Type", "application/json")
	return metadata, nil
}
