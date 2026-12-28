package portable

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/secure-io/sio-go"
)

// v3 authenticates the complete header as associated data. The payload is
// one bounded server record followed by one record per account. SIO authenticates
// ordering and the final block. Never accept a prefix, even at a record boundary.
const streamMagic = "AWGPACK3"
const streamHeaderSize = 8 + 1 + 16 + 20
const serverLimit = 1 << 20
const accountLimit = 16 << 10

type AccountSource func(yield func(Account) error) error

type limitedWriter struct {
	dst       io.Writer
	remaining int
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		return 0, invalidArchive("archive exceeds 64 MiB")
	}
	n, err := w.dst.Write(p)
	w.remaining -= n
	return n, err
}

func archiveStream(h []byte, secret string) (*sio.Stream, error) {
	key, err := derive(h[8], secret, h[9:25])
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return sio.XChaCha20Poly1305.Stream(key)
}

func WriteArchive(dst io.Writer, meta Snapshot, accounts AccountSource, mode, secret string) error {
	var h [streamHeaderSize]byte
	copy(h[:], streamMagic)
	switch mode {
	case "password":
		h[8] = 1
	case "key":
		h[8] = 2
	default:
		return invalidArchive("choose password or key encryption")
	}
	if _, err := rand.Read(h[9:]); err != nil {
		return err
	}
	stream, err := archiveStream(h[:], secret)
	if err != nil {
		return err
	}
	out := &limitedWriter{dst, MaxSize}
	if _, err = out.Write(h[:]); err != nil {
		return err
	}
	enc := stream.EncryptWriter(out, h[25:], h[:])
	meta.Accounts = nil
	if err = writeRecord(enc, meta, serverLimit); err != nil {
		return err
	}
	// Keep the hierarchy for cross-account validation, without retaining notes
	// or any serialized copy of the account list.
	err = accounts(func(a Account) error {
		if len(meta.Accounts) >= MaxAccounts || len(a.Note) > 2000 {
			return invalidArchive("account or note limit exceeded")
		}
		if err := writeRecord(enc, a, accountLimit); err != nil {
			return err
		}
		a.Note = ""
		meta.Accounts = append(meta.Accounts, a)
		return nil
	})
	if err != nil {
		return err
	}
	if err = meta.Validate(); err != nil {
		return err
	}
	return enc.Close()
}

func writeRecord(w io.Writer, v any, limit int) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	defer clear(b)
	if len(b) > limit {
		return invalidArchive("archive record too large")
	}
	if err = binary.Write(w, binary.BigEndian, uint32(len(b))); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func readRecord(r io.Reader, dst any, limit uint32) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > limit {
		return invalidArchive("invalid record length")
	}
	b := make([]byte, n)
	defer clear(b)
	if _, err := io.ReadFull(r, b); err != nil {
		return io.ErrUnexpectedEOF
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return invalidArchive("invalid archive record")
	}
	return nil
}

func ReadArchive(src io.Reader, secret string) (Snapshot, error) {
	bad := invalidArchive("cannot decrypt archive: incorrect password/key or damaged file")
	var h [streamHeaderSize]byte
	if _, err := io.ReadFull(src, h[:8]); err != nil {
		return Snapshot{}, bad
	}
	if string(h[:8]) != streamMagic {
		return Snapshot{}, invalidArchive("unsupported archive")
	}
	if _, err := io.ReadFull(src, h[8:]); err != nil {
		return Snapshot{}, bad
	}
	stream, err := archiveStream(h[:], secret)
	if err != nil {
		return Snapshot{}, err
	}
	bounded := &io.LimitedReader{R: src, N: MaxSize - streamHeaderSize + 1}
	dec := stream.DecryptReader(bounded, h[25:], h[:])
	var s Snapshot
	if readRecord(dec, &s, serverLimit) != nil || s.Accounts != nil {
		return Snapshot{}, bad
	}
	for {
		var a Account
		err = readRecord(dec, &a, accountLimit)
		if err == io.EOF {
			break
		}
		if err != nil || len(s.Accounts) >= MaxAccounts || len(a.Note) > 2000 {
			return Snapshot{}, bad
		}
		s.Accounts = append(s.Accounts, a)
	}
	if bounded.N == 0 {
		return Snapshot{}, bad
	}
	if err = s.Validate(); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

func Encrypt(s Snapshot, mode, secret string) ([]byte, error) {
	var dst bytes.Buffer
	err := WriteArchive(&dst, s, func(yield func(Account) error) error {
		for _, a := range s.Accounts {
			if err := yield(a); err != nil {
				return err
			}
		}
		return nil
	}, mode, secret)
	if err != nil {
		return nil, err
	}
	return dst.Bytes(), nil
}
func Decrypt(data []byte, secret string) (Snapshot, error) {
	return ReadArchive(bytes.NewReader(data), secret)
}
