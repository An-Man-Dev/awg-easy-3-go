package portable

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func TestStreamRequiresAuthenticatedEnd(t *testing.T) {
	s := fixture(t)
	for i := range 90 {
		a := s.Accounts[0]
		a.ID = fmt.Sprintf("member%d", i)
		a.Login = a.ID
		a.Role = "admin"
		a.Note = strings.Repeat("x", 2000)
		s.Accounts = append(s.Accounts, a)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	data, err := Encrypt(s, "key", key)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(data)
	damaged[len(damaged)/2] ^= 1
	for _, b := range [][]byte{damaged, data[:len(data)-1], data[:streamHeaderSize+65536+16], append(data, 0)} {
		if _, err = Decrypt(b, key); err == nil {
			t.Fatal("invalid stream accepted")
		}
	}
}
