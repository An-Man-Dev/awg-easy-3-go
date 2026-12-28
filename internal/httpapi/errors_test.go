package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"awg-panel/internal/portable"
	"awg-panel/internal/service"
	"awg-panel/internal/store"
)

func TestOperationErrorsDoNotExposeInternalDetails(t *testing.T) {
	_, archiveError := portable.Decrypt([]byte("invalid"), "not-a-real-secret")
	for _, tc := range []struct {
		name          string
		err           error
		input, status int
		message       string
	}{
		{"unknown", errors.New("SQL private-key-fixture"), 400, 500, "Operation could not be completed"},
		{"preview store failure", errors.New("disk private-key-fixture"), 409, 500, "Operation could not be completed"},
		{"wrapped conflict", fmt.Errorf("private-key-fixture: %w", store.ErrSettingsConflict), 400, 409, store.ErrSettingsConflict.Error()},
		{"wrapped validation", fmt.Errorf("private-key-fixture: %w", &service.Failure{Kind: service.InvalidInput, Message: "Invalid name"}), 400, 400, "Invalid name"},
		{"stopping", &service.Failure{Kind: service.Unavailable, Message: "service is stopping"}, 400, 503, "service is stopping"},
		{"missing", service.ErrAccess, 400, 404, service.ErrAccess.Error()},
		{"archive", archiveError, 400, 400, "cannot decrypt archive"},
		{"uncertain commit", fmt.Errorf("private-key-fixture: %w", store.ErrImportCommit), 409, 503, "Import outcome is uncertain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			operationProblem(w, tc.err, tc.input)
			var body struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if w.Code != tc.status || !strings.Contains(body.Error, tc.message) {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "private-key-fixture") || strings.Contains(w.Body.String(), "not-a-real-secret") {
				t.Fatal("internal error escaped")
			}
		})
	}
}
