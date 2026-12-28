package httpapi

import (
	"errors"
	"net/http"

	"awg-panel/internal/portable"
	"awg-panel/internal/service"
	"awg-panel/internal/store"
)

// operationProblem publishes only deliberately classified messages. A wrapped
// sentinel uses its own text, never the outer error which may contain secrets.
// inputStatus preserves the endpoint's distinction between invalid input and an
// incompatible import preview. Unknown errors always produce an internal error.
func operationProblem(w http.ResponseWriter, err error, inputStatus int) {
	for _, known := range []struct {
		err    error
		status int
	}{
		{service.ErrAccess, http.StatusNotFound},
		{service.ErrKeyConflict, http.StatusConflict},
		{store.ErrSettingsConflict, http.StatusConflict},
		{store.ErrDeviceQuota, http.StatusBadRequest},
		{store.ErrArchiveCapacity, http.StatusBadRequest},
		{store.ErrLoginInUse, http.StatusBadRequest},
		{store.ErrAccountInUse, http.StatusBadRequest},
	} {
		if errors.Is(err, known.err) {
			problem(w, known.status, known.err.Error())
			return
		}
	}
	if errors.Is(err, store.ErrImportCommit) {
		problem(w, http.StatusServiceUnavailable, "Import outcome is uncertain; wait for the service to restart before checking its state")
		return
	}
	var failure *service.Failure
	if errors.As(err, &failure) {
		status := inputStatus
		switch failure.Kind {
		case service.InvalidInput:
		case service.Conflict:
			status = http.StatusConflict
		case service.NotFound:
			status = http.StatusNotFound
		case service.Unavailable:
			status = http.StatusServiceUnavailable
		default:
			problem(w, http.StatusInternalServerError, "Operation could not be completed; reload before retrying")
			return
		}
		problem(w, status, failure.Message)
		return
	}
	var validation *portable.ValidationError
	if errors.As(err, &validation) {
		problem(w, inputStatus, validation.Error())
		return
	}
	problem(w, http.StatusInternalServerError, "Operation could not be completed; reload before retrying")
}

// Creation historically treats an inaccessible owner as invalid input, while
// lookups hide inaccessible objects with 404. Preserve that API distinction.
func issuanceProblem(w http.ResponseWriter, err error) {
	if errors.Is(err, service.ErrAccess) {
		problem(w, http.StatusBadRequest, service.ErrAccess.Error())
		return
	}
	operationProblem(w, err, http.StatusBadRequest)
}
