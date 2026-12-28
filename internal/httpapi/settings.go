package httpapi

import (
	"net/http"
	"slices"

	"awg-panel/internal/model"
	"awg-panel/internal/store"
)

func (a *API) changeSettings(w http.ResponseWriter, r *http.Request, sess session) {
	var next model.Settings
	if !decode(w, r, &next) {
		return
	}
	if err := next.Validate(); err != nil {
		problem(w, 400, err.Error())
		return
	}
	current, err := a.service.SettingsFor(sess.AccountID)
	if err != nil {
		operationProblem(w, err, 400)
		return
	}
	// Reject stale forms before consuming a TOTP. UpdateSettings checks the
	// same revision under the service lock if another save wins the race.
	if next.Revision != current.Revision {
		operationProblem(w, store.ErrSettingsConflict, 409)
		return
	}
	changed := !slices.Equal(current.Client.DNS, next.Client.DNS) ||
		!slices.Equal(current.Client.AllowedIPs, next.Client.AllowedIPs)
	if changed && !a.confirmAction(w, r, sess) {
		return
	}
	result, err := a.service.UpdateSettings(sess.AccountID, next)
	if err != nil {
		operationProblem(w, err, 400)
		return
	}
	jsonReply(w, 200, result)
}
