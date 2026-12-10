package httpapi

import (
	"awg-panel/internal/model"
	"net/http"
)

// ServeHTTP holds configMu exclusively for this endpoint, making configuration,
// allowed origins and session revocation visible together to other requests.
func (a *API) changeAddresses(w http.ResponseWriter, r *http.Request, sess session) {
	var next model.Addresses
	if !decode(w, r, &next) {
		return
	}
	if err := next.Validate(); err != nil {
		problem(w, 400, err.Error())
		return
	}
	result, err := a.service.UpdateAddresses(r.Context(), sess.AccountID, next)
	if err != nil {
		operationProblem(w, err, 400)
		return
	}
	a.config.Host = result.VPNHost
	a.config.PublicOrigin = result.PanelOrigin
	a.setOrigins()
	a.access.mu.Lock()
	a.access.clearLocked()
	a.access.mu.Unlock()
	a.cookie(w, r, "", -1)
	jsonReply(w, 200, result)
}
