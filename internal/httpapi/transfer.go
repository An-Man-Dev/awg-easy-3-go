package httpapi

import (
	"awg-panel/internal/model"
	"awg-panel/internal/portable"
	"awg-panel/internal/service"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Tickets contain no decrypted data or encryption credential. They bind a short
// lived reauthentication to the exact archive, destination and browser session.
type importTicket struct {
	Token, AccountID, Fingerprint string
	Revision                      int64
	Hash                          [32]byte
	SelectionHash                 [32]byte
	Planned                       bool
	Expires                       time.Time
}
type transferRequest struct {
	Password string `json:"currentPassword"`
	Code     string `json:"code"`
	Secret   string `json:"secret"`
	Mode     string `json:"mode"`
	Include  bool   `json:"includeClientKeys"`

	Ticket    string              `json:"ticket"`
	Confirm   bool                `json:"confirm"`
	Selection *portable.Selection `json:"selection,omitempty"`
}

func (a *API) transfer(w http.ResponseWriter, r *http.Request, sess session, archive *archiveIO) {
	if sess.Role != "superadmin" {
		problem(w, 403, "Superadministrator access required")
		return
	}
	if r.URL.Path == "/api/transfer" && r.Method == "GET" {
		requirements, available, err := a.service.TransferInfo(sess.AccountID)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		usage, err := a.service.ArchiveUsage(sess.AccountID)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		jsonReply(w, 200, map[string]any{"accountCapacityPercent": usage, "requirements": requirements, "importAvailable": available})
		return
	}
	if r.Method != "POST" {
		problem(w, 405, "Method not allowed")
		return
	}
	path := r.URL.Path
	if path != "/api/transfer/export" && path != "/api/transfer/preview" && path != "/api/transfer/import" && path != "/api/transfer/inspect" {
		problem(w, 404, "Not found")
		return
	}
	if path != "/api/transfer/export" && (model.IsVPN(peerIP(r)) || model.IsVPN(a.requestIP(r))) {
		problem(w, 400, "Open the external panel address to import: VPN devices and server identity may be replaced")
		return
	}
	if !a.allowed(a.requestIP(r).String()) {
		w.Header().Set("Retry-After", "30")
		problem(w, 429, "Too many attempts; try again later")
		return
	}
	var v transferRequest
	limit := int64(8192)
	if path != "/api/transfer/export" {
		limit = transferMetadataLimit
	}
	if !decodeLimit(w, r, &v, limit) {
		return
	}

	if len(v.Secret) > 256 || len(v.Password) > 256 || len(v.Code) > 128 {
		problem(w, 400, "Invalid transfer request")
		return
	}
	owner, err := a.security.Current(sess.AccountID)
	if err != nil {
		problem(w, 500, "Account could not be read")
		return
	}
	cookie, err := r.Cookie("awg_session")
	if err != nil {
		problem(w, 401, "Authentication required")
		return
	}
	hash := archive.hash
	selectionBytes, _ := json.Marshal(v.Selection)
	selectionHash := sha256.Sum256(selectionBytes)
	var proof importTicket
	if path == "/api/transfer/preview" && v.Ticket != "" {
		a.access.mu.Lock()
		proof = a.access.transfers[cookie.Value]
		a.access.mu.Unlock()
		if proof.Token != v.Ticket || proof.AccountID != owner.ID || proof.Revision != owner.Revision || proof.Hash != hash || !time.Now().Before(proof.Expires) {
			problem(w, 409, "Archive inspection expired; inspect again")
			return
		}
	}
	if path != "/api/transfer/import" && proof.Token == "" {
		if err := a.security.Confirm(owner.ID, service.Proof{Password: v.Password, Code: v.Code}, time.Now()); err != nil {
			mfaProblem(w, err, false)
			return
		}
	}
	if path == "/api/transfer/export" {
		err := a.service.WriteArchive(archive.file, sess.AccountID, v.Include, v.Mode, v.Secret)
		if err != nil {
			operationProblem(w, err, 400)
			return
		}
		size, err := archive.file.Seek(0, io.SeekCurrent)
		if err != nil {
			problem(w, 500, "Archive unavailable")
			return
		}
		if _, err = archive.file.Seek(0, io.SeekStart); err != nil {
			problem(w, 500, "Archive unavailable")
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="awg-configuration.awgbackup"`)
		archive.download = true
		return
	}
	var ticket importTicket
	if path == "/api/transfer/import" {
		a.access.mu.Lock()
		ticket = a.access.transfers[cookie.Value]
		delete(a.access.transfers, cookie.Value)
		a.access.mu.Unlock()
		if !ticket.Planned || ticket.SelectionHash != selectionHash || !v.Confirm || ticket.Token == "" || ticket.Token != v.Ticket || ticket.AccountID != owner.ID || ticket.Revision != owner.Revision || ticket.Hash != hash || !time.Now().Before(ticket.Expires) {
			problem(w, 409, "Preview expired or changed; preview the archive again")
			return
		}
	}
	snapshot, err := portable.ReadArchive(archive.upload, v.Secret)
	if err != nil {
		operationProblem(w, err, 400)
		return
	}
	if path == "/api/transfer/preview" || path == "/api/transfer/inspect" {
		current, fingerprint, err := a.service.InspectImport(sess.AccountID)
		result := snapshot
		plan := portable.MergePlan{Changes: []string{}, Warnings: []string{}}
		if err == nil && path == "/api/transfer/preview" {
			if v.Selection != nil {
				result, plan, err = portable.Merge(current, snapshot, *v.Selection)
			} else if current.Requirements != snapshot.Requirements {
				problem(w, 409, "Protocol, ports, subnets and IPv6 mode must match for full replacement")
				return
			}
		}
		if err != nil {
			operationProblem(w, err, 409)
			return
		}
		if path == "/api/transfer/preview" {
			plan.Warnings = append(plan.Warnings, result.RecoveryWarnings(current)...)
		}
		ticket = importTicket{Token: model.Random(32), AccountID: owner.ID, Revision: owner.Revision, Hash: hash, Fingerprint: fingerprint, SelectionHash: selectionHash, Planned: path == "/api/transfer/preview", Expires: time.Now().Add(5 * time.Minute)}
		if proof.Token != "" {
			ticket.Expires = proof.Expires
		}
		a.access.mu.Lock()
		for key, t := range a.access.transfers {
			if _, ok := a.access.sessions[key]; !ok || !time.Now().Before(t.Expires) {
				delete(a.access.transfers, key)
			}
		}
		a.access.transfers[cookie.Value] = ticket
		a.access.mu.Unlock()
		jsonReply(w, 200, map[string]any{"summary": result.Summary(), "plan": plan, "selective": v.Selection != nil, "resultInventory": importInventory(result), "current": current.Summary(), "currentInventory": importInventory(current), "incomingInventory": importInventory(snapshot), "ticket": ticket.Token, "expiresIn": max(1, int(time.Until(ticket.Expires).Seconds()))})
		return
	}
	snapshot, err = a.service.ImportSelection(r.Context(), sess.AccountID, snapshot, ticket.Fingerprint, v.Selection)
	if err != nil {
		operationProblem(w, err, 409)
		return
	}
	a.config.Host = snapshot.State.Addresses.VPNHost
	a.config.PublicOrigin = snapshot.State.Addresses.PanelOrigin
	a.setOrigins()
	a.access.mu.Lock()
	a.access.clearLocked()
	a.access.mu.Unlock()
	a.cookie(w, r, "", -1)
	jsonReply(w, 200, map[string]any{"ok": true, "panelOrigin": a.config.PublicOrigin, "login": snapshot.Summary().SuperadminLogin})
}

// Only names and identifiers reach the preview; never serialize the snapshot.
func importInventory(s portable.Snapshot) map[string]any {
	accounts := make([]map[string]string, 0, len(s.Accounts))
	devices := make([]map[string]string, 0, len(s.State.Peers))
	for _, a := range s.Accounts {
		accounts = append(accounts, map[string]string{"id": a.ID, "login": a.Login, "role": a.Role, "managerId": a.ManagerID, "deviceLimit": fmt.Sprint(a.DeviceLimit), "enabled": fmt.Sprint(a.Enabled)})
	}
	for _, p := range s.State.Peers {
		devices = append(devices, map[string]string{"id": p.ID, "name": p.Name, "ownerId": p.OwnerID, "slot": fmt.Sprint(p.Slot), "group": p.Group, "enabled": fmt.Sprint(p.Enabled)})
	}
	return map[string]any{"accounts": accounts, "devices": devices}
}
