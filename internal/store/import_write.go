package store

import (
	"awg-panel/internal/model"
	"awg-panel/internal/portable"
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"reflect"
)

// These helpers use the caller's transaction. None may commit or apply networking.
func resetForImport(ctx context.Context, tx *sql.Tx, selective bool) error {
	var err error
	// Snapshot the initiating login before replacing the destination accounts.
	action := "configuration.import"
	if selective {
		action = "configuration.import.selected"
	}
	if err = writeAudit(ctx, tx, AuditRecord{Actor: model.BootstrapAccountID, Action: action, Target: "server"}); err != nil {
		return err
	}
	queries := []string{"UPDATE key_policy SET retain=1 WHERE id=1"}
	if !selective {
		queries = append([]string{"DELETE FROM devices", "DELETE FROM account_totp", "DELETE FROM mfa_attempts", "DELETE FROM device_observations", "DELETE FROM accounts WHERE role='user'", "DELETE FROM accounts WHERE role='admin'"}, queries...)
	}
	for _, query := range queries {
		if _, err = tx.ExecContext(ctx, query); err != nil {
			return err
		}
	}
	return nil
}

// Managers precede users so foreign keys remain valid throughout the import.
func (s *Store) importAccounts(ctx context.Context, tx *sql.Tx, before, in portable.Snapshot, selective bool) error {
	var err error
	oldAccounts := map[string]portable.Account{}
	for _, a := range before.Accounts {
		oldAccounts[a.ID] = a
	}
	for _, role := range []string{"superadmin", "admin", "user"} {
		for _, a := range in.Accounts {
			if a.Role != role {
				continue
			}
			old, existed := oldAccounts[a.ID]
			if selective && existed && reflect.DeepEqual(a, old) {
				continue
			}
			if selective && existed {
				_, err = tx.ExecContext(ctx, "UPDATE accounts SET login=?,password_hash=?,enabled=?,manager_id=NULLIF(?,''),created_at=?,note=?,device_limit=?,revision=revision+1 WHERE id=?", a.Login, a.PasswordHash, a.Enabled, a.ManagerID, a.CreatedAt, a.Note, a.DeviceLimit, a.ID)
			} else if role == "superadmin" {
				_, err = tx.ExecContext(ctx, "UPDATE accounts SET login=?,password_hash=?,created_at=?,note=?,device_limit=?,revision=1 WHERE id=?", a.Login, a.PasswordHash, a.CreatedAt, a.Note, a.DeviceLimit, model.BootstrapAccountID)
			} else {
				_, err = tx.ExecContext(ctx, `INSERT INTO accounts(id,login,password_hash,role,enabled,manager_id,created_at,note,device_limit,revision) VALUES(?,?,?,?,?,NULLIF(?,''),?,?,?,1)`, a.ID, a.Login, a.PasswordHash, a.Role, a.Enabled, a.ManagerID, a.CreatedAt, a.Note, a.DeviceLimit)
			}
			if err != nil {
				return err
			}
			if selective && existed && reflect.DeepEqual(a.MFA, old.MFA) {
				continue
			}
			if selective {
				if _, err = tx.ExecContext(ctx, "DELETE FROM account_totp WHERE account_id=?", a.ID); err != nil {
					return err
				}
				if _, err = tx.ExecContext(ctx, "DELETE FROM mfa_attempts WHERE account_id=?", a.ID); err != nil {
					return err
				}
			}
			if a.MFA != nil {
				if s.mfaBox == nil {
					return fmt.Errorf("TOTP encryption unavailable")
				}
				factor := portable.RestoredFactor(old.MFA, *a.MFA)
				sealed, e := s.mfaBox.Encrypt(a.ID, a.MFA.Secret)
				if e != nil {
					return e
				}
				if _, err = tx.ExecContext(ctx, "INSERT INTO account_totp(account_id,secret,last_step) VALUES(?,?,?)", a.ID, sealed, factor.LastStep); err != nil {
					return err
				}
				for _, hash := range factor.RecoveryHashes {
					decoded, _ := base64.StdEncoding.Strict().DecodeString(hash)
					if _, err = tx.ExecContext(ctx, "INSERT INTO recovery_codes(account_id,hash) VALUES(?,?)", a.ID, decoded); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func saveImportedState(ctx context.Context, tx *sql.Tx, state model.State, selective bool) error {
	var err error
	if selective {
		if err = checkDeviceQuota(ctx, tx, state.Peers); err != nil {
			return err
		}
	}
	if err = saveState(ctx, tx, state); err != nil {
		return err
	}
	// Existing saved keys may accompany an off policy. Retention is restored in the
	// same transaction, before any ordinary issuance can run.
	if _, err = tx.ExecContext(ctx, "UPDATE key_policy SET revision=?,retain=? WHERE id=1", state.KeyPolicy.Revision, state.KeyPolicy.Retain); err != nil {
		return err
	}
	dns, routes := clientJSON(state.Settings.Client)
	if _, err = tx.ExecContext(ctx, "UPDATE app_settings SET revision=?,server_name=?,dns=?,mtu=?,keepalive=?,allowed_ips=? WHERE id=1", state.Settings.Revision, state.Settings.ServerName, dns, state.Settings.Client.MTU, state.Settings.Client.PersistentKeepalive, routes); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE server_addresses SET revision=?,vpn_host=?,panel_origin=? WHERE id=1", state.Addresses.Revision, state.Addresses.VPNHost, state.Addresses.PanelOrigin); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE metadata SET import_available=0 WHERE id=1"); err != nil {
		return err
	}
	return nil
}
