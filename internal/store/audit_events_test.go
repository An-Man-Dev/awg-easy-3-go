package store

import (
	"testing"
	"time"
)

func TestAuditRetentionAndPaging(t *testing.T) {
	st := initialized(t)
	if _, err := st.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
 INSERT INTO audit(id,at,actor,action,target) SELECT i,'old','test','old.event','server' FROM n`, auditLimit); err != nil {
		t.Fatal(err)
	}
	failure := AuditRecord{Actor: "anonymous", Action: "login.password.failed"}
	for range 2 {
		if err := st.RecordAudit(failure); err != nil {
			t.Fatal(err)
		}
	}
	first, err := st.Audit()
	if err != nil || len(first) != 100 || first[0].Target != "2" {
		t.Fatal("failure aggregation", err)
	}
	second, err := st.AuditBefore(first[99].ID)
	if err != nil || len(second) != 100 || second[0].ID != first[99].ID-1 {
		t.Fatal("cursor mismatch", err)
	}
	var count int
	if err = st.db.QueryRow("SELECT count(*) FROM audit").Scan(&count); err != nil || count != auditLimit {
		t.Fatal(count, err)
	}
}

func TestAuditLoginSnapshot(t *testing.T) {
	st := initialized(t)
	if err := st.RecordAudit(AuditRecord{Actor: "initial-superadmin", Action: "login.succeeded", Target: "initial-superadmin"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("UPDATE accounts SET login='changed'"); err != nil {
		t.Fatal(err)
	}
	events, err := st.Audit()
	if err != nil || events[0].ActorLogin != "admin" {
		t.Fatal("login history changed", err)
	}
}

func TestInterleavedLoginFailures(t *testing.T) {
	st := initialized(t)
	failure := AuditRecord{Actor: "anonymous", Action: "login.password.failed"}
	for attempt := 0; attempt < 2; attempt++ {
		minute := time.Now().UTC().Truncate(time.Minute)
		for _, event := range []AuditRecord{failure, {Actor: "initial-superadmin", Action: "login.mfa.failed"}, failure} {
			if err := st.RecordAudit(event); err != nil {
				t.Fatal(err)
			}
		}
		if time.Now().UTC().Truncate(time.Minute) != minute {
			if _, err := st.db.Exec("DELETE FROM audit"); err != nil {
				t.Fatal(err)
			}
			continue
		}
		events, err := st.Audit()
		if err != nil || len(events) != 2 || events[1].Actor != "anonymous" || events[1].Target != "2" {
			t.Fatal(events, err)
		}
		return
	}
	t.Fatal("clock advanced unexpectedly")
}

func TestAuditFailureQuotaPreservesHistory(t *testing.T) {
	st := initialized(t)
	if _, err := st.db.Exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?) "+
		"INSERT INTO audit(id,at,actor,action,target) SELECT i,'old','test',CASE WHEN i<=? THEN 'settings.updated' ELSE 'login.password.failed' END,'1' FROM n", auditLimit, auditLimit-auditFailureLimit); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAudit(AuditRecord{Actor: "anonymous", Action: "login.password.failed"}); err != nil {
		t.Fatal(err)
	}
	var count, failures, oldest int
	if err := st.db.QueryRow("SELECT count(*),sum(action='login.password.failed'),min(id) FROM audit").Scan(&count, &failures, &oldest); err != nil || count != auditLimit || failures != auditFailureLimit || oldest != 1 {
		t.Fatal(count, failures, oldest, err)
	}
}
