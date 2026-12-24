package asset

import (
	"context"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
)

func TestDatabaseCatalogAndPorts(t *testing.T) {
	for input, want := range map[string]string{
		"mysql": "mysql", "MariaDB": "mysql", "postgres": "postgresql", "pgsql": "postgresql",
		"redis": "redis", "MONGO": "mongodb", "mongodb": "mongodb",
	} {
		got, ok := NormalizeDBType(input)
		if !ok || got != want {
			t.Errorf("NormalizeDBType(%q) = %q,%v want %q", input, got, ok, want)
		}
	}
	if _, ok := NormalizeDBType("sqlite"); ok {
		t.Errorf("unsupported db type should be rejected")
	}
	for dbType, port := range map[string]int{"mysql": 3306, "postgresql": 5432, "redis": 6379, "mongodb": 27017} {
		if got := DefaultDBPort(dbType); got != port {
			t.Errorf("DefaultDBPort(%s) = %d want %d", dbType, got, port)
		}
		if got := CatalogForAssetType("database", "linux", dbType); len(got) < 6 {
			t.Errorf("%s catalog size = %d", dbType, len(got))
		}
	}
	if got := CatalogForAssetType("server", "linux", ""); len(got) < 24 {
		t.Errorf("linux server catalog size = %d", len(got))
	}
}

func TestDatabaseEvaluators(t *testing.T) {
	f := newDBFacts("mysql")
	f.Version = "8.0.36"
	f.Vars["validate_password.policy"] = "MEDIUM"
	f.Vars["validate_password.length"] = "12"
	f.Users = []dbUser{{Name: "app", Host: "10.0.0.5"}}
	if s, _ := evalDBVersion(f); s != "info" {
		t.Errorf("version = %q", s)
	}
	if s, _ := evalMySQLAccounts(f); s != "pass" {
		t.Errorf("mysql accounts = %q", s)
	}
	f.Users = append(f.Users, dbUser{Name: "root", Host: "1.2.3.4", EmptyPwd: true})
	if s, _ := evalMySQLAccounts(f); s != "warn" {
		t.Errorf("mysql accounts weak = %q", s)
	}
	f.Vars["bind_address"] = "127.0.0.1"
	if s, _ := evalMySQLNetwork(f); s != "warn" { // root@1.2.3.4
		t.Errorf("mysql network = %q", s)
	}
	f.Vars["bind_address"] = "0.0.0.0"
	f.Users = nil
	if s, _ := evalMySQLNetwork(f); s != "warn" {
		t.Errorf("mysql network exposed = %q", s)
	}
	f.Vars["local_infile"] = "ON"
	f.Vars["secure_file_priv"] = ""
	if s, _ := evalMySQLFilePrivileges(f); s != "warn" {
		t.Errorf("mysql file privileges = %q", s)
	}
	f.Vars["sql_mode"] = "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION"
	if s, _ := evalMySQLSQLMode(f); s != "pass" {
		t.Errorf("mysql sql mode = %q", s)
	}
	f.Vars["have_ssl"] = "YES"
	f.Vars["tls_version"] = "TLSv1.2,TLSv1.3"
	f.Vars["require_secure_transport"] = "ON"
	if s, _ := evalMySQLTLS(f); s != "pass" {
		t.Errorf("mysql tls = %q", s)
	}

	pg := newDBFacts("postgresql")
	pg.Vars["listen_addresses"] = "*"
	pg.Vars["ssl"] = "off"
	pg.Vars["password_encryption"] = "scram-sha-256"
	pg.PgHBA = []string{"host all all 0.0.0.0/0 trust"}
	if s, _ := evalPostgresNetwork(pg); s != "warn" {
		t.Errorf("postgres network = %q", s)
	}
	if s, _ := evalPostgresAuth(pg); s != "warn" {
		t.Errorf("postgres auth = %q", s)
	}
	if s, _ := evalPostgresTLS(pg); s != "warn" {
		t.Errorf("postgres tls = %q", s)
	}

	rd := newDBFacts("redis")
	rd.Vars["requirepass"] = "StrongPass!"
	rd.Vars["protected-mode"] = "yes"
	rd.Vars["bind"] = "127.0.0.1"
	if s, _ := evalRedisAuth(rd); s != "pass" {
		t.Errorf("redis auth = %q", s)
	}
	if s, _ := evalRedisExposure(rd); s != "pass" {
		t.Errorf("redis exposure = %q", s)
	}
	rd.Vars["requirepass"] = ""
	if s, _ := evalRedisAuth(rd); s != "fail" {
		t.Errorf("redis no auth = %q", s)
	}

	mg := newDBFacts("mongodb")
	mg.Vars["security.authorization"] = "enabled"
	mg.Vars["net.tls.mode"] = "requireTLS"
	mg.Vars["net.bindip"] = "0.0.0.0"
	mg.Vars["auditlog.destination"] = "file"
	mg.Vars["auditlog.path"] = "/var/log/mongodb/audit.json"
	if s, _ := evalMongoAuth(mg); s != "pass" {
		t.Errorf("mongo auth = %q", s)
	}
	if s, _ := evalMongoTLS(mg); s != "pass" {
		t.Errorf("mongo tls = %q", s)
	}
	if s, _ := evalMongoNetwork(mg); s != "warn" {
		t.Errorf("mongo network = %q", s)
	}
	if s, _ := evalMongoAudit(mg); s != "pass" {
		t.Errorf("mongo audit = %q", s)
	}
	mg.Vars["security.authorization"] = "disabled"
	if s, _ := evalMongoAuth(mg); s != "fail" {
		t.Errorf("mongo auth disabled = %q", s)
	}
}

func TestRunDatabaseAssessmentConnectionFailure(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "proj-db-fail", Name: "DB"})
	port := closedLocalPort(t)
	a := mustSaveAsset(t, st, &model.Asset{
		ID: "asset-db-fail", ProjectID: p.ID, Name: "mysql-01", Host: "127.0.0.1", Port: port,
		OS: "linux", AssetType: "database", DBType: "mysql", Username: "root", Password: "DbSecret!", Enabled: true,
	})
	run, err := svc.RunAssetAssessment(context.Background(), *a, nil, nil, "manual")
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "failed" || run.Conclusion != "测评异常" || run.Error == "" || strings.Contains(run.Error, "DbSecret!") {
		t.Fatalf("db connection failure run wrong: %+v", run)
	}
	items, _ := svc.ListLedger(p.ID)
	if len(items) != 1 || items[0].AssessmentStatus != "测评异常" || items[0].LastError == "" {
		t.Fatalf("db ledger wrong: %+v", items)
	}
	_, _, tErr := svc.TestConnection(*a)
	if tErr == nil || strings.Contains(tErr.Error(), "DbSecret!") {
		t.Fatalf("db test connection should fail safely: %v", tErr)
	}
}
