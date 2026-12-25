package asset

import (
	"context"
	"strings"
	"testing"

	"data-security-assessor/internal/model"
)

func TestHostCheckGroups(t *testing.T) {
	all := HostCheckIDsForGroup("all")
	if len(all) < 24 {
		t.Fatalf("all host checks = %d", len(all))
	}
	for _, g := range []string{"system", "identity", "access", "network", "audit", "intrusion", "malware", "trusted", "data", "backup", "database", "middleware"} {
		if len(HostCheckIDsForGroup(g)) == 0 {
			t.Errorf("group %s is empty", g)
		}
	}
	if HostCheckIDsForGroup("unknown") != nil {
		t.Errorf("unknown group should be nil")
	}
	if len(HostCheckGroups()["all"]) != len(all) {
		t.Errorf("HostCheckGroups all mismatch")
	}
}

func TestInspectHostConnectionFailure(t *testing.T) {
	svc, st, _ := newTestSvc(t)
	p := mustSaveProject(t, st, &model.Project{ID: "p-host-fail", Name: "主机"})
	port := closedLocalPort(t)
	a := mustSaveAsset(t, st, &model.Asset{ID: "a-host-fail", ProjectID: p.ID, Name: "linux-01", Host: "127.0.0.1", Port: port, OS: "linux", AssetType: "server", Username: "root", Password: "HostSecret!", Enabled: true})
	_, err := svc.InspectHost(context.Background(), *a, []string{"linux_host_info"})
	if err == nil || strings.Contains(err.Error(), "HostSecret!") {
		t.Fatalf("InspectHost failure wrong: %v", err)
	}
	db := mustSaveAsset(t, st, &model.Asset{ID: "a-db-block", ProjectID: p.ID, Name: "db", Host: "127.0.0.1", Port: 3306, OS: "linux", AssetType: "database", DBType: "mysql", Enabled: true})
	if _, err := svc.InspectHost(context.Background(), *db, nil); err == nil || !strings.Contains(err.Error(), "数据库") {
		t.Fatalf("database asset should be rejected by InspectHost: %v", err)
	}
}
