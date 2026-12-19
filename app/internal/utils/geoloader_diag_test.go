package utils

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl/v2geo"
)

func TestGeoLoaderStatError(t *testing.T) {
	// A NUL causes a stat failure other than "not found", even as root.
	l := &GeoLoader{DownloadFunc: func(string, string) { t.Fatal("unexpected download") }}
	for _, path := range []string{"invalid\x00path", t.TempDir()} {
		if _, err := loadGeo(l, "", path, "", v2geo.LoadGeoIP); err == nil {
			t.Fatal("expected local file error")
		}
	}
}

func TestGeoLoaderMissingExplicitFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.dat")
	l := &GeoLoader{
		GeoIPFilename: path, GeoSiteFilename: path,
		DownloadFunc: func(string, string) { t.Fatal("unexpected download") },
	}
	if _, err := l.LoadGeoIP(); !os.IsNotExist(err) {
		t.Fatalf("GeoIP error = %v", err)
	}
	if _, err := l.LoadGeoSite(); !os.IsNotExist(err) {
		t.Fatalf("GeoSite error = %v", err)
	}
}

func TestGeoLoaderDiagnose(t *testing.T) {
	t.Chdir(t.TempDir())
	l := &GeoLoader{
		DownloadFunc:    func(string, string) { t.Fatal("unexpected download") },
		DownloadErrFunc: func(error) { t.Fatal("unexpected error callback") },
	}
	ip, site := l.Diagnose()
	if ip != (GeoFileDiagnostic{Automatic: true, State: "missing"}) || site != ip {
		t.Fatalf("missing defaults: %+v, %+v", ip, site)
	}
	if entries, err := os.ReadDir("."); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected files: %v, %v", entries, err)
	}

	l.GeoIPFilename = "private-path"
	l.GeoSiteFilename = "invalid\x00path"
	if err := os.WriteFile(l.GeoIPFilename, nil, 0600); err != nil {
		t.Fatal(err)
	}
	ip, site = l.Diagnose()
	if ip != (GeoFileDiagnostic{State: "empty"}) || site != (GeoFileDiagnostic{State: "unavailable"}) {
		t.Fatalf("explicit files: %+v, %+v", ip, site)
	}
	if err := os.WriteFile(l.GeoIPFilename, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	l.GeoSiteFilename = "."
	ip, site = l.Diagnose()
	if ip.State != "current" || site.State != "non-regular" {
		t.Fatalf("local files: %+v, %+v", ip, site)
	}
	l.UpdateInterval = -time.Second
	if ip, _ = l.Diagnose(); ip.State != "stale" || l.geoipMap != nil || l.geositeMap != nil {
		t.Fatalf("expected stale data and untouched caches: %+v", ip)
	}
}

func TestGeoLoaderDownloadFallback(t *testing.T) {
	t.Chdir(t.TempDir())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	for _, tt := range []struct {
		name, endpoint, previous string
	}{
		{"empty local file", "/missing", ""},
		{"old file and empty response", "/empty", geoTestData},
		{"old file and missing response", "/missing", geoTestData},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const path = "previous.dat"
			if err := os.WriteFile(path, []byte(tt.previous), 0600); err != nil {
				t.Fatal(err)
			}
			var reported error
			l := &GeoLoader{
				UpdateInterval:  -time.Second,
				DownloadErrFunc: func(err error) { reported = err },
			}
			m, err := loadGeo(l, "", path, server.URL+tt.endpoint, v2geo.LoadGeoIP)
			if reported == nil {
				t.Fatal("download failure was not reported")
			}
			if tt.previous == "" && err == nil {
				t.Fatal("fell back to empty data")
			}
			if tt.previous != "" && (err != nil || m["us"] == nil) {
				t.Fatalf("failed to load stale data: %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != tt.previous {
				t.Fatalf("previous data changed: %q, %v", data, err)
			}
		})
	}
}

// Both protobuf lists have a repeated entry with a country code.
const geoTestData = "\x0a\x04\x0a\x02US"

func TestConcurrentGeoLoader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.dat")
	if err := os.WriteFile(path, []byte(geoTestData), 0600); err != nil {
		t.Fatal(err)
	}
	l := &GeoLoader{GeoIPFilename: path, GeoSiteFilename: path}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if ip, err := l.LoadGeoIP(); err != nil || ip["us"] == nil {
				t.Errorf("GeoIP load failed: %v", err)
			}
			if site, err := l.LoadGeoSite(); err != nil || site["us"] == nil {
				t.Errorf("GeoSite load failed: %v", err)
			}
			if ip, site := l.Diagnose(); ip.State != "current" || site.State != "current" {
				t.Errorf("unexpected states: %+v, %+v", ip, site)
			}
		})
	}
	wg.Wait()
}
