package utils

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
	"github.com/apernet/hysteria/extras/v2/outbounds/acl/v2geo"
)

const (
	geoipFilename   = "geoip.dat"
	geoipURL        = "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geoip.dat"
	geositeFilename = "geosite.dat"
	geositeURL      = "https://cdn.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/geosite.dat"
	geoDlTmpPattern = ".hysteria-geoloader.dlpart.*"

	geoDefaultUpdateInterval = 7 * 24 * time.Hour // 7 days
)

var _ acl.GeoLoader = (*GeoLoader)(nil)

// GeoLoader provides the on-demand GeoIP/GeoSite database
// loading functionality required by the ACL engine.
// Empty filenames = automatic download from built-in URLs.
type GeoLoader struct {
	GeoIPFilename   string
	GeoSiteFilename string
	UpdateInterval  time.Duration

	DownloadFunc    func(filename, url string)
	DownloadErrFunc func(err error)

	geoipMu    sync.Mutex
	geoipMap   map[string]*v2geo.GeoIP
	geositeMu  sync.Mutex
	geositeMap map[string]*v2geo.GeoSite
}

// GeoFileDiagnostic reports local file metadata only. State is missing,
// unavailable, non-regular, empty, stale or current. It does not imply that
// the database contents have been validated.
type GeoFileDiagnostic struct {
	Automatic bool
	State     string
}

// Diagnose inspects both files without loading data, touching the caches,
// invoking callbacks or disclosing configured paths.
func (l *GeoLoader) Diagnose() (geoIP, geoSite GeoFileDiagnostic) {
	inspect := func(filename, fallback string) GeoFileDiagnostic {
		auto := filename == ""
		if auto {
			filename = fallback
		}
		state, _ := l.fileState(filename)
		return GeoFileDiagnostic{Automatic: auto, State: state}
	}
	return inspect(l.GeoIPFilename, geoipFilename), inspect(l.GeoSiteFilename, geositeFilename)
}

func (l *GeoLoader) fileState(filename string) (string, error) {
	info, err := os.Stat(filename)
	switch {
	case os.IsNotExist(err):
		return "missing", err
	case err != nil:
		return "unavailable", err
	case !info.Mode().IsRegular():
		return "non-regular", fmt.Errorf("geodata path is not a regular file")
	case info.Size() == 0:
		return "empty", nil
	}
	interval := l.UpdateInterval
	if interval == 0 {
		interval = geoDefaultUpdateInterval
	}
	if time.Since(info.ModTime()) > interval {
		return "stale", nil
	}
	return "current", nil
}

func (l *GeoLoader) downloadAndCheck(filename, url string, checkFunc func(filename string) error) error {
	if l.DownloadFunc != nil {
		l.DownloadFunc(filename, url)
	}
	report := func(err error) {
		if l.DownloadErrFunc != nil {
			l.DownloadErrFunc(err)
		}
	}

	resp, err := http.Get(url)
	if err != nil {
		report(err)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("geodata download returned HTTP %d", resp.StatusCode)
		report(err)
		return err
	}

	f, err := os.CreateTemp(".", geoDlTmpPattern)
	if err != nil {
		report(err)
		return err
	}
	defer os.Remove(f.Name())

	n, err := io.Copy(f, resp.Body)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil && n == 0 {
		// An empty protobuf decodes successfully but has no rules.
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		report(err)
		return err
	}

	err = checkFunc(f.Name())
	if err != nil {
		report(fmt.Errorf("integrity check failed: %w", err))
		return err
	}

	err = os.Rename(f.Name(), filename)
	if err != nil {
		report(fmt.Errorf("rename failed: %w", err))
		return err
	}

	return nil
}

// loadGeo applies the same local-file and fallback rules to both databases.
func loadGeo[T any](l *GeoLoader, filename, fallback, url string, load func(string) (map[string]*T, error)) (map[string]*T, error) {
	automatic := filename == ""
	if automatic {
		filename = fallback
	}
	state, err := l.fileState(filename)
	if err != nil && !(automatic && state == "missing") {
		return nil, err
	}
	if !automatic {
		return load(filename)
	}
	if state == "current" {
		if m, err := load(filename); err == nil {
			return m, nil
		}
		// A broken local database needs a fresh download.
	}
	err = l.downloadAndCheck(filename, url, func(path string) error {
		_, err := load(path)
		return err
	})
	if err != nil {
		// Never let an empty protobuf silently replace a failed download.
		state, _ := l.fileState(filename)
		if state != "current" && state != "stale" {
			return nil, err
		}
	}
	return load(filename)
}

func (l *GeoLoader) LoadGeoIP() (map[string]*v2geo.GeoIP, error) {
	l.geoipMu.Lock()
	defer l.geoipMu.Unlock()
	if l.geoipMap != nil {
		return l.geoipMap, nil
	}
	m, err := loadGeo(l, l.GeoIPFilename, geoipFilename, geoipURL, v2geo.LoadGeoIP)
	if err == nil {
		l.geoipMap = m
	}
	return m, err
}

func (l *GeoLoader) LoadGeoSite() (map[string]*v2geo.GeoSite, error) {
	l.geositeMu.Lock()
	defer l.geositeMu.Unlock()
	if l.geositeMap != nil {
		return l.geositeMap, nil
	}
	m, err := loadGeo(l, l.GeoSiteFilename, geositeFilename, geositeURL, v2geo.LoadGeoSite)
	if err == nil {
		l.geositeMap = m
	}
	return m, err
}
