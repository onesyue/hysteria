package utils

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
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

func (l *GeoLoader) downloadAndCheck(filename, url string, checkFunc func(filename string) error) (err error) {
	if d := diagnostics.Load(); d != nil {
		defer func() { d.geoRefreshes.record(err) }()
	}
	if l.DownloadFunc != nil {
		l.DownloadFunc(filename, url)
	}
	if l.DownloadErrFunc != nil {
		defer func() {
			if err != nil {
				l.DownloadErrFunc(err)
			}
		}()
	}

	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("geodata download returned HTTP %d", resp.StatusCode)
	}

	f, err := os.CreateTemp(filepath.Dir(filename), geoDlTmpPattern)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()

	n, err := io.Copy(f, resp.Body)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return io.ErrUnexpectedEOF
	}
	if err := checkFunc(f.Name()); err != nil {
		return fmt.Errorf("integrity check failed: %w", err)
	}
	if err := os.Rename(f.Name(), filename); err != nil {
		return fmt.Errorf("rename failed: %w", err)
	}
	return nil
}

// loadGeo downloads only for automatic paths. A failed refresh may use a
// previous database, but an empty protobuf must not silently disable rules.
func loadGeo[T any](l *GeoLoader, filename, fallback, url string, load func(string) (map[string]*T, error)) (map[string]*T, error) {
	automatic := filename == ""
	if automatic {
		filename = fallback
	}
	info, err := os.Stat(filename)
	if err != nil && (!automatic || !os.IsNotExist(err)) {
		return nil, err
	}
	if info != nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("geodata path is not a regular file")
	}
	if !automatic {
		m, err := load(filename)
		if err == nil && len(m) == 0 {
			return nil, fmt.Errorf("empty geodata database")
		}
		return m, err
	}
	interval := l.UpdateInterval
	if interval == 0 {
		interval = geoDefaultUpdateInterval
	}
	haveLocal := info != nil && info.Size() > 0
	if haveLocal && time.Since(info.ModTime()) <= interval {
		if m, err := load(filename); err == nil && len(m) > 0 {
			return m, nil
		}
		// A corrupt local database also needs a refresh.
	}

	var fresh map[string]*T
	err = l.downloadAndCheck(filename, url, func(path string) error {
		m, err := load(path)
		if err != nil {
			return err
		}
		if len(m) == 0 {
			return fmt.Errorf("empty geodata database")
		}
		fresh = m
		return nil
	})
	if err == nil {
		return fresh, nil
	}
	if haveLocal {
		if m, loadErr := load(filename); loadErr == nil && len(m) > 0 {
			return m, nil
		}
	}
	return nil, err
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
