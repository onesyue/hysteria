package utils

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Both database formats encode entry[0].country_code using fields 1 and 1.
const geoTestData = "\x0a\x04\x0a\x02US"

type geoTransport func(*http.Request) (*http.Response, error)

func (f geoTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func mockGeoDownload(t *testing.T, status int, body string) {
	t.Helper()
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = geoTransport(func(r *http.Request) (*http.Response, error) {
		assert.Contains(t, []string{geoipURL, geositeURL}, r.URL.String())
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
}

func TestGeoLoaderConcurrentRefresh(t *testing.T) {
	t.Chdir(t.TempDir())
	enableTestDiagnostics(t)
	mockGeoDownload(t, http.StatusOK, geoTestData)
	var started atomic.Int32
	l := &GeoLoader{DownloadFunc: func(_, _ string) { started.Add(1) }}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			ips, err := l.LoadGeoIP()
			assert.NoError(t, err)
			assert.NotNil(t, ips["us"])
		})
		wg.Go(func() {
			sites, err := l.LoadGeoSite()
			assert.NoError(t, err)
			assert.NotNil(t, sites["us"])
		})
	}
	wg.Wait()
	require.Equal(t, int32(2), started.Load())
	require.Equal(t, OutcomeCounts{Success: 2}, Diagnostics().GeoRefreshes)

	// A new loader reuses the freshly written files without a refresh.
	local := &GeoLoader{}
	_, err := local.LoadGeoIP()
	require.NoError(t, err)
	_, err = local.LoadGeoSite()
	require.NoError(t, err)
	require.Equal(t, OutcomeCounts{Success: 2}, Diagnostics().GeoRefreshes)
}

func TestGeoLoaderRefreshFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"error status with valid data", http.StatusBadGateway, "\x0a\x04\x0a\x02GB"},
		{"empty", http.StatusOK, ""},
		{"malformed", http.StatusOK, "\xff"},
		{"no entries", http.StatusOK, "\x10\x01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			enableTestDiagnostics(t)
			mockGeoDownload(t, tc.status, tc.body)
			require.NoError(t, os.WriteFile(geoipFilename, []byte(geoTestData), 0o600))
			var failures int
			l := &GeoLoader{
				UpdateInterval: -time.Hour,
				DownloadErrFunc: func(err error) {
					require.Error(t, err)
					failures++
				},
			}
			ips, err := l.LoadGeoIP()
			require.NoError(t, err)
			require.NotNil(t, ips["us"])
			previous, err := os.ReadFile(geoipFilename)
			require.NoError(t, err)
			require.Equal(t, geoTestData, string(previous))
			// An empty local file cannot be used for fallback.
			require.NoError(t, os.WriteFile(geositeFilename, nil, 0o600))
			_, err = l.LoadGeoSite()
			require.Error(t, err)
			require.Equal(t, 2, failures)
			require.Equal(t, OutcomeCounts{Failure: 2}, Diagnostics().GeoRefreshes)
			files, err := filepath.Glob(geoDlTmpPattern)
			require.NoError(t, err)
			require.Empty(t, files)
		})
	}
}

func TestGeoLoaderEmptyExplicitDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "local.dat")
	l := &GeoLoader{
		GeoIPFilename:   path,
		GeoSiteFilename: path,
		DownloadFunc:    func(_, _ string) { t.Fatal("unexpected download for explicit path") },
	}
	for _, data := range []string{"", "\x10\x01"} {
		require.NoError(t, os.WriteFile(path, []byte(data), 0o600))
		ips, err := l.LoadGeoIP()
		require.Error(t, err)
		require.Nil(t, ips)
		sites, err := l.LoadGeoSite()
		require.Error(t, err)
		require.Nil(t, sites)
	}
	require.NoError(t, os.WriteFile(path, []byte(geoTestData), 0o600))
	ips, err := l.LoadGeoIP()
	require.NoError(t, err)
	require.NotNil(t, ips["us"])
	sites, err := l.LoadGeoSite()
	require.NoError(t, err)
	require.NotNil(t, sites["us"])
}

func TestGeoLoaderMissingAndRetry(t *testing.T) {
	t.Chdir(t.TempDir())
	enableTestDiagnostics(t)
	mockGeoDownload(t, http.StatusNotFound, "")
	explicit := &GeoLoader{GeoIPFilename: "missing.dat", GeoSiteFilename: "."}
	_, err := explicit.LoadGeoIP()
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = explicit.LoadGeoSite()
	require.Error(t, err)
	require.Zero(t, Diagnostics())

	l := &GeoLoader{}
	_, err = l.LoadGeoSite()
	require.Error(t, err)
	require.NoFileExists(t, geositeFilename)
	mockGeoDownload(t, http.StatusOK, geoTestData)
	sites, err := l.LoadGeoSite()
	require.NoError(t, err)
	require.NotNil(t, sites["us"])
	require.Equal(t, OutcomeCounts{Success: 1, Failure: 1}, Diagnostics().GeoRefreshes)
}
