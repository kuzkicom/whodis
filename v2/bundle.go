package whodis

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

// BundleOptions controls evidence-bundle generation.
type BundleOptions struct {
	Redact bool
	Force  bool
}

// BundleFile records the content hash and exact byte size of one bundled file.
type BundleFile struct {
	Path   string `json:"path" yaml:"path"`
	SHA256 string `json:"sha256" yaml:"sha256"`
	Size   int64  `json:"size" yaml:"size"`
}

// BundleManifest is the machine-readable chain-of-custody manifest written as
// manifest.json. The manifest cannot hash itself, so Files covers report.json
// and every raw evidence file but not manifest.json.
type BundleManifest struct {
	CreatedAt     time.Time    `json:"created_at" yaml:"created_at"`
	WhodisVersion string       `json:"whodis_version" yaml:"whodis_version"`
	Redacted      bool         `json:"redacted" yaml:"redacted"`
	Files         []BundleFile `json:"files" yaml:"files"`
}

type evidenceBundleFile struct {
	path string
	data []byte
}

func endpointHost(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		parsed, err := url.Parse(value)
		if err != nil {
			return ""
		}
		return strings.Trim(parsed.Hostname(), "[]")
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.Count(value, ":") == 1 {
		if host, _, err := net.SplitHostPort(value); err == nil {
			return strings.Trim(host, "[]")
		}
	}
	return strings.Trim(value, "[]")
}

// WriteEvidenceBundle writes report.json, optional raw evidence files, and a
// SHA-256 manifest either to a directory or, when destination ends in .zip, to
// a ZIP archive. Existing non-empty directories and existing archives are
// refused unless opts.Force is set.
func WriteEvidenceBundle(destination string, batch BatchReport, opts BundleOptions) (BundleManifest, error) {
	if strings.TrimSpace(destination) == "" {
		return BundleManifest{}, fmt.Errorf("evidence bundle destination is required")
	}
	bundleBatch := batch
	if opts.Redact {
		var err error
		bundleBatch, err = RedactForExport(batch, RedactionOptions{})
		if err != nil {
			return BundleManifest{}, err
		}
	}
	files, err := evidenceFiles(bundleBatch, batch, opts.Redact)
	if err != nil {
		return BundleManifest{}, err
	}
	manifest := BundleManifest{CreatedAt: time.Now().UTC(), WhodisVersion: productVersion(), Redacted: opts.Redact, Files: bundleChecksums(files)}
	manifestPayload, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BundleManifest{}, fmt.Errorf("could not encode evidence manifest: %w", err)
	}
	manifestPayload = append(manifestPayload, '\n')
	files = append(files, evidenceBundleFile{path: "manifest.json", data: manifestPayload})
	if strings.EqualFold(filepath.Ext(destination), ".zip") {
		err = writeEvidenceZip(destination, files, opts.Force)
	} else {
		err = writeEvidenceDirectory(destination, files, opts.Force)
	}
	if err != nil {
		return BundleManifest{}, err
	}
	return manifest, nil
}

func evidenceFiles(bundleBatch, original BatchReport, redact bool) ([]evidenceBundleFile, error) {
	reportPayload, err := json.MarshalIndent(bundleBatch, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("could not encode evidence report: %w", err)
	}
	reportPayload = append(reportPayload, '\n')
	files := []evidenceBundleFile{{path: "report.json", data: reportPayload}}
	if redact {
		return files, nil
	}
	for _, report := range original.Reports {
		if report.Registration == nil {
			continue
		}
		for _, source := range report.Registration.Sources {
			if source.Raw == "" {
				continue
			}
			name := evidenceRawName(len(files)-1, source)
			files = append(files, evidenceBundleFile{path: "raw/" + name, data: []byte(source.Raw)})
		}
	}
	return files, nil
}

func evidenceRawName(index int, source Source) string {
	authority := strings.TrimSpace(source.Authority)
	if authority == "" {
		authority = endpointHost(source.Endpoint)
	}
	if authority == "" {
		authority = source.Endpoint
	}
	protocol := sanitizeBundleName(strings.ToLower(string(source.Protocol)))
	if protocol == "" {
		protocol = "source"
	}
	authority = sanitizeBundleName(authority)
	if authority == "" {
		authority = "authority"
	}
	return fmt.Sprintf("%d-%s-%s.txt", index, protocol, authority)
}

func sanitizeBundleName(value string) string {
	var builder strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(value)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-' || r == '_' {
			builder.WriteRune(r)
		} else {
			builder.WriteByte('-')
		}
	}
	result := strings.Trim(builder.String(), "-.")
	if len(result) > 80 {
		result = strings.Trim(result[:80], "-.")
	}
	return result
}

func bundleChecksums(files []evidenceBundleFile) []BundleFile {
	manifestFiles := make([]BundleFile, len(files))
	for index, file := range files {
		sum := sha256.Sum256(file.data)
		manifestFiles[index] = BundleFile{Path: file.path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(file.data))}
	}
	return manifestFiles
}

func writeEvidenceDirectory(destination string, files []evidenceBundleFile, force bool) error {
	info, err := os.Lstat(destination)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not inspect evidence destination %s: %w", destination, err)
	}
	if info != nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("evidence destination %s exists and is not a directory", destination)
		}
		empty, err := directoryIsEmpty(destination)
		if err != nil {
			return err
		}
		if !empty && !force {
			return fmt.Errorf("evidence destination %s is not empty (use --force to overwrite bundle files)", destination)
		}
		if force {
			if err := os.RemoveAll(filepath.Join(destination, "raw")); err != nil {
				return fmt.Errorf("could not remove stale raw evidence from %s: %w", destination, err)
			}
		}
	}
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return fmt.Errorf("could not create evidence destination %s: %w", destination, err)
	}
	for _, file := range files {
		path := filepath.Join(destination, filepath.FromSlash(file.path))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("could not create evidence directory %s: %w", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, file.data, 0o600); err != nil {
			return fmt.Errorf("could not write evidence file %s: %w", path, err)
		}
	}
	return nil
}

func directoryIsEmpty(path string) (bool, error) {
	directory, err := os.Open(path) // #nosec G304 -- path is the explicit evidence bundle destination.
	if err != nil {
		return false, fmt.Errorf("could not open evidence destination %s: %w", path, err)
	}
	defer directory.Close()
	_, err = directory.Readdirnames(1)
	if errors.Is(err, io.EOF) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("could not inspect evidence destination %s: %w", path, err)
	}
	return false, nil
}

func writeEvidenceZip(destination string, files []evidenceBundleFile, force bool) error {
	info, err := os.Lstat(destination)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not inspect evidence destination %s: %w", destination, err)
	}
	if info != nil && !force {
		return fmt.Errorf("evidence destination %s exists (use --force to replace it)", destination)
	}
	if info != nil && info.IsDir() {
		return fmt.Errorf("evidence destination %s is a directory", destination)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return fmt.Errorf("could not create evidence directory %s: %w", filepath.Dir(destination), err)
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".whodis-bundle-*.zip")
	if err != nil {
		return fmt.Errorf("could not create temporary evidence archive: %w", err)
	}
	temporaryPath := temporary.Name()
	completed := false
	defer func() {
		_ = temporary.Close()
		if !completed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := writeEvidenceZipContents(temporary, files); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("could not close evidence archive: %w", err)
	}
	if info != nil && force {
		if err := os.Remove(destination); err != nil {
			return fmt.Errorf("could not replace evidence archive %s: %w", destination, err)
		}
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		return fmt.Errorf("could not finalize evidence archive %s: %w", destination, err)
	}
	completed = true
	return nil
}

func writeEvidenceZipContents(writer io.Writer, files []evidenceBundleFile) error {
	archive := zip.NewWriter(writer)
	for _, file := range files {
		entry, err := archive.Create(file.path)
		if err != nil {
			_ = archive.Close()
			return fmt.Errorf("could not create evidence archive entry %s: %w", file.path, err)
		}
		if _, err := io.Copy(entry, bytes.NewReader(file.data)); err != nil {
			_ = archive.Close()
			return fmt.Errorf("could not write evidence archive entry %s: %w", file.path, err)
		}
	}
	if err := archive.Close(); err != nil {
		return fmt.Errorf("could not finalize evidence archive: %w", err)
	}
	return nil
}
