package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildZIPWithHeaders(t *testing.T, write func(*zip.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write(zw)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZIPSlipSymlinksBombAndDuplicateKeysRefused(t *testing.T) {
	k := newTestKey(t)
	binary := []byte("signed server binary v1.4.0")
	name, _ := AssetName(linuxAMD64)
	good := k.zipEntries(t, "v1.4.0", "stable", linuxAMD64, binary)
	dir := t.TempDir()

	// 1. ZIP slip entries (including entries prefixed with Product+"-"!) must all return invalid_zip.
	for _, slipName := range []string{
		"../evil",
		"../../etc/passwd",
		"/etc/passwd",
		name + "/../evil",
		`..\evil`,
		"VERSION\x00.txt",
	} {
		data := buildZIPWithHeaders(t, func(zw *zip.Writer) {
			for kName, v := range good {
				if kName == name {
					// Replace binary entry with a traversal entry in one check, and add extra in another.
					continue
				}
				w, _ := zw.Create(kName)
				_, _ = w.Write(v)
			}
			w, _ := zw.Create(slipName)
			_, _ = w.Write(binary)
		})
		if src, _, err := readZIP(bytes.NewReader(data), dir, k.trust, linuxAMD64); err == nil || err.Error() != "invalid_zip" {
			if src != nil {
				src.Close()
			}
			t.Errorf("ZIP slip %q: got err=%v, want invalid_zip", slipName, err)
		}
	}

	// 2. Symlink entry inside ZIP must be refused.
	for _, targetEntry := range []string{name, "VERSION", name + ".manifest.json", name + ".sig"} {
		data := buildZIPWithHeaders(t, func(zw *zip.Writer) {
			for kName, v := range good {
				h := &zip.FileHeader{Name: kName, Method: zip.Deflate}
				if kName == targetEntry {
					h.SetMode(os.ModeSymlink | 0o777)
				} else {
					h.SetMode(0o644)
				}
				w, err := zw.CreateHeader(h)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = w.Write(v)
			}
		})
		if src, _, err := readZIP(bytes.NewReader(data), dir, k.trust, linuxAMD64); err == nil || err.Error() != "invalid_zip" {
			if src != nil {
				src.Close()
			}
			t.Errorf("symlink ZIP entry %q: got err=%v, want invalid_zip", targetEntry, err)
		}
	}

	// 3. ZIP bomb / decompressed size limit enforcement: highly compressible payload exceeding maxVersionBytes / maxManifestBytes / maxSignatureBytes.
	bombCases := map[string]struct {
		entry string
		size  int
		want  string
	}{
		"manifest exceeds limit":  {name + ".manifest.json", maxManifestBytes + 4096, "invalid_zip"},
		"signature exceeds limit": {name + ".sig", maxSignatureBytes + 4096, "invalid_zip"},
		"VERSION exceeds limit":   {"VERSION", maxVersionBytes + 4096, "invalid_zip"},
	}
	for label, tc := range bombCases {
		data := buildZIPWithHeaders(t, func(zw *zip.Writer) {
			for kName, v := range good {
				w, _ := zw.Create(kName)
				if kName == tc.entry {
					_, _ = w.Write(bytes.Repeat([]byte("A"), tc.size))
				} else {
					_, _ = w.Write(v)
				}
			}
		})
		if src, _, err := readZIP(bytes.NewReader(data), dir, k.trust, linuxAMD64); err == nil || err.Error() != tc.want {
			if src != nil {
				src.Close()
			}
			t.Errorf("%s: got err=%v, want %s", label, err, tc.want)
		}
	}

	// 4. Binary larger than signed manifest size (compressed bomb relative to manifest.Size) is stopped at r.Size+1.
	inflatedBinary := bytes.Repeat([]byte("0"), 1<<20) // 1 MiB highly compressible vs 27-byte signed manifest
	bombZip := buildZIPWithHeaders(t, func(zw *zip.Writer) {
		for kName, v := range good {
			w, _ := zw.Create(kName)
			if kName == name {
				_, _ = w.Write(inflatedBinary)
			} else {
				_, _ = w.Write(v)
			}
		}
	})
	if src, _, err := readZIP(bytes.NewReader(bombZip), dir, k.trust, linuxAMD64); err == nil || err.Error() != "checksum_mismatch" {
		if src != nil {
			src.Close()
		}
		t.Fatalf("oversized binary vs signed manifest: got err=%v, want checksum_mismatch", err)
	}

	// 5. Duplicate JSON keys in signature and manifest must be refused.
	var sf SignatureFile
	_ = json.Unmarshal(good[name+".sig"], &sf)
	dupSig := []byte(`{"key_id":"` + sf.KeyID + `","key_id":"` + sf.KeyID + `","signature":"` + sf.Signature + `"}`)
	if err := k.trust.Verify(good[name+".manifest.json"], dupSig); err == nil || err.Error() != "signature_invalid" {
		t.Fatalf("duplicate key in signature accepted: %v", err)
	}
	dupManifest := []byte(`{"product":"shorebird-server","version":"v1.4.0","version":"v1.5.0","channel":"stable","goos":"linux","goarch":"amd64","asset":"` + name + `","sha256":"` + strings.Repeat("a", 64) + `","size":10}`)
	if _, err := verifyManifest(k.trust, dupManifest, EncodeSignature(k.private, dupManifest), linuxAMD64); err == nil || err.Error() != "invalid_release" {
		t.Fatalf("duplicate key in manifest accepted: %v", err)
	}

	// 6. Bit-flipped Ed25519 signature must be refused.
	rawSig, _ := base64.StdEncoding.DecodeString(sf.Signature)
	rawSig[0] ^= 0xff
	flipped := mustJSON(SignatureFile{KeyID: sf.KeyID, Signature: base64.StdEncoding.EncodeToString(rawSig)})
	if err := k.trust.Verify(good[name+".manifest.json"], flipped); err == nil || err.Error() != "signature_invalid" {
		t.Fatalf("bit-flipped signature accepted: %v", err)
	}
	// Wrong Ed25519 domain must be refused.
	wrongDomainSig := ed25519.Sign(k.private, []byte("wrong.domain.v1:"+strings.Repeat("a", 64)))
	if err := k.trust.Verify(good[name+".manifest.json"], mustJSON(SignatureFile{KeyID: sf.KeyID, Signature: base64.StdEncoding.EncodeToString(wrongDomainSig)})); err == nil || err.Error() != "signature_invalid" {
		t.Fatalf("wrong-domain signature accepted: %v", err)
	}
}

func TestDowngradeAndInvalidCurrentVersionRefused(t *testing.T) {
	installer, k, _ := installFixture(t)
	installer.CurrentVersion = "v1.5.0"
	before, _ := fileHash(installer.Executable)

	// Direct FileInstaller.Install must refuse downgrade and equal version.
	for _, ver := range []string{"v1.4.0", "v1.5.0"} {
		bin := scriptBinary(ver)
		if err := installer.Install(context.Background(), bytesSource{bin}, k.release(t, ver, "stable", linuxAMD64, bin)); err == nil || err.Error() != "version_not_newer" {
			t.Errorf("FileInstaller.Install(%s over v1.5.0): err=%v, want version_not_newer", ver, err)
		}
	}
	// Invalid CurrentVersion must also fail closed.
	for _, cur := range []string{"", "dev", "1.5.0"} {
		badInstaller := installer
		badInstaller.CurrentVersion = cur
		bin := scriptBinary("v2.0.0")
		if err := badInstaller.Install(context.Background(), bytesSource{bin}, k.release(t, "v2.0.0", "stable", linuxAMD64, bin)); err == nil || err.Error() != "version_not_newer" {
			t.Errorf("FileInstaller.Install(v2.0.0 over %q): err=%v, want version_not_newer", cur, err)
		}
	}
	if after, _ := fileHash(installer.Executable); after != before {
		t.Fatal("refused downgrade modified executable")
	}

	// Service.Check must reject unsigned/forged Release from a rogue Source.
	forgedSource := &fakeSource{release: &Release{Version: "v9.9.9", Channel: "stable", AssetName: "shorebird-server-linux-amd64", Size: 10}}
	s, _ := newTestService(t, "v1.0.0", forgedSource, &fakeInstaller{}, k.trust)
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}
	if st := waitState(t, s, "error"); st.Error == "" || st.AvailableVersion != "" {
		t.Fatalf("forged release from Source was advertised: %+v", st)
	}

	// GitHub source must reject traversal repositories and invalid current versions.
	for _, badRepo := range []string{"../orgs", "owner/..", "./.", "a..b/repo", "owner/a..b"} {
		if _, err := NewGitHubSource(GitHubOptions{Repository: badRepo, Trust: k.trust, Platform: linuxAMD64}); err == nil {
			t.Errorf("NewGitHubSource accepted traversal repository %q", badRepo)
		}
	}
	g, server := newFakeGitHub(t)
	g.add(k, t, "v1.1.0", false, linuxAMD64, []byte("bin"), nil)
	if _, err := testSource(server, k, "stable").Latest(t.Context(), "dev"); err == nil || err.Error() != "invalid_release" {
		t.Fatalf("Latest with invalid current version: err=%v, want invalid_release", err)
	}
}

func TestWatchdogRollbackAndJournalIntegrity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinks")
	}

	// 1. Symlinked backup image must NEVER be accepted for rollback or recovery.
	installer, _, newHash := installedFixture(t, stateTrial)
	txn, err := installer.loadTransaction()
	if err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(filepath.Dir(installer.Executable), txn.Previous)
	externalDir := t.TempDir()
	externalBackup := filepath.Join(externalDir, "real-old")
	oldBytes, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(externalBackup, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(backupPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(externalBackup, backupPath); err != nil {
		t.Fatal(err)
	}

	if _, ok := installer.RollbackInfo(); ok {
		t.Fatal("RollbackInfo offered symlinked backup")
	}
	if err := installer.ManualRollback(); err == nil {
		t.Fatal("ManualRollback restored symlinked backup")
	}
	if err := installer.Rollback(); err == nil {
		t.Fatal("watchdog Rollback restored symlinked backup")
	}
	if hash, _ := fileHash(installer.Executable); hash != newHash {
		t.Fatal("refused symlink rollback altered executable")
	}
	// Also test recoverTransaction in statePrepared when executable was moved aside and backup is a symlink.
	txn.State = statePrepared
	if err := installer.saveTransaction(txn); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(installer.Executable); err != nil {
		t.Fatal(err)
	}
	if _, err := installer.recoverTransaction(); err == nil || err.Error() != "rollback_failed" {
		t.Fatalf("recoverTransaction restored symlinked backup: %v", err)
	}

	// 2. Symlinked journal file must be refused.
	installer2, _, _ := installedFixture(t, stateHealthy)
	journalBytes, err := os.ReadFile(installer2.journalPath())
	if err != nil {
		t.Fatal(err)
	}
	externalJournal := filepath.Join(t.TempDir(), "ext.json")
	if err := os.WriteFile(externalJournal, journalBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(installer2.journalPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(externalJournal, installer2.journalPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := installer2.loadTransaction(); err == nil || err.Error() != "invalid_update_journal" {
		t.Fatalf("symlinked journal accepted: %v", err)
	}

	// 3. Strict journal validation: unknown fields, trailing data, non-hex or uppercase hashes.
	installer3, _, _ := installedFixture(t, stateTrial)
	validHash := strings.Repeat("a", 64)
	for name, body := range map[string]string{
		"unknown field":  `{"state":"trial","previous":"shorebird-server.previous-policy1-1","old_hash":"` + validHash + `","new_hash":"` + validHash + `","extra":1}`,
		"trailing json":  `{"state":"trial","previous":"shorebird-server.previous-policy1-1","old_hash":"` + validHash + `","new_hash":"` + validHash + `"} {}`,
		"non-hex hash":   `{"state":"trial","previous":"shorebird-server.previous-policy1-1","old_hash":"` + strings.Repeat("z", 64) + `","new_hash":"` + validHash + `"}`,
		"uppercase hash": `{"state":"trial","previous":"shorebird-server.previous-policy1-1","old_hash":"` + strings.Repeat("A", 64) + `","new_hash":"` + validHash + `"}`,
		"backslash prev": `{"state":"trial","previous":"shorebird-server.previous-1\\..\\evil","old_hash":"` + validHash + `","new_hash":"` + validHash + `"}`,
	} {
		if err := os.WriteFile(installer3.journalPath(), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := installer3.loadTransaction(); err == nil || err.Error() != "invalid_update_journal" {
			t.Errorf("malformed journal (%s) accepted: %v", name, err)
		}
	}
}
