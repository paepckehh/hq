package hq

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	hqblake3 "paepcke.de/hq/blake3"
	buildversion "paepcke.de/hq/internal/version"
	"paepcke.de/signify"
	"paepcke.de/sphincs"
)

func runHQHelper(t *testing.T, mode string, env ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHQHelperProcess$")
	cmd.Env = append(os.Environ(), "HQ_HELPER_MODE="+mode)
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("helper %s failed to run: %v", mode, err)
		}
		code = ee.ExitCode()
	}
	return code, string(out)
}

func TestHQHelperProcess(t *testing.T) {
	mode := os.Getenv("HQ_HELPER_MODE")
	if mode == "" {
		return
	}
	switch mode {
	case "pwd":
		os.Args = []string{"hq", "pwd", os.Getenv("HQ_PWD_TARGET")}
		id := &HQ{}
		c := &Config{}
		id.pwdTarget(c)
	case "unlock-roundtrip":
		id := &HQ{}
		copy(id.ID.TAG[:], "012345678901234567890123456789")
		id.IO.PRIVKEY[0] = 42
		id.writeUnlockedKey()
		id.readUnlockedKey()
		if !id.IO.UnlockedKey || id.IO.PRIVKEY[0] != 42 {
			os.Exit(2)
		}
		if !id.wipeUnlockedKey() {
			os.Exit(3)
		}
		if _, err := os.Stat(getKeyStore() + ".unlocked/" + string(id.ID.TAG[:])); !errors.Is(err, os.ErrNotExist) {
			os.Exit(4)
		}
		id.readUnlockedKey()
		if id.IO.UnlockedKey {
			os.Exit(5)
		}
	case "wipe-missing":
		id := &HQ{}
		copy(id.ID.TAG[:], "012345678901234567890123456789")
		if !id.wipeUnlockedKey() {
			os.Exit(2)
		}
	case "unlock-signify-roundtrip":
		id := &HQ{}
		copy(id.ID.TAG[:], "012345678901234567890123456789")
		id.IO.PRIVKEY[0] = 42
		id.IO.SIGNIFYSEED[0] = 7
		id.writeUnlockedKey()
		id.IO.Signify = true
		id.readUnlockedKey()
		if !id.IO.UnlockedKey || id.IO.PRIVKEY[0] != 42 || id.IO.SIGNIFYSEED[0] != 7 {
			os.Exit(2)
		}
		if !id.wipeUnlockedKey() {
			os.Exit(3)
		}
		base := getKeyStore() + ".unlocked/" + string(id.ID.TAG[:])
		for _, path := range []string{base, base + _signifySeedExt} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				os.Exit(4)
			}
		}
		id.readUnlockedKey()
		if id.IO.UnlockedKey {
			os.Exit(5)
		}
	case "parse-sig-short":
		id := &HQ{}
		id.IO.FileName = os.Getenv("HQ_PATH")
		c := &Config{}
		id.parseSig(c)
	case "parse-sig-short-hqx":
		id := &HQ{}
		id.genTag()
		home, err := os.UserHomeDir()
		if err != nil {
			os.Exit(2)
		}
		if err := os.MkdirAll(filepath.Join(home, ".hq"), 0o700); err != nil {
			os.Exit(3)
		}
		key := append(append([]byte{}, id.ID.OWNER[:]...), []byte(base64.StdEncoding.EncodeToString(id.ID.KEY[:]))...)
		if err := os.WriteFile(filepath.Join(home, ".hq", string(id.ID.TAG[:])), key, 0o600); err != nil {
			os.Exit(4)
		}
		payload := []byte(base64.StdEncoding.EncodeToString([]byte("short")))
		content := multiSliceAppendSEP([]byte(_sheBang), []byte("#HQX#POSIX="), id.ID.TAG[:], []byte("1234567890"), payload)
		if err := os.WriteFile(os.Getenv("HQ_PATH"), content, 0o600); err != nil {
			os.Exit(5)
		}
		h := &HQ{}
		h.IO.FileName = os.Getenv("HQ_PATH")
		c := &Config{}
		h.parseSig(c)
	case "parse-sig-renamed-hqs":
		id := &HQ{}
		id.genTag()
		home, err := os.UserHomeDir()
		if err != nil {
			os.Exit(2)
		}
		if err := os.MkdirAll(filepath.Join(home, ".hq"), 0o700); err != nil {
			os.Exit(3)
		}
		key := append(append([]byte{}, id.ID.OWNER[:]...), []byte(base64.StdEncoding.EncodeToString(id.ID.KEY[:]))...)
		if err := os.WriteFile(filepath.Join(home, ".hq", string(id.ID.TAG[:])), key, 0o600); err != nil {
			os.Exit(4)
		}
		path := os.Getenv("HQ_PATH")
		if err := os.WriteFile(path[:len(path)-4], []byte("target"), 0o600); err != nil {
			os.Exit(5)
		}
		payload := []byte(base64.StdEncoding.EncodeToString(make([]byte, SignatureSize)))
		content := multiSliceAppendSEP([]byte(_sheBang), []byte("#HQS#@@@@@@"), id.ID.TAG[:], []byte("1234567890"), payload)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			os.Exit(6)
		}
		h := &HQ{}
		h.IO.FileName = path
		c := &Config{}
		h.parseSig(c)
	case "pwd-preset":
		os.Args = []string{"hq"}
		id := &HQ{}
		c := &Config{PwdService: "abcde"}
		id.pwdTarget(c)
		if c.PwdService != "abcde" || id.IO.MSG == ([HashSize]byte{}) {
			os.Exit(2)
		}
	case "get-rune":
		_ = getRune()
	case "gensig-signify-nofile":
		id := &HQ{}
		id.IO.Signify = true
		id.genSig()
	case "write-pubkey-twice":
		id := &HQ{}
		id.ID.OWNER = pad("owner1")
		id.ID.KEY[0] = 42
		id.genTag()
		id.writePublicKey()
		id.writePublicKey()
	case "parse-cmd-ts":
		os.Args = []string{"hq", "verify", os.Getenv("HQ_DIR"), os.Getenv("HQ_TS")}
		c := &Config{}
		c.parseCmd()
	case "read-pubkey-short":
		id := &HQ{}
		id.readPublicKey("short")
	case "dirsign-unreadable", "dirsign-map", "dirsign-unreadable-dir":
		c := &Config{FileName: os.Getenv("HQ_DIR"), MapOnly: true, Silent: true}
		if !c.DirSign() {
			os.Exit(2)
		}
	case "parse-sig-extra-hqs":
		id := &HQ{}
		id.genTag()
		home, err := os.UserHomeDir()
		if err != nil {
			os.Exit(2)
		}
		if err := os.MkdirAll(filepath.Join(home, ".hq"), 0o700); err != nil {
			os.Exit(3)
		}
		key := append(append([]byte{}, id.ID.OWNER[:]...), []byte(base64.StdEncoding.EncodeToString(id.ID.KEY[:]))...)
		if err := os.WriteFile(filepath.Join(home, ".hq", string(id.ID.TAG[:])), key, 0o600); err != nil {
			os.Exit(4)
		}
		path := os.Getenv("HQ_PATH")
		if err := os.WriteFile(strings.TrimSuffix(path, _extSignature), []byte("target"), 0o600); err != nil {
			os.Exit(5)
		}
		payload := []byte(base64.StdEncoding.EncodeToString(make([]byte, SignatureSize+8)))
		content := multiSliceAppendSEP([]byte(_sheBang), []byte("#HQS#@@@@@@"), id.ID.TAG[:], []byte("1234567890"), payload)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			os.Exit(6)
		}
		h := &HQ{}
		h.IO.FileName = path
		c := &Config{}
		h.parseSig(c)
	case "read-pubkey-badlen":
		id := &HQ{}
		id.ID.OWNER = pad("owner1")
		id.ID.KEY[0] = 7
		id.genTag()
		home, err := os.UserHomeDir()
		if err != nil {
			os.Exit(2)
		}
		if err := os.MkdirAll(filepath.Join(home, ".hq"), 0o700); err != nil {
			os.Exit(3)
		}
		key := append(append([]byte{}, id.ID.OWNER[:]...), []byte(base64.StdEncoding.EncodeToString(id.ID.KEY[:1]))...)
		if err := os.WriteFile(filepath.Join(home, ".hq", string(id.ID.TAG[:])), key, 0o600); err != nil {
			os.Exit(4)
		}
		h := &HQ{}
		h.readPublicKey(string(id.ID.TAG[:]))
	default:
		os.Exit(6)
	}
	os.Exit(0)
}

func TestGetMSGHashLegacyVectors(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		content []byte
		want    string
	}{
		{"abc", []byte("abc"), "5fe3d4da969fb7e9291acd5a0b6feb9b064b67f03354690a7471df773e51bd14363ccccb4169d4a6d57c4581d239732d2eab26ac77944f35cf93cab1064a8e00"},
		{"empty", nil, "ac169ead597dac88b2d7223edd85c9895392532cfc7a3c5c29a3fbe3ccba37f25e88374f149e47d176491b0d31d1dd8f0441fef0768a5ff9d232e81ce3bd9284"},
		{"nul", []byte("abc\x00"), "5fe3d4da969fb7e9291acd5a0b6feb9b064b67f03354690a7471df773e51bd14363ccccb4169d4a6d57c4581d239732d2eab26ac77944f35cf93cab1064a8e00"},
		{"block", make([]byte, 32768), "3bdeaf8f8e98780b318106aafdc3ca257f73df123d97b69112b26044c91a7d562f5a2155217b3fb8792a502e56ca18d7c0551e36da49fa2d1ffd153367b94891"},
		{"multi", make([]byte, 40000), "3bdeaf8f8e98780b318106aafdc3ca257f73df123d97b69112b26044c91a7d562f5a2155217b3fb8792a502e56ca18d7c0551e36da49fa2d1ffd153367b94891"},
	}
	for _, tc := range cases {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, tc.content, 0o600); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", getMSGHash(path)); got != tc.want {
			t.Fatalf("%s: hash mismatch: got %s want %s", tc.name, got, tc.want)
		}
	}
}

func TestMatchFileExt(t *testing.T) {
	cases := []struct {
		in     string
		token  string
		extLen int
	}{
		{"script.sh", "POSIX=", 3},
		{"script.py", "PYTHON", 3},
		{"script.js", "JS====", 3},
		{"script.ps", "PWSH==", 3},
		{"script.ps1", "PWSH==", 4},
		{"script.lua", "LUA===", 4},
		{"script.zsh", "ZSH===", 4},
		{"script.fish", "FISH==", 5},
		{"script.perl", "PERL==", 5},
		{"script.bash", "BASH==", 5},
		{"script.hack", "HACK==", 5},
		{"script.java", "JAVA==", 5},
		{"script.unknown", "", 0},
		{"sh", "", 0},
	}
	for _, tc := range cases {
		token, extLen := matchFileExt(tc.in)
		if token != tc.token || extLen != tc.extLen {
			t.Errorf("matchFileExt(%q) = (%q,%d), want (%q,%d)", tc.in, token, extLen, tc.token, tc.extLen)
		}
	}
}

func TestMatchShebangHackToken(t *testing.T) {
	for _, in := range []string{"HACK==", "#!/usr/bin/hhvm"} {
		s := matchShebang(in)
		if s.token != "HACK==" {
			t.Errorf("matchShebang(%q).token = %q, want %q", in, s.token, "HACK==")
		}
	}
}

func TestParseCmdDetectsGeneratedHeader(t *testing.T) {
	cases := []struct {
		name       string
		header     string
		wantAction string
		wantExec   bool
		wantRun    bool
	}{
		{"hqs", "#!/usr/bin/hq\n##HQS#", "verify", false, false},
		{"hqx", "#!/usr/bin/hq\n##HQX#", "run", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "payload")
			if err := os.WriteFile(path, []byte(tc.header+"padding-padding-padding"), 0o600); err != nil {
				t.Fatal(err)
			}
			oldArgs := os.Args
			defer func() { os.Args = oldArgs }()
			os.Args = []string{"hq", path}
			c := &Config{}
			c.parseCmd()
			if c.Action != tc.wantAction || c.IsExec != tc.wantExec || c.RunExec != tc.wantRun {
				t.Errorf("parseCmd header %s: action=%q isExec=%v runExec=%v, want action=%q isExec=%v runExec=%v",
					tc.name, c.Action, c.IsExec, c.RunExec, tc.wantAction, tc.wantExec, tc.wantRun)
			}
		})
	}
}

func TestParseCmdHQSignOnlySkipsShebangExec(t *testing.T) {
	t.Setenv(_envHQSigOnly, "true")
	path := filepath.Join(t.TempDir(), "script.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho hi\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"hq", "sign", path}
	c := &Config{}
	c.parseCmd()
	if c.Action != "sign" || c.Target != "file" || c.IsExec || c.TokenExec != "" {
		t.Fatalf("HQ_SIG_ONLY: action=%q target=%q isExec=%v token=%q, want sign/file/false/empty",
			c.Action, c.Target, c.IsExec, c.TokenExec)
	}
}

func TestRunExecPlainArgCount(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "script.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s' \"$#\" > \"$HQ_TEST_OUT\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "args.txt")
	t.Setenv("HQ_TEST_OUT", outPath)

	cases := []struct {
		args []string
		want string
	}{
		{nil, "0"},
		{[]string{"a", ""}, "2"},
	}
	for _, tc := range cases {
		oldArgs := os.Args
		os.Args = append([]string{"hq", script}, tc.args...)
		c := &Config{FileName: script, PlainTextScript: true}
		ok := c.RunExecPlain()
		os.Args = oldArgs
		if !ok {
			t.Fatalf("RunExecPlain failed for args %v", tc.args)
		}
		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != tc.want {
			t.Fatalf("script got %s args, want %s (input %v)", data, tc.want, tc.args)
		}
	}
}

func TestPwdTargetLengthValidation(t *testing.T) {
	cases := []struct {
		name   string
		target string
		want   int
	}{
		{"too-short", "abcd", 1},
		{"valid-min", "abcde", 0},
		{"valid-max", strings.Repeat("a", 255), 0},
		{"too-long", strings.Repeat("a", 256), 1},
	}
	for _, tc := range cases {
		code, out := runHQHelper(t, "pwd", "HQ_PWD_TARGET="+tc.target)
		if code != tc.want {
			t.Errorf("%s: exit code %d, want %d (%s)", tc.name, code, tc.want, strings.TrimSpace(out))
		}
	}
}

func TestUnlockCacheRoundtrip(t *testing.T) {
	home := t.TempDir()
	code, out := runHQHelper(t, "unlock-roundtrip", "HOME="+home)
	if code != 0 {
		t.Fatalf("unlock roundtrip helper failed (exit %d): %s", code, out)
	}
	home2 := t.TempDir()
	code, out = runHQHelper(t, "wipe-missing", "HOME="+home2)
	if code != 0 {
		t.Fatalf("wipe missing helper failed (exit %d): %s", code, out)
	}
}

func TestParseSigMalformedInputExitsCleanly(t *testing.T) {
	dir := t.TempDir()
	shortPath := filepath.Join(dir, "short.hqs")
	if err := os.WriteFile(shortPath, []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runHQHelper(t, "parse-sig-short", "HQ_PATH="+shortPath)
	if code != 1 {
		t.Fatalf("short signature: exit code %d, want 1 (output: %s)", code, out)
	}
	hqxPath := filepath.Join(dir, "short.hqx")
	code, out = runHQHelper(t, "parse-sig-short-hqx", "HOME="+t.TempDir(), "HQ_PATH="+hqxPath)
	if code != 1 {
		t.Fatalf("short decoded hqx: exit code %d, want 1 (output: %s)", code, out)
	}
}

func TestReadPublicKeyShortFileExitsCleanly(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".hq"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".hq", "short"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runHQHelper(t, "read-pubkey-short", "HOME="+home)
	if code != 1 {
		t.Fatalf("short public key: exit code %d, want 1 (output: %s)", code, out)
	}
}

func TestDirSignMapOnlyHashesContentAndBrokenSymlink(t *testing.T) {
	dir := t.TempDir()
	files := map[string][]byte{
		"abc":   []byte("abc"),
		"empty": nil,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("does-not-exist", filepath.Join(dir, "broken")); err != nil {
		t.Fatal(err)
	}
	c := &Config{FileName: dir, MapOnly: true, Silent: true}
	if !c.DirSign() {
		t.Fatal("DirSign MapOnly failed")
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".hqMAP.*.zst"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected one map file, got %v (err %v)", matches, err)
	}
	raw := decompressReadFile(matches[0])
	hashOf := func(name string) string {
		key := []byte(filepath.Join(dir, name) + "\n")
		idx := strings.Index(string(raw), string(key))
		if idx < 0 {
			t.Fatalf("record for %s not found in map: %q", name, raw)
		}
		start := idx + len(key)
		if start+64 > len(raw) {
			t.Fatalf("record too short for %s", name)
		}
		return string(raw[start : start+64])
	}
	wantABC := "5fe3d4da969fb7e9291acd5a0b6feb9b064b67f03354690a7471df773e51bd14"
	if got := hashOf("abc"); got != wantABC {
		t.Errorf("abc hash = %s, want %s", got, wantABC)
	}
	wantEmpty := "ac169ead597dac88b2d7223edd85c9895392532cfc7a3c5c29a3fbe3ccba37f2"
	if got := hashOf("empty"); got != wantEmpty {
		t.Errorf("empty hash = %s, want %s", got, wantEmpty)
	}
	wantBroken := "ac169ead597dac88b2d7223edd85c9895392532cfc7a3c5c29a3fbe3ccba37f2"
	if got := hashOf("broken"); got != wantBroken {
		t.Errorf("broken symlink hash = %s, want sentinel %s", got, wantBroken)
	}
}

func TestDirSignUnreadableFileFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; permission denied not enforced")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600)
	code, out := runHQHelper(t, "dirsign-unreadable", "HQ_DIR="+dir)
	if code != 1 {
		t.Fatalf("unreadable file in dir sign: exit code %d, want 1 (%s)", code, strings.TrimSpace(out))
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	func() {
		defer func() { os.Stdout = old }()
		fn()
	}()
	_ = w.Close()
	data, _ := io.ReadAll(r)
	_ = r.Close()
	return string(data)
}

func TestVerifyMapErrorClassification(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(unreadable, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(unreadable, 0o600)

	hash := strings.Repeat("a", 64)
	mapData := []byte(missing + "\n" + hash + "\n\n" + unreadable + "\n" + hash + "\n\n")
	mapPath := filepath.Join(dir, "testmap")
	if err := os.WriteFile(mapPath, compressZstd(mapData, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	id := NewHQ(&Config{})
	id.IO.CPU = 1
	id.IO.ColorUI = false
	id.IO.DirName = dir
	id.IO.FileName = mapPath + _extSignature

	var filesFail uint64
	stdout := captureStdout(t, func() {
		_, filesFail, _ = verifyMap(id)
	})
	if filesFail != 2 {
		t.Fatalf("expected 2 failed files, got %d (output: %s)", filesFail, stdout)
	}
	if !strings.Contains(stdout, _errFileNotExist) {
		t.Errorf("missing file output does not classify FILE REMOVED: %s", stdout)
	}
	if os.Geteuid() != 0 && !strings.Contains(stdout, _errFilePermission) {
		t.Errorf("unreadable file output does not classify permission error: %s", stdout)
	}
}
func TestDirVerifyInvalidSignatureReturnsFalse(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := t.TempDir()

	id := &HQ{}
	id.genTag()
	tag := id.ID.TAG
	if err := os.MkdirAll(filepath.Join(home, ".hq"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := append(append([]byte{}, id.ID.OWNER[:]...), []byte(base64.StdEncoding.EncodeToString(id.ID.KEY[:]))...)
	if err := os.WriteFile(filepath.Join(home, ".hq", string(tag[:])), key, 0o600); err != nil {
		t.Fatal(err)
	}

	ts := "1700000000"
	mapName := ".hqMAP." + ts + "." + unix2RFC3339(ts) + _compressedFileExt
	if err := os.WriteFile(filepath.Join(dir, mapName), compressZstd(nil, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := multiSliceAppendSEP(
		[]byte(_sheBang),
		[]byte("#HQS#@@@@@@"),
		tag[:],
		[]byte(ts),
		[]byte(base64.StdEncoding.EncodeToString(make([]byte, SignatureSize))),
	)
	if err := os.WriteFile(filepath.Join(dir, mapName+_extSignature), sig, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Config{FileName: dir, Silent: true}
	if c.DirVerify() {
		t.Fatal("DirVerify returned true for an invalid signature")
	}
}

func TestParseCmdPipeDoesNotOverrideExplicitTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file.hqs")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"hq", "verify", path}
	c := &Config{IsPipe: true}
	c.parseCmd()
	if c.Action != "verify" || c.Target != "file" || c.FileName != path {
		t.Fatalf("pipe overrode explicit target: action=%q target=%q file=%q", c.Action, c.Target, c.FileName)
	}
}

func TestGetSigExplicitFileIgnoresPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sigfile")
	if err := os.WriteFile(path, []byte("file-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("pipe-content")); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	oldStdin := os.Stdin
	os.Stdin = r
	defer func() {
		os.Stdin = oldStdin
		_ = r.Close()
	}()
	id := &HQ{}
	id.IO.FileName = path
	c := &Config{IsPipe: true}
	if got := string(id.getSig(c)); got != "file-content" {
		t.Fatalf("getSig read %q instead of explicit file", got)
	}
}

func TestReportValidFlagDoesNotLeak(t *testing.T) {
	id := &HQ{}
	id.IO.ReportID = true
	id.IO.ReportTime = false
	id.IO.ColorUI = false
	id.ID.OWNER = pad("owner")
	copy(id.ID.TAG[:], "TAG-0000-0000-0000-0000000000")
	id.IO.ReportValid = true
	_ = captureStdout(t, func() { id.report() })
	id.IO.ReportValid = false
	out := captureStdout(t, func() { id.report() })
	if strings.Contains(out, _valid) {
		t.Fatalf("stale CONFIRMED marker leaked into failed report: %q", out)
	}
}

func TestUnixTimestampsUseUTC(t *testing.T) {
	if got := unix2RFC3339("1700000000"); got != "2023-11-14T22.13.20Z" {
		t.Errorf("unix2RFC3339 = %q, want UTC RFC3339 form", got)
	}
	if got := unix2RFC850("1700000000"); got != "Tuesday, 14-Nov-23 22:13:20 UTC" {
		t.Errorf("unix2RFC850 = %q, want UTC RFC850 form", got)
	}
}

func TestRecursiveFileListSkipsTopLevelMapsForExplicitPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "data"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	mapName := ".hqMAP.1700000000." + unix2RFC3339("1700000000") + _compressedFileExt
	if err := os.WriteFile(filepath.Join(dir, mapName), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	list := recursiveFileList(dir, 1)
	for _, name := range list {
		if filepath.Base(name) == mapName {
			t.Fatalf("top-level map file included for explicit path: %v", list)
		}
	}
}

func TestDirSignExplicitPathSkipsAndCleansOldMaps(t *testing.T) {
	dir := t.TempDir()
	oldMapName := ".hqMAP.1700000000." + unix2RFC3339("1700000000") + _compressedFileExt
	oldMap := filepath.Join(dir, oldMapName)
	if err := os.WriteFile(oldMap, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(oldMap, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(oldMap, 0o600)
	if err := os.WriteFile(filepath.Join(dir, "data"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runHQHelper(t, "dirsign-map", "HQ_DIR="+dir)
	if code != 0 {
		t.Fatalf("DirSign failed with pre-existing old map (exit %d): %s", code, strings.TrimSpace(out))
	}
	if _, err := os.Stat(oldMap); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old map was not cleaned: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".hqMAP.*.zst"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected one new map, got %v (err %v)", matches, err)
	}
	raw := decompressReadFile(matches[0])
	if strings.Contains(string(raw), oldMapName) {
		t.Fatalf("new map contains old map record: %q", raw)
	}
}

func TestIsPipeClosedStdin(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	oldStdin := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = oldStdin }()
	if isPipe() {
		t.Fatal("closed stdin must not be classified as a pipe")
	}
}

func TestVerifyMapBrokenSymlinkHandling(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "broken")
	if err := os.Symlink("missing-target", link); err != nil {
		t.Fatal(err)
	}
	mapPath := filepath.Join(dir, "map1")
	mapData := []byte(link + "\n" + _symlinkBrokenHash + "\n\n")
	if err := os.WriteFile(mapPath, compressZstd(mapData, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	id := NewHQ(&Config{})
	id.IO.CPU = 1
	id.IO.ColorUI = false
	id.IO.DirName = dir
	id.IO.FileName = mapPath + _extSignature
	var fail uint64
	out := captureStdout(t, func() {
		_, fail, _ = verifyMap(id)
	})
	if fail != 0 {
		t.Fatalf("broken symlink with sentinel should verify cleanly, got fail=%d: %s", fail, out)
	}
}

func TestParseSigRequiresHqsSuffix(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "orig.sig")
	code, out := runHQHelper(t, "parse-sig-renamed-hqs", "HOME="+t.TempDir(), "HQ_PATH="+path)
	if code != 1 {
		t.Fatalf("renamed HQS signature: exit code %d, want 1 (output: %s)", code, out)
	}
}

func TestGenSigSignifyWithoutFileName(t *testing.T) {
	code, out := runHQHelper(t, "gensig-signify-nofile")
	if code != 0 {
		t.Fatalf("genSig with Signify enabled and no file failed (exit %d): %s", code, out)
	}
}

func TestDirSignCodeReviewConcurrent(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		name := filepath.Join(dir, fmt.Sprintf("file%d.go", i))
		src := fmt.Sprintf("package main\n\nfunc f%d() int { return %d }\n", i, i)
		if err := os.WriteFile(name, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &Config{FileName: dir, MapOnly: true, CodeReview: true, Silent: true}
	if !c.DirSign() {
		t.Fatal("DirSign code review failed")
	}
}

func TestCubeUnlockBenchConfig(t *testing.T) {
	id := &HQ{}
	if d := cubeUnlockBench(id); d <= 0 {
		t.Fatalf("cubeUnlockBench returned %v", d)
	}
}

func TestVerifyMapColorConcurrent(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a")
	if err := os.WriteFile(file, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash := "5fe3d4da969fb7e9291acd5a0b6feb9b064b67f03354690a7471df773e51bd14"
	mapPath := filepath.Join(dir, "mapc")
	mapData := []byte(file + "\n" + hash + "\n\n")
	if err := os.WriteFile(mapPath, compressZstd(mapData, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	id := NewHQ(&Config{})
	id.IO.CPU = 1
	id.IO.ColorUI = true
	id.IO.DirName = dir
	id.IO.FileName = mapPath + _extSignature
	_ = captureStdout(t, func() {
		_, _, _ = verifyMap(id)
	})
}

func TestGetRuneNonTTYExitsCleanly(t *testing.T) {
	code, out := runHQHelper(t, "get-rune")
	if code != 1 {
		t.Fatalf("getRune on non-tty stdin: exit code %d, want 1 (output: %s)", code, out)
	}
}

func TestPwdTargetUsesPresetService(t *testing.T) {
	code, out := runHQHelper(t, "pwd-preset")
	if code != 0 {
		t.Fatalf("pwdTarget with preset service failed (exit %d): %s", code, out)
	}
}

func TestRunExecUsesTempDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	outPath := filepath.Join(tmp, "script-path.txt")
	t.Setenv("HQ_TEST_OUT", outPath)
	script := []byte("#!/bin/sh\nprintf '%s' \"$0\" > \"$HQ_TEST_OUT\"\n")
	id := &HQ{IO: IO{TokenExec: "POSIX=", SCRIPT: compressZstd(script, 1)}}
	if !id.runExec() {
		t.Fatal("runExec failed")
	}
	path, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(path), tmp+string(os.PathSeparator)) {
		t.Fatalf("runExec temp script path %q is not under TMPDIR %q", path, tmp)
	}
}

func TestCleanMapFilesSkipsEntriesSortedBeforeDot(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "!keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldName := ".hqMAP.1700000000." + unix2RFC3339("1700000000") + _compressedFileExt
	old := filepath.Join(dir, oldName)
	if err := os.WriteFile(old, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanMapFiles(dir)
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old map not cleaned when a non-dot entry sorts before it: %v", err)
	}
}

func TestDirSignCodeReviewFallsBackWhenHashUnavailable(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.sh")
	if err := os.WriteFile(bad, []byte("if then fi (("), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Config{FileName: dir, MapOnly: true, CodeReview: true, Silent: true}
	if !c.DirSign() {
		t.Fatal("DirSign code review failed")
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".hqMAP.*.zst"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected one map file, got %v (err %v)", matches, err)
	}
	raw := string(decompressReadFile(matches[0]))
	h, broken := hashFile256(bad)
	if broken {
		t.Fatal("unexpected broken symlink result")
	}
	want := bad + "\n" + string(s2hex(h)) + "\n\n"
	if !strings.Contains(raw, want) {
		t.Fatalf("bad.sh record missing from code-review map: %q", raw)
	}
}

func TestVerifyMapUnreadableFileNotCountedNew(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; permission denied not enforced")
	}
	dir := t.TempDir()
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(unreadable, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(unreadable, 0o600)
	mapData := []byte(unreadable + "\n" + strings.Repeat("a", 64) + "\n\n")
	mapPath := filepath.Join(dir, ".hqMAP.1700000000."+unix2RFC3339("1700000000")+_compressedFileExt)
	if err := os.WriteFile(mapPath, compressZstd(mapData, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	id := NewHQ(&Config{})
	id.IO.CPU = 1
	id.IO.ColorUI = false
	id.IO.DirName = dir
	id.IO.FileName = mapPath + _extSignature
	var fail, newFiles uint64
	_ = captureStdout(t, func() {
		_, fail, newFiles = verifyMap(id)
	})
	if fail != 1 {
		t.Fatalf("expected one failed file, got %d", fail)
	}
	if newFiles != 0 {
		t.Fatalf("unreadable file must not be counted as new, got %d", newFiles)
	}
}

func TestReadUnlockedKeyRejectsInvalidLength(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NO_COLOR", "1")
	id := &HQ{}
	copy(id.ID.TAG[:], "012345678901234567890123456789")
	dir := filepath.Join(home, ".hq", ".unlocked")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, string(id.ID.TAG[:]))
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString([]byte("short"))), 0o400); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() { id.readUnlockedKey() })
	if id.IO.UnlockedKey {
		t.Fatal("short unlocked key accepted")
	}
	if !strings.Contains(out, "invalid unlocked key length") {
		t.Fatalf("missing length error output: %q", out)
	}
}

func TestReadPublicKeyRejectsInvalidKeyLength(t *testing.T) {
	code, out := runHQHelper(t, "read-pubkey-badlen", "HOME="+t.TempDir())
	if code != 1 {
		t.Fatalf("short decoded public key: exit code %d, want 1 (output: %s)", code, out)
	}
}

func TestDirSignUnreadableSubdirFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; permission denied not enforced")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sub, 0o700)
	code, out := runHQHelper(t, "dirsign-unreadable-dir", "HQ_DIR="+dir)
	if code != 1 {
		t.Fatalf("unreadable subdir in dir sign: exit code %d, want 1 (%s)", code, strings.TrimSpace(out))
	}
}

func TestPwdTargetKeepsPresetServiceWhenArgsPresent(t *testing.T) {
	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()
	os.Args = []string{"hq", "pwd", "wrongtarget"}
	id := &HQ{}
	c := &Config{PwdService: "abcde"}
	id.pwdTarget(c)
	if c.PwdService != "abcde" {
		t.Fatalf("preset service overwritten: %q", c.PwdService)
	}
	if id.IO.MSG != hashWrap512([]byte("abcde")) {
		t.Fatal("MSG not derived from preset service")
	}
}

func TestParseSigRejectsTrailingHqsPayload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "extra.hqs")
	code, out := runHQHelper(t, "parse-sig-extra-hqs", "HOME="+t.TempDir(), "HQ_PATH="+path)
	if code != 1 {
		t.Fatalf("trailing HQS payload: exit code %d, want 1 (output: %s)", code, out)
	}
}

func TestWritePublicKeyOverwritesReadOnlyKey(t *testing.T) {
	code, out := runHQHelper(t, "write-pubkey-twice", "HOME="+t.TempDir())
	if code != 0 {
		t.Fatalf("rewriting existing public key failed (exit %d): %s", code, out)
	}
}

func TestUnpadPreservesUTF8(t *testing.T) {
	if got := unpad(pad("üser")); got != "üser" {
		t.Fatalf("unpad(pad(üser)) = %q", got)
	}
}

func TestWriteSigSignifySidecarForExec(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "script.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := &HQ{}
	copy(id.ID.TAG[:], "TAG-0000-0000-0000-0000000000")
	id.IO.FileName = script
	id.IO.TSS = "1700000000"
	id.IO.IsExec = true
	id.IO.TokenExec = "POSIX="
	id.IO.ScriptExtL = 3
	id.IO.SCRIPT = compressZstd([]byte("#!/bin/sh\n"), 1)
	id.IO.SIGNIFYFILE = []byte("sig-body")
	id.writeSig()
	if _, err := os.Stat(filepath.Join(dir, "script"+_extExecutable)); err != nil {
		t.Fatalf("exec container not written: %v", err)
	}
	data, err := os.ReadFile(script + _extSignify)
	if err != nil {
		t.Fatalf("signify sidecar not written next to source script: %v", err)
	}
	if string(data) != "sig-body" {
		t.Fatalf("unexpected signify sidecar content %q", data)
	}
}

func TestCleanMapFilesSkipsDirectories(t *testing.T) {
	dir := t.TempDir()
	mapDir := filepath.Join(dir, ".hqMAP.1700000000."+unix2RFC3339("1700000000")+_compressedFileExt)
	if err := os.Mkdir(mapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() { cleanMapFiles(dir) })
	if out != "" {
		t.Fatalf("cleanMapFiles printed error for directory entry: %q", out)
	}
	if fi, err := os.Stat(mapDir); err != nil || !fi.IsDir() {
		t.Fatalf("map-named directory removed or changed: %v", err)
	}
}

func TestFileSignHonorsSilent(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")
	id := NewHQ(&Config{})
	id.ID.OWNER = pad("owner1")
	id.IO.HashPassONE = hashWrap512([]byte("passone123"))
	id.IO.HashPassTWO = hashWrap512([]byte("passtwo123"))
	_ = captureStdout(t, func() { id.genSphincs() })
	id.IO.SetMe = true
	id.writePublicKey()
	id.writeUnlockedKey()
	target := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Config{FileName: target, Silent: true}
	out := captureStdout(t, func() {
		if !c.FileSign() {
			t.Fatal("FileSign failed")
		}
	})
	if out != "" {
		t.Fatalf("silent FileSign produced output: %q", out)
	}
}

func TestParseCmdRejectsNonDigitTimestamp(t *testing.T) {
	dir := t.TempDir()
	for _, ts := range []string{"-12", "+12"} {
		code, out := runHQHelper(t, "parse-cmd-ts", "HQ_DIR="+dir, "HQ_TS="+ts)
		if code != 1 {
			t.Fatalf("timestamp %q: exit code %d, want 1 (%s)", ts, code, strings.TrimSpace(out))
		}
	}
}

func TestUnlockSignifySeedRoundtrip(t *testing.T) {
	code, out := runHQHelper(t, "unlock-signify-roundtrip", "HOME="+t.TempDir())
	if code != 0 {
		t.Fatalf("unlock signify roundtrip failed (exit %d): %s", code, out)
	}
}

func TestSignifySignatureMatchesPublicKey(t *testing.T) {
	id := NewHQ(&Config{})
	id.ID.OWNER = pad(_testVectorOwner)
	id.IO.HashPassONE = hashWrap512([]byte(_testVectorPassOne))
	id.IO.HashPassTWO = hashWrap512([]byte(_testVectorPassTwo))
	id.IO.Signify = true
	_ = captureStdout(t, func() { id.genSphincs() })
	id.IO.SIGNIFYMSG = []byte("fixed message")
	id.IO.TSS = "1700000000"
	id.IO.MSG = hashWrap512([]byte("fixed message"))
	id.genSig()
	pubLines := strings.Split(string(id.IO.SIGNIFYPUB), "\n")
	sigLines := strings.Split(string(id.IO.SIGNIFYFILE), "\n")
	if len(pubLines) < 2 || len(sigLines) < 2 {
		t.Fatalf("bad signify output: pub=%q sig=%q", id.IO.SIGNIFYPUB, id.IO.SIGNIFYFILE)
	}
	pub := signify.PublicKey{Base64: pubLines[1]}
	if err := pub.Decode(); err != nil {
		t.Fatalf("decode signify public key: %v", err)
	}
	msg := signify.NewMessage()
	msg.Raw = []byte("fixed message")
	msg.Signature.Base64 = sigLines[1]
	ok, err := msg.Verify(pub)
	if err != nil || !ok {
		t.Fatalf("signify signature does not match public key: ok=%v err=%v", ok, err)
	}
}

func TestCryptoVerifySelfTest(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	out := captureStdout(t, func() {
		if !(&Config{}).cryptoVerify() {
			t.Fatal("crypto self-test failed")
		}
	})
	if !strings.Contains(out, "status is valid") {
		t.Fatalf("unexpected self-test output: %q", out)
	}
}

func TestStableKeyAndSignatureVectors(t *testing.T) {
	id := NewHQ(&Config{})
	id.ID.OWNER = pad(_testVectorOwner)
	id.IO.HashPassONE = hashWrap512([]byte(_testVectorPassOne))
	id.IO.HashPassTWO = hashWrap512([]byte(_testVectorPassTwo))
	id.IO.Signify = true
	_ = captureStdout(t, func() { id.genSphincs() })

	if got := string(id.ID.TAG[:]); got != "TIES25-DE-NIIOAS-SO-F42EMA6WOW" {
		t.Fatalf("Name TAG changed: %q", got)
	}
	wantSignifyPub := "756e7472757374656420636f6d6d656e743a207369676e696679207075626c6963206b657920205b485149443a5449455332352d44452d4e49494f41532d534f2d463432454d4136574f575d0a52575345556d417a38684f4171646342686e72456d4c6f454652455862562f71486f4d4359714850345a2b415a365a443346666c314452720a"
	if got := fmt.Sprintf("%x", id.IO.SIGNIFYPUB); got != wantSignifyPub {
		t.Fatalf("SignifyPubKey changed: %s", got)
	}
	if got := fmt.Sprintf("%x", hqblake3.Sum256(id.ID.KEY[:])); got != "7a3340493ccb40d404c191d2a9cbabaac7e3eb88966c92cf8bee7f76c20ba2c3" {
		t.Fatalf("public key hash changed: %s", got)
	}
	if got := fmt.Sprintf("%x", hqblake3.Sum256(id.IO.PRIVKEY[:])); got != "bbac02e4b848a6399ce60cb982a085704bf026872304bf380c9cea8dafef2c7f" {
		t.Fatalf("private key hash changed: %s", got)
	}

	id.IO.SIGNIFYMSG = []byte("fixed message")
	id.IO.TSS = "1700000000"
	id.IO.MSG = hashWrap512([]byte("fixed message"))
	id.genSig()
	if got := fmt.Sprintf("%x", hqblake3.Sum256(id.IO.SIG[:])); got != "51ddbd845bb56de49028777344863e5d8767c424e27b7267e474ad5362e8c21d" {
		t.Fatalf("signature hash changed: %s", got)
	}

	m := blake3fix([]byte("fixed message"))
	sig := sphincs.Sign(id.IO.PRIVKEY, m)
	if got := fmt.Sprintf("%x", hqblake3.Sum256(sig[:])); got != "4c153fa1639d8654c901caa294f9b4793042eade0a4fd92e819db540805a9ab7" {
		t.Fatalf("sphincs signature hash changed: %s", got)
	}
}

func TestPrintVersionUsesLinkedMetadata(t *testing.T) {
	out := captureStdout(t, func() { PrintVersion() })
	for _, want := range []string{
		"VERSION: " + buildversion.Version,
		"COMMIT: " + buildversion.Commit,
		"BUILD DATE: " + buildversion.BuildDate,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("version output %q missing %q", out, want)
		}
	}
}
