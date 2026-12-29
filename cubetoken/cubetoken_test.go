package cubetoken

import (
	"io"
	"os"
	"testing"
)

func minimalConfig() *Config {
	return &Config{
		Progress:     false,
		ForceNoColor: true,
		Memlimit:     1024,
		Parallel:     1,
		Layer:        0,
	}
}

func TestGenerateCanRunMultipleTimes(t *testing.T) {
	c := minimalConfig()
	_ = Generate(c)
	_ = Generate(c)
}

func TestGenerateProgressHonorsNoColor(t *testing.T) {
	c := minimalConfig()
	c.Progress = true
	c.ForceNoColor = true
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	func() {
		defer func() { os.Stdout = old }()
		_ = Generate(c)
	}()
	_ = w.Close()
	data, _ := io.ReadAll(r)
	_ = r.Close()
	if len(data) != 0 {
		t.Fatalf("expected no color/progress output with ForceNoColor, got %q", data)
	}
}
