package cubetoken

import (
	"os"
	"sync"
	"syscall"
)

//
// Display IO
//

// outSlice ...
func outSlice(msg []byte) {
	os.Stdout.Write(msg)
}

// startDisplayEngine drains ch and prints progress when enabled.
func startDisplayEngine(c *Config, ch <-chan []byte, wg *sync.WaitGroup) {
	go func() {
		defer wg.Done()
		if !c.Progress {
			for range ch {
			}
			return
		}
		if getColorUI(c) {
			outSlice([]byte(_blue))
		}
		for b := range ch {
			outSlice(b)
		}
		if getColorUI(c) {
			outSlice([]byte(_off))
		}
	}()
}

//
// Display IO Color UI
//

// const
const (
	// env
	_envNoColor = "NO_COLOR"
	// basic ansi terminal color definitions
	_off  = "\033[0m"
	_blue = "\033[2;94m"
)

// getColorUI ...
func getColorUI(c *Config) bool {
	if c.ForceNoColor {
		return false
	}
	if _, ok := syscall.Getenv(_envNoColor); ok {
		return false
	}
	return true
}
