// package main
package main

import (
	"os"

	"paepcke.de/hq"
)

// main ..
func main() {
	c := hq.NewConfig()
	c.ParseCmd()
	if c.Action != "version" {
		hq.PrintVersion()
	}
	if !c.RunAction() {
		os.Exit(1)
	}
}
