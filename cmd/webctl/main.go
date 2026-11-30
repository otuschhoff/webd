package main

import (
	"os"

	"webd/internal/cli"
)

func main() {
	if err := cli.ExecuteControl(); err != nil {
		os.Exit(1)
	}
}
