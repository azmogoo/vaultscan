package main

import "os"

func main() {
	if err := run(os.Args[1:]); err != nil {
		os.Stderr.WriteString("vaultscan: " + err.Error() + "\n")
		os.Exit(1)
	}
}
