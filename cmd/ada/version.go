package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

var Version = "dev"

const versionUsage = "usage: ada version"

func runVersion(args []string) error {
	return writeVersion(os.Stdout, args)
}

func writeVersion(w io.Writer, args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	pos, err := parseFlags(fs, args, versionUsage)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{versionUsage}
	}
	fmt.Fprintln(w, Version)
	return nil
}
