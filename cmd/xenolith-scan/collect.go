package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"strings"

	"github.com/benheise/xenolith-scanner/internal/collect"
)

// repeated is a flag that can be given more than once.
type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, " ") }
func (r *repeated) Set(s string) error { *r = append(*r, s); return nil }

var notInNames = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

func cmdCollect(args []string) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	var o collect.Options
	var ssh, paths repeated
	script := fs.Bool("script", false, "print the script instead, to run on the appliance by hand")
	authorized := fs.Bool("authorized", false, "the appliance is yours, or its owner has allowed this in writing")
	out := fs.String("out", "", "where the tar goes (default <host>.tar)")
	maxBytes := fs.String("max-bytes", "8G", "stop when the appliance sends more")
	fs.BoolVar(&o.Sudo, "sudo", false, "run with sudo on the appliance; it must not ask for a password")
	fs.Var(&paths, "path", "another directory on the appliance to search (repeat for more)")
	fs.Var(&ssh, "ssh-option", "an option for ssh, such as Port=2222 or ProxyJump=bastion (repeat for more)")
	targets, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	if *script {
		fmt.Print(collect.Script)
		return nil
	}
	if len(targets) != 1 {
		return errors.New("collect: give one appliance, as user@host")
	}
	if !*authorized {
		return errors.New("collect logs in to the appliance and reads its files. Add --authorized if it is yours or you have its owner's written permission")
	}
	if o.MaxBytes, err = parseBytes(*maxBytes); err != nil {
		return err
	}
	o.Target, o.Paths, o.Stderr = targets[0], paths, os.Stderr
	for _, s := range ssh {
		o.SSH = append(o.SSH, "-o", s)
	}
	if *out == "" {
		host := o.Target[strings.LastIndex(o.Target, "@")+1:]
		*out = notInNames.ReplaceAllString(host, "-") + ".tar"
	}
	// Never over an older one, and for nobody else to read: these are the appliance's programs.
	// It gets its name when it is whole.
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s is there already", *out)
	}
	part := *out + ".partial"
	if _, err := os.Lstat(part); err == nil {
		return fmt.Errorf("%s is left from a collection that was cut off, or another one is running; remove it first", part)
	}
	f, err := os.OpenFile(part, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), endSignals()...)
	defer stop()
	n, err := collect.Run(ctx, o, f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(part, *out)
	}
	if err != nil {
		_ = os.Remove(part)
		return err
	}
	fmt.Printf("%d files in %s\nnext: xenolith-scan scan %s --type device\n", n, *out, *out)
	return nil
}
