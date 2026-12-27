// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/whisper-sec/whisper-cli/internal/instcfg"
	"github.com/whisper-sec/whisper-cli/internal/secfile"
)

// A key works in one installation only, and the client that reads it sends it where the installation document beside it
// says. So whoever puts a key into another account's profile puts the document there first.

const installationFile = "installation.yaml"

// profileInstallation is the installation the account that keeps its files in dir belongs to.
func profileInstallation(dir string) instcfg.Installation {
	if filepath.Clean(dir) == filepath.Dir(instcfg.UserFile()) {
		return instcfg.Current()
	}
	return instcfg.InProfile(filepath.Join(dir, installationFile))
}

// keyIn is the file in dir that holds a key, or "".
func keyIn(dir string) string {
	for _, f := range []string{"key", agentKeyFileName} {
		if _, err := os.Lstat(filepath.Join(dir, f)); !errors.Is(err, fs.ErrNotExist) {
			return filepath.Join(dir, f)
		}
	}
	return ""
}

func errOwnProfile(inst instcfg.Installation) error {
	cure := "Run 'whisper enroll --installation " + pasteWord(firstNonBlank(inst.Document(), instcfg.PublicName)) + "' first"
	if inst.IsPublic() && strings.HasPrefix(instcfg.InProfile(instcfg.UserFile()).Source, "managed ") {
		cure = "Unset " + instcfg.EnvVar + ": this machine's managed policy decides" // no enrolment goes back to public here
	}
	return usageErr("a service that reads %s does not see %s, so it would not be in installation %s. Nothing was written. %s",
		filepath.Dir(instcfg.UserFile()), instcfg.EnvVar, inst.Name, cure)
}

// checkOwnProfile refuses to install a service while the installation in effect comes from the environment only: the
// service does not see the environment, and the key it has or gets would be used in another installation.
func checkOwnProfile() error {
	inst := instcfg.Current()
	if inst.Warning != "" {
		return errors.New(inst.Warning + "; nothing was written") // nobody knows which installation was meant
	}
	if !instcfg.InProfile(instcfg.UserFile()).Same(inst) {
		return errOwnProfile(inst)
	}
	return nil
}

// carryInstallation makes the profile in dir belong to inst, before a key of inst goes there. A key that is there
// already belongs to the installation the profile was in, so the profile does not change installation under it.
func carryInstallation(inst instcfg.Installation, dir string) error {
	if inst.Warning != "" {
		return errors.New(inst.Warning + "; nothing was written")
	}
	dst := filepath.Join(dir, installationFile)
	was := instcfg.InProfile(dst)
	if was.Warning == "" && was.Same(inst) {
		return nil
	}
	if key := keyIn(dir); key != "" && (was.Warning != "" || was.BaseDomain != inst.BaseDomain) {
		if filepath.Clean(dir) == filepath.Dir(instcfg.UserFile()) {
			return errOwnProfile(inst)
		}
		there := "the installation there is " + was.Name
		if was.Warning != "" {
			there = "the document there cannot be used: " + was.Warning
		}
		return fmt.Errorf("%s holds a key, and %s; this would make it a client of %s. Nothing was written. Move that key "+
			"away, then run 'whisper enroll --force'", key, there, inst.Name)
	}
	if src := inst.Document(); src != "" {
		doc, err := secfile.ReadFileTrusted(src)
		if err == nil {
			// What is written is what was looked at: the file is its owner's, who can change it in between.
			if now, perr := instcfg.Parse(doc); perr != nil || !now.Same(inst) {
				err = fmt.Errorf("%s changed while it was read", src)
			}
		}
		if err == nil {
			err = secfile.MkdirAllMachine(dir)
		}
		if err == nil {
			err = secfile.WriteMachineFile(dst, doc)
		}
		if err != nil {
			return fmt.Errorf("could not give %s the installation document: %w", dir, err)
		}
	} else if err := secfile.Remove(dst); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("could not take the installation document out of %s: %w", dir, err)
	}
	instcfg.Reset() // dir may be this account's own
	if now := instcfg.InProfile(dst); now.Warning != "" || !now.Same(inst) {
		return fmt.Errorf("the account that reads %s is in installation %s, not in %s, so it gets no key; "+
			"check the managed setting InstallationDocument", dir, now.Name, inst.Name)
	}
	return nil
}
