// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package cli

import "github.com/whisper-sec/whisper-cli/internal/projcfg"

// A line we print is pasted, and a shell writes what it is given into its history. So no line we
// print has a key in it, or a place to type one: each reads the key from a file. The commands below
// are the same in bash, zsh and PowerShell.
const (
	saveKeyFileCmd     = "whisper login --manual --key-file whisper.key"
	joinFromKeyFileCmd = "whisper connect --key-file whisper.key"
	loginFromFileCmd   = "cat whisper.key | whisper login -"
	// In a project the file lies in the folder that git ignores.
	saveProjectKeyFileCmd = "whisper login --manual --key-file " + projcfg.ProjectKeyFile
)

// envFromFile is the line that sets name from file in the shell people use on goos.
func envFromFile(goos, name, file string) string {
	if goos == "windows" {
		return "$env:" + name + " = cat " + file
	}
	return "export " + name + "=\"$(cat " + file + ")\""
}
