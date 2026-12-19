// SPDX-License-Identifier: MIT
// Copyright (c) 2026 viaGraph B.V. (Whisper Security)

package enforce

// ASIDEnv carries the macOS agent's audit session id in its environment, beside
// WHISPER_ENFORCED_ADDR, so `whisper ip` inside can check it is in that session.
const ASIDEnv = "WHISPER_ENFORCED_ASID"

// withASID returns env with ASIDEnv set to asid, replacing any value already there, so the
// mark always names the session the agent is actually in.
func withASID(env []string, asid int32) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if len(kv) > len(ASIDEnv) && kv[:len(ASIDEnv)+1] == ASIDEnv+"=" {
			continue
		}
		out = append(out, kv)
	}
	return append(out, ASIDEnv+"="+itoa32(asid))
}

func itoa32(n int32) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	v := int64(n)
	if neg {
		v = -v
	}
	var b [12]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
