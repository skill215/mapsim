// SPDX-AI-Disclosure: ai-generated
// SPDX-AI-Model: GPT-6
// SPDX-AI-Provider: OpenAI
// SPDX-AI-Scope: Fixed synthetic qualification endpoints, transport and inter-host checks.
// SPDX-AI-Date: 2026-12-25

//go:build linux && amd64 && d1init

package main

import (
	"encoding/base64"
	"github.com/gomaja/go-m3ua/messages"
	"strings"
)

// Fixed synthetic pair only. No address, arbitrary PPID, file or socket
// selection over serial. The remote process performs the MAP decisions.
func peer() {
	input := peerInput()
	var current nativePeer
	rounds, serial := 0, 0
	for input.Scan() {
		line := strings.TrimSpace(input.Text())
		check(len(line) <= 1800, "long transport request")
		if line == "stop" {
			check(current.read == nil && rounds > 0, "unfinished association")
			return
		}
		serial++
		out := object{"sequence": serial}
		if line == "open" {
			check(current.read == nil && rounds < 2, "unexpected open")
			rounds++
			current = openPeer()
		} else {
			check(current.read != nil, "not open")
			switch line {
			case "read":
				b, s := current.read()
				check(s <= 1 && len(b) <= 1200, "unexpected record")
				out["stream"] = s
				out["data"] = b
			case "close", "abort":
				if line == "abort" {
					current.abort()
				}
				current.close()
				current = nativePeer{}
			default:
				parts := strings.Split(line, " ")
				check(len(parts) == 3 && parts[0] == "write" && (parts[1] == "0" || parts[1] == "1"), "bad command")
				payload, err := base64.StdEncoding.Strict().DecodeString(parts[2])
				must(err)
				check(len(payload) > 0 && len(payload) <= 1200, "bad payload")
				m, e := messages.Parse(payload)
				must(e)
				switch m.(type) {
				case *messages.AspUpAck, *messages.AspActiveAck:
					check(parts[1] == "0", "control stream")
				case *messages.Data:
					check(parts[1] == "1", "data stream")
				default:
					panic("unexpected synthetic message")
				}
				current.write(uint16(parts[1][0]-'0'), payload)
			}
		}
		info("transferred", out)
	}
	panic("lost control")
}
