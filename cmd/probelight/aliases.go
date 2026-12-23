package main

import (
	"os/exec"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
)

type httpmsgReq = httpmsg.Request
type httpmsgResp = httpmsg.Response

func execSilent(name string, args ...string) error {
	c := exec.Command(name, args...)
	return c.Start()
}
