// SPDX-License-Identifier: Apache-2.0

package recall

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Addressed is one profile a recall addresses, as recall.status gives it to a reader.
type Addressed struct {
	Profile string `json:"profile"`
	Part    string `json:"part"`
	Acked   bool   `json:"acked"`
}

// Record is one active recall. Problem says why the broker could not read it.
type Record struct {
	Recall     string      `json:"recall"`
	RecalledAt string      `json:"recalled_at"`
	Drill      bool        `json:"drill"`
	Problem    string      `json:"problem"`
	Addressed  []Addressed `json:"addressed"`
}

// Source reads the active recalls. An error is "not known", never "none".
type Source func(ctx context.Context) ([]Record, error)

const (
	readTimeout = 10 * time.Second
	maxAnswer   = 4 << 20
)

// request is recall.status on the broker's socket; the broker knows the caller by its uid.
const request = `{"v":1,"op":"call","action":"recall.status","params":{}}` + "\n"

// Socket is the Source that asks the broker on the Unix socket at path.
func Socket(path string) Source {
	return func(ctx context.Context) ([]Record, error) {
		ctx, cancel := context.WithTimeout(ctx, readTimeout)
		defer cancel()
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
		if err != nil {
			return nil, fmt.Errorf("the broker's socket: %w", err)
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		if _, err := io.WriteString(conn, request); err != nil {
			return nil, fmt.Errorf("ask the broker: %w", err)
		}
		line, err := bufio.NewReader(io.LimitReader(conn, maxAnswer)).ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("the broker's answer: %w", err)
		}
		return parse(line)
	}
}

func parse(line []byte) ([]Record, error) {
	var got struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Result struct {
			Result struct {
				Recalls []Record `json:"recalls"`
			} `json:"result"`
		} `json:"result"`
	}
	if err := json.Unmarshal(line, &got); err != nil {
		return nil, errors.New("the broker's answer is not one JSON object")
	}
	if !got.OK {
		return nil, fmt.Errorf("the broker refuses recall.status: %q", got.Error)
	}
	records := got.Result.Result.Recalls
	if records == nil {
		return nil, errors.New("the broker's answer has no list of recalls")
	}
	for _, r := range records {
		if r.Recall == "" || (r.Problem == "" && r.Addressed == nil) {
			// an addressed caller reads only its own part: the controller must not be one
			return nil, errors.New("a recall in the answer names nobody: the controller's profile must not be addressed")
		}
	}
	return records, nil
}
