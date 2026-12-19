package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	mailcheck "github.com/systeampl/mailops/pkg/mailops"
)

func TestNormalizeWatchConfig(t *testing.T) {
	tests := []struct {
		name          string
		enabled       bool
		untilOK       bool
		interval      time.Duration
		maxIterations int
		wantEnabled   bool
		wantErr       string
	}{
		{name: "disabled", interval: 5 * time.Second},
		{name: "disabled ignores zero interval", interval: 0},
		{name: "watch", enabled: true, interval: time.Second, wantEnabled: true},
		{name: "until-ok implies watch", untilOK: true, interval: time.Second, wantEnabled: true},
		{name: "zero interval", enabled: true, interval: 0, wantErr: "--interval must be greater than zero"},
		{name: "negative interval with until-ok", untilOK: true, interval: -time.Second, wantErr: "--interval must be greater than zero"},
		{name: "negative iterations", enabled: true, interval: time.Second, maxIterations: -1, wantErr: "--max-iterations cannot be negative"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg, err := normalizeWatchConfig(test.enabled, test.untilOK, test.interval, 0, test.maxIterations)
			if test.wantErr != "" {
				if err == nil || err.Error() != test.wantErr {
					t.Fatalf("err = %v, want %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Enabled != test.wantEnabled || cfg.UntilOK != test.untilOK {
				t.Fatalf("cfg = %#v", cfg)
			}
		})
	}
}

type fakeWatchClock struct {
	now    time.Time
	sleeps []time.Duration
	cancel context.CancelFunc
	// cancelOnSleep cancels the context on the given sleep call (1-based).
	cancelOnSleep int
}

func (c *fakeWatchClock) clock() watchClock {
	return watchClock{
		now: func() time.Time { return c.now },
		sleep: func(ctx context.Context, d time.Duration) bool {
			c.sleeps = append(c.sleeps, d)
			if c.cancelOnSleep > 0 && len(c.sleeps) == c.cancelOnSleep {
				c.cancel()
				return false
			}
			c.now = c.now.Add(d)
			return true
		},
	}
}

// scriptedRun returns the exit codes in order, repeating the last one.
func scriptedRun(codes ...int) (watchRun, *int) {
	calls := 0
	return func(context.Context) ([]mailcheck.Report, int) {
		code := codes[len(codes)-1]
		if calls < len(codes) {
			code = codes[calls]
		}
		calls++
		return []mailcheck.Report{{Domain: "example.com"}}, code
	}, &calls
}

type emitted struct {
	iteration int
	code      int
}

func recordEmit(out *[]emitted) watchEmit {
	return func(iteration int, _ time.Time, _ []mailcheck.Report, code int) {
		*out = append(*out, emitted{iteration, code})
	}
}

func TestWatchLoopMaxIterationsReturnsLastExitCode(t *testing.T) {
	clock := &fakeWatchClock{now: time.Unix(0, 0)}
	run, calls := scriptedRun(0, 0, 1)
	var got []emitted
	code, err := watchLoop(context.Background(), watchConfig{Enabled: true, Interval: 2 * time.Second, MaxIterations: 3}, clock.clock(), run, recordEmit(&got))
	if err != nil || code != 1 {
		t.Fatalf("code = %d, err = %v", code, err)
	}
	if *calls != 3 || len(got) != 3 || got[2].iteration != 3 {
		t.Fatalf("calls = %d, emitted = %#v", *calls, got)
	}
	if len(clock.sleeps) != 2 || clock.sleeps[0] != 2*time.Second {
		t.Fatalf("sleeps = %#v", clock.sleeps)
	}
}

func TestWatchLoopUntilOKStopsWhenHealthy(t *testing.T) {
	clock := &fakeWatchClock{now: time.Unix(0, 0)}
	run, calls := scriptedRun(1, 1, 0, 1)
	var got []emitted
	code, err := watchLoop(context.Background(), watchConfig{Enabled: true, UntilOK: true, Interval: time.Second}, clock.clock(), run, recordEmit(&got))
	if err != nil || code != 0 || *calls != 3 || len(got) != 3 {
		t.Fatalf("code = %d, err = %v, calls = %d, emitted = %#v", code, err, *calls, got)
	}
}

func TestWatchLoopUntilOKMaxIterationsUnhealthy(t *testing.T) {
	clock := &fakeWatchClock{now: time.Unix(0, 0)}
	run, _ := scriptedRun(2)
	code, err := watchLoop(context.Background(), watchConfig{Enabled: true, UntilOK: true, Interval: time.Second, MaxIterations: 2}, clock.clock(), run, recordEmit(&[]emitted{}))
	if code != 2 || err == nil || err.Error() != "condition not healthy after 2 iteration(s)" {
		t.Fatalf("code = %d, err = %v", code, err)
	}
}

func TestWatchLoopTimeout(t *testing.T) {
	clock := &fakeWatchClock{now: time.Unix(0, 0)}
	run, calls := scriptedRun(1)
	code, err := watchLoop(context.Background(), watchConfig{Enabled: true, UntilOK: true, Interval: 5 * time.Second, Timeout: 12 * time.Second}, clock.clock(), run, recordEmit(&[]emitted{}))
	if code != 1 || err == nil || err.Error() != "condition not healthy before timeout" {
		t.Fatalf("code = %d, err = %v", code, err)
	}
	// Runs at t=0, 5s and 10s; the next run at 15s would pass the 12s deadline.
	if *calls != 3 {
		t.Fatalf("calls = %d", *calls)
	}

	clock = &fakeWatchClock{now: time.Unix(0, 0)}
	run, _ = scriptedRun(1)
	code, err = watchLoop(context.Background(), watchConfig{Enabled: true, Interval: 5 * time.Second, Timeout: 12 * time.Second}, clock.clock(), run, recordEmit(&[]emitted{}))
	if code != 1 || err != nil {
		t.Fatalf("plain watch timeout: code = %d, err = %v", code, err)
	}
}

func TestWatchLoopInterruptDuringSleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := &fakeWatchClock{now: time.Unix(0, 0), cancel: cancel, cancelOnSleep: 2}
	run, calls := scriptedRun(0, 1)
	var got []emitted
	code, err := watchLoop(ctx, watchConfig{Enabled: true, Interval: time.Second}, clock.clock(), run, recordEmit(&got))
	if err != nil || code != 1 || *calls != 2 || len(got) != 2 {
		t.Fatalf("code = %d, err = %v, calls = %d, emitted = %#v", code, err, *calls, got)
	}
}

func TestWatchLoopInterruptDuringRunDiscardsPartialIteration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := &fakeWatchClock{now: time.Unix(0, 0)}
	calls := 0
	run := func(context.Context) ([]mailcheck.Report, int) {
		calls++
		if calls == 2 {
			cancel()
			return nil, 2
		}
		return []mailcheck.Report{{Domain: "example.com"}}, 0
	}
	var got []emitted
	code, err := watchLoop(ctx, watchConfig{Enabled: true, Interval: time.Second}, clock.clock(), run, recordEmit(&got))
	if err != nil || code != 0 || len(got) != 1 {
		t.Fatalf("code = %d, err = %v, emitted = %#v", code, err, got)
	}
}

func TestWatchEmitterText(t *testing.T) {
	var buf bytes.Buffer
	rendered := 0
	emit := watchEmitter(&buf, outputText, func(reports []mailcheck.Report) {
		rendered += len(reports)
		buf.WriteString("REPORT\n")
	})
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.Local)
	emit(1, at, []mailcheck.Report{{Domain: "example.com"}}, 0)
	emit(2, at.Add(5*time.Second), []mailcheck.Report{{Domain: "example.com"}}, 1)
	want := "[2026-12-19 10:00:00] iteration 1\n\nREPORT\n\n[2026-12-19 10:00:05] iteration 2\n\nREPORT\n"
	if buf.String() != want || rendered != 2 {
		t.Fatalf("output = %q", buf.String())
	}
}

func TestWatchEmitterJSONLines(t *testing.T) {
	var buf bytes.Buffer
	emit := watchEmitter(&buf, outputJSON, nil)
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	emit(1, at, []mailcheck.Report{{Domain: "example.com"}}, 1)
	emit(2, at, []mailcheck.Report{{Domain: "example.com"}}, 0)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %q", lines)
	}
	var first struct {
		Timestamp string             `json:"timestamp"`
		Iteration int                `json:"iteration"`
		Healthy   bool               `json:"healthy"`
		Reports   []mailcheck.Report `json:"reports"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.Timestamp != "2026-12-19T10:00:00Z" || first.Iteration != 1 || first.Healthy || len(first.Reports) != 1 || first.Reports[0].Domain != "example.com" {
		t.Fatalf("first = %#v", first)
	}
}

func TestWatchEmitterYAMLDocuments(t *testing.T) {
	var buf bytes.Buffer
	emit := watchEmitter(&buf, outputYAML, nil)
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	emit(1, at, []mailcheck.Report{{Domain: "example.com"}}, 1)
	emit(2, at, []mailcheck.Report{{Domain: "example.com"}}, 0)
	decoder := yaml.NewDecoder(&buf)
	var iterations []int
	for {
		var doc struct {
			Iteration int  `yaml:"iteration"`
			Healthy   bool `yaml:"healthy"`
			Reports   []struct {
				Domain string `yaml:"domain"`
			} `yaml:"reports"`
		}
		if err := decoder.Decode(&doc); err != nil {
			break
		}
		if len(doc.Reports) != 1 || doc.Reports[0].Domain != "example.com" || doc.Healthy != (doc.Iteration == 2) {
			t.Fatalf("doc = %#v", doc)
		}
		iterations = append(iterations, doc.Iteration)
	}
	if len(iterations) != 2 || iterations[0] != 1 || iterations[1] != 2 {
		t.Fatalf("iterations = %#v", iterations)
	}
}
