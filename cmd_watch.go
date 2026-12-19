package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"gopkg.in/yaml.v3"

	mailcheck "github.com/systeampl/mailops/pkg/mailops"
)

type watchConfig struct {
	Enabled       bool
	UntilOK       bool
	Interval      time.Duration
	Timeout       time.Duration
	MaxIterations int
}

func normalizeWatchConfig(enabled, untilOK bool, interval, timeout time.Duration, maxIterations int) (watchConfig, error) {
	if untilOK {
		enabled = true
	}
	if enabled && interval <= 0 {
		return watchConfig{}, fmt.Errorf("--interval must be greater than zero")
	}
	if maxIterations < 0 {
		return watchConfig{}, fmt.Errorf("--max-iterations cannot be negative")
	}
	return watchConfig{
		Enabled:       enabled,
		UntilOK:       untilOK,
		Interval:      interval,
		Timeout:       timeout,
		MaxIterations: maxIterations,
	}, nil
}

// watchRun runs one check iteration and returns its reports and exit code.
type watchRun func(ctx context.Context) ([]mailcheck.Report, int)

// watchEmit renders one completed iteration.
type watchEmit func(iteration int, at time.Time, reports []mailcheck.Report, exitCode int)

// watchClock abstracts time so the loop can be tested without real sleeps.
type watchClock struct {
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) bool
}

func realWatchClock() watchClock {
	return watchClock{
		now: time.Now,
		sleep: func(ctx context.Context, d time.Duration) bool {
			timer := time.NewTimer(d)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return false
			case <-timer.C:
				return true
			}
		},
	}
}

// watchLoop reruns the check until it is interrupted, reaches --max-iterations
// or --watch-timeout, or (with --until-ok) becomes healthy. It returns the exit
// code of the last completed iteration and, for an --until-ok watch that ended
// unhealthy, an error describing why. An iteration cut short by cancellation is
// discarded so its partial results never reach the output.
func watchLoop(ctx context.Context, cfg watchConfig, clock watchClock, run watchRun, emit watchEmit) (int, error) {
	deadline := time.Time{}
	if cfg.Timeout > 0 {
		deadline = clock.now().Add(cfg.Timeout)
	}
	lastCode := 0
	iteration := 0
	for {
		if ctx.Err() != nil {
			return lastCode, nil
		}
		reports, code := run(ctx)
		if ctx.Err() != nil {
			return lastCode, nil
		}
		iteration++
		lastCode = code
		healthy := code == 0
		emit(iteration, clock.now(), reports, code)
		if cfg.UntilOK && healthy {
			return code, nil
		}
		if cfg.MaxIterations > 0 && iteration >= cfg.MaxIterations {
			if cfg.UntilOK && !healthy {
				return code, fmt.Errorf("condition not healthy after %d iteration(s)", iteration)
			}
			return code, nil
		}
		if !deadline.IsZero() && clock.now().Add(cfg.Interval).After(deadline) {
			if cfg.UntilOK && !healthy {
				return code, fmt.Errorf("condition not healthy before timeout")
			}
			return code, nil
		}
		if !clock.sleep(ctx, cfg.Interval) {
			return lastCode, nil
		}
	}
}

// watchEmitter renders iterations to w. Text output gets a timestamped header
// followed by the normal terminal report; JSON emits one compact object per
// line and YAML one document per iteration, each wrapping the reports.
func watchEmitter(w io.Writer, format outputFormat, renderText func([]mailcheck.Report)) watchEmit {
	return func(iteration int, at time.Time, reports []mailcheck.Report, exitCode int) {
		envelope := map[string]any{
			"timestamp": at.UTC().Format(time.RFC3339),
			"iteration": iteration,
			"healthy":   exitCode == 0,
			"reports":   reports,
		}
		switch format {
		case outputJSON:
			if err := json.NewEncoder(w).Encode(envelope); err != nil {
				fatal(err.Error())
			}
		case outputYAML:
			data, err := yaml.Marshal(envelope)
			if err != nil {
				fatal(err.Error())
			}
			if _, err := fmt.Fprintf(w, "---\n%s", data); err != nil {
				fatal(err.Error())
			}
		default:
			if iteration > 1 {
				fmt.Fprintln(w)
			}
			fmt.Fprintf(w, "[%s] iteration %d\n\n", at.Format("2006-01-02 15:04:05"), iteration)
			renderText(reports)
		}
	}
}
