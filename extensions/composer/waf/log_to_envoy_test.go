// Copyright Built On Envoy
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package waf

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared"
	"github.com/envoyproxy/envoy/source/extensions/dynamic_modules/sdk/go/shared/mocks"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/sys/unix"

	"github.com/tetratelabs/built-on-envoy/extensions/composer/waf/logger"
)

// captureStderr returns what is written to the process's stderr while fn runs. The WAF's logger writes to the stderr
// file it opened when it was built, so the descriptor itself is redirected.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	saved, err := unix.Dup(2)
	require.NoError(t, err)
	require.NoError(t, unix.Dup2(int(w.Fd()), 2)) //nolint:gosec // a file descriptor fits in an int
	read := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(r)
		read <- b
	}()
	func() {
		defer func() {
			_ = unix.Dup2(saved, 2)
			_ = unix.Close(saved)
			_ = w.Close()
		}()
		fn()
	}()
	out := <-read
	_ = r.Close()
	return string(out)
}

// requireStderrEntry requires a zap entry with msg on stderr, in the format the WAF has always written there: one JSON
// line with its own time and level.
func requireStderrEntry(t *testing.T, stderr, msg, level string) {
	t.Helper()
	for line := range strings.SplitSeq(stderr, "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["msg"] == msg {
			require.Equal(t, level, entry["level"])
			require.Contains(t, entry, "ts")
			return
		}
	}
	require.Failf(t, "no stderr entry", "msg %q not in %q", msg, stderr)
}

// newLogTestConfigHandle returns a filter config handle that takes every Log call except one whose message contains
// marker: that one fails the test unless an expectation set later takes it. expect sets the expectations of
// waf_config_load_failed, which must come before the catch-all metric definitions.
func newLogTestConfigHandle(ctrl *gomock.Controller, marker string, expect func(*mocks.MockHttpFilterConfigHandle)) *mocks.MockHttpFilterConfigHandle {
	h := mocks.NewMockHttpFilterConfigHandle(ctrl)
	h.EXPECT().Log(gomock.Any(), gomock.Any(), gomock.Cond(func(arg any) bool { return !mentions(arg, marker) })).AnyTimes()
	expect(h)
	h.EXPECT().DefineCounter(gomock.Any(), gomock.Any()).Return(shared.MetricID(1), shared.MetricsSuccess).AnyTimes()
	h.EXPECT().DefineCounter(gomock.Any()).Return(shared.MetricID(1), shared.MetricsSuccess).AnyTimes()
	h.EXPECT().DefineHistogram(gomock.Any()).Return(shared.MetricID(2), shared.MetricsSuccess).AnyTimes()
	h.EXPECT().DefineGauge(gomock.Any()).Return(shared.MetricID(3), shared.MetricsSuccess).AnyTimes()
	return h
}

// logToEnvoyConfig is a filter configuration with log_to_envoy set to setting, or without it when setting is nil.
func logToEnvoyConfig(t *testing.T, setting any) []byte {
	t.Helper()
	m := map[string]any{"directives": []string{"SecRuleEngine On"}}
	if setting != nil {
		m["log_to_envoy"] = setting
	}
	b, err := json.Marshal(m)
	require.NoError(t, err)
	return b
}

func createWithLogToEnvoy(t *testing.T, h shared.HttpFilterConfigHandle, setting any) {
	t.Helper()
	_, err := (&wafPluginConfigFactory{}).Create(h, logToEnvoyConfig(t, setting))
	stderrLogOnCleanup(t)
	require.NoError(t, err)
}

// mentions says whether a Log argument contains marker. gomock gives the matcher of the last argument the variadic
// arguments one by one, and then, when that fails, all of them as one slice.
func mentions(arg any, marker string) bool {
	switch v := arg.(type) {
	case string:
		return strings.Contains(v, marker)
	case []any:
		for _, e := range v {
			if mentions(e, marker) {
				return true
			}
		}
	}
	return false
}

func containing(marker string) gomock.Matcher {
	return gomock.Cond(func(arg any) bool {
		s, ok := arg.(string)
		return ok && strings.Contains(s, marker)
	})
}

func Test_LogToEnvoyOff(t *testing.T) {
	for name, setting := range map[string]any{"absent": nil, "false": false} {
		t.Run(name, func(t *testing.T) {
			logger.UseEnvoyLog(nil)
			marker := "log-to-envoy-off-" + name
			audit := `waf-audit {"m":"` + marker + `"}`
			h := newLogTestConfigHandle(gomock.NewController(t), marker, expectConfigLoaded)
			// The audit writer's line goes through the handle without the setting.
			h.EXPECT().Log(shared.LogLevelInfo, "%s", audit).Times(1)

			stderr := captureStderr(t, func() {
				createWithLogToEnvoy(t, h, setting)
				logger.GetLogger().Warn(marker)
				logger.LogLine(shared.LogLevelInfo, audit)
			})
			requireStderrEntry(t, stderr, marker, "warn")
			require.NotContains(t, stderr, "waf-audit")
		})
	}
}

func Test_LogToEnvoyOn(t *testing.T) {
	logger.UseEnvoyLog(nil)
	const marker = "log-to-envoy-on"
	h := newLogTestConfigHandle(gomock.NewController(t), marker, expectConfigLoaded)
	h.EXPECT().Log(shared.LogLevelWarn, "%s", containing(marker+" warn")).Times(1)
	h.EXPECT().Log(shared.LogLevelError, "%s", containing(marker+" error")).Times(1)

	stderr := captureStderr(t, func() {
		createWithLogToEnvoy(t, h, true)
		logger.GetLogger().Warn(marker + " warn")
		logger.GetLogger().Error(marker + " error")
	})
	require.NotContains(t, stderr, marker)
}

func Test_LogToEnvoyStaysOn(t *testing.T) {
	logger.UseEnvoyLog(nil)
	const marker = "log-to-envoy-stays-on"
	ctrl := gomock.NewController(t)
	// A later configuration with true keeps it on, and one without the setting, or with false, does not turn it off.
	// Each Create installs its handle.
	var last *mocks.MockHttpFilterConfigHandle
	stderr := captureStderr(t, func() {
		for _, setting := range []any{true, true, nil, false} {
			last = newLogTestConfigHandle(ctrl, marker, expectConfigLoaded)
			createWithLogToEnvoy(t, last, setting)
		}
		last.EXPECT().Log(shared.LogLevelWarn, "%s", containing(marker)).Times(1)
		logger.GetLogger().Warn(marker)
	})
	require.NotContains(t, stderr, marker)
}

func Test_LogToEnvoyPerRouteIgnored(t *testing.T) {
	logger.UseEnvoyLog(nil)
	const marker = "log-to-envoy-per-route"
	h := newLogTestConfigHandle(gomock.NewController(t), marker, expectConfigLoaded)

	stderr := captureStderr(t, func() {
		createWithLogToEnvoy(t, h, nil)
		_, err := (&wafPluginConfigFactory{}).CreatePerRoute(logToEnvoyConfig(t, true))
		require.NoError(t, err)
		logger.GetLogger().Warn(marker)
	})
	requireStderrEntry(t, stderr, marker, "warn")
}

func Test_LogToEnvoyNotBoolean(t *testing.T) {
	logger.UseEnvoyLog(nil)
	const marker = "log-to-envoy-not-boolean"
	h := newLogTestConfigHandle(gomock.NewController(t), marker, func(h *mocks.MockHttpFilterConfigHandle) {
		expectConfigLoadFailed(h, "config")
	})

	stderr := captureStderr(t, func() {
		_, err := (&wafPluginConfigFactory{}).Create(h, logToEnvoyConfig(t, "true"))
		stderrLogOnCleanup(t)
		require.ErrorContains(t, err, "failed to unmarshal config")
		logger.GetLogger().Warn(marker)
	})
	requireStderrEntry(t, stderr, marker, "warn")
}
