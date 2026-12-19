package db

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	_ "time/tzdata"
)

var ErrPatchAction = errors.New("invalid patch action")

type patchActionError string

func (e patchActionError) Error() string { return string(e) }
func (e patchActionError) Unwrap() error { return ErrPatchAction }
func PatchActionCode(err error) string {
	var e patchActionError
	if errors.As(err, &e) {
		return string(e)
	}
	return ""
}

type RolloutStep struct {
	Percentage      float64 `json:"percentage"`
	DurationMinutes *int64  `json:"duration_minutes,omitempty"`
}

type RolloutRequest struct {
	Platforms     []string      `json:"platforms,omitempty"`
	Percentage    *float64      `json:"rollout_percentage,omitempty"`
	Steps         []RolloutStep `json:"rollout_steps,omitempty"`
	PauseWeekends *bool         `json:"rollout_pause_weekends,omitempty"`
	Timezone      *string       `json:"rollout_timezone,omitempty"`
}

// A schedule stores the first deadline. Later deadlines follow from the previous
// one, so downtime and the frequency of device checks don't delay advancement.
type PatchRollout struct {
	Percentage    float64       `json:"rollout_percentage"`
	Steps         []RolloutStep `json:"rollout_steps,omitempty"`
	NextStepAt    *time.Time    `json:"rollout_next_step_at,omitempty"`
	PauseWeekends bool          `json:"rollout_pause_weekends"`
	Timezone      string        `json:"rollout_timezone"`
}

func RolloutBasisPoints(p float64) (int, error) {
	b := math.Round(p * 100)
	if !(b >= 1 && b <= 10000) || b/100 != p {
		return 0, patchActionError("patch_rollout_malformed_request_body")
	}
	return int(b), nil
}

func (r RolloutRequest) validate(action string) error {
	bad := patchActionError("patch_rollout_malformed_request_body")
	if r.Platforms != nil && len(r.Platforms) == 0 {
		return bad
	}
	seen := map[string]bool{}
	for _, p := range r.Platforms {
		if !patchPlatform(p) || seen[p] {
			return patchActionError("patch_platform_not_found")
		}
		seen[p] = true
	}
	if action != "rollout" && action != "promote" {
		if r.Steps != nil || r.Percentage != nil || r.Timezone != nil || r.PauseWeekends != nil {
			return bad
		}
		return nil
	}
	if r.Steps == nil {
		if r.Timezone != nil || r.PauseWeekends != nil {
			return bad
		}
		if r.Percentage != nil {
			_, err := RolloutBasisPoints(*r.Percentage)
			return err
		}
		if action != "promote" {
			return bad
		}
		return nil
	}
	if r.Percentage != nil || len(r.Steps) < 2 || len(r.Steps) > 10 {
		return bad
	}
	if r.Timezone != nil {
		if *r.Timezone == "" || *r.Timezone == "Local" {
			return bad
		}
		if _, err := time.LoadLocation(*r.Timezone); err != nil {
			return bad
		}
	}
	previous := 0
	for i, s := range r.Steps {
		b, err := RolloutBasisPoints(s.Percentage)
		if err != nil || b <= previous {
			return bad
		}
		previous = b
		if i == len(r.Steps)-1 {
			if b != 10000 || s.DurationMinutes != nil {
				return bad
			}
		} else if s.DurationMinutes == nil || *s.DurationMinutes < 1 || *s.DurationMinutes > math.MaxInt64/int64(time.Minute) {
			return bad
		}
	}
	return nil
}

func (r RolloutRequest) start(now time.Time, current float64) (PatchRollout, error) {
	v := PatchRollout{Percentage: 100, Timezone: "UTC"}
	if r.Percentage != nil {
		v.Percentage = *r.Percentage
	}
	if r.Steps != nil {
		if r.Timezone != nil {
			v.Timezone = *r.Timezone
		}
		v.PauseWeekends = r.PauseWeekends != nil && *r.PauseWeekends
		v.Steps = r.Steps
		for len(v.Steps) > 1 && v.Steps[0].Percentage < current {
			v.Steps = v.Steps[1:]
		}
		if len(v.Steps) < 2 {
			return v, patchActionError("rollout_steps_already_passed")
		}
		if err := v.activate(now); err != nil {
			return v, err
		}
	}
	if v.Percentage < current {
		return v, patchActionError("rollout_percentage_lower")
	}
	return v, nil
}

func (v *PatchRollout) activate(at time.Time) error {
	v.Percentage = v.Steps[0].Percentage
	if len(v.Steps) == 1 {
		v.Steps = nil
		v.NextStepAt = nil
		return nil
	}
	if v.Steps[0].DurationMinutes == nil {
		return errors.New("missing rollout duration")
	}
	duration := time.Duration(*v.Steps[0].DurationMinutes) * time.Minute
	next := at.Add(duration)
	if v.PauseWeekends {
		zone, err := time.LoadLocation(v.Timezone)
		if err != nil {
			return err
		}
		local := next.In(zone)
		if day := local.Weekday(); day == time.Saturday || day == time.Sunday {
			// A deadline that falls on a weekend waits for local Monday midnight.
			days := 1
			if day == time.Saturday {
				days = 2
			}
			next = time.Date(local.Year(), local.Month(), local.Day()+days, 0, 0, 0, 0, zone)
		}
	}
	utc := next.UTC()
	v.NextStepAt = &utc
	return nil
}

func activeRollout(raw string, now time.Time) (PatchRollout, error) {
	if raw == "" {
		return PatchRollout{Percentage: 100, Timezone: "UTC"}, nil
	}
	var v PatchRollout
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return v, err
	}
	for v.NextStepAt != nil && !now.Before(*v.NextStepAt) {
		if len(v.Steps) < 2 {
			return v, errors.New("missing rollout steps")
		}
		v.Steps = v.Steps[1:]
		if err := v.activate(*v.NextStepAt); err != nil {
			return v, err
		}
	}
	_, err := RolloutBasisPoints(v.Percentage)
	return v, err
}

// The cohort stays fixed as percentages increase and linked platforms join.
func rolloutEligible(app string, release, channel int, client string, p float64) bool {
	if p == 100 {
		return true
	}
	if strings.TrimSpace(client) == "" {
		return false
	}
	basis, err := RolloutBasisPoints(p)
	if err != nil {
		return false
	}
	hash := sha256.Sum256([]byte(fmt.Sprintf("%s/%d/%d/%s", app, release, channel, client)))
	return int(binary.BigEndian.Uint64(hash[:8])%10000) < basis
}
