package main

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"
)

func probeTimeout(r *http.Request, fallback time.Duration) (time.Duration, error) {
	value := r.Header.Get("X-Timeout")
	if value == "" {
		return fallback, nil
	}
	seconds, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("could not parse X-Timeout: %w", err)
	}
	if seconds <= 0 || seconds > math.MaxInt64/int64(time.Second) {
		return 0, fmt.Errorf("X-Timeout must be positive and fit in a duration")
	}
	return time.Duration(seconds) * time.Second, nil
}
