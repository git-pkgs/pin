package main

import (
	"testing"
	"time"
)

func TestBuildDateUsesSourceDateEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1764547200")
	t.Setenv("TZ", "America/Los_Angeles")

	got, err := buildDate()
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2025, time.December, 1, 0, 0, 0, 0, time.UTC)
	if !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("buildDate() = %v, want %v", got, want)
	}
}

func TestBuildDateRejectsInvalidEpoch(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "yesterday")

	if _, err := buildDate(); err == nil {
		t.Error("buildDate() accepted a non-numeric SOURCE_DATE_EPOCH")
	}
}

func TestBuildDateDefaultsToNow(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "")

	got, err := buildDate()
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(got) > time.Minute || got.Location() != time.UTC {
		t.Errorf("buildDate() = %v, want the current time in UTC", got)
	}
}
