package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"testing"
)

func TestKnownBad(t *testing.T) {
	var buf bytes.Buffer
	out = json.NewEncoder(&buf)
	if err := scanFile("test", "../../testdata/known-bad.yaml"); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	sc := bufio.NewScanner(&buf)
	for sc.Scan() {
		var f finding
		if err := json.Unmarshal(sc.Bytes(), &f); err != nil {
			t.Fatal(err)
		}
		got[f.Value] = f.Verdict
	}
	want := map[string]string{
		"10.96.0.10":         "ok",
		"05.06.07.08":        "rejected-strict",
		"::ffff:1.2.3.4":     "rejected-strict",
		"2001:db8:0:0::2":    "ok-warning",
		"192.168.0.0/16":     "ok",
		"192.12.2.8/24":      "rejected-strict",
		"172.030.099.099":    "rejected-strict",
		"10.0.0.0/8":         "ok",
		"010.1.0.0/16":       "rejected-strict",
		"0.0.0.0/0":          "ok",
		"169.254.169.254/16": "rejected-strict",
		"::ffff:10.0.0.5":    "rejected-strict",
		"010.0.0.1":          "rejected-strict",
		"{{ .Values.ip }}":   "invalid-always",
		"2001:db8:0:0::5":    "rejected-strict",
	}
	for v, w := range want {
		if got[v] != w {
			t.Errorf("%q: got %q, want %q", v, got[v], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("checked %d values, want %d: %v", len(got), len(want), got)
	}
}
