//go:build linux

package edge

import (
	"encoding/json"
	"testing"
	"time"
)

func TestHostLoadReportIsValidJSONWithRealNumbers(t *testing.T) {
	h := newHostLoad()
	h.Report() // the first sample only sets the baseline
	time.Sleep(1100 * time.Millisecond)
	var r hostLoadReport
	if err := json.Unmarshal(h.Report(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Cores < 1 || r.CPU < 0 || r.CPU > 100.5 || r.MemAvail <= 0 || r.MemAvail > 100 || r.Up < 1 {
		t.Fatalf("implausible report %+v", r)
	}
}

func TestHostLoadReportFitsTheFrame(t *testing.T) {
	if n := len(newHostLoad().Report()); n == 0 || n > 256 {
		t.Fatalf("report is %d bytes, want 1..256", n)
	}
}
