package report

import (
	"io"
	"testing"
	"time"
)

// BenchmarkBuffered10k measures the memory the sorted writers hold for
// 10,000 records.
func BenchmarkBuffered10k(b *testing.B) {
	rs := csvResults()
	for b.Loop() {
		t := NewTable(io.Discard, TableOptions{})
		c := NewCSV(io.Discard, CSVOptions{Order: OrderBest})
		for i := range 10000 {
			r := rs[i%len(rs)]
			t.Write(r)
			c.Write(r)
		}
		t.Flush(Finish{Elapsed: time.Second})
		c.Flush(Finish{Elapsed: time.Second})
	}
}
