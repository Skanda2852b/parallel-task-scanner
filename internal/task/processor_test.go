package task

import (
	"reflect"
	"testing"
)

func TestRunSerialAndParallel(t *testing.T) {
	gen := PrimeGenerator(20)
	tasks := gen()

	serialResults := RunSerial(tasks)
	parallelResults := RunParallel(tasks, 4)

	if len(serialResults) != len(parallelResults) {
		t.Fatalf("result count mismatch: serial=%d, parallel=%d", len(serialResults), len(parallelResults))
	}

	if !reflect.DeepEqual(serialResults, parallelResults) {
		t.Errorf("results mismatch between serial and parallel run")
	}
}

func TestHashGenerator(t *testing.T) {
	tasks := HashGenerator(5)()
	results := RunSerial(tasks)

	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(results))
	}
	for _, res := range results {
		if len(res) != 64 { // SHA-256 hex string length
			t.Errorf("invalid hash output length: %s", res)
		}
	}
}

func TestFibGenerator(t *testing.T) {
	tasks := FibGenerator(5)()
	results := RunSerial(tasks)

	if len(results) != 5 {
		t.Fatalf("expected 5 results, got %d", len(results))
	}
}
