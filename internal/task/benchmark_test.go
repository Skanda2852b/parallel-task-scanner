package task

import (
    "fmt"
    "runtime"
    "testing"
)

func BenchmarkSerial(b *testing.B) {
    tasks := PrimeGenerator(1000)()
    b.ResetTimer()
    for i := 0; i < b.N; i++ {
        RunSerial(tasks)
    }
}

func BenchmarkParallel(b *testing.B) {
    tasks := PrimeGenerator(1000)()
    workers := runtime.NumCPU()
    b.ResetTimer()
    for i := 0; i < b.N; i++ {
        RunParallel(tasks, workers)
    }
}

// Example of varying worker count – you can run with -benchtime=1x.
func BenchmarkParallelWorkers(b *testing.B) {
    tasks := PrimeGenerator(1000)()
    for _, workers := range []int{1, 2, 4, 8, 16} {
        b.Run(fmt.Sprintf("workers=%d", workers), func(b *testing.B) {
            for i := 0; i < b.N; i++ {
                RunParallel(tasks, workers)
            }
        })
    }
}
