package task

import (
    "crypto/sha256"
    "encoding/hex"
    "fmt"
    "sync"
)

// Task is a unit of work returning a string result.
type Task func() string

// Generator produces a slice of Task functions.
type Generator func() []Task

// PrimeGenerator creates tasks that compute the nth prime (CPU-intensive).
func PrimeGenerator(count int) Generator {
    return func() []Task {
        tasks := make([]Task, count)
        for i := 0; i < count; i++ {
            n := i + 1 // find the (i+1)th prime
            tasks[i] = func() string {
                return fmt.Sprintf("prime(%d)=%d", n, nthPrime(n))
            }
        }
        return tasks
    }
}

// HashGenerator creates tasks that perform multi-round SHA-256 hashing (CPU-intensive).
func HashGenerator(count int) Generator {
    return func() []Task {
        tasks := make([]Task, count)
        for i := 0; i < count; i++ {
            data := fmt.Sprintf("task-%d", i)
            tasks[i] = func() string {
                h := sha256.Sum256([]byte(data))
                for j := 0; j < 1000; j++ {
                    h = sha256.Sum256(h[:])
                }
                return hex.EncodeToString(h[:])
            }
        }
        return tasks
    }
}

// FibGenerator creates tasks that compute Fibonacci numbers recursively (CPU-intensive).
func FibGenerator(count int) Generator {
    return func() []Task {
        tasks := make([]Task, count)
        for i := 0; i < count; i++ {
            n := 22 + (i % 6) // fib(22) to fib(27) recursively
            tasks[i] = func() string {
                return fmt.Sprintf("fib(%d)=%d", n, fibRecursive(n))
            }
        }
        return tasks
    }
}

func fibRecursive(n int) int {
    if n <= 1 {
        return n
    }
    return fibRecursive(n-1) + fibRecursive(n-2)
}

// nthPrime returns the nth prime number (1-indexed).
func nthPrime(n int) int {
    if n < 1 {
        return 0
    }
    count := 0
    num := 2
    for {
        if isPrime(num) {
            count++
            if count == n {
                return num
            }
        }
        num++
    }
}

func isPrime(x int) bool {
    if x < 2 {
        return false
    }
    if x%2 == 0 {
        return x == 2
    }
    for i := 3; i*i <= x; i += 2 {
        if x%i == 0 {
            return false
        }
    }
    return true
}

func fib(n int) int {
    if n <= 1 {
        return n
    }
    a, b := 0, 1
    for i := 2; i <= n; i++ {
        a, b = b, a+b
    }
    return b
}

// RunSerial executes tasks one after another.
func RunSerial(tasks []Task) []string {
    results := make([]string, len(tasks))
    for i, t := range tasks {
        results[i] = t()
    }
    return results
}

// RunParallel executes tasks using a worker pool.
func RunParallel(tasks []Task, numWorkers int) []string {
    if numWorkers < 1 {
        numWorkers = 1
    }
    results := make([]string, len(tasks))
    var wg sync.WaitGroup
    taskCh := make(chan int, len(tasks))
    // Feed indices
    for i := range tasks {
        taskCh <- i
    }
    close(taskCh)

    wg.Add(numWorkers)
    for w := 0; w < numWorkers; w++ {
        go func() {
            defer wg.Done()
            for idx := range taskCh {
                results[idx] = tasks[idx]()
            }
        }()
    }
    wg.Wait()
    return results
}
