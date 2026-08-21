package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"parallel-task-scanner/internal/task"
	"runtime"
	"text/tabwriter"
	"time"
)

func getGenerator(tType string, count int) task.Generator {
	switch tType {
	case "prime":
		return task.PrimeGenerator(count)
	case "hash":
		return task.HashGenerator(count)
	case "fib":
		return task.FibGenerator(count)
	default:
		log.Fatalf("unknown task type: %s", tType)
		return nil
	}
}

func main() {
	// 1. Detect host CPU capabilities
	numCores := runtime.NumCPU()
	defaultWorkers := numCores

	numTasks := flag.Int("tasks", 1000, "number of tasks to process")
	numWorkers := flag.Int("workers", defaultWorkers, "number of worker goroutines (default: host CPU cores)")
	taskType := flag.String("type", "prime", "task type: prime, hash, fib")
	flag.Parse()

	fmt.Printf("[+] Detected Host CPU Cores: %d\n", numCores)
	fmt.Printf("[+] Worker Goroutines Allocated: %d\n\n", *numWorkers)

	// 2. Create task generator based on type
	gen := getGenerator(*taskType, *numTasks)
	tasks := gen()

	// 3. Serial execution run
	fmt.Println("Running serial execution...")
	start := time.Now()
	serialResults := task.RunSerial(tasks)
	serialDur := time.Since(start)

	// 4. Parallel execution run
	fmt.Printf("Running parallel execution (%d workers)...\n", *numWorkers)
	start = time.Now()
	parallelResults := task.RunParallel(tasks, *numWorkers)
	parallelDur := time.Since(start)

	// 5. Verification
	if len(serialResults) != len(parallelResults) {
		log.Fatal("result count mismatch")
	}

	// 6. Calculate metrics
	speedup := float64(serialDur) / float64(parallelDur)
	timeSaved := serialDur - parallelDur

	var serialTps, parallelTps float64
	if serialDur > 0 {
		serialTps = float64(*numTasks) / serialDur.Seconds()
	}
	if parallelDur > 0 {
		parallelTps = float64(*numTasks) / parallelDur.Seconds()
	}

	avgSerialTask := serialDur / time.Duration(*numTasks)
	avgParallelTask := parallelDur / time.Duration(*numTasks)

	// 7. Print side-by-side comparison table
	fmt.Println("\n================================================================================")
	fmt.Printf("           SERIAL vs PARALLEL EXECUTION COMPARISON (-type %s)\n", *taskType)
	fmt.Println("================================================================================")

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "METRIC\tSERIAL EXECUTION\tPARALLEL EXECUTION")
	fmt.Fprintln(w, "------\t----------------\t------------------")
	fmt.Fprintf(w, "Worker Goroutines\t1 (Single-threaded)\t%d Workers (Parallel)\n", *numWorkers)
	fmt.Fprintf(w, "Processed Tasks\t%d tasks\t%d tasks\n", len(serialResults), len(parallelResults))
	fmt.Fprintf(w, "Total Duration\t%v\t%v\n", serialDur, parallelDur)
	fmt.Fprintf(w, "Avg Time Per Task\t%v\t%v\n", avgSerialTask, avgParallelTask)
	fmt.Fprintf(w, "Throughput\t%.0f tasks/sec\t%.0f tasks/sec\n", serialTps, parallelTps)

	if timeSaved > 0 {
		pctFaster := (float64(timeSaved) / float64(serialDur)) * 100
		fmt.Fprintf(w, "Time Saved\t-\t%v (%.1f%% faster)\n", timeSaved, pctFaster)
	} else {
		fmt.Fprintf(w, "Time Overhead\t-\t+%v (channel overhead)\n", -timeSaved)
	}
	fmt.Fprintf(w, "Speedup Factor\t1.00x\t%.2fx\n", speedup)
	w.Flush()

	fmt.Println("--------------------------------------------------------------------------------")
	if speedup > 1.0 {
		fmt.Printf("RESULT: Parallel execution was %.2fx faster using %d workers.\n", speedup, *numWorkers)
	} else {
		fmt.Println("NOTE: Task execution time was smaller than goroutine/channel scheduling overhead.")
		fmt.Println("      Try increasing task count or using CPU-intensive tasks like '-type prime'.")
	}

	// 8. Print Task Volume Scaling Table
	taskSizes := []int{100, 500, 1000, 2000, 5000}
	fmt.Println("\n================================================================================")
	fmt.Printf("           TASK VOLUME SCALING COMPARISON (-type %s, %d workers)\n", *taskType, *numWorkers)
	fmt.Println("================================================================================")

	wScale := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(wScale, "TASKS\tSERIAL TIME\tPARALLEL TIME\tTIME SAVED\tSPEEDUP")
	fmt.Fprintln(wScale, "-----\t-----------\t-------------\t----------\t-------")

	for _, size := range taskSizes {
		genFn := getGenerator(*taskType, size)
		ts := genFn()

		sStart := time.Now()
		task.RunSerial(ts)
		sDur := time.Since(sStart)

		pStart := time.Now()
		task.RunParallel(ts, *numWorkers)
		pDur := time.Since(pStart)

		sp := float64(sDur) / float64(pDur)
		diff := sDur - pDur

		diffStr := ""
		if diff > 0 {
			diffStr = fmt.Sprintf("-%v", diff)
		} else {
			diffStr = fmt.Sprintf("+%v", -diff)
		}

		fmt.Fprintf(wScale, "%d\t%v\t%v\t%s\t%.2fx\n", size, sDur, pDur, diffStr, sp)
	}
	wScale.Flush()
	fmt.Println("--------------------------------------------------------------------------------")
}
