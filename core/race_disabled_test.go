//go:build !race

package core

// raceDetectorEnabled reports whether tests run under -race, where instrumentation
// slows execution and makes wall-clock ceilings depend on the speed of the machine.
const raceDetectorEnabled = false
