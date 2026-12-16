//go:build !race

package node

// raceDetectorEnabled reports whether tests run under -race, where instrumentation
// inflates heap allocation counts and makes allocation ceilings meaningless.
const raceDetectorEnabled = false
