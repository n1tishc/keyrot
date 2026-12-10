//go:build race

package program

// raceEnabled: the race detector slows code 5-10x, so timing assertions are skipped.
const raceEnabled = true
