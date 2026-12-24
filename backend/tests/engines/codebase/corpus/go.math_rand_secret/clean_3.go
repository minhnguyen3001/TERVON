// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package game

import "math/rand"

func Shuffle(cards []int) {
	rand.Shuffle(len(cards), func(i, j int) { cards[i], cards[j] = cards[j], cards[i] })
}
