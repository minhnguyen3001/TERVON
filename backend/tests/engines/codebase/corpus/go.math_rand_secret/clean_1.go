// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package retry

import (
	"math/rand"
	"time"
)

func Jitter(base time.Duration) time.Duration {
	return base + time.Duration(rand.Int63n(int64(base)))
}
