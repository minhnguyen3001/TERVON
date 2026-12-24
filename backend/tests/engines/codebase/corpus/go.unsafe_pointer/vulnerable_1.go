// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package fast

import "unsafe"

func AsInt(f *float64) *int64 {
	return (*int64)(unsafe.Pointer(f))
}
