// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package fast

import "unsafe"

func Next(p *byte, off uintptr) *byte {
	return (*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(p)) + off))
}
