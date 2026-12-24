// SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.
package fast

import u "unsafe"

func Bytes(s *string) *[]byte {
	return (*[]byte)(u.Pointer(s))
}
