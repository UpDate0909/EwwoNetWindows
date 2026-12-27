package amneziawg

import (
	"testing"
)

type panickingFdPeeker struct{}

func (panickingFdPeeker) PeekLookAtSocketFd4() (int, error) {
	panic("nil ipv4 conn")
}

func (panickingFdPeeker) PeekLookAtSocketFd6() (int, error) {
	panic("nil ipv6 conn")
}

func TestSafePeekSocketFdRecoversPanics(t *testing.T) {
	var p panickingFdPeeker
	if fd, err := safePeekSocketFd4(p); err == nil || fd != 0 {
		t.Fatalf("expected recovered error from safePeekSocketFd4, got fd=%d err=%v", fd, err)
	}
	if fd, err := safePeekSocketFd6(p); err == nil || fd != 0 {
		t.Fatalf("expected recovered error from safePeekSocketFd6, got fd=%d err=%v", fd, err)
	}
}
