package platform

import (
	"errors"
	"testing"
)

func TestUnavailableIsExplicit(t *testing.T) {
	adapter, err := Open()
	if adapter != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v %v", adapter, err)
	}
}
