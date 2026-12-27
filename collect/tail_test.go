package collect

import (
	"strings"
	"testing"
)

func TestTheTailStartsWithAWholeWord(t *testing.T) {
	const secret = "Hq7#vLp2!mZr9Qx"
	for after := maxTail - len(secret); after < maxTail; after++ {
		var kept tail
		_, _ = kept.Write([]byte(strings.Repeat("x", 5000) + secret + strings.Repeat("y", after-20) + " it stopped\n"))
		if got := kept.last(); strings.Contains(got, secret[len(secret)-4:]) || !strings.Contains(got, "it stopped") {
			t.Errorf("%d: %.60s", after, got)
		}
	}
}
