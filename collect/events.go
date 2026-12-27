package collect

import (
	"bufio"
	"errors"
	"io"
	"strings"
)

// events reads at most limit bytes of server-sent events and hands over each one until yield returns false.
func events(r io.Reader, limit int64, yield func(name, data string) bool) error {
	lines := bufio.NewScanner(&capped{r, limit})
	lines.Buffer(make([]byte, 0, min(limit, 64<<10)), int(limit))
	name, filled := "", false
	var data strings.Builder
	for lines.Scan() {
		line := strings.TrimSuffix(lines.Text(), "\r")
		if line == "" {
			if filled && !yield(name, data.String()) {
				return nil
			}
			name, filled = "", false
			data.Reset()
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			name = value
		case "data":
			if filled {
				data.WriteByte('\n')
			}
			data.WriteString(value)
			filled = true
		}
	}
	if errors.Is(lines.Err(), bufio.ErrTooLong) {
		return ErrTooLarge
	}
	return lines.Err()
}
