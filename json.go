package check

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
)

// Unmarshal reads JSON of a stranger with the exact names of its fields, as npm and the assistants do. json.Unmarshal also takes "Scripts"
// for "scripts", so a second field could hide from us what the first one does. Everything else is as in json.Unmarshal.
func Unmarshal(raw []byte, into any) error {
	err := jsonv2.Unmarshal(raw, into, json.DefaultOptionsV1(), jsonv2.MatchCaseInsensitiveNames(false))
	if wrong, ok := errors.AsType[*jsonv2.SemanticError](err); ok {
		return &json.UnmarshalTypeError{Value: wrong.JSONKind.String(), Type: wrong.GoType, Offset: wrong.ByteOffset}
	}
	return err
}

// anyValue reads JSON of any form. A number stays as it is written, because one that is too large for us, such as 1e309, is none to others.
func anyValue(raw []byte) (v any, err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	err = d.Decode(&v)
	return v, err
}
