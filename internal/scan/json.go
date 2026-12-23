package scan

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// jsonPoint is one string or number leaf in a JSON body.
type jsonPoint struct {
	path  string
	value string
	set   func(v string) []byte
}

// jsonPoints finds leaves whose value can be replaced with a string. It keeps
// the document's shape and only rewrites the one leaf.
func jsonPoints(body []byte) []jsonPoint {
	var root any
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if d.Decode(&root) != nil {
		return nil
	}
	var out []jsonPoint
	var walk func(node any, path string, assign func(string))
	walk = func(node any, path string, assign func(string)) {
		switch t := node.(type) {
		case map[string]any:
			for k, v := range t {
				k, v := k, v
				walk(v, path+"."+k, func(s string) { t[k] = s })
			}
		case []any:
			for i, v := range t {
				i, v := i, v
				walk(v, path+"["+strconv.Itoa(i)+"]", func(s string) { t[i] = s })
			}
		case string, json.Number:
			cur := ""
			switch v := node.(type) {
			case string:
				cur = v
			case json.Number:
				cur = v.String()
			}
			out = append(out, jsonPoint{path, cur, func(v string) []byte {
				assign(v)
				b, _ := json.Marshal(root)
				assign(cur) // restore for the next point
				return b
			}})
		}
	}
	walk(root, "", nil)
	return out
}
