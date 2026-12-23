package proxy

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
)

// frameLog reassembles WebSocket messages from a byte stream. It only
// observes: the relay forwards bytes independently of parsing.
type frameLog struct {
	emit    func(op int, data []byte)
	inflate *inflater
	buf     []byte
	msg     []byte
	op      int
	comp    bool
	broken  bool
}

func (w *frameLog) feed(b []byte) {
	if w.broken {
		return
	}
	w.buf = append(w.buf, b...)
	for {
		if len(w.buf) < 2 {
			return
		}
		fin, rsv1, op := w.buf[0]&0x80 != 0, w.buf[0]&0x40 != 0, int(w.buf[0]&0x0f)
		masked, n, i := w.buf[1]&0x80 != 0, uint64(w.buf[1]&0x7f), 2
		switch n {
		case 126:
			if len(w.buf) < 4 {
				return
			}
			n, i = uint64(binary.BigEndian.Uint16(w.buf[2:])), 4
		case 127:
			if len(w.buf) < 10 {
				return
			}
			n, i = binary.BigEndian.Uint64(w.buf[2:]), 10
		}
		if n > httpmsg.MaxCapture || len(w.msg) > httpmsg.MaxCapture { // stop logging, keep relaying
			w.broken, w.buf, w.msg = true, nil, nil
			w.emit(1, []byte("[Probelight stopped logging this socket: a message was too large]"))
			return
		}
		var key []byte
		if masked {
			if len(w.buf) < i+4 {
				return
			}
			key = w.buf[i : i+4]
			i += 4
		}
		if len(w.buf) < i+int(n) {
			return
		}
		data := append([]byte(nil), w.buf[i:i+int(n)]...)
		if masked {
			for k := range data {
				data[k] ^= key[k&3]
			}
		}
		w.buf = append(w.buf[:0:0], w.buf[i+int(n):]...)
		if op >= 8 {
			w.emit(op, data)
			continue
		}
		if op != 0 {
			w.op, w.comp, w.msg = op, rsv1, nil
		}
		w.msg = append(w.msg, data...)
		if fin {
			m := w.msg
			if w.comp && w.inflate != nil {
				m = w.inflate.message(m)
			}
			w.emit(w.op, m)
			w.msg = nil
		}
	}
}

// inflater decodes permessage-deflate (RFC 7692), carrying the 32 KiB window
// between messages when context takeover is on.
type inflater struct {
	reset  bool
	window []byte
}

func (f *inflater) message(b []byte) []byte {
	src := io.MultiReader(bytes.NewReader(b), bytes.NewReader([]byte{0, 0, 0xff, 0xff, 1, 0, 0, 0xff, 0xff}))
	out, err := io.ReadAll(io.LimitReader(flate.NewReaderDict(src, f.window), httpmsg.MaxCapture))
	if err != nil && len(out) == 0 {
		return b
	}
	if !f.reset {
		f.window = append(f.window, out...)
		if len(f.window) > 32<<10 {
			f.window = append([]byte(nil), f.window[len(f.window)-32<<10:]...)
		}
	}
	return out
}
