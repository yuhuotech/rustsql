package rustsql

import (
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"time"
)

const (
	protoVersion   uint16 = 1
	maxPayloadLen  uint32 = 64 * 1024 * 1024
	flagCompressed byte   = 0x01
	flagArrowIPC   byte   = 0x02
	flagMore       byte   = 0x04

	msgAuthHello byte = 0x01
	msgAuthChall byte = 0x02
	msgAuthResp  byte = 0x03
	msgAuthOk    byte = 0x04
	msgQuery     byte = 0x10
	msgPrepare   byte = 0x11
	msgPrepareOk byte = 0x12
	msgExecute   byte = 0x13
	msgCloseStmt byte = 0x14
	msgResultHdr byte = 0x20
	msgRowChunk  byte = 0x21
	msgResultEnd byte = 0x22
	msgError     byte = 0x30
	msgPing      byte = 0x40
	msgPong      byte = 0x41
	msgUseDb     byte = 0x42
	msgDumpDb    byte = 0x43
	msgDumpChunk byte = 0x44
)

func (c *Conn) writeFrame(msgType byte, flags byte, payload []byte) error {
	if uint64(len(payload)) > uint64(maxPayloadLen) {
		return fmt.Errorf("rustsql: outbound payload exceeds 64 MiB limit (%d)", len(payload))
	}
	var hdr [8]byte
	hdr[0] = 0x52
	hdr[1] = 0x53
	hdr[2] = msgType
	hdr[3] = flags
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	if _, err := c.bw.Write(hdr[:]); err != nil {
		c.bad = true
		return err
	}
	if len(payload) > 0 {
		if _, err := c.bw.Write(payload); err != nil {
			c.bad = true
			return err
		}
	}
	if err := c.bw.Flush(); err != nil {
		c.bad = true
		return err
	}
	return nil
}

func (c *Conn) readFrame() (byte, byte, []byte, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		c.bad = true
		return 0, 0, nil, err
	}
	if hdr[0] != 0x52 || hdr[1] != 0x53 {
		c.bad = true
		return 0, 0, nil, fmt.Errorf("rustsql: bad frame magic %02x %02x", hdr[0], hdr[1])
	}
	flags := hdr[3]
	if (flags & (flagCompressed | flagArrowIPC)) != 0 {
		c.bad = true
		return 0, 0, nil, fmt.Errorf("rustsql: unsupported frame flags 0x%02x", flags)
	}
	length := binary.BigEndian.Uint32(hdr[4:8])
	if length > maxPayloadLen {
		c.bad = true
		return 0, 0, nil, fmt.Errorf("rustsql: payload too large (%d)", length)
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			c.bad = true
			return 0, 0, nil, err
		}
	}
	return hdr[2], flags, payload, nil
}

func (c *Conn) decodeError(payload []byte) error {
	if len(payload) < 8 {
		c.bad = true
		return errors.New("rustsql: malformed Error frame")
	}
	code := binary.BigEndian.Uint32(payload[0:4])
	sqliteCode := int32(binary.BigEndian.Uint32(payload[4:8]))
	msg, _, err := readStr(payload, 8)
	if err != nil {
		c.bad = true
		return fmt.Errorf("rustsql: malformed Error message: %w", err)
	}
	return &Error{Code: code, SQLiteCode: sqliteCode, Message: msg}
}

func appendStr(buf []byte, s string) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
	return append(buf, s...)
}

func appendBytes(buf []byte, b []byte) []byte {
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(b)))
	return append(buf, b...)
}

func appendValue(buf []byte, v any) ([]byte, error) {
	if v == nil {
		return append(buf, 0), nil
	}
	switch x := v.(type) {
	case int64:
		buf = append(buf, 1)
		return binary.BigEndian.AppendUint64(buf, uint64(x)), nil
	case int:
		buf = append(buf, 1)
		return binary.BigEndian.AppendUint64(buf, uint64(int64(x))), nil
	case float64:
		buf = append(buf, 2)
		return binary.BigEndian.AppendUint64(buf, math.Float64bits(x)), nil
	case bool:
		buf = append(buf, 1)
		if x {
			return binary.BigEndian.AppendUint64(buf, 1), nil
		}
		return binary.BigEndian.AppendUint64(buf, 0), nil
	case string:
		buf = append(buf, 3)
		return appendStr(buf, x), nil
	case []byte:
		if x == nil {
			return append(buf, 0), nil
		}
		buf = append(buf, 4)
		return appendBytes(buf, x), nil
	case time.Time:
		buf = append(buf, 3)
		return appendStr(buf, x.UTC().Format("2006-01-02 15:04:05.999999999")), nil
	default:
		return nil, fmt.Errorf("rustsql: unsupported param type %T", v)
	}
}

func appendParams(buf []byte, args []driver.NamedValue) ([]byte, error) {
	if len(args) == 0 {
		return append(buf, 0), nil
	}
	hasNames := args[0].Name != ""
	for _, a := range args[1:] {
		if (a.Name != "") != hasNames {
			return nil, errors.New("rustsql: cannot mix positional and named parameters")
		}
	}
	if hasNames {
		buf = append(buf, 2)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(args)))
		for _, a := range args {
			buf = appendStr(buf, a.Name)
			var err error
			buf, err = appendValue(buf, a.Value)
			if err != nil {
				return nil, err
			}
		}
		return buf, nil
	}
	buf = append(buf, 1)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(args)))
	for _, a := range args {
		var err error
		buf, err = appendValue(buf, a.Value)
		if err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func readStr(buf []byte, pos int) (string, int, error) {
	if pos < 0 || len(buf)-pos < 4 {
		return "", pos, errors.New("rustsql: truncated string length")
	}
	n := uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
	pos += 4
	if n > uint64(len(buf)-pos) {
		return "", pos, errors.New("rustsql: truncated string bytes")
	}
	ni := int(n)
	return string(buf[pos : pos+ni]), pos + ni, nil
}

func readValue(buf []byte, pos int) (driver.Value, int, error) {
	if pos < 0 || pos >= len(buf) {
		return nil, pos, errors.New("rustsql: truncated value tag")
	}
	tag := buf[pos]
	pos++
	switch tag {
	case 0:
		return nil, pos, nil
	case 1:
		if len(buf)-pos < 8 {
			return nil, pos, errors.New("rustsql: truncated int64")
		}
		v := int64(binary.BigEndian.Uint64(buf[pos : pos+8]))
		return v, pos + 8, nil
	case 2:
		if len(buf)-pos < 8 {
			return nil, pos, errors.New("rustsql: truncated float64")
		}
		v := math.Float64frombits(binary.BigEndian.Uint64(buf[pos : pos+8]))
		return v, pos + 8, nil
	case 3:
		s, next, err := readStr(buf, pos)
		return s, next, err
	case 4:
		if len(buf)-pos < 4 {
			return nil, pos, errors.New("rustsql: truncated blob len")
		}
		n := uint64(binary.BigEndian.Uint32(buf[pos : pos+4]))
		pos += 4
		if n > uint64(len(buf)-pos) {
			return nil, pos, errors.New("rustsql: truncated blob bytes")
		}
		ni := int(n)
		out := make([]byte, ni)
		copy(out, buf[pos:pos+ni])
		return out, pos + ni, nil
	default:
		return nil, pos, fmt.Errorf("rustsql: unknown value tag %d", tag)
	}
}

func checkNamedValue(nv *driver.NamedValue) error {
	if nv.Value == nil {
		return nil
	}
	if valuer, ok := nv.Value.(driver.Valuer); ok {
		// Guard against typed-nil pointers implementing driver.Valuer (which would panic on deref).
		if rv := reflect.ValueOf(nv.Value); rv.Kind() == reflect.Pointer && rv.IsNil() {
			nv.Value = nil
			return nil
		}
		v, err := valuer.Value()
		if err != nil {
			return err
		}
		nv.Value = v
		if v == nil {
			return nil
		}
	}
	switch x := nv.Value.(type) {
	case int64, float64, bool, string, []byte, time.Time:
		return nil
	case int:
		nv.Value = int64(x)
		return nil
	case int8:
		nv.Value = int64(x)
		return nil
	case int16:
		nv.Value = int64(x)
		return nil
	case int32:
		nv.Value = int64(x)
		return nil
	case uint:
		if uint64(x) > math.MaxInt64 {
			return fmt.Errorf("rustsql: uint value %d overflows int64", x)
		}
		nv.Value = int64(x)
		return nil
	case uint8:
		nv.Value = int64(x)
		return nil
	case uint16:
		nv.Value = int64(x)
		return nil
	case uint32:
		nv.Value = int64(x)
		return nil
	case uint64:
		if x > math.MaxInt64 {
			return fmt.Errorf("rustsql: uint64 value %d overflows int64", x)
		}
		nv.Value = int64(x)
		return nil
	case float32:
		nv.Value = float64(x)
		return nil
	default:
		v, err := driver.DefaultParameterConverter.ConvertValue(nv.Value)
		if err != nil {
			return err
		}
		nv.Value = v
		return nil
	}
}

func toNamedValues(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}
